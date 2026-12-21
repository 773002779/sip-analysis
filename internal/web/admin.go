package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/store"
)

type adminCtxKey struct{}

func adminFrom(r *http.Request) (store.AdminRow, bool) {
	a, ok := r.Context().Value(adminCtxKey{}).(store.AdminRow)
	return a, ok
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func adminJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func adminErr(w http.ResponseWriter, code int, msg string) {
	adminJSON(w, code, map[string]string{"error": msg})
}

// adminAuth 解析会话并注入管理员；must_change 时只放行 me/password/logout。
func adminAuth(svc *auth.Service, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "siptrace-admin" {
			adminErr(w, http.StatusForbidden, "csrf_check_failed")
			return
		}
		c, err := r.Cookie("siptrace_admin")
		if err != nil || c.Value == "" {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		a, ok, err := svc.Session(c.Value, time.Now())
		if err != nil || !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if a.MustChange && !(r.URL.Path == "/api/admin/me" || r.URL.Path == "/api/admin/password" ||
			r.URL.Path == "/api/admin/logout") {
			adminErr(w, http.StatusForbidden, "must_change_password")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), adminCtxKey{}, a)))
	}
}

func handleAdminLogin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		now := time.Now()
		tok, a, err := svc.Login(strings.TrimSpace(body.Username), body.Password,
			clientIP(r), r.UserAgent(), now)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			adminErr(w, http.StatusTooManyRequests, err.Error())
			return
		case errors.Is(err, auth.ErrInvalidCredentials):
			adminErr(w, http.StatusUnauthorized, err.Error())
			return
		case err != nil:
			adminErr(w, http.StatusInternalServerError, "登录失败")
			return
		}
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(w, &http.Cookie{Name: "siptrace_admin", Value: tok, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
			MaxAge: int(svcSessionSeconds(svc))})
		adminJSON(w, http.StatusOK, map[string]any{"token": tok, "username": a.Username,
			"role": a.Role, "project": a.Project, "mustChange": a.MustChange})
	}
}

// svcSessionSeconds 统一从 Service 读取会话时长（NewService 已保证 >0）。
func svcSessionSeconds(svc *auth.Service) int64 { return svc.SessionHours() * 3600 }

func handleAdminLogout(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("siptrace_admin"); err == nil {
			_ = svc.Logout(c.Value, clientIP(r), time.Now())
		}
		http.SetCookie(w, &http.Cookie{Name: "siptrace_admin", Value: "", Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminMe(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{"username": a.Username, "role": a.Role,
			"project": a.Project, "mustChange": a.MustChange, "lastLoginAt": a.LastLoginAt})
	}
}

func handleAdminPassword(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			OldPassword string `json:"oldPassword"`
			NewPassword string `json:"newPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		var keepToken string
		if c, err := r.Cookie("siptrace_admin"); err == nil {
			keepToken = c.Value
		}
		if err := svc.ChangePassword(a, body.OldPassword, body.NewPassword, keepToken,
			clientIP(r), time.Now()); err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidCredentials):
				adminErr(w, http.StatusBadRequest, "原密码错误")
			default:
				adminErr(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// requireSuper 返回项目管理员不可见的 404（不泄露接口存在性）。
func requireSuper(w http.ResponseWriter, r *http.Request) (store.AdminRow, bool) {
	a, ok := adminFrom(r)
	if !ok || a.Role != "super" {
		adminErr(w, http.StatusNotFound, "not_found")
		return store.AdminRow{}, false
	}
	return a, true
}

func handleAdminListAdmins(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		rows, err := svc.ListAdmins()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询账号失败")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, a := range rows {
			out = append(out, map[string]any{"id": a.ID, "username": a.Username,
				"role": a.Role, "project": a.Project, "disabled": a.Disabled,
				"mustChange": a.MustChange, "lastLoginAt": a.LastLoginAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"admins": out})
	}
}

func handleAdminCreateAdmin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		var body struct {
			Username string `json:"username"`
			Project  string `json:"project"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		a, err := svc.CreateAdmin(actor, strings.TrimSpace(body.Username),
			strings.TrimSpace(body.Project), body.Password, clientIP(r), time.Now())
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{"id": a.ID, "username": a.Username,
			"project": a.Project})
	}
}

func adminIDFromPath(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

// adminOpErr 是账号写操作（重置密码/启停/删除）的统一错误映射：目标不存在 → 404；
// 业务拒绝（越权、不能删除超级管理员、最后一个超级管理员）→ 400 + 中文说明；其余 → 500。
func adminOpErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrNotFound):
		adminErr(w, http.StatusNotFound, "not_found")
	case errors.Is(err, auth.ErrForbidden), errors.Is(err, auth.ErrLastSuper):
		adminErr(w, http.StatusBadRequest, err.Error())
	default:
		adminErr(w, http.StatusInternalServerError, "操作失败")
	}
}

func handleAdminResetPassword(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		pw, err := svc.ResetPassword(actor, id, clientIP(r), time.Now())
		if err != nil {
			adminOpErr(w, err)
			return
		}
		adminJSON(w, http.StatusOK, map[string]string{"password": pw})
	}
}

func handleAdminSetDisabled(svc *auth.Service, disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := svc.SetDisabled(actor, id, disabled, clientIP(r), time.Now()); err != nil {
			adminOpErr(w, err)
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminDeleteAdmin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := svc.DeleteAdmin(actor, id, clientIP(r), time.Now()); err != nil {
			adminOpErr(w, err)
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminProjects(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		rows, err := st.ListProjects()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, p := range rows {
			out = append(out, map[string]any{"name": p.Name, "displayName": p.DisplayName,
				"enabled": p.Enabled, "createdAt": p.CreatedAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"projects": out})
	}
}

func handleAdminAudit(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		project := strings.TrimSpace(r.URL.Query().Get("project"))
		if a.Role != "super" {
			project = a.Project
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		rows, err := st.ListAudit(project, limit)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询审计失败")
			return
		}
		// store.AuditRow 无 JSON tag；此处输出 camelCase 键，与其它管理接口一致（空列表为 []）。
		out := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			out = append(out, map[string]any{"id": row.ID, "adminId": row.AdminID, "username": row.Username,
				"project": row.Project, "action": row.Action, "target": row.Target, "detail": row.Detail,
				"ip": row.IP, "createdAt": row.CreatedAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"audit": out})
	}
}
