package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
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
