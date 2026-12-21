package web

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/store"
)

// kbBody 是知识库案例的新增/编辑请求体。新增必须带 fingerprint；编辑时指纹
// 与来源通话不可改（store.UpdateKB 只更新人工字段），其余字段整份覆盖。
type kbBody struct {
	Fingerprint string   `json:"fingerprint"`
	RuleIDs     []string `json:"ruleIds"`
	Segment     string   `json:"segment"`
	RootCause   string   `json:"rootCause"`
	Component   string   `json:"component"`
	Notes       string   `json:"notes"`
}

func (b kbBody) validate(requireFingerprint bool) error {
	if requireFingerprint && strings.TrimSpace(b.Fingerprint) == "" {
		return errors.New("fingerprint 不能为空")
	}
	if strings.TrimSpace(b.RootCause) == "" {
		return errors.New("rootCause 不能为空")
	}
	return nil
}

func (b kbBody) entry(project string, now int64) store.KBEntry {
	return store.KBEntry{
		Project: project, Fingerprint: strings.TrimSpace(b.Fingerprint), RuleIDs: b.RuleIDs,
		Segment: strings.TrimSpace(b.Segment), RootCause: strings.TrimSpace(b.RootCause),
		Component: strings.TrimSpace(b.Component), Notes: strings.TrimSpace(b.Notes), CreatedAt: now,
	}
}

// handleAdminListKB 知识库列表（管理台）：关键字检索指纹/根因/责任组件/备注，
// 只查当前管理员可管理的项目。
func handleAdminListKB(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		entries, err := st.SearchKB(project, strings.TrimSpace(r.URL.Query().Get("q")))
		if err != nil {
			log.Printf("管理台查询知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "查询知识库失败")
			return
		}
		if entries == nil {
			entries = []store.KBEntry{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"kb": entries})
	}
}

func handleAdminCreateKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		var body kbBody
		if !decodeAdminBody(w, r, &body) {
			return
		}
		if err := body.validate(true); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now()
		e := body.entry(project, now.UnixMilli())
		id, err := st.InsertKB(e)
		if err != nil {
			log.Printf("管理台写入知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "写入知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "kb.create", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"fingerprint": e.Fingerprint}), clientIP(r), now)
		adminJSON(w, http.StatusCreated, map[string]any{"id": id})
	}
}

// handleAdminUpdateKB 编辑知识库案例的人工字段；案例不属于当前项目 → 404。
func handleAdminUpdateKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		cur, ok, err := st.GetKB(project, id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询知识库失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		var body kbBody
		if !decodeAdminBody(w, r, &body) {
			return
		}
		if err := body.validate(false); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		e := body.entry(project, cur.CreatedAt)
		e.ID = id
		if _, err := st.UpdateKB(e); err != nil {
			log.Printf("管理台更新知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "更新知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "kb.update", strconv.FormatInt(id, 10), "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminDeleteKB 删除知识库案例；案例不属于当前项目 → 404。
func handleAdminDeleteKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if _, ok, err := st.GetKB(project, id); err != nil {
			adminErr(w, http.StatusInternalServerError, "查询知识库失败")
			return
		} else if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := st.DeleteKB(project, id); err != nil {
			log.Printf("管理台删除知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "删除知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "kb.delete", strconv.FormatInt(id, 10), "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
