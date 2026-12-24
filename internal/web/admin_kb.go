package web

import (
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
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

// resolveKBProject 解析知识库/规则的作用域项目。M9 全局两层：project=__global__
// 表示全局默认条目（仅超级管理员可读，全部写操作在 handler 层拒绝）；
// 其余走 resolveProject 的租户收口。
func resolveKBProject(w http.ResponseWriter, r *http.Request, project string) (string, bool) {
	if project == store.GlobalProject {
		if a, ok := adminFrom(r); !ok || a.Role != "super" {
			adminErr(w, http.StatusNotFound, "not_found")
			return "", false
		}
		return store.GlobalProject, true
	}
	return resolveProject(w, r, project, true)
}

// rejectGlobalWrite 全局默认条目只读：任何写操作都拒绝并说明改法
// （复制为项目自定义）。
func rejectGlobalWrite(w http.ResponseWriter, project string) bool {
	if project == store.GlobalProject {
		adminErr(w, http.StatusBadRequest, "全局默认条目只读：请在具体项目下「复制为项目自定义」后修改")
		return true
	}
	return false
}

// handleAdminListKB 知识库列表（管理台）：关键字检索指纹/根因/责任组件/备注，
// 只查当前管理员可管理的项目；project=__global__（仅超管）读全局默认条目。
func handleAdminListKB(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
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
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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
// 全局默认条目只读（400）。
func handleAdminUpdateKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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
// 全局默认条目只读（400）。
func handleAdminDeleteKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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

// handleAdminPublishKB 把一条知识库案例发布（复制）到指定项目：超管把全局
// 默认或某项目的条目复制成目标项目的自定义条目（含指纹/规则集等全部人工
// 字段，来源通话清空）。目标项目没有该指纹时直接新建；已有时覆盖更新。
func handleAdminPublishKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		var body struct {
			Project string `json:"project"`
		}
		if !decodeAdminBody(w, r, &body) {
			return
		}
		target := strings.TrimSpace(body.Project)
		if err := config.ValidateProjectName(target); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if target == store.GlobalProject {
			adminErr(w, http.StatusBadRequest, "目标不能是全局默认")
			return
		}
		// 来源条目允许来自任意作用域（全局或任何项目）——发布是超管的跨租户复制。
		src, ok, err := st.GetKBAny(id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询知识库失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		now := time.Now()
		e := store.KBEntry{
			Project: target, Fingerprint: src.Fingerprint, RuleIDs: src.RuleIDs,
			Segment: src.Segment, RootCause: src.RootCause, Component: src.Component,
			Notes: src.Notes, CreatedAt: now.UnixMilli(),
		}
		// 同 id 在目标项目可能被其它条目占用（id 是全局自增）：走指纹定位更新，
		// 没有则新建。
		exist, err := st.KBByFingerprint(target, src.Fingerprint)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询目标项目知识库失败")
			return
		}
		if len(exist) > 0 {
			e.ID = exist[0].ID
			if _, err := st.UpdateKB(e); err != nil {
				adminErr(w, http.StatusInternalServerError, "更新目标项目知识库失败")
				return
			}
		} else if _, err := st.InsertKB(e); err != nil {
			adminErr(w, http.StatusInternalServerError, "写入目标项目知识库失败")
			return
		}
		svc.Audit(adminOf(r), target, "kb.publish", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"from": src.Project, "fingerprint": src.Fingerprint}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
