package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/skill"
	"siptrace/internal/store"
)

// resolveSkillScope 校验并解析请求的 Skill 作用域：超级管理员可访问任意作用域；
// 项目管理员只能访问自己项目的作用域，其它一律 404（不泄露存在性）。
func resolveSkillScope(w http.ResponseWriter, r *http.Request, scope string) (string, bool) {
	a, ok := adminFrom(r)
	if !ok {
		adminErr(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	scope = strings.TrimSpace(scope)
	if _, err := skill.ParseScope(scope); err != nil {
		adminErr(w, http.StatusBadRequest, err.Error())
		return "", false
	}
	if a.Role != "super" && scope != skill.ScopeOf(a.Project) {
		adminErr(w, http.StatusNotFound, "not_found")
		return "", false
	}
	return scope, true
}

// rejectGlobalSkillWrite 全局作用域只读（M9）：保存/回滚/启停/恢复内置全部
// 拒绝，返回 400 并说明改法（在项目作用域建覆盖）。全局内容由
// skill.Bootstrap 维护（内置手册升级），不经管理台改写。
func rejectGlobalSkillWrite(w http.ResponseWriter, scope string) bool {
	if scope == skill.ScopeGlobal {
		adminErr(w, http.StatusBadRequest, "全局 Skill 只读：请在项目作用域创建覆盖（scope=project:<项目>）")
		return true
	}
	return false
}

// auditSkill 写 Skill 变更审计：项目取作用域所属项目（全局为空），内容不进审计。
func auditSkill(r *http.Request, svc *auth.Service, scope, action, detail string) {
	project, _ := skill.ParseScope(scope)
	svc.Audit(adminOf(r), project, action, scope, detail, clientIP(r), time.Now())
}

// skillView 是作用域的管理视图：自己的记录、实际生效的 Skill 及其来源。
type skillView struct {
	Scope     string            `json:"scope"`
	Record    *skillRecordView  `json:"record"`
	Effective *skillContentView `json:"effective"`
	Source    string            `json:"source"` // project | global | none
}

type skillRecordView struct {
	Enabled        bool   `json:"enabled"`
	CurrentVersion int    `json:"currentVersion"`
	UpdatedAt      int64  `json:"updatedAt"`
	UpdatedBy      string `json:"updatedBy"`
}

type skillContentView struct {
	Scope   string `json:"scope"`
	Version int    `json:"version"`
	Content string `json:"content"`
}

// handleAdminGetSkill 返回作用域的管理视图：有自己启用的记录 → source=project
// （请求 global 时为 global）；否则生效的是全局版本 → source=global；都没有 → none。
func handleAdminGetSkill(svc *skill.Service, st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope, ok := resolveSkillScope(w, r, r.URL.Query().Get("scope"))
		if !ok {
			return
		}
		project, _ := skill.ParseScope(scope)
		v := skillView{Scope: scope, Source: "none"}
		row, ok, err := st.GetSkill(scope)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 Skill 失败")
			return
		}
		if ok {
			v.Record = &skillRecordView{Enabled: row.Enabled, CurrentVersion: row.CurrentVersion,
				UpdatedAt: row.UpdatedAt, UpdatedBy: row.UpdatedBy}
		}
		sk, has, err := skill.Effective(st, project)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 Skill 失败")
			return
		}
		if has {
			v.Effective = &skillContentView{Scope: sk.Scope, Version: sk.Version, Content: sk.Content}
			if project != "" && sk.Scope == scope {
				v.Source = "project"
			} else {
				v.Source = "global"
			}
		}
		adminJSON(w, http.StatusOK, v)
	}
}

func handleAdminSkillVersions(svc *skill.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		scope, ok := resolveSkillScope(w, r, r.URL.Query().Get("scope"))
		if !ok {
			return
		}
		rows, err := svc.Versions(scope)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取版本失败")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, v := range rows {
			out = append(out, map[string]any{"version": v.Version, "note": v.Note,
				"createdBy": v.CreatedBy, "createdAt": v.CreatedAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"scope": scope, "versions": out})
	}
}

func handleAdminSaveSkill(svc *skill.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Scope   string `json:"scope"`
			Content string `json:"content"`
			Note    string `json:"note"`
		}
		// 请求体上限 1MB（内容上限 64KB，JSON 转义后仍有充足余量）。
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法或过大")
			return
		}
		scope, ok := resolveSkillScope(w, r, body.Scope)
		if !ok {
			return
		}
		if rejectGlobalSkillWrite(w, scope) {
			return
		}
		v, err := svc.Save(scope, body.Content, strings.TrimSpace(body.Note), adminUsername(r), time.Now().UnixMilli())
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		auditSkill(r, authSvc, scope, "skill.save", fmt.Sprintf(`{"version":%d}`, v))
		adminJSON(w, http.StatusOK, map[string]any{"scope": scope, "version": v})
	}
}

func handleAdminRestoreSkill(svc *skill.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		version, err := strconv.Atoi(r.PathValue("version"))
		var body struct {
			Scope string `json:"scope"`
		}
		if err != nil || version < 1 || json.NewDecoder(r.Body).Decode(&body) != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		scope, ok := resolveSkillScope(w, r, body.Scope)
		if !ok {
			return
		}
		if rejectGlobalSkillWrite(w, scope) {
			return
		}
		v, err := svc.Restore(scope, version, adminUsername(r), time.Now().UnixMilli())
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		auditSkill(r, authSvc, scope, "skill.restore", fmt.Sprintf(`{"version":%d,"from":%d}`, v, version))
		adminJSON(w, http.StatusOK, map[string]any{"scope": scope, "version": v})
	}
}

// handleAdminSkillEnabled 启停作用域记录；项目作用域停用即「恢复继承全局」。
func handleAdminSkillEnabled(svc *skill.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Scope   string `json:"scope"`
			Enabled bool   `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		scope, ok := resolveSkillScope(w, r, body.Scope)
		if !ok {
			return
		}
		if rejectGlobalSkillWrite(w, scope) {
			return
		}
		if err := svc.SetEnabled(scope, body.Enabled, adminUsername(r), time.Now().UnixMilli()); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		action := "skill.enable"
		if !body.Enabled {
			action = "skill.disable"
		}
		auditSkill(r, authSvc, scope, action, fmt.Sprintf(`{"enabled":%t}`, body.Enabled))
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminSkillBuiltin 恢复内置默认（以内置手册内容生成新版本）。
func handleAdminSkillBuiltin(svc *skill.Service, authSvc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Scope string `json:"scope"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		scope, ok := resolveSkillScope(w, r, body.Scope)
		if !ok {
			return
		}
		if rejectGlobalSkillWrite(w, scope) {
			return
		}
		v, err := svc.ResetBuiltin(scope, adminUsername(r), time.Now().UnixMilli())
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		auditSkill(r, authSvc, scope, "skill.builtin", fmt.Sprintf(`{"version":%d}`, v))
		adminJSON(w, http.StatusOK, map[string]any{"scope": scope, "version": v})
	}
}
