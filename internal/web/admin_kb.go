package web

import (
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

// ruleKBBody 是统一「诊断规则知识库」的新增/编辑/覆盖请求体（M11）。
// 支持两种条目：
//   - 内置规则覆盖（builtinId 非空，如 R-SIG-01）：可修改标题/级别/是否判故障/启停/条件/说明/根因/责任组件/建议；
//   - 症状案例（builtinId 为空）：需 fingerprint + rootCause（或 title）。
type ruleKBBody struct {
	BuiltinID     string   `json:"builtinId"`
	GlobalID      int64    `json:"globalId"` // 覆盖全局案例时可选传入源全局案例 ID
	Title         string   `json:"title"`
	Category      string   `json:"category"`
	Severity      string   `json:"severity"`
	Problem       *bool    `json:"problem"`
	Enabled       *bool    `json:"enabled"`
	Fingerprint   string   `json:"fingerprint"`
	RuleIDs       []string `json:"ruleIds"`
	Segment       string   `json:"segment"`
	ConditionText string   `json:"conditionText"`
	Explanation   string   `json:"explanation"`
	RootCause     string   `json:"rootCause"`
	Component     string   `json:"component"`
	Advice        string   `json:"advice"`
	Notes         string   `json:"notes"`
}

// kbBody 是兼容旧 /api/admin/kb 接口的请求体。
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
		Component: strings.TrimSpace(b.Component), Notes: strings.TrimSpace(b.Notes),
		Enabled: true, Problem: true, CreatedAt: now, UpdatedAt: now,
	}
}

// resolveKBProject 解析规则知识库的作用域项目。
// M11 起：超级管理员可在 __global__（全局默认）与任意具体项目间读写维护；
// 项目管理员访问 __global__ 返回 404（严格租户隔离），仅能维护自身项目。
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

// handleAdminListRuleKB 返回统一「诊断规则知识库」合并视图（21 条内置规则 + 全局覆盖/案例 + 项目覆盖/新增 + 历史自定义规则）。
func handleAdminListRuleKB(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		items, err := st.ListRuleKnowledge(project, r.URL.Query().Get("category"), r.URL.Query().Get("q"))
		if err != nil {
			log.Printf("管理台查询规则知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "查询规则知识库失败")
			return
		}
		if items == nil {
			items = []store.RuleKBItem{}
		}
		custom, err := st.ListCustomRules(project)
		if err != nil {
			log.Printf("管理台查询历史自定义规则失败: %v", err)
			custom = nil
		}
		customItems := make([]customRuleView, 0, len(custom))
		for _, rule := range custom {
			customItems = append(customItems, customRuleView{
				CustomRule:  rule,
				NaturalText: rules.DescribeCustomRule(rule),
			})
		}
		adminJSON(w, http.StatusOK, map[string]any{
			"project":     project,
			"isGlobal":    project == store.GlobalProject,
			"items":       items,
			"customRules": customItems,
		})
	}
}

// handleAdminCreateRuleKB 在当前作用域（全局默认或具体项目）新增一条规则知识库条目（案例或内置覆盖）。
func handleAdminCreateRuleKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		var body ruleKBBody
		if !decodeAdminBody(w, r, &body) {
			return
		}
		entry, err := buildRuleKBEntry(st, project, body, true)
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		id, err := st.UpsertRuleKB(entry)
		if err != nil {
			log.Printf("管理台写入规则知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "写入规则知识库失败")
			return
		}
		now := time.Now()
		svc.Audit(adminOf(r), project, "rulekb.create", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"builtinId": entry.BuiltinID, "fingerprint": entry.Fingerprint, "title": entry.Title}),
			clientIP(r), now)
		adminJSON(w, http.StatusCreated, map[string]any{"id": id})
	}
}

// handleAdminOverrideRuleKB 在当前作用域（项目覆盖全局，或全局覆盖内置基线）一键创建或更新覆盖条目。
func handleAdminOverrideRuleKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		var body ruleKBBody
		if !decodeAdminBody(w, r, &body) {
			return
		}
		// 若传入 globalId（项目覆盖全局案例），自动补全源全局案例的指纹与未修改字段。
		if body.BuiltinID == "" && body.GlobalID > 0 {
			src, found, err := st.GetRuleKB(store.GlobalProject, body.GlobalID)
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "查询全局条目失败")
				return
			}
			if !found {
				adminErr(w, http.StatusNotFound, "源全局条目不存在")
				return
			}
			if body.Fingerprint == "" {
				body.Fingerprint = src.Fingerprint
			}
			if body.Title == "" {
				body.Title = src.Title
			}
			if body.Category == "" {
				body.Category = src.Category
			}
			if body.Severity == "" {
				body.Severity = src.Severity
			}
			if len(body.RuleIDs) == 0 {
				body.RuleIDs = src.RuleIDs
			}
			if body.Segment == "" {
				body.Segment = src.Segment
			}
			if body.ConditionText == "" {
				body.ConditionText = src.ConditionText
			}
			if body.Explanation == "" {
				body.Explanation = src.Explanation
			}
			if body.RootCause == "" {
				body.RootCause = src.RootCause
			}
			if body.Component == "" {
				body.Component = src.Component
			}
			if body.Advice == "" {
				body.Advice = src.Advice
			}
			if body.Notes == "" {
				body.Notes = src.Notes
			}
		}
		entry, err := buildRuleKBEntry(st, project, body, true)
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// 若项目对同一非内置指纹已有覆盖，原地更新该覆盖行避免重复。
		if entry.BuiltinID == "" && entry.Fingerprint != "" {
			if ex, ok, _ := st.GetRuleKBByFingerprint(project, entry.Fingerprint); ok {
				entry.ID = ex.ID
			}
		}
		id, err := st.UpsertRuleKB(entry)
		if err != nil {
			log.Printf("管理台写入规则知识库覆盖失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "保存覆盖失败")
			return
		}
		now := time.Now()
		svc.Audit(adminOf(r), project, "rulekb.override", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"builtinId": entry.BuiltinID, "fingerprint": entry.Fingerprint, "enabled": entry.Enabled}),
			clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
	}
}

// handleAdminUpdateRuleKB 编辑当前作用域内一条规则知识库记录（含启停、级别、根因、建议）。
func handleAdminUpdateRuleKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		cur, found, err := st.GetRuleKB(project, id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询规则知识库失败")
			return
		}
		if !found {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		var body ruleKBBody
		if !decodeAdminBody(w, r, &body) {
			return
		}
		if body.BuiltinID == "" && cur.BuiltinID != "" {
			body.BuiltinID = cur.BuiltinID
		}
		if body.Fingerprint == "" && cur.Fingerprint != "" {
			body.Fingerprint = cur.Fingerprint
		}
		if len(body.RuleIDs) == 0 && len(cur.RuleIDs) > 0 {
			body.RuleIDs = cur.RuleIDs
		}
		entry, err := buildRuleKBEntry(st, project, body, false)
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		entry.ID = id
		entry.CreatedAt = cur.CreatedAt
		if _, err := st.UpsertRuleKB(entry); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				adminErr(w, http.StatusNotFound, "not_found")
				return
			}
			log.Printf("管理台更新规则知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "更新规则知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "rulekb.update", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"enabled": entry.Enabled, "severity": entry.Severity}),
			clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminDeleteRuleKB 删除当前作用域的一条覆盖或案例：
//   - 删除项目覆盖行即自动「恢复继承全局」；
//   - 删除全局对内置规则的覆盖行即「恢复内置基线」；
//   - 删除本地/全局新增案例即移除该条目。
func handleAdminDeleteRuleKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		cur, found, err := st.GetRuleKB(project, id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询规则知识库失败")
			return
		}
		if !found {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if _, err := st.DeleteRuleKB(project, id); err != nil {
			log.Printf("管理台删除规则知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "删除失败")
			return
		}
		svc.Audit(adminOf(r), project, "rulekb.delete", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"builtinId": cur.BuiltinID, "fingerprint": cur.Fingerprint}),
			clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func buildRuleKBEntry(st *store.Store, project string, b ruleKBBody, isCreate bool) (store.KBEntry, error) {
	bid := strings.TrimSpace(b.BuiltinID)
	enabled := true
	if b.Enabled != nil {
		enabled = *b.Enabled
	}
	problem := true
	if b.Problem != nil {
		problem = *b.Problem
	} else if b.Severity == rules.SeverityInfo {
		problem = false
	}

	if bid != "" {
		meta, ok := rules.MetaByID(bid)
		if !ok {
			return store.KBEntry{}, errors.New("未知的内置规则编号: " + bid)
		}
		title := strings.TrimSpace(b.Title)
		if title == "" {
			title = meta.Name
		}
		cat := strings.TrimSpace(b.Category)
		if cat == "" {
			cat = meta.Category
		}
		sev := strings.TrimSpace(b.Severity)
		if sev == "" {
			sev = meta.Severity
		}
		if sev != rules.SeverityCritical && sev != rules.SeverityImportant && sev != rules.SeverityInfo {
			return store.KBEntry{}, errors.New("严重级别须为 严重、重要 或 提示")
		}
		cond := strings.TrimSpace(b.ConditionText)
		if cond == "" {
			cond = meta.Condition
		}
		exp := strings.TrimSpace(b.Explanation)
		if exp == "" {
			exp = meta.Explanation
		}
		advice := strings.TrimSpace(b.Advice)
		if advice == "" {
			advice = meta.Advice
		}
		return store.KBEntry{
			Project:       project,
			BuiltinID:     bid,
			Title:         title,
			Category:      cat,
			Severity:      sev,
			Problem:       problem,
			Enabled:       enabled,
			Fingerprint:   "builtin:" + bid,
			RuleIDs:       []string{bid},
			ConditionText: cond,
			Explanation:   exp,
			RootCause:     strings.TrimSpace(b.RootCause),
			Component:     strings.TrimSpace(b.Component),
			Advice:        advice,
			Notes:         strings.TrimSpace(b.Notes),
		}, nil
	}

	fp := strings.TrimSpace(b.Fingerprint)
	rootCause := strings.TrimSpace(b.RootCause)
	if isCreate && fp == "" {
		return store.KBEntry{}, errors.New("症状指纹不能为空")
	}
	if rootCause == "" {
		return store.KBEntry{}, errors.New("根因结论不能为空")
	}
	sev := strings.TrimSpace(b.Severity)
	if sev == "" {
		sev = rules.SeverityImportant
	}
	if sev != rules.SeverityCritical && sev != rules.SeverityImportant && sev != rules.SeverityInfo {
		return store.KBEntry{}, errors.New("严重级别须为 严重、重要 或 提示")
	}
	cat := strings.TrimSpace(b.Category)
	if cat == "" {
		cat = "经验案例"
	}
	title := strings.TrimSpace(b.Title)
	if title == "" {
		title = fp
	}
	return store.KBEntry{
		Project:       project,
		Title:         title,
		Category:      cat,
		Severity:      sev,
		Problem:       problem,
		Enabled:       enabled,
		Fingerprint:   fp,
		RuleIDs:       b.RuleIDs,
		Segment:       strings.TrimSpace(b.Segment),
		ConditionText: strings.TrimSpace(b.ConditionText),
		Explanation:   strings.TrimSpace(b.Explanation),
		RootCause:     rootCause,
		Component:     strings.TrimSpace(b.Component),
		Advice:        strings.TrimSpace(b.Advice),
		Notes:         strings.TrimSpace(b.Notes),
	}, nil
}

// ---- 以下为兼容既有 /api/admin/kb 接口的处理器（M11 起同步放开超管维护 __global__）----

// rejectGlobalWrite 保留兼容符号（M11 起超级管理员可直接维护全局默认规则知识库，
// 项目管理员越权已在 resolveKBProject 拦截 404）。
func rejectGlobalWrite(http.ResponseWriter, string) bool { return false }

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

func handleAdminUpdateKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		cur, ok, err := st.GetRuleKB(project, id)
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
		e.Title = cur.Title
		e.Category = cur.Category
		e.Severity = cur.Severity
		e.Problem = cur.Problem
		e.Enabled = cur.Enabled
		if !e.Enabled {
			e.Enabled = true
		}
		e.ConditionText = cur.ConditionText
		e.Explanation = cur.Explanation
		e.Advice = cur.Advice
		e.UpdatedAt = time.Now().UnixMilli()
		if _, err := st.UpdateKB(e); err != nil {
			log.Printf("管理台更新知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "更新知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "kb.update", strconv.FormatInt(id, 10), "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminDeleteKB(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if _, ok, err := st.GetRuleKB(project, id); err != nil {
			adminErr(w, http.StatusInternalServerError, "查询知识库失败")
			return
		} else if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if _, err := st.DeleteRuleKB(project, id); err != nil {
			log.Printf("管理台删除知识库失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "删除知识库失败")
			return
		}
		svc.Audit(adminOf(r), project, "kb.delete", strconv.FormatInt(id, 10), "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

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
			Project: target, BuiltinID: src.BuiltinID, Title: src.Title, Category: src.Category,
			Severity: src.Severity, Problem: src.Problem, Enabled: true,
			Fingerprint: src.Fingerprint, RuleIDs: src.RuleIDs, Segment: src.Segment,
			ConditionText: src.ConditionText, Explanation: src.Explanation,
			RootCause: src.RootCause, Component: src.Component, Advice: src.Advice, Notes: src.Notes,
			CreatedAt: now.UnixMilli(), UpdatedAt: now.UnixMilli(),
		}
		if e.BuiltinID != "" {
			if _, err := st.UpsertRuleKB(e); err != nil {
				adminErr(w, http.StatusInternalServerError, "写入目标项目规则知识库失败")
				return
			}
		} else {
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
		}
		svc.Audit(adminOf(r), target, "kb.publish", strconv.FormatInt(id, 10),
			auditDetail(map[string]any{"from": src.Project, "fingerprint": src.Fingerprint}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
