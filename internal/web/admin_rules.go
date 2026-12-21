package web

import (
	"log"
	"net/http"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

// ruleBody 是自定义规则的新增/编辑请求体（整份覆盖）。新增时未给出的可选项
// 取默认值（newRuleBody）：重要 / 置信度 0.8 / 问题结论 / 启用。
type ruleBody struct {
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	Confidence float64  `json:"confidence"`
	Problem    bool     `json:"problem"`
	RuleIDs    []string `json:"ruleIds"`
	Segment    string   `json:"segment"`
	SIPCode    string   `json:"sipCode"`
	Text       string   `json:"text"`
	Cause      string   `json:"cause"`
	Enabled    bool     `json:"enabled"`
}

func newRuleBody() ruleBody {
	return ruleBody{Severity: rules.SeverityImportant, Confidence: 0.8, Problem: true, Enabled: true}
}

func (b ruleBody) toRule(project, id string, createdAt int64) rules.CustomRule {
	return rules.CustomRule{
		Project: project, ID: id, Title: strings.TrimSpace(b.Title),
		Severity: strings.TrimSpace(b.Severity), Confidence: b.Confidence, Problem: b.Problem,
		RuleIDs: b.RuleIDs, Segment: strings.TrimSpace(b.Segment), SIPCode: strings.TrimSpace(b.SIPCode),
		Text: strings.TrimSpace(b.Text), Cause: strings.TrimSpace(b.Cause), Enabled: b.Enabled,
		CreatedAt: createdAt,
	}
}

// handleAdminListRules 自定义规则列表（管理台），只查当前管理员可管理的项目。
func handleAdminListRules(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		rs, err := st.ListCustomRules(project)
		if err != nil {
			log.Printf("管理台查询自定义规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "查询规则失败")
			return
		}
		if rs == nil {
			rs = []rules.CustomRule{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"rules": rs})
	}
}

// handleAdminCreateRule 新建自定义规则：ID 在项目内自增，收尾引擎下次评估即生效。
func handleAdminCreateRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		body := newRuleBody()
		if !decodeAdminBody(w, r, &body) {
			return
		}
		now := time.Now()
		rule := body.toRule(project, "", now.UnixMilli())
		if err := rules.ValidateCustomRule(rule); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		id, err := st.CreateCustomRule(rule)
		if err != nil {
			log.Printf("管理台写入自定义规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "写入规则失败")
			return
		}
		svc.Audit(adminOf(r), project, "rule.create", id,
			auditDetail(map[string]any{"title": rule.Title}), clientIP(r), now)
		adminJSON(w, http.StatusCreated, map[string]any{"id": id})
	}
}

// handleAdminUpdateRule 整份编辑自定义规则；规则不属于当前项目 → 404。
func handleAdminUpdateRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		id := r.PathValue("id")
		cur, ok, err := st.GetCustomRule(project, id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询规则失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		body := newRuleBody()
		if !decodeAdminBody(w, r, &body) {
			return
		}
		rule := body.toRule(project, id, cur.CreatedAt)
		if err := rules.ValidateCustomRule(rule); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := st.SaveCustomRule(rule); err != nil {
			log.Printf("管理台更新自定义规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "更新规则失败")
			return
		}
		svc.Audit(adminOf(r), project, "rule.update", id, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminSetRuleEnabled 启停自定义规则；规则不属于当前项目 → 404。
func handleAdminSetRuleEnabled(st *store.Store, svc *auth.Service, enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		id := r.PathValue("id")
		ok, err := st.SetCustomRuleEnabled(project, id, enabled)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		action := "rule.disable"
		if enabled {
			action = "rule.enable"
		}
		svc.Audit(adminOf(r), project, action, id,
			auditDetail(map[string]bool{"enabled": enabled}), clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

// handleAdminDeleteRule 删除自定义规则；规则不属于当前项目 → 404。
func handleAdminDeleteRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		id := r.PathValue("id")
		if _, ok, err := st.GetCustomRule(project, id); err != nil {
			adminErr(w, http.StatusInternalServerError, "查询规则失败")
			return
		} else if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := st.DeleteCustomRule(project, id); err != nil {
			log.Printf("管理台删除自定义规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "删除规则失败")
			return
		}
		svc.Audit(adminOf(r), project, "rule.delete", id, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
