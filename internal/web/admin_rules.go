package web

import (
	"log"
	"net/http"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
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

// customRuleView 在已有自定义规则上附加自然语言描述（naturalText），便于管理台直观阅读。
type customRuleView struct {
	rules.CustomRule
	NaturalText string `json:"naturalText"`
}

// handleAdminListRules 返回当前作用域的规则列表：包含全部 21 条内置诊断规则
// （builtinRules，自然语言描述）与当前作用域已有自定义规则（rules，附自然语言翻译）。
func handleAdminListRules(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		rs, err := st.ListCustomRules(project)
		if err != nil {
			log.Printf("管理台查询自定义规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "查询规则失败")
			return
		}
		items := make([]customRuleView, 0, len(rs))
		for _, rule := range rs {
			items = append(items, customRuleView{
				CustomRule:  rule,
				NaturalText: rules.DescribeCustomRule(rule),
			})
		}
		adminJSON(w, http.StatusOK, map[string]any{
			"builtinRules": rules.Catalog(),
			"rules":        items,
		})
	}
}

// handleAdminCreateRule 新建自定义规则：ID 在项目内自增，收尾引擎下次评估即生效。
// 全局默认规则只读（400）。
func handleAdminCreateRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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
// 全局默认规则只读（400）。
func handleAdminUpdateRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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
// 全局默认规则只读（400）。
func handleAdminSetRuleEnabled(st *store.Store, svc *auth.Service, enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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
// 全局默认规则只读（400）。
func handleAdminDeleteRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveKBProject(w, r, r.URL.Query().Get("project"))
		if !ok {
			return
		}
		if rejectGlobalWrite(w, project) {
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

// handleAdminPublishRule 把一条自定义规则发布（复制）到指定项目：超管把全局
// 默认或某项目的规则复制成目标项目的自定义规则（ID 在目标项目内重新取号，
// 内容整份复制）。目标项目已有同触发键规则时返回 409（显式处理冲突，
// 不做静默覆盖——规则影响诊断结论，覆盖必须可见）。
func handleAdminPublishRule(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		id := r.PathValue("id")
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
		// 来源规则允许来自任意作用域（ID 是项目内编号，跨项目可能重名）：
		// 依次在目标与全局作用域查找。
		src, ok, err := st.GetCustomRule(target, id)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询规则失败")
			return
		}
		if !ok {
			src, ok, err = st.GetCustomRule(store.GlobalProject, id)
			if err != nil {
				adminErr(w, http.StatusInternalServerError, "查询规则失败")
				return
			}
		}
		if !ok {
			// 最后按 title 在全局与所有项目间兜底查一次（发布入口从列表行发起，
			// 携带的 id 一定存在于某个作用域；这里防御直接构造请求的调用）。
			var found bool
			var ferr error
			src, found, ferr = st.FindCustomRuleByID(id)
			if ferr != nil {
				adminErr(w, http.StatusInternalServerError, "查询规则失败")
				return
			}
			if !found {
				adminErr(w, http.StatusNotFound, "not_found")
				return
			}
		}
		now := time.Now()
		rule := src
		rule.Project = target
		rule.ID = ""     // 目标项目内重新取号
		rule.CreatedAt = now.UnixMilli()
		if err := rules.ValidateCustomRule(rule); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// 同触发键冲突检查（项目内启用中的规则）。
		existing, err := st.ActiveCustomRules(target)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询目标项目规则失败")
			return
		}
		for _, e := range existing {
			if e.RuleIDsKey() == rule.RuleIDsKey() {
				adminErr(w, http.StatusConflict, "目标项目已有同触发键的规则（"+e.ID+"）；请先修改或停用它")
				return
			}
		}
		newID, err := st.CreateCustomRule(rule)
		if err != nil {
			log.Printf("管理台发布规则失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "写入目标项目规则失败")
			return
		}
		svc.Audit(adminOf(r), target, "rule.publish", newID,
			auditDetail(map[string]any{"from": src.Project, "srcID": src.ID, "title": rule.Title}), clientIP(r), now)
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "id": newID})
	}
}
