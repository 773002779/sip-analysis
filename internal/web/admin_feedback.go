package web

import (
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

// handleAdminListCalls 是管理台的通话检索（「通话反馈」标签页）：关键字对
// Call-ID/主叫/被叫模糊匹配，可再按环境与时间收窄。超级管理员不带 project
// 时跨项目检索；项目管理员恒为本项目。
func handleAdminListCalls(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), false)
		if !ok {
			return
		}
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 100
		}
		if limit > 500 {
			limit = 500
		}
		calls, err := st.ListCalls(store.CallFilter{
			Limit: limit, Q: strings.TrimSpace(q.Get("q")), Project: project,
			Env:     strings.TrimSpace(q.Get("env")),
			SinceMs: parseTimeParam(q.Get("since")),
			UntilMs: parseTimeParam(q.Get("until")),
		})
		if err != nil {
			log.Printf("管理台查询通话失败: %v", err)
			adminErr(w, http.StatusInternalServerError, "查询通话失败")
			return
		}
		if calls == nil {
			calls = []store.CallRow{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"calls": calls})
	}
}

// handleAdminFeedback 是人工反馈闭环（仅管理台）：把确认/修正后的根因写入
// 通话所属项目的知识库；勾选 writeRule 时同步生成一条自定义规则（收尾引擎
// 运行时加载评估）。通话不属于当前管理员可管理的项目 → 404。
func handleAdminFeedback(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, _ := adminFrom(r)
		callID := r.PathValue("callID")
		var req struct {
			RootCause string `json:"rootCause"`
			Component string `json:"component"`
			Notes     string `json:"notes"`
			WriteRule bool   `json:"writeRule"`
		}
		if !decodeAdminBody(w, r, &req) {
			return
		}
		if strings.TrimSpace(req.RootCause) == "" {
			adminErr(w, http.StatusBadRequest, "rootCause 不能为空")
			return
		}
		g, _, _, _, err := st.LoadGroup(callID)
		if err != nil {
			log.Printf("查询通话组失败（反馈 Call-ID=%s）：%v", callID, err)
			adminErr(w, http.StatusInternalServerError, "查询通话失败")
			return
		}
		// 组内无成员说明通话不存在。反馈命中的项目取自该通话：知识库案例/
		// 自定义规则落到通话所属项目，其他项目不受影响（空回落 default）。
		if len(g.Calls) == 0 {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		project := g.Calls[0].Project
		if project == "" {
			project = "default"
		}
		if a.Role != "super" && project != a.Project {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		fp := store.Fingerprint(g.Findings)
		if fp == "" {
			adminErr(w, http.StatusBadRequest, "该通话没有问题结论，无法形成症状指纹")
			return
		}
		segment, ruleIDs := feedbackTarget(g.Findings)
		now := time.Now()
		id, err := st.InsertKB(store.KBEntry{
			Project: project, Fingerprint: fp, RuleIDs: ruleIDs, Segment: segment,
			RootCause: req.RootCause, Component: strings.TrimSpace(req.Component), Notes: req.Notes,
			SourceCall: callID, CreatedAt: now.UnixMilli(),
		})
		if err != nil {
			log.Printf("写入知识库失败（Call-ID=%s）：%v", callID, err)
			adminErr(w, http.StatusInternalServerError, "写入知识库失败")
			return
		}
		var ruleID string
		if req.WriteRule {
			ruleID, err = st.CreateCustomRule(rules.CustomRule{
				Project: project, Title: "知识库反馈：" + clip(req.RootCause, 24),
				Severity: rules.SeverityImportant, Confidence: 0.9, Problem: true,
				RuleIDs: ruleIDs, Segment: segment,
				Text:  "人工确认根因（案例 #" + strconv.FormatInt(id, 10) + "）",
				Cause: req.RootCause, Enabled: true, CreatedAt: now.UnixMilli(),
			})
			if err != nil {
				log.Printf("写入自定义规则失败（Call-ID=%s）：%v", callID, err)
				adminErr(w, http.StatusInternalServerError, "写入自定义规则失败")
				return
			}
		}
		svc.Audit(a, project, "feedback.submit", callID,
			auditDetail(map[string]any{"kbId": id, "ruleId": ruleID, "writeRule": req.WriteRule}),
			clientIP(r), now)
		adminJSON(w, http.StatusCreated, map[string]any{"kbId": id, "ruleId": ruleID})
	}
}
