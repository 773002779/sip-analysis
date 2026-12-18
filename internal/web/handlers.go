package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/analysis"
	"siptrace/internal/rules"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// handleMetaProjects 返回公开的项目→环境元数据（匿名可达）：登录页/筛选
// 下拉用它列出可选租户。以已登记 agent 为准聚合，查询失败才 500。
func handleMetaProjects(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListProjectEnvs()
		if err != nil {
			log.Printf("查询项目元数据失败: %v", err)
			http.Error(w, "查询项目元数据失败", http.StatusInternalServerError)
			return
		}
		// 空库时 ListProjectEnvs 返回 nil，JSON 会编码成 null；统一成 []，
		// 前端可直接按数组处理（列表类 API 空集一律返回 []）。
		if rows == nil {
			rows = []store.ProjectEnv{}
		}
		writeJSON(w, rows)
	}
}

func handleListCalls(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit <= 0 {
			limit = 50
		}
		if limit > 500 {
			limit = 500
		}
		var problem *bool // 三态：空=全部、1=只看问题、0=只看正常
		switch q.Get("problem") {
		case "1":
			v := true
			problem = &v
		case "0":
			v := false
			problem = &v
		}
		calls, err := st.ListCalls(store.CallFilter{
			Limit: limit, Problem: problem,
			CallID:  strings.TrimSpace(q.Get("call_id")),
			From:    strings.TrimSpace(q.Get("from")),
			To:      strings.TrimSpace(q.Get("to")),
			SinceMs: parseTimeParam(q.Get("since")),
			UntilMs: parseTimeParam(q.Get("until")),
			Project: strings.TrimSpace(q.Get("project")),
			Env:     strings.TrimSpace(q.Get("env")),
		})
		if err != nil {
			log.Printf("查询通话列表失败: %v", err)
			http.Error(w, "查询通话列表失败", http.StatusInternalServerError)
			return
		}
		// 无命中时 ListCalls 返回 nil（JSON null）；统一成 []，前端可直接
		// 取 length/遍历，租户筛选空集是常规路径。
		if calls == nil {
			calls = []store.CallRow{}
		}
		writeJSON(w, calls)
	}
}

// parseTimeParam 把时间参数转 unix 毫秒：支持 RFC3339 与毫秒数值；
// 空/非法返回 0（不过滤）。
func parseTimeParam(s string) int64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UnixMilli()
	}
	return 0
}

// hopsOfParts 汇总信令/媒体腿/RTP 流中出现过的 hop，去重后升序返回。
// 无 hop 时返回空切片而非 nil，保证 JSON 为 [] 而不是 null。
func hopsOfParts(msgs []store.MsgRow, legs []store.LegRow, streams []store.StreamRow) []string {
	out := make([]string, 0, len(msgs)+len(legs)+len(streams))
	seen := make(map[string]bool, len(out))
	add := func(h string) {
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, m := range msgs {
		add(m.Hop)
	}
	for _, l := range legs {
		add(l.Hop)
	}
	for _, s := range streams {
		add(s.Hop)
	}
	sort.Strings(out)
	return out
}

// groupData 是同一 B2BUA 组（或单条通话）的合并观测（JSON 展示层）。
type groupData struct {
	GroupID  string             `json:"groupId"`
	Members  []string           `json:"members"`
	Calls    []store.CallRow    `json:"calls"`
	Findings []store.FindingRow `json:"findings"`
}

// handleCallDetail 返回通话详情 JSON：
// {call, msgs, legs, streams, findings, hops, diagSummary, group, analysis, topology, sequence, ai, aiEnabled}
func handleCallDetail(st *store.Store, o Options) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		c, msgs, legs, streams, findings, err := st.CallFull(callID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "通话不存在", http.StatusNotFound)
				return
			}
			log.Printf("查询通话详情失败: %v", err)
			http.Error(w, "查询通话详情失败", http.StatusInternalServerError)
			return
		}
		// 组件清单按通话租户解析：Inventories 提供者存在时用 (project, env)
		// 的环境覆盖（与 Runtime 收尾共用缓存），否则回落全局 Components。
		project, env := c.Project, c.Env
		if project == "" {
			project = "default"
		}
		if env == "" {
			env = "default"
		}
		inv := topology.NewInventory(o.Components)
		if o.Inventories != nil {
			inv = o.Inventories.For(project, env)
		}
		g, gmsgs, glegs, gstreams, err := st.LoadGroup(callID)
		if err != nil {
			log.Printf("查询通话组失败: %v", err)
			g = store.GroupData{GroupID: callID, Members: []string{callID}, Calls: []store.CallRow{c}, Findings: findings}
			gmsgs, glegs, gstreams = msgs, legs, streams
		}
		gd := groupData(g)
		refs := findingRefs(gd.Findings)
		graph := topology.Build(inv, gmsgs, glegs, gstreams, refs)
		ladder := topology.BuildLadder(inv, gmsgs, refs)

		// 知识库命中：症状指纹与该通话项目已确认的案例匹配时展示已知根因
		// （按项目隔离，project 已归一化非空）。
		knowledge := []store.KBEntry{}
		if fp := store.Fingerprint(gd.Findings); fp != "" {
			if hits, err := st.KBByFingerprint(project, fp); err == nil {
				knowledge = hits
			} else {
				log.Printf("知识库查询失败（Call-ID=%s）：%v", callID, err)
			}
		}

		writeJSON(w, map[string]any{
			"call": c, "msgs": msgs, "legs": legs,
			"streams": streams, "findings": findings,
			"hops":        hopsOfParts(msgs, legs, streams),
			"diagSummary": c.DiagSummary,
			"group":       gd,
			"analysis":    groupAnalysis(st, g, c),
			"topology":    graph,
			"sequence":    ladder,
			"knowledge":   knowledge,
			"coverage":    coverageView(st, o, project, env, hopsOfParts(msgs, legs, streams)),
			"aiEnabled":   o.AIEnabled && o.Analyze != nil,
			"ai":          aiView(c),
		})
	}
}

// coverageView 计算详情页的采集覆盖面：该租户拓扑组件全集 × 本租户已注册
// agent × 本通话实际观测 hop。按通话租户取清单与 agent 表：其它租户的
// agent 不计入本通话覆盖度。组件清单或 agent 注册表不可用时返回零值
// （前端隐藏）。
func coverageView(st *store.Store, o Options, project, env string, hops []string) topology.Coverage {
	comps := o.Components
	if o.Inventories != nil {
		comps = o.Inventories.For(project, env).Components()
	}
	if len(comps) == 0 {
		return topology.Coverage{}
	}
	agents, err := st.ListAgentsByTenant(project, env)
	if err != nil || len(agents) == 0 {
		return topology.Coverage{}
	}
	ids := make([]string, 0, len(agents))
	for _, a := range agents {
		ids = append(ids, a.AgentID)
	}
	return topology.BuildCoverage(comps, ids, hops)
}

// handleAnalyze 手动触发一次 AI 深度诊断（异步）。可选 body
// {"symptom": "用户描述的故障现象"}：症状驱动再诊断——结合该通话的
// 历史观测（信令/媒体/规则结论）与现象重新推理，正常/异常通话都可触发。
func handleAnalyze(st *store.Store, o Options) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		if !o.AIEnabled || o.Analyze == nil {
			http.Error(w, "AI 未配置（server.yaml 的 ai.enabled=false）", http.StatusConflict)
			return
		}
		if _, _, err := st.CallDetail(callID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "通话不存在", http.StatusNotFound)
				return
			}
			http.Error(w, "查询通话失败", http.StatusInternalServerError)
			return
		}
		symptom := ""
		if r.Body != nil { // body 可选：无 body/空 JSON 视为无现象
			var req struct {
				Symptom string `json:"symptom"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
				symptom = strings.TrimSpace(req.Symptom)
			}
		}
		if len(symptom) > 2000 {
			http.Error(w, "故障现象过长（≤2000 字符）", http.StatusBadRequest)
			return
		}
		if err := o.Analyze(callID, symptom); err != nil {
			http.Error(w, "AI 分析入队失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"status": "queued", "callId": callID})
	}
}

func findingRefs(rows []store.FindingRow) []topology.FindingRef {
	out := make([]topology.FindingRef, 0, len(rows))
	for _, f := range rows {
		out = append(out, topology.FindingRef{
			RuleID: f.RuleID, Hop: f.Hop, SrcIP: f.SrcComponent, DstIP: f.DstComponent,
			Segment: f.Segment, Severity: f.Severity, Problem: f.Problem,
		})
	}
	return out
}

// groupAnalysis 合并组内各腿的根因假设，取最严重的一条作为主结论。
func groupAnalysis(st *store.Store, g store.GroupData, c store.CallRow) analysis.Result {
	var all []analysis.Hypothesis
	seen := map[string]bool{}
	for _, m := range g.Calls {
		if m.RootCauseJSON == "" {
			continue
		}
		var res analysis.Result
		if err := json.Unmarshal([]byte(m.RootCauseJSON), &res); err != nil {
			continue
		}
		for _, h := range res.All {
			k := h.Title + "|" + h.Segment
			if seen[k] {
				continue
			}
			seen[k] = true
			all = append(all, h)
		}
	}
	if len(all) == 0 {
		// 旧数据没有落库根因：用库里的结论现场算一次。
		findings := make([]rules.Finding, 0, len(g.Findings))
		for _, f := range g.Findings {
			findings = append(findings, rules.Finding{
				RuleID: f.RuleID, Category: f.Category, Severity: f.Severity,
				Confidence: f.Confidence, Text: f.Text, Problem: f.Problem,
				Hop: f.Hop, SrcIP: f.SrcComponent, DstIP: f.DstComponent,
			})
		}
		res := analysis.Analyze(nil, findings, topology.NewInventory(nil))
		if res.Primary != nil {
			res.Summary = res.Primary.Title
			if res.Primary.Segment != "" {
				res.Summary += "（" + res.Primary.Segment + "）"
			}
		}
		return res
	}
	sort.SliceStable(all, func(i, j int) bool {
		if rank(all[i].Severity) != rank(all[j].Severity) {
			return rank(all[i].Severity) > rank(all[j].Severity)
		}
		return all[i].Confidence > all[j].Confidence
	})
	res := analysis.Result{All: all, Source: "rule"}
	p := all[0]
	res.Primary = &p
	res.Summary = p.Title
	if p.Segment != "" {
		res.Summary += "（" + p.Segment + "）"
	}
	return res
}

func rank(sev string) int {
	switch sev {
	case rules.SeverityCritical:
		return 3
	case rules.SeverityImportant:
		return 2
	case rules.SeverityInfo:
		return 1
	}
	return 0
}

// aiView 把库里的 AI 结果转成前端可直接用的结构。
func aiView(c store.CallRow) map[string]any {
	v := map[string]any{"status": c.AIStatus}
	if c.AIJSON != "" {
		var raw any
		if err := json.Unmarshal([]byte(c.AIJSON), &raw); err == nil {
			v["result"] = raw
		}
	}
	return v
}

// handleFeedback 是人工反馈闭环入口：把确认/修正后的根因写入知识库；
// 勾选 writeRule 时同步生成一条自定义规则（收尾引擎运行时加载评估，
// 无需改代码重新编译）。
func handleFeedback(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		var req struct {
			RootCause string `json:"rootCause"`
			Component string `json:"component"`
			Notes     string `json:"notes"`
			WriteRule bool   `json:"writeRule"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "请求体不是合法 JSON", http.StatusBadRequest)
			return
		}
		if strings.TrimSpace(req.RootCause) == "" {
			http.Error(w, "rootCause 不能为空", http.StatusBadRequest)
			return
		}
		g, _, _, _, err := st.LoadGroup(callID)
		if err != nil {
			log.Printf("查询通话组失败（反馈 Call-ID=%s）：%v", callID, err)
			http.Error(w, "查询通话失败", http.StatusInternalServerError)
			return
		}
		// 反馈命中的项目取自该通话：知识库案例/自定义规则落到通话所属
		// 项目，其他项目不受影响（空回落 default）。组内无成员说明通话
		// 不存在（LoadGroup 对缺失通话返回空观测）。
		if len(g.Calls) == 0 {
			http.Error(w, "通话不存在", http.StatusNotFound)
			return
		}
		project := g.Calls[0].Project
		if project == "" {
			project = "default"
		}
		fp := store.Fingerprint(g.Findings)
		if fp == "" {
			http.Error(w, "该通话没有问题结论，无法形成症状指纹", http.StatusBadRequest)
			return
		}
		segment, ruleIDs := feedbackTarget(g.Findings)
		now := time.Now().UnixMilli()
		id, err := st.InsertKB(store.KBEntry{
			Project: project, Fingerprint: fp, RuleIDs: ruleIDs, Segment: segment,
			RootCause: req.RootCause, Component: req.Component, Notes: req.Notes,
			SourceCall: callID, CreatedAt: now,
		})
		if err != nil {
			log.Printf("写入知识库失败（Call-ID=%s）：%v", callID, err)
			http.Error(w, "写入知识库失败", http.StatusInternalServerError)
			return
		}
		var ruleID string
		if req.WriteRule {
			ruleID = nextCustomRuleID(st, project)
			if err := st.SaveCustomRule(rules.CustomRule{
				Project: project, ID: ruleID, Title: "知识库反馈：" + clip(req.RootCause, 24),
				Severity: rules.SeverityImportant, Confidence: 0.9, Problem: true,
				RuleIDs: ruleIDs, Segment: segment,
				Text:  "人工确认根因（案例 #" + strconv.FormatInt(id, 10) + "）",
				Cause: req.RootCause, Enabled: true, CreatedAt: now,
			}); err != nil {
				log.Printf("写入自定义规则失败（Call-ID=%s）：%v", callID, err)
				http.Error(w, "写入自定义规则失败", http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusCreated)
		writeJSON(w, map[string]any{"kbId": id, "ruleId": ruleID})
	}
}

// handleListKB 返回知识库案例列表（管理页用）。按 project 查询参数过滤；
// 本阶段仍为公开路由（M7.4 下线收口），无参数时不过滤，与通话列表口径一致。
func handleListKB(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project := strings.TrimSpace(r.URL.Query().Get("project"))
		entries, err := st.ListKB(project)
		if err != nil {
			log.Printf("查询知识库失败: %v", err)
			http.Error(w, "查询知识库失败", http.StatusInternalServerError)
			return
		}
		if entries == nil {
			entries = []store.KBEntry{}
		}
		writeJSON(w, entries)
	}
}

// feedbackTarget 从组内问题结论取反馈锚点：段取最严重问题结论的组件段，
// 规则集合取全部问题结论的 ruleID 去重升序。AI 结论（source=ai）不参与：
// 它是本通话的分析产物而非可复现症状，进自定义规则条件后新通话永远
// 命不中（新通话没有 AI 结论）。
func feedbackTarget(findings []store.FindingRow) (segment string, ruleIDs []string) {
	seen := map[string]bool{}
	var best *store.FindingRow
	for i := range findings {
		f := findings[i]
		if !f.Problem || f.Source == "ai" {
			continue
		}
		if !seen[f.RuleID] {
			seen[f.RuleID] = true
			ruleIDs = append(ruleIDs, f.RuleID)
		}
		if best == nil || rank(f.Severity) > rank(best.Severity) ||
			(rank(f.Severity) == rank(best.Severity) && f.Segment != "" && best.Segment == "") {
			best = &findings[i]
		}
	}
	sort.Strings(ruleIDs)
	if best != nil {
		segment = best.Segment
	}
	return segment, ruleIDs
}

// nextCustomRuleID 生成该项目下一个自定义规则 ID（C-0001 起，顺延）。
// 编号按项目独立：不同项目各自从 C-0001 起（主键 (project,id)）。
func nextCustomRuleID(st *store.Store, project string) string {
	rs, err := st.ListCustomRules(project)
	if err != nil {
		return "C-0001" // 查询失败时退回起始 ID（保存会失败并返回错误）
	}
	max := 0
	for _, r := range rs {
		var n int
		if _, err := fmt.Sscanf(r.ID, "C-%d", &n); err == nil && n > max {
			max = n
		}
	}
	return fmt.Sprintf("C-%04d", max+1)
}

func clip(s string, n int) string {
	rs := []rune(strings.TrimSpace(s))
	if len(rs) <= n {
		return string(rs)
	}
	return string(rs[:n]) + "…"
}
