package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/analysis"
	"siptrace/internal/rules"
	"siptrace/internal/store"
	"siptrace/internal/topology"
	"unicode/utf8"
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
		// （两层回落：项目 → 全局默认 __global__，M9；项目已归一化非空）。
		knowledge := []store.KBEntry{}
		if fp := store.Fingerprint(gd.Findings); fp != "" {
			if hits, err := st.KBByFingerprintEffective(project, fp); err == nil {
				knowledge = hits
			} else {
				log.Printf("知识库查询失败（Call-ID=%s）：%v", callID, err)
			}
		}

			// B2BUA 组详情返回全组合并观测（msgs 已按 Ts 升序、members 已按
			// StartedAt 升序），保证点开任一条腿都能看到完整的端到端信令与媒体
			// （发起方 ua-a/ua-b → B2BUA → 对端）；单通话时 gmsgs/glegs/gstreams
			// 与单腿等价。call/findings/ai 保持当前点开通话的明细。
			viewMsgs, viewLegs, viewStreams := gmsgs, glegs, gstreams
			if len(viewMsgs) == 0 && len(msgs) > 0 {
				viewMsgs = msgs
			}
			if len(viewLegs) == 0 && len(legs) > 0 {
				viewLegs = legs
			}
			if len(viewStreams) == 0 && len(streams) > 0 {
				viewStreams = streams
			}
			viewHops := hopsOfParts(viewMsgs, viewLegs, viewStreams)
			webrtcEvents := []store.EventRow{}
			if evs, err := st.ListEventsByCall(callID); err == nil {
				for _, ev := range evs {
					if ev.Kind == "webrtc_telemetry" {
						webrtcEvents = append(webrtcEvents, ev)
					}
				}
			}

			writeJSON(w, map[string]any{
				"call": c, "msgs": viewMsgs, "legs": viewLegs,
				"streams": viewStreams, "findings": findings,
				"hops":         viewHops,
				"diagSummary":  c.DiagSummary,
				"group":        gd,
				"analysis":     groupAnalysis(st, g, c),
				"topology":     graph,
				"sequence":     ladder,
				"knowledge":    knowledge,
				"webrtcEvents": webrtcEvents,
				"coverage":     coverageView(st, o, project, env, viewHops),
				"aiEnabled":    o.Analyze != nil && (aiConfiguredFor(o, project) || aiEnabledFor(o, project)),
				"ai":           aiView(st, o, project, c),
			})
		}
	}

// coverageView 计算详情页的采集覆盖面：该租户拓扑组件全集 × 本租户在线 Agent 绑定的
// 组件名（含单 Agent 多组件托管）与同名旧 Agent × 本通话实际观测 hop。
func coverageView(st *store.Store, o Options, project, env string, hops []string) topology.Coverage {
	comps := o.Components
	if o.Inventories != nil {
		comps = o.Inventories.For(project, env).Components()
	}
	if len(comps) == 0 {
		return topology.Coverage{}
	}
	ids, err := st.CollectingComponentNames(project, env, comps, time.Now().UnixMilli())
	if err != nil {
		return topology.Coverage{}
	}
	if len(ids) == 0 {
		// 兜底兼容：无 agent_components 记录时退回旧口径（直接按 agents.agent_id 比对）。
		agents, aerr := st.ListAgentsByTenant(project, env)
		if aerr != nil || len(agents) == 0 {
			return topology.Coverage{}
		}
		ids = make([]string, 0, len(agents))
		for _, a := range agents {
			ids = append(ids, a.AgentID)
		}
	}
	return topology.BuildCoverage(comps, ids, hops)
}

// handleAnalyze 手动触发一次 AI 深度诊断（异步）。可选 body
// {"symptom": "用户描述的故障现象"}：症状驱动再诊断——结合该通话的
// 历史观测（信令/媒体/规则结论）与现象重新推理，正常/异常通话都可触发。
// AI 是否启用按通话所属项目的有效配置判断（关闭 → 409）；每 IP 限流。
func handleAnalyze(st *store.Store, o Options) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("callID")
		if o.Analyze == nil {
			http.Error(w, "AI 未配置（server.yaml 的 ai.enabled）", http.StatusConflict)
			return
		}
		c, _, err := st.CallDetail(callID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.Error(w, "通话不存在", http.StatusNotFound)
				return
			}
			http.Error(w, "查询通话失败", http.StatusInternalServerError)
			return
		}
			if !aiConfiguredFor(o, c.Project) {
				http.Error(w, "该项目的 AI 诊断未启用", http.StatusConflict)
				return
			}
		if o.AnalyzeLimiter != nil && !o.AnalyzeLimiter.Allow(clientIP(r), time.Now()) {
			http.Error(w, "触发过于频繁，请稍后再试", http.StatusTooManyRequests)
			return
		}
		symptom := ""
		if r.Body != nil { // body 可选：无 body/空 JSON 视为无现象
			var req struct {
				Symptom string `json:"symptom"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err == nil {
				symptom = ai.SanitizeSymptom(req.Symptom) // 去控制字符与首尾空白
			}
		}
		if utf8.RuneCountInString(symptom) > ai.MaxSymptomRunes {
			http.Error(w, "故障现象过长（≤2000 字符）", http.StatusBadRequest)
			return
		}
			if err := o.Analyze(callID, symptom); err != nil {
				switch {
				case errors.Is(err, ai.ErrDisabled):
					http.Error(w, "该项目的 AI 诊断未启用", http.StatusConflict)
				case errors.Is(err, ai.ErrTokenLimitExceeded):
					http.Error(w, err.Error(), http.StatusTooManyRequests)
				case errors.Is(err, ai.ErrInProgress), errors.Is(err, ai.ErrAlreadyDiagnosed):
					http.Error(w, err.Error(), http.StatusConflict)
				default:
					http.Error(w, "AI 分析入队失败: "+err.Error(), http.StatusInternalServerError)
				}
				return
			}
		w.WriteHeader(http.StatusAccepted)
		writeJSON(w, map[string]any{"status": "queued", "callId": callID})
	}
}

// aiEnabledFor 判断项目是否启用 AI：优先用运行时的按项目判断（AIEnabledFor），
// 未提供时回落到构造时的静态开关。
func aiEnabledFor(o Options, project string) bool {
	if o.AIEnabledFor != nil {
		return o.AIEnabledFor(project)
	}
	return o.AIEnabled
}

func aiConfiguredFor(o Options, project string) bool {
	if o.AIConfiguredFor != nil {
		return o.AIConfiguredFor(project)
	}
	return aiEnabledFor(o, project)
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

// aiView 把库里的 AI 结果转成前端可直接用的结构：
//  - 优先透出 ai_jobs 中活跃状态（queued/running），使前端入队后立即展示“诊断中”；
//  - error 状态带具体报错（ai_jobs.error）；
//  - 附带本通话最近一次诊断的 token 用量（usage）、上次现象（lastSymptom）以及项目配额（quota）。
func aiView(st *store.Store, o Options, project string, c store.CallRow) map[string]any {
	status := c.AIStatus
	job, hasJob, _ := st.GetAIJob(c.CallID)
	if hasJob && (job.Status == "queued" || job.Status == "running") {
		status = job.Status
	}
	v := map[string]any{"status": status}
	if status == "error" {
		errMsg := ""
		if hasJob && job.Error != "" {
			errMsg = job.Error
		} else {
			errMsg = st.AIJobError(c.CallID)
		}
		if errMsg != "" {
			v["error"] = errMsg
		}
	}
	if hasJob && job.Symptom != "" {
		v["lastSymptom"] = job.Symptom
	}
	if hasJob && (job.TotalTokens > 0 || job.PromptTokens > 0 || job.CompletionTokens > 0) {
		v["usage"] = ai.Usage{
			PromptTokens:     job.PromptTokens,
			CompletionTokens: job.CompletionTokens,
			TotalTokens:      job.TotalTokens,
		}
		v["model"] = job.Model
	}
	// 原始输出（M12）：截断续写各轮全文，详情页「查看原始输出」展示。
	if hasJob && job.RawOutput != "" {
		v["rawOutput"] = job.RawOutput
	}
	if o.AIQuotaFor != nil {
		if q, err := o.AIQuotaFor(project); err == nil {
			v["quota"] = q
		}
	}
	if c.AIJSON != "" {
		var raw any
		if err := json.Unmarshal([]byte(c.AIJSON), &raw); err == nil {
			v["result"] = raw
		}
	}
	return v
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

func clip(s string, n int) string {
	rs := []rune(strings.TrimSpace(s))
	if len(rs) <= n {
		return string(rs)
	}
	return string(rs[:n]) + "…"
}
