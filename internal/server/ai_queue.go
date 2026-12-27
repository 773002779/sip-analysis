package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/analysis"
	"siptrace/internal/config"
	"siptrace/internal/metrics"
	"siptrace/internal/rules"
	"siptrace/internal/settings"
	"siptrace/internal/skill"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// AIQueue 是异步 AI 根因分析队列：消费 ai_jobs，把组内观测整理成 prompt
// （只含元数据）调 OpenAI 兼容端点，结论写 diagnoses(source=ai) 与
// calls.ai_status/ai_json；AI 判定为故障时同步 has_problem（含组内同步）。
//
// 触发策略（ai.trigger）由收尾侧的覆盖度评估决定：
//   - manual：只接受详情页手动触发；
//   - uncovered：规则未精准定位（无高置信 Problem 结论、知识库也未命中）
//     的问题通话自动入队；
//   - always：问题通话一律入队（规则结论与 AI 结论并列展示）。
//
// AIOptions 是队列的可选依赖：DecryptKey 解密库里存的模型 Key（nil = 无法解密，
// 只能靠环境变量密钥）；Inventory 按租户取组件清单（nil = 用 server.yaml 的全局清单）。
type AIOptions struct {
	DecryptKey func(string) (string, error)
	Inventory  func(project, env string) *topology.Inventory
}

type AIQueue struct {
	st  *store.Store
	cfg config.ServerConfig
	opt AIOptions
}

// NewAIQueue 构造队列。是否启用、用哪个端点不再看构造时的静态配置：
// 每个任务开始时按通话所属项目读取有效配置（见 clientFor）。
func NewAIQueue(st *store.Store, cfg config.ServerConfig, opts ...AIOptions) *AIQueue {
	q := &AIQueue{st: st, cfg: cfg}
	if len(opts) > 0 {
		q.opt = opts[0]
	}
	return q
}

// tenantOf 返回通话所属的 (project, env)，空值按 default 处理。
func (q *AIQueue) tenantOf(callID string) (string, string, error) {
	c, _, err := q.st.CallDetail(callID)
	if err != nil {
		return "", "", err
	}
	return defaultIfEmpty(c.Project), defaultIfEmpty(c.Env), nil
}

// effectiveAI 返回项目的有效 AI 配置：项目覆盖 → 全局覆盖 → server.yaml。
func (q *AIQueue) effectiveAI(project string) (settings.AI, error) {
	decrypt := q.opt.DecryptKey
	if decrypt == nil {
		decrypt = func(string) (string, error) { return "", errors.New("未配置 admin.master_key") }
	}
	return settings.EffectiveAI(q.st, project, q.cfg.AI, decrypt)
}

// clientFor 按项目读取有效配置并构造客户端：管理页保存后下一个任务即生效。
// 项目关闭 AI 返回 ai.ErrDisabled（手动触发映射为 409）。
func (q *AIQueue) clientFor(project string) (*ai.Client, error) {
	a, err := q.effectiveAI(project)
	if err != nil {
		return nil, err
	}
	if !a.Enabled {
		return nil, ai.ErrDisabled
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	cfg, key := a.ClientConfig()
	return ai.NewClientWithKey(cfg, key), nil
}

// QuotaInfo 描述某项目在按天/按周/按月窗口内的 Token 用量与上限状态。
type QuotaInfo struct {
	Exceeded       bool                 `json:"exceeded"`
	ExceededPeriod string               `json:"exceededPeriod,omitempty"` // day | week | month
	Message        string               `json:"message,omitempty"`
	Day            store.AIUsageSummary `json:"day"`
	Week           store.AIUsageSummary `json:"week"`
	Month          store.AIUsageSummary `json:"month"`
	Total          store.AIUsageSummary `json:"total"`
	LimitDay       int64                `json:"limitDay"`
	LimitWeek      int64                `json:"limitWeek"`
	LimitMonth     int64                `json:"limitMonth"`
}

// QuotaFor 返回某项目当前的按天/按周/按月 Token 用量与是否超限（供详情/管理页展示）。
func (q *AIQueue) QuotaFor(project string) (QuotaInfo, error) {
	return q.quotaFor(project, time.Now())
}

func (q *AIQueue) quotaFor(project string, now time.Time) (QuotaInfo, error) {
	project = defaultIfEmpty(project)
	a, err := q.effectiveAI(project)
	if err != nil {
		return QuotaInfo{}, err
	}
	return q.checkQuota(a, project, now)
}

func (q *AIQueue) checkQuota(a settings.AI, project string, now time.Time) (QuotaInfo, error) {
	usage, err := q.st.SumProjectAIUsage(defaultIfEmpty(project), now)
	if err != nil {
		return QuotaInfo{}, err
	}
	info := QuotaInfo{
		Day:        usage.Day,
		Week:       usage.Week,
		Month:      usage.Month,
		Total:      usage.Total,
		LimitDay:   a.TokenLimitDay,
		LimitWeek:  a.TokenLimitWeek,
		LimitMonth: a.TokenLimitMonth,
	}
	if a.TokenLimitDay > 0 && usage.Day.TotalTokens >= a.TokenLimitDay {
		info.Exceeded = true
		info.ExceededPeriod = "day"
		info.Message = fmt.Sprintf("该项目今日 AI Token 用量已达上限（已用 %d / 上限 %d），已禁止继续使用",
			usage.Day.TotalTokens, a.TokenLimitDay)
		return info, fmt.Errorf("%w：%s", ai.ErrTokenLimitExceeded, info.Message)
	}
	if a.TokenLimitWeek > 0 && usage.Week.TotalTokens >= a.TokenLimitWeek {
		info.Exceeded = true
		info.ExceededPeriod = "week"
		info.Message = fmt.Sprintf("该项目本周 AI Token 用量已达上限（已用 %d / 上限 %d），已禁止继续使用",
			usage.Week.TotalTokens, a.TokenLimitWeek)
		return info, fmt.Errorf("%w：%s", ai.ErrTokenLimitExceeded, info.Message)
	}
	if a.TokenLimitMonth > 0 && usage.Month.TotalTokens >= a.TokenLimitMonth {
		info.Exceeded = true
		info.ExceededPeriod = "month"
		info.Message = fmt.Sprintf("该项目本月 AI Token 用量已达上限（已用 %d / 上限 %d），已禁止继续使用",
			usage.Month.TotalTokens, a.TokenLimitMonth)
		return info, fmt.Errorf("%w：%s", ai.ErrTokenLimitExceeded, info.Message)
	}
	return info, nil
}

// ConfiguredFor 返回项目是否配置并启用了 AI（不含 Token 超限判定；用于详情页
// 区分“未启用 AI”与“已启用但达 Token 上限”）。
func (q *AIQueue) ConfiguredFor(project string) bool {
	a, err := q.effectiveAI(defaultIfEmpty(project))
	return err == nil && a.Enabled && a.Validate() == nil
}

// EnabledFor 返回项目当前是否启用 AI（且未触发 Token 上限阻断）。
func (q *AIQueue) EnabledFor(project string) bool {
	if !q.ConfiguredFor(project) {
		return false
	}
	_, err := q.checkQuotaFor(defaultIfEmpty(project), time.Now())
	return err == nil
}

func (q *AIQueue) checkQuotaFor(project string, now time.Time) (QuotaInfo, error) {
	a, err := q.effectiveAI(project)
	if err != nil {
		return QuotaInfo{}, err
	}
	return q.checkQuota(a, project, now)
}

// inventoryOf 返回该租户的组件清单（无按租户提供者时用全局清单）。
func (q *AIQueue) inventoryOf(project, env string) *topology.Inventory {
	if q.opt.Inventory != nil {
		return q.opt.Inventory(project, env)
	}
	return topology.NewInventory(q.cfg.Topology.Components)
}

// coverageOf 计算本次诊断的采集覆盖面（M13）：告知模型哪些组件有采集点、
// 哪些没有——「未观测到」只对已部署采集点的 hop 是可靠观测。观测 hop 取
// 消息/媒体腿/RTP 流的 distinct hop；在用采集点来自 agent_components 注册。
// 无拓扑清单或查询失败时返回 nil（prompt 不渲染覆盖段，保持旧行为）。
func (q *AIQueue) coverageOf(project, env string, comps []config.Component,
	msgs []store.MsgRow, legs []store.LegRow, streams []store.StreamRow, now int64) *topology.Coverage {
	if len(comps) == 0 {
		return nil
	}
	collecting, err := q.st.CollectingComponentNames(project, env, comps, now)
	if err != nil || len(collecting) == 0 {
		// 兜底兼容：无 agent_components 记录时退回旧口径（直接按 agents.agent_id 比对），
		// 与详情页 coverageView（internal/web/handlers.go）一致。
		agents, aerr := q.st.ListAgentsByTenant(project, env)
		if aerr != nil || len(agents) == 0 {
			return nil
		}
		collecting = make([]string, 0, len(agents))
		for _, a := range agents {
			collecting = append(collecting, a.AgentID)
		}
	}
	observedSet := map[string]bool{}
	observed := make([]string, 0, 8)
	addObserved := func(hop string) {
		if hop != "" && !observedSet[hop] {
			observedSet[hop] = true
			observed = append(observed, hop)
		}
	}
	for _, m := range msgs {
		addObserved(m.Hop)
	}
	for _, l := range legs {
		addObserved(l.Hop)
	}
	for _, s := range streams {
		addObserved(s.Hop)
	}
	cov := topology.BuildCoverage(comps, collecting, observed)
	return &cov
}

// Enqueue 入队一次分析（手动触发入口）。symptom 是用户报告的故障现象
// （可为空，参与内容哈希）。强约束（M10）：
//  1. 项目启用且未达按天/按周/按月 Token 上限（超限返回 ai.ErrTokenLimitExceeded）；
//  2. 诊断中（queued/running）不允许重复提交（返回 ai.ErrInProgress）；
//  3. 已成功诊断过的通话，未提供新的故障现象或内容哈希未变时不允许再次诊断（返回 ai.ErrAlreadyDiagnosed）；
//  4. 上次诊断失败（error）允许重试；已诊断通话提供了新的非空现象时允许再次入队。
func (q *AIQueue) Enqueue(callID, symptom string) error {
	c, _, err := q.st.CallDetail(callID)
	if err != nil {
		return err
	}
	project := defaultIfEmpty(c.Project)
	a, err := q.effectiveAI(project)
	if err != nil {
		return err
	}
	if !a.Enabled {
		return ai.ErrDisabled // Web 层映射 409
	}
	if err := a.Validate(); err != nil {
		return err
	}
	if _, err := q.checkQuota(a, project, time.Now()); err != nil {
		return err // 含 ai.ErrTokenLimitExceeded：Web 层映射 429
	}
	job, hasJob, err := q.st.GetAIJob(callID)
	if err != nil {
		return err
	}
	if hasJob && (job.Status == "queued" || job.Status == "running") {
		return ai.ErrInProgress
	}
	symptom = ai.SanitizeSymptom(symptom)
	h, err := q.callHash(callID, symptom)
	if err != nil {
		return err
	}
	alreadyDone := (hasJob && job.Status == "done") || c.AIStatus == "done"
	if alreadyDone {
		if symptom == "" {
			return ai.ErrAlreadyDiagnosed
		}
		if hasJob && job.Hash == h {
			return ai.ErrAlreadyDiagnosed
		}
	}
	return q.st.UpsertAIJob(callID, h, symptom, time.Now().UnixMilli())
}

// AutoEnqueue 是收尾侧自动触发入口：项目关闭 AI、超 Token 上限、无问题、已诊断
// 或诊断中、触发策略不满足时均静默跳过。
func (q *AIQueue) AutoEnqueue(callID, project string, hasProblem, covered bool) {
	if !hasProblem {
		return
	}
	a, err := q.effectiveAI(project)
	if err != nil {
		log.Printf("读取 AI 有效配置失败（Call-ID=%s）：%v", callID, err)
		return
	}
	if !a.Enabled {
		return
	}
	switch a.Trigger {
	case "manual":
		return
	case "uncovered":
		if covered {
			return
		}
	case "always":
	default:
		return // 未知 trigger 值：保守起见不自动触发（保存时已拦非法值）
	}
	if err := q.Enqueue(callID, ""); err != nil {
		if errors.Is(err, ai.ErrInProgress) || errors.Is(err, ai.ErrAlreadyDiagnosed) {
			return
		}
		log.Printf("AI 任务自动入队跳过（Call-ID=%s）：%v", callID, err)
	}
}

// callHash 计算任务内容哈希：症状指纹 + 观测量（消息/流条数）+ 用户现象，
// 数据或现象未变时完成任务不重复入队。
func (q *AIQueue) callHash(callID, symptom string) (string, error) {
	g, msgs, _, streams, err := q.st.LoadGroup(callID)
	if err != nil {
		return "", err
	}
	return store.Fingerprint(g.Findings) + "|" + strconv.Itoa(len(msgs)) + "|" +
		strconv.Itoa(len(streams)) + "|" + symptom, nil
}

// Run 是单 worker 消费循环：每 2s 取一个 queued 任务处理，ctx 取消即退出。
func (q *AIQueue) Run(ctx context.Context) {
	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			callID, symptom, ok, err := q.st.TakeAIJob(time.Now().UnixMilli())
			if err != nil {
				log.Printf("AI 队列出队失败: %v", err)
				continue
			}
			if !ok {
				continue
			}
			q.process(ctx, callID, symptom)
		}
	}
}

// process 处理单个任务：prompt（含用户现象，若有）→ 调用 → 严格解析 → 落库。
// 任何一步失败都标记 error（calls.ai_status 同步），不影响其他任务。
func (q *AIQueue) process(ctx context.Context, callID, symptom string) {
	now := time.Now().UnixMilli()
	if err := q.doProcess(ctx, callID, symptom, now); err != nil {
		metrics.IncAIRequests("error")
		log.Printf("AI 分析失败（Call-ID=%s）：%v", callID, err)
		if err := q.st.SetAIJobStatus(callID, "error", err.Error(), now); err != nil {
			log.Printf("AI 任务状态回写失败（Call-ID=%s）：%v", callID, err)
		}
		if err := q.st.UpdateCallAI(callID, "error", ""); err != nil {
			log.Printf("AI 状态回写失败（Call-ID=%s）：%v", callID, err)
		}
	}
}

func (q *AIQueue) doProcess(ctx context.Context, callID, symptom string, now int64) error {
	g, msgs, legs, streams, err := q.st.LoadGroup(callID)
	if err != nil {
		return err
	}
	c := store.CallRow{CallID: callID}
	for _, m := range g.Calls { // 头部信息取本条通话的行
		if m.CallID == callID {
			c = m
			break
		}
	}
	project, env := defaultIfEmpty(c.Project), defaultIfEmpty(c.Env)
	a, err := q.effectiveAI(project)
	if err != nil {
		return err
	}
	if !a.Enabled {
		return ai.ErrDisabled
	}
	if err := a.Validate(); err != nil {
		return err
	}
	// 调用大模型前二次校验 Token 上限（防并发或队列积压穿透上限）。
	if _, err := q.checkQuota(a, project, time.UnixMilli(now)); err != nil {
		return err
	}
	aiCfg, key := a.ClientConfig()
	cl := ai.NewClientWithKey(aiCfg, key)
	// 有效 Skill：项目启用版本 → 全局启用版本 → 无（只用基座规则 + 输出格式）。
	sk, _, err := skill.Effective(q.st, project)
	if err != nil {
		return err
	}
	inv := q.inventoryOf(project, env)
	comps := q.cfg.Topology.Components
	if inv != nil {
		comps = inv.Components()
	}
	system, user := ai.BuildPrompt(ai.PromptInput{
		Call: c, Msgs: msgs, Legs: legs, Streams: streams,
		Findings: g.Findings, Components: comps,
		Skill:    ai.SkillDoc{Scope: sk.Scope, Version: sk.Version, Content: sk.Content},
		Symptom:  ai.SanitizeSymptom(symptom),
		Coverage: q.coverageOf(project, env, comps, msgs, legs, streams, now),
	})
	comp, usage, rounds, err := cl.CompleteWithContinuation(ctx, system, user)
	// 原始输出追溯（M12）：无论最终成败，把全部轮次写入 ai_jobs.raw_output
	//（页面展示）与 <db 同目录>/ai_output/<project>_<callID>.log（线下排查）。
	rawDoc := ai.FormatRawRounds(system, user, rounds, cl.Model(), err)
	if rerr := q.st.SetAIJobRawOutput(callID, rawDoc, now); rerr != nil {
		log.Printf("记录 AI 原始输出失败（Call-ID=%s）：%v", callID, rerr)
	}
	q.writeRawOutputFile(project, env, callID, rawDoc)
	if err != nil {
		return err
	}
	// 只要大模型真实返回了响应，无论后续 JSON 解析是否成功，都如实记账 Token 消耗。
	if usage.TotalTokens > 0 || usage.PromptTokens > 0 || usage.CompletionTokens > 0 {
		metrics.AddAITokens(project, "prompt", usage.PromptTokens)
		metrics.AddAITokens(project, "completion", usage.CompletionTokens)
		if rerr := q.st.RecordAIUsage(project, callID, cl.Model(),
			usage.PromptTokens, usage.CompletionTokens, usage.TotalTokens, now); rerr != nil {
			log.Printf("记录 AI Token 用量失败（Call-ID=%s）：%v", callID, rerr)
		}
	}
	metrics.IncAIRequests("ok")
	d, err := ai.Parse(comp)
	if err != nil {
		// 续写后仍解析失败：报错带上原始输出落盘位置提示，前端透传可操作信息。
		return fmt.Errorf("%w（原始输出已保存，可在详情页「查看原始输出」查看）", err)
	}
	if len(comps) > 0 { // 有组件清单才对账：清单外的组件/组件段清空并告警
		var warns []string
		d, warns = ai.Validate(d, func(name string) bool { _, ok := inv.ComponentByName(name); return ok })
		for _, w := range warns {
			log.Printf("AI 结论对账（Call-ID=%s）：%s", callID, w)
		}
	}
	d.SkillScope, d.SkillVersion, d.Model = sk.Scope, sk.Version, cl.Model()

	// AI 结论落库：diagnoses(source=ai)。替换式写入保证重跑幂等。
	ev, _ := json.Marshal(map[string]any{
		"chain": d.Chain, "evidence": d.Evidence, "next_steps": d.NextSteps,
	})
	severity := rules.SeverityImportant
	if d.Confidence >= 0.75 {
		severity = rules.SeverityCritical
	}
	if err := q.st.ReplaceAIFindings(callID, []store.FindingRow{{
		CallID: callID, RuleID: "AI-01", Category: "ai",
		Severity: severity, Confidence: d.Confidence, Text: d.RootCause,
		EvidenceJSON: string(ev), Source: "ai", Ts: now,
		Hop: d.Component, Segment: d.Segment, Cause: d.RootCause, Problem: d.Problem,
	}}); err != nil {
		return err
	}
	aiJSON := "{}"
	if b, err := json.Marshal(d); err == nil {
		aiJSON = string(b)
	}
	if err := q.st.UpdateCallAI(callID, "done", aiJSON); err != nil {
		return err
	}
	if d.Problem {
		if err := q.st.SetCallProblem(callID, true); err != nil {
			return err
		}
		// AI 判定为故障但通话根因仍是「未发现」口径（规则/状态机都没定位，
		// 正是送 AI 的未覆盖场景）：用 AI 推测补写根因，列表不再
		// 「标红但未发现故障」。规则已有真实根因时不覆盖。
		if err := q.st.SetCallRootCauseIfUnresolved(callID, d.RootCause+"（AI 推测）"); err != nil {
			log.Printf("补写通话 %s AI 根因失败: %v", callID, err)
		}
		if g.GroupID != "" && g.GroupID != callID {
			if err := q.st.UpdateGroupProblem(g.GroupID, true); err != nil {
				return err
			}
		}
	}
	return q.st.SetAIJobStatus(callID, "done", "", now)
}

// writeRawOutputFile 把 AI 原始输出写到 <db 所在目录>/ai_output/<project>_<env>_<callID>.log
//（尽力而为，失败只记日志）：与库内 raw_output 同一份内容，供线下直接查看
// 与脚本化分析。
func (q *AIQueue) writeRawOutputFile(project, env, callID, doc string) {
	if doc == "" {
		return
	}
	dir := filepath.Join(filepath.Dir(q.cfg.DBPath), "ai_output")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		log.Printf("创建 AI 原始输出目录失败: %v", err)
		return
	}
	name := fmt.Sprintf("%s_%s_%s.log", sanitizeFilePart(project), sanitizeFilePart(env), sanitizeFilePart(callID))
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		log.Printf("写入 AI 原始输出文件失败（%s）: %v", path, err)
	}
}

// sanitizeFilePart 把租户名/Call-ID 转成安全的文件名片段（非法字符替换 '_'）。
func sanitizeFilePart(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// evalCustomRules 加载该项目生效的自定义规则（知识库反馈「写入规则」
// 生成；M9 两层：项目启用规则 + 全局默认中未被项目同键遮蔽的规则）并在
// 收尾时评估：组件段由 analysis.SegmentOf 计算（规则包不依赖分析包），
// 最终响应码取通话最后非 1xx 响应。inv 是该通话租户的组件清单。
func (r *Runtime) evalCustomRules(inp rules.Input, findings []rules.Finding, inv *topology.Inventory, project string) []rules.Finding {
	rs, err := r.st.ActiveCustomRulesEffective(project)
	if err != nil {
		log.Printf("加载自定义规则失败: %v", err)
		return nil
	}
	if len(rs) == 0 {
		return nil
	}
	segments := make([]string, len(findings))
	for i, f := range findings {
		segments[i] = analysis.SegmentOf(f, inv)
	}
	extras := rules.EvaluateCustom(rs, findings, segments, rules.FinalSIPCode(inp.Msgs))
	return extras
}
