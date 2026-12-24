package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"strconv"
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

// EnabledFor 返回项目当前是否启用 AI（详情页开关与手动触发共用）。
func (q *AIQueue) EnabledFor(project string) bool {
	_, err := q.clientFor(defaultIfEmpty(project))
	return err == nil
}

// inventoryOf 返回该租户的组件清单（无按租户提供者时用全局清单）。
func (q *AIQueue) inventoryOf(project, env string) *topology.Inventory {
	if q.opt.Inventory != nil {
		return q.opt.Inventory(project, env)
	}
	return topology.NewInventory(q.cfg.Topology.Components)
}

// Enqueue 入队一次分析（手动触发入口）。symptom 是用户报告的故障现象
// （可为空，参与内容哈希）：结合历史观测与现象再诊断。相同内容哈希已完成
// 的任务幂等跳过；出错的任务重新入队重跑。
func (q *AIQueue) Enqueue(callID, symptom string) error {
	project, _, err := q.tenantOf(callID)
	if err != nil {
		return err
	}
	if _, err := q.clientFor(project); err != nil {
		return err // 含 ai.ErrDisabled：Web 层映射 409
	}
	symptom = ai.SanitizeSymptom(symptom)
	h, err := q.callHash(callID, symptom)
	if err != nil {
		return err
	}
	if oldHash, status, err := q.st.AIJobStatus(callID); err != nil {
		return err
	} else if status == "done" && oldHash == h {
		return nil
	}
	return q.st.UpsertAIJob(callID, h, symptom, time.Now().UnixMilli())
}

// AutoEnqueue 是收尾侧自动触发入口：项目关闭 AI、无问题或项目的触发策略
// 不满足时空操作。trigger 取该项目有效配置（项目覆盖 → 全局 → server.yaml）。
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
		log.Printf("AI 任务自动入队失败（Call-ID=%s）：%v", callID, err)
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
	cl, err := q.clientFor(project)
	if err != nil {
		return err
	}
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
		Skill:   ai.SkillDoc{Scope: sk.Scope, Version: sk.Version, Content: sk.Content},
		Symptom: ai.SanitizeSymptom(symptom),
	})
	content, err := cl.Complete(ctx, system, user)
	if err != nil {
		return err
	}
	metrics.IncAIRequests("ok")
	d, err := ai.Parse(content)
	if err != nil {
		return err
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
	for _, f := range extras {
		metrics.IncRuleHits(f.RuleID, f.Severity)
	}
	return extras
}
