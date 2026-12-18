package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/analysis"
	"siptrace/internal/config"
	"siptrace/internal/metrics"
	"siptrace/internal/rules"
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
type AIQueue struct {
	st  *store.Store
	cfg config.ServerConfig
	cl  *ai.Client
	inv *topology.Inventory
}

// NewAIQueue 构造队列；未启用 AI 时 client 为 nil，全部方法为空操作。
func NewAIQueue(st *store.Store, cfg config.ServerConfig, inv *topology.Inventory) *AIQueue {
	q := &AIQueue{st: st, cfg: cfg, inv: inv}
	if cfg.AIEnabled() {
		q.cl = ai.NewClient(cfg.AI)
	}
	return q
}

// Enabled 返回 AI 链路是否启用。
func (q *AIQueue) Enabled() bool { return q.cl != nil }

// Enqueue 入队一次分析（手动触发入口）。symptom 是用户报告的故障现象
// （可为空，参与内容哈希）：结合历史观测与现象再诊断。相同内容哈希已完成
// 的任务幂等跳过；出错的任务重新入队重跑。
func (q *AIQueue) Enqueue(callID, symptom string) error {
	if !q.Enabled() {
		return fmt.Errorf("AI 未启用")
	}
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

// AutoEnqueue 是收尾侧自动触发入口：未启用/无问题/策略不满足时空操作。
func (q *AIQueue) AutoEnqueue(callID string, hasProblem, covered bool) {
	if !q.Enabled() || !hasProblem {
		return
	}
	switch q.cfg.AI.Trigger {
	case "manual":
		return
	case "uncovered":
		if covered {
			return
		}
	case "always":
	default:
		return // 未知 trigger 值：保守起见不自动触发（校验层已拦非法值）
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
	if !q.Enabled() {
		return
	}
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
	system, user := ai.BuildPrompt(ai.PromptInput{
		Call: c, Msgs: msgs, Legs: legs, Streams: streams,
		Findings: g.Findings, Components: q.cfg.Topology.Components,
		Symptom: symptom,
	})
	content, err := q.cl.Complete(ctx, system, user)
	if err != nil {
		return err
	}
	metrics.IncAIRequests("ok")
	d, err := ai.Parse(content)
	if err != nil {
		return err
	}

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

// evalCustomRules 加载启用中的自定义规则（知识库反馈「写入规则」生成）
// 并在收尾时评估：组件段由 analysis.SegmentOf 计算（规则包不依赖分析包），
// 最终响应码取通话最后非 1xx 响应。inv 是该通话租户的组件清单。
func (r *Runtime) evalCustomRules(inp rules.Input, findings []rules.Finding, inv *topology.Inventory) []rules.Finding {
	rs, err := r.st.ActiveCustomRules()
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
