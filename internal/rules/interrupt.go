// 中断类规则（R-INT-01..03）：以通话结束方式（有无 BYE/发起方）与通话时长
// 为依据的诊断。"已应答"直接扫 Msgs 中的 2xx-to-INVITE（与状态机转
// StateAnswered 的判据一致，逐消息判定不受 CSeq 追踪次序影响）。
package rules

import (
	"time"

	"siptrace/internal/dialog"
	"siptrace/internal/sip"
)

// categoryInterrupt 中断类规则的统一分类（diagnoses.category 入库值）。
const categoryInterrupt = "通话中断"

// shortCallThreshold 短通话判定阈值（计划规格：<2s 为异常短）。
const shortCallThreshold = 2 * time.Second

func init() {
	register(Rule{ID: "R-INT-01", Run: ruleInt01})
	register(Rule{ID: "R-INT-02", Run: ruleInt02})
	register(Rule{ID: "R-INT-03", Run: ruleInt03})
}

// ruleInt01 通话未 BYE 即结束：已应答且对话转 Ended，但 Msgs 中无任何 BYE
// 请求——已建立的对话异常中断（非正常挂机，如服务端错误响应终止对话）。
// 证据取最后一条消息（对话骤停处的参照点）。
func ruleInt01(in Input) *Finding {
	if in.Call == nil || in.Call.State != dialog.StateEnded {
		return nil
	}
	if len(in.Msgs) == 0 || !answered(in.Msgs) || firstBye(in.Msgs) >= 0 {
		return nil
	}
	last := len(in.Msgs) - 1
	return &Finding{
		RuleID: "R-INT-01", Category: categoryInterrupt,
		Severity: SeverityCritical, Confidence: 0.85,
		Text:     "通话异常中断（无 BYE）",
		Evidence: []Evidence{msgEvidence(in.Msgs[last], last)},
		Hop:      in.Msgs[last].Hop, SrcIP: in.Msgs[last].SrcIP, Problem: true,
	}
}

// ruleInt02 BYE 发起方记录：Msgs 中存在 BYE 请求时报发起方（BYE 的 From
// 地址）。FromURI 为空不判：报不出主体的记录无信息量（空输入安全）。
func ruleInt02(in Input) *Finding {
	bi := firstBye(in.Msgs)
	if bi < 0 || in.Msgs[bi].FromURI == "" {
		return nil
	}
	m := in.Msgs[bi]
	return &Finding{
		RuleID: "R-INT-02", Category: categoryInterrupt,
		Severity: SeverityInfo, Confidence: 0.9,
		Text:     "由 " + m.FromURI + " 发起 BYE",
		Evidence: []Evidence{msgEvidence(m, bi)},
		Hop:      m.Hop, SrcIP: m.SrcIP,
	}
}

// ruleInt03 通话时长异常短：已应答并结束，但通话（首 INVITE 至结束）不足
// 2s——多为应答即挂（误触/骚扰/线路故障）。时长取 Call.EndedAt-StartedAt；
// 起止任一为零值（未落库/裸构造）或间隔非正不判（零值守卫）。
func ruleInt03(in Input) *Finding {
	if in.Call == nil || in.Call.State != dialog.StateEnded || !answered(in.Msgs) {
		return nil
	}
	if in.Call.StartedAt.IsZero() || in.Call.EndedAt.IsZero() {
		return nil
	}
	dur := in.Call.EndedAt.Sub(in.Call.StartedAt)
	if dur <= 0 || dur >= shortCallThreshold {
		return nil
	}
	last := len(in.Msgs) - 1 // answered 已保证 Msgs 非空
	return &Finding{
		RuleID: "R-INT-03", Category: categoryInterrupt,
		Severity: SeverityImportant, Confidence: 0.7,
		Text:     "通话仅 " + fmtSecs(dur.Milliseconds()),
		Evidence: []Evidence{msgEvidence(in.Msgs[last], last)},
		Hop:      in.Msgs[last].Hop, SrcIP: in.Msgs[last].SrcIP, Problem: true,
	}
}

// answered Msgs 中是否存在对 INVITE 的 2xx 最终响应（与状态机 StateAnswered
// 同判据）。
func answered(msgs []*sip.Message) bool {
	for _, m := range msgs {
		if !m.IsRequest && m.CSeqMethod == "INVITE" && statusCode(m.Status)/100 == 2 {
			return true
		}
	}
	return false
}

// firstBye 首条 BYE 请求的下标（无则 -1）。
func firstBye(msgs []*sip.Message) int {
	for i, m := range msgs {
		if m.IsRequest && m.Method == "BYE" {
			return i
		}
	}
	return -1
}
