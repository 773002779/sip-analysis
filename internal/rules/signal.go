// 信令类规则（R-SIG-01..05）：以对话信令侧（Call.State + Msgs）为依据的诊断。
// 时间类规则（R-SIG-04/05）用 Msgs[].Ts 毫秒判定；M1 解析器不赋值 Ts（零值），
// 由流水线（Task 12）喂包时赋值——零值时间戳下时间类规则自然不触发。
package rules

import (
	"strconv"
	"strings"

	"siptrace/internal/dialog"
	"siptrace/internal/sip"
)

// categorySignal 信令类规则的统一分类（diagnoses.category 入库值）。
const categorySignal = "信令"

func init() {
	register(Rule{ID: "R-SIG-01", Run: ruleSig01})
	register(Rule{ID: "R-SIG-02", Run: ruleSig02})
	register(Rule{ID: "R-SIG-03", Run: ruleSig03})
	register(Rule{ID: "R-SIG-04", Run: ruleSig04})
	register(Rule{ID: "R-SIG-05", Run: ruleSig05})
}

// ruleSig01 INVITE 无最终响应（超时）：对话停在 Trying/Ringing，且首 INVITE 之后
// 除 1xx 临时响应外无任何消息（无最终响应、无取消、无重传请求）——呼叫建立阶段停滞。
func ruleSig01(in Input) *Finding {
	if in.Call == nil {
		return nil
	}
	if in.Call.State != dialog.StateTrying && in.Call.State != dialog.StateRinging {
		return nil
	}
	inv := firstInvite(in.Msgs)
	if inv < 0 {
		return nil
	}
	for _, m := range in.Msgs[inv+1:] {
		if m.IsRequest || statusCode(m.Status)/100 != 1 { // 只允许 1xx 跟进
			return nil
		}
	}
	return &Finding{
		RuleID: "R-SIG-01", Category: categorySignal,
		Severity: SeverityImportant, Confidence: 0.9,
		Text:     "呼叫未收到最终响应（超时）",
		Evidence: []Evidence{msgEvidence(in.Msgs[inv], inv)},
		Hop:      in.Msgs[inv].Hop, SrcIP: in.Msgs[inv].SrcIP, Problem: true,
	}
}

// ruleSig02 4xx/5xx 拒绝：存在 >=400 的最终响应，且非对话层豁免码
// （401/407 鉴权挑战、487 正常取消——状态机视为正常流程）。
func ruleSig02(in Input) *Finding {
	for i, m := range in.Msgs {
		if m.IsRequest {
			continue
		}
		code := statusCode(m.Status)
		if code < 400 || isExemptCode(code) {
			continue
		}
		return &Finding{
			RuleID: "R-SIG-02", Category: categorySignal,
			Severity: SeverityImportant, Confidence: 0.95,
			Text:     "呼叫被 " + strconv.Itoa(code) + " 拒绝",
			Evidence: []Evidence{msgEvidence(m, i)},
			Hop:      m.Hop, SrcIP: m.SrcIP, Problem: true,
		}
	}
	return nil
}

// ruleSig03 SIP 重传：同 (hop, CallID, CSeqMethod, 方向, 原文) 的消息出现
// >=2 次。原文参与键是代理/B2BUA 场景的关键：kamailio 会把同一条 INVITE
// 收进来再转发出去，入/出两份报文的方法/CSeq/Call-ID 完全相同，但 Via/
// Route/Content-Length 已被改写，原文不同——它们是转发而不是重传。真正的
// SIP 重传按 RFC 3261 是字节相同的重发，原文相同。
//
// hop 必须参与键：多 hop 收尾会把各采集点的消息合并进同一对话，同一条信令
// 在 kam1/fs1 各被采集一次不是重传；同一 hop 内的重复仍按原语义计次。
// 单机管线消息 Hop 为空串，行为与修复前一致（原文相同才计重传）。
// 单条规则只出一条结论：取最早出现的那组重复。
func ruleSig03(in Input) *Finding {
	groups := map[string][]int{} // key → 消息下标列表
	for i, m := range in.Msgs {
		k := m.Hop + "|" + m.CallID + "|" + m.CSeqMethod + "|"
		if m.IsRequest {
			k += "req|" + m.Method
		} else {
			k += "resp|" + strconv.Itoa(statusCode(m.Status))
		}
		k += "|" + m.Raw
		groups[k] = append(groups[k], i)
	}
	bestKey, bestFirst := "", -1
	for k, is := range groups {
		if len(is) >= 2 && (bestFirst < 0 || is[0] < bestFirst) {
			bestKey, bestFirst = k, is[0]
		}
	}
	if bestKey == "" {
		return nil
	}
	is := groups[bestKey]
	ev := make([]Evidence, 0, len(is))
	for _, i := range is {
		ev = append(ev, msgEvidence(in.Msgs[i], i))
	}
	first := in.Msgs[is[0]]
	return &Finding{
		RuleID: "R-SIG-03", Category: categorySignal,
		Severity: SeverityInfo, Confidence: 0.8,
		Text:     "信令重传 " + strconv.Itoa(len(is)) + " 次",
		Evidence: ev,
		Hop:      first.Hop, SrcIP: first.SrcIP,
	}
}

// ruleSig04 呼叫建立慢：首 INVITE 到 2xx 最终响应（CSeq 为 INVITE）间隔 > 3s。
//
// 已知局限（M3）：多 hop 收尾合并各采集点消息时，间隔两侧可能来自不同 hop，
// 其 Ts 由各自采集主机打点。本规则假定各 hop 时钟经 NTP 同步；时钟偏斜
// 超过 3s 阈值时可能把正常呼叫误报为"建立慢"（或掩盖真实慢建立）。
// 时钟对齐不在 M3 范围内，留待后续按 hop 偏移校正。
func ruleSig04(in Input) *Finding {
	inv := firstInvite(in.Msgs)
	if inv < 0 {
		return nil
	}
	for j, m := range in.Msgs[inv+1:] {
		if m.IsRequest || m.CSeqMethod != "INVITE" || statusCode(m.Status)/100 != 2 {
			continue
		}
		gap := m.Ts - in.Msgs[inv].Ts
		if gap <= 3000 {
			return nil // 已应答且不慢：不触发（后续 2xx 也不再看）
		}
		return &Finding{
			RuleID: "R-SIG-04", Category: categorySignal,
			Severity: SeverityInfo, Confidence: 0.7,
			Text:     "呼叫建立耗时 " + fmtSecs(gap),
			Evidence: []Evidence{msgEvidence(in.Msgs[inv], inv), msgEvidence(m, inv+1+j)},
			Hop:      in.Msgs[inv].Hop, SrcIP: in.Msgs[inv].SrcIP,
		}
	}
	return nil
}

// ruleSig05 1xx 后停滞：存在 180，其后无任何最终响应（>=200），且最后一条消息
// 距该 180 超过 30s。评估时刻的"现在"不在 Input 里，用最后一条消息的 Ts 作参照
// ——仅由输入决定、可确定性测试；180 即最后一条消息时无间隔可测，不触发
// （该场景由 R-SIG-01 覆盖）。
func ruleSig05(in Input) *Finding {
	last180 := -1
	for i, m := range in.Msgs {
		if !m.IsRequest && statusCode(m.Status) == 180 {
			last180 = i
		}
	}
	if last180 < 0 || last180 == len(in.Msgs)-1 {
		return nil
	}
	for _, m := range in.Msgs[last180+1:] {
		if !m.IsRequest && statusCode(m.Status) >= 200 {
			return nil // 180 之后有最终响应（如 200）：非停滞，慢应答由 R-SIG-04 覆盖
		}
	}
	last := len(in.Msgs) - 1
	gap := in.Msgs[last].Ts - in.Msgs[last180].Ts
	if gap <= 30000 {
		return nil
	}
	return &Finding{
		RuleID: "R-SIG-05", Category: categorySignal,
		Severity: SeverityImportant, Confidence: 0.75,
		Text:     "180 后 " + fmtSecs(gap) + " 无后续消息",
		Evidence: []Evidence{msgEvidence(in.Msgs[last180], last180), msgEvidence(in.Msgs[last], last)},
		Hop:      in.Msgs[last180].Hop, SrcIP: in.Msgs[last180].SrcIP, Problem: true,
	}
}

// firstInvite 返回首条 INVITE 请求的下标（无则 -1）。
func firstInvite(msgs []*sip.Message) int {
	for i, m := range msgs {
		if m.IsRequest && m.Method == "INVITE" {
			return i
		}
	}
	return -1
}

// statusCode 取响应行状态码数值（"404 Not Found" → 404；请求/畸形返回 0）。
func statusCode(status string) int {
	f := strings.Fields(status)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

// isExemptCode 对话状态机视为正常流程的响应码（与 dialog.isExpectedSipCode 同集）。
func isExemptCode(code int) bool {
	switch code {
	case 401, 407, 487:
		return true
	}
	return false
}

// msgEvidence 构造消息类证据：Ref "i:N" 为 Msgs 切片下标（UI 跳转到该消息用）。
func msgEvidence(m *sip.Message, i int) Evidence {
	return Evidence{Type: "msg", Ref: "i:" + strconv.Itoa(i), Ts: m.Ts}
}

// fmtSecs 毫秒间隔格式化为秒文本（4000 → "4s"；3500 → "3.5s"）。
func fmtSecs(ms int64) string {
	if ms%1000 == 0 {
		return strconv.FormatInt(ms/1000, 10) + "s"
	}
	return strconv.FormatFloat(float64(ms)/1000, 'f', 1, 64) + "s"
}
