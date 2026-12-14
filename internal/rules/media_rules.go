// 媒体类规则（R-MEDIA-01..06）：以 RTP 流统计与 SDP 媒体腿为依据的诊断。
// 腿端点是 offer/answer 视角（LegsOf）：LocalEP→RemoteEP 为 forward，
// RemoteEP→LocalEP 为 reverse；流的五元组端点（"ip:port"）按此对腿做覆盖判定。
package rules

import (
	"strconv"

	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/rtp"
)

// categoryMedia 媒体类规则的统一分类（diagnoses.category 入库值，
// 与 Task 8 规格/Finding 注释及 store 测试的 "媒体质量" 对齐）。
const categoryMedia = "媒体质量"

// jitterThresholdMs 高抖动有效阈值（计划取 50ms；抖动已在 rtp.Feed 内按
// 8kHz 时钟把 RTP tick 换算为毫秒，健康流不再虚增）。
const jitterThresholdMs = 50

func init() {
	register(Rule{ID: "R-MEDIA-01", Run: ruleMedia01})
	register(Rule{ID: "R-MEDIA-02", Run: ruleMedia02})
	register(Rule{ID: "R-MEDIA-03", Run: ruleMedia03})
	register(Rule{ID: "R-MEDIA-04", Run: ruleMedia04})
	register(Rule{ID: "R-MEDIA-05", Run: ruleMedia05})
	register(Rule{ID: "R-MEDIA-06", Run: ruleMedia06})
}

// ruleMedia01 高丢包：任一流丢包率 >5% 且包数 ≥50；比率 >15% 升为严重。
// 取首个命中的流（与 R-SIG-02 首个 4xx 命中同策略：单条规则单条结论）。
func ruleMedia01(in Input) *Finding {
	for i, s := range in.Streams {
		if s.Packets < 50 { // 含零包保护（除零）
			continue
		}
		ratio := float64(s.Lost) / float64(s.Packets)
		if ratio <= 0.05 {
			continue
		}
		sev := SeverityImportant
		if ratio > 0.15 {
			sev = SeverityCritical
		}
		pct := strconv.FormatFloat(ratio*100, 'f', -1, 64)
		return &Finding{
			RuleID: "R-MEDIA-01", Category: categoryMedia,
			Severity: sev, Confidence: 0.9,
			Text:     "RTP 丢包率 " + pct + "%（" + strconv.Itoa(s.Lost) + "/" + strconv.Itoa(s.Packets) + "）",
			Evidence: []Evidence{streamEvidence(s, i)},
		}
	}
	return nil
}

// ruleMedia02 高抖动：任一流最大抖动超阈值。
// 抖动已在 rtp.Feed 内按 8kHz 时钟换算为毫秒（tick/8），完美网络不再虚增；
// 阈值取计划值 50ms。时钟频率目前硬编码 8kHz，后续应由 codec/PT 推导。
func ruleMedia02(in Input) *Finding {
	for i, s := range in.Streams {
		if s.MaxJitterMs <= jitterThresholdMs {
			continue
		}
		return &Finding{
			RuleID: "R-MEDIA-02", Category: categoryMedia,
			Severity: SeverityImportant, Confidence: 0.85,
			Text:     "抖动峰值 " + strconv.FormatFloat(s.MaxJitterMs, 'f', -1, 64) + "ms",
			Evidence: []Evidence{streamEvidence(s, i)},
		}
	}
	return nil
}

// ruleMedia03 单向语音：某腿恰一个方向有带包流覆盖（另一方向无任何带包流）。
// 证据取有流方向上的全部带包流。
func ruleMedia03(in Input) *Finding {
	for _, l := range in.Legs {
		var fwd, rev []int // 两方向上有包流的流下标
		for si, s := range in.Streams {
			if s.Packets <= 0 {
				continue
			}
			src, dst := epOf(s)
			if src == l.LocalEP && dst == l.RemoteEP {
				fwd = append(fwd, si)
			} else if src == l.RemoteEP && dst == l.LocalEP {
				rev = append(rev, si)
			}
		}
		if (len(fwd) > 0) != (len(rev) > 0) {
			present := fwd
			if len(present) == 0 {
				present = rev
			}
			ev := make([]Evidence, 0, len(present))
			for _, si := range present {
				ev = append(ev, streamEvidence(in.Streams[si], si))
			}
			return &Finding{
				RuleID: "R-MEDIA-03", Category: categoryMedia,
				Severity: SeverityCritical, Confidence: 0.9,
				Text:     "媒体腿单向（无反向流）",
				Evidence: ev,
			}
		}
	}
	return nil
}

// ruleMedia04 无媒体流：对话已应答且 SDP 有腿，但通话没有任何 RTP 流。
// 只要流存在即视为媒体已建立——包括 NAT 改写源地址、由 media.Match 接收端
// 回退归属到本通话的流，不要求端点与腿精确相等（NAT 改写流同样算媒体存在）。
// M2 限制：只认 State==StateAnswered；曾应答后挂断（StateEnded）暂不覆盖。
func ruleMedia04(in Input) *Finding {
	if in.Call == nil || in.Call.State != dialog.StateAnswered {
		return nil
	}
	if len(in.Legs) == 0 {
		return nil
	}
	if len(in.Streams) > 0 {
		return nil // 通话已有媒体流（含 NAT 改写流）：媒体存在
	}
	return &Finding{
		RuleID: "R-MEDIA-04", Category: categoryMedia,
		Severity: SeverityCritical, Confidence: 0.9,
		Text:     "协商成功但无 RTP 流",
		Evidence: []Evidence{legEvidence(0)},
	}
}

// ruleMedia05 编解码不匹配：offer 与 answer 编码不同。双方均非空才判——
// 无 rtpmap 的 answer 侧为空（Task 4 已知问题），空值守卫防误报。
func ruleMedia05(in Input) *Finding {
	for li, l := range in.Legs {
		if l.OfferCodec == "" || l.AnswerCodec == "" || l.OfferCodec == l.AnswerCodec {
			continue
		}
		return &Finding{
			RuleID: "R-MEDIA-05", Category: categoryMedia,
			Severity: SeverityImportant, Confidence: 0.85,
			Text:     "编解码不一致 offer/answer",
			Evidence: []Evidence{legEvidence(li)},
		}
	}
	return nil
}

// ruleMedia06 未知流：流的两端都不触碰任何腿端点（src/dst ∉ 腿的
// LocalEP/RemoteEP 集合）即未知。与 media.Match 的接收端回退对齐——流
// 只需 src 或 dst 等于腿端点之一便视为已知，避免 NAT 改写 RTP 在 R-NAT-02
// 之外再重复报未知流。无腿时不判：无 SDP 参照无从匹配。
// M2 规则输入只含归属到本通话的流；真正全局未知流需 M3 的全局视图。
func ruleMedia06(in Input) *Finding {
	if len(in.Legs) == 0 {
		return nil
	}
	for si, s := range in.Streams {
		if streamTouchesAnyLeg(s, in.Legs) {
			continue
		}
		return &Finding{
			RuleID: "R-MEDIA-06", Category: categoryMedia,
			Severity: SeverityInfo, Confidence: 0.6,
			Text:     "未关联到任何通话的 RTP 流",
			Evidence: []Evidence{streamEvidence(s, si)},
		}
	}
	return nil
}

// streamTouchesAnyLeg 流端点是否触碰任一腿端点：src 或 dst 等于腿的
// LocalEP/RemoteEP 之一即视为已知（与 Match 回退判定同口径）。
func streamTouchesAnyLeg(s rtp.StreamStats, legs []media.LegRow) bool {
	src, dst := epOf(s)
	for _, l := range legs {
		for _, ep := range []string{l.LocalEP, l.RemoteEP} {
			if ep != "" && (src == ep || dst == ep) {
				return true
			}
		}
	}
	return false
}

// epOf 流五元组两端的 "ip:port"（与腿 LocalEP/RemoteEP 同格式）。
func epOf(s rtp.StreamStats) (src, dst string) {
	return s.SrcIP + ":" + strconv.Itoa(s.SrcPort),
		s.DstIP + ":" + strconv.Itoa(s.DstPort)
}

// streamEvidence 流类证据：Ref "s:N" 为 Streams 切片下标（UI 跳转用）。
func streamEvidence(s rtp.StreamStats, i int) Evidence {
	return Evidence{Type: "stream", Ref: "s:" + strconv.Itoa(i), Ts: s.LastTs}
}

// legEvidence 腿类证据：Ref "l:N" 为 Legs 切片下标（腿无时间戳，Ts 记 0）。
func legEvidence(i int) Evidence {
	return Evidence{Type: "leg", Ref: "l:" + strconv.Itoa(i), Ts: 0}
}
