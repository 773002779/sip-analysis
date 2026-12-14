// 跨 hop 规则（R-HOP-01/02）：以同一关联（B2BUA 组）内各 hop 的观测视图
// 为依据，定位"部分 hop 有、部分 hop 无"的信令请求与 RTP 流——即段间
// 丢失/未转发。
//
// 视图粒度约定（见 HopView）：同一 Hop 可能有多条视图（B2BUA 组内每个
// 成员在该 hop 各一条）。规则一律按 DISTINCT Hop 聚合，绝不按视图条数计数：
// 两条视图共享同一 Hop 只说明该 hop 观测到了通话，不能据此判定该 hop 缺失。
//
// 视图作用域：跨 hop 比较只在同一 Call-ID 的视图之间进行。B2BUA 组内的
// 对端腿是另一通通话（不同 Call-ID），其信令/媒体本就不会在本通话的 hop
// 上出现，若混入比较会对每个 B2BUA 通话产出假阳性。仅当视图未携带
// Call-ID（裸构造/旧数据）时退回全量视图。
package rules

import (
	"sort"
	"strconv"

	"siptrace/internal/rtp"
)

func init() {
	register(Rule{ID: "R-HOP-01", Run: ruleHop01})
	register(Rule{ID: "R-HOP-02", Run: ruleHop02})
}

// ruleHop01 信令 hop 缺失：同一通话在 ≥2 个 hop 被观测到，但某个请求
// （方法+CSeq 方法）只在一部分 hop 出现 → 该请求在这些 hop 之间丢失/未转发。
// 取第一个（按方法+CSeq 排序）命中项；Text 点名观测到与未观测到的 hop，
// 便于直接定位故障网段。
func ruleHop01(in Input) *Finding {
	views := hopViewsForCall(in)
	hops := distinctHops(views)
	if len(hops) < 2 {
		return nil // 单 hop 无"段间"可比
	}

	type reqKey struct{ method, cseq string }
	seen := map[reqKey]map[string]bool{} // 请求 → 观测到它的 DISTINCT hop 集
	firstTs := map[reqKey]int64{}        // 请求在观测 hop 上的最早时间戳（证据用）
	for _, v := range views {
		if v.Call == nil {
			continue // 无对话视图的 hop 不贡献请求（但计入 hops，见 distinctHops）
		}
		for _, m := range v.Call.Msgs {
			if m == nil || !m.IsRequest || m.Method == "" {
				continue
			}
			k := reqKey{m.Method, m.CSeqMethod}
			if seen[k] == nil {
				seen[k] = map[string]bool{}
			}
			seen[k][v.Hop] = true
			if t, ok := firstTs[k]; !ok || (m.Ts > 0 && (t == 0 || m.Ts < t)) {
				firstTs[k] = m.Ts
			}
		}
	}

	keys := make([]reqKey, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].method != keys[j].method {
			return keys[i].method < keys[j].method
		}
		return keys[i].cseq < keys[j].cseq
	})

	for _, k := range keys {
		observed := make([]string, 0, len(seen[k]))
		for h := range seen[k] {
			observed = append(observed, h)
		}
		sort.Strings(observed)
		var missing []string
		for _, h := range hops {
			if !seen[k][h] {
				missing = append(missing, h)
			}
		}
		if len(missing) == 0 {
			continue
		}
		text := "信令 " + k.method
		if k.cseq != "" && k.cseq != k.method {
			text += "（CSeq " + k.cseq + "）"
		}
		text += " 在 hop " + joinHopNames(observed) +
			" 观测到，hop " + joinHopNames(missing) + " 未观测到（段间丢失/未转发）"
		return &Finding{
			RuleID: "R-HOP-01", Category: categorySignal,
			Severity: SeverityImportant, Confidence: 0.8,
			Text:     text,
			Evidence: []Evidence{{Type: "msg", Ref: "hop:" + observed[0] + "→" + missing[0], Ts: firstTs[k]}},
		}
	}
	return nil
}

// ruleHop02 媒体 hop 缺失：某条 RTP 流（五元组同向）在 hop A 观测到、
// hop B 未观测到，且 B 也观测到了该通话信令 → A↔B 媒体段故障
// （单向/丢包/路由）。
//
// 先按 DISTINCT hop 归并流（同一 hop 的多条视图取并集、按五元组去重），
// 再对 hop 两两比较；因此同一 hop 的多条视图不会自比出"hop X→hop X"的
// 假结论，重复视图也不会产生重复结论。每个通话只出一条结论（首命中，
// 按 hop 名与五元组排序确定）。
func ruleHop02(in Input) *Finding {
	views := hopViewsForCall(in)

	// 只有观测到通话信令（Call 非空）的 hop 才参与媒体段比较；
	// 同 hop 多条视图的流取并集（五元组去重）。
	union := map[string]map[streamTuple]rtp.StreamStats{}
	for _, v := range views {
		if v.Call == nil {
			continue
		}
		if union[v.Hop] == nil {
			union[v.Hop] = map[streamTuple]rtp.StreamStats{}
		}
		for _, s := range v.Streams {
			if s.Packets <= 0 {
				continue // 零包流视为未观测到
			}
			t := tupleOf(s)
			if _, ok := union[v.Hop][t]; !ok {
				union[v.Hop][t] = s
			}
		}
	}
	hops := make([]string, 0, len(union))
	for h := range union {
		hops = append(hops, h)
	}
	sort.Strings(hops)
	if len(hops) < 2 {
		return nil
	}

	for i := 0; i < len(hops); i++ {
		for j := i + 1; j < len(hops); j++ {
			a, b := hops[i], hops[j]
			if s, ok := firstMissingTuple(union[a], union[b]); ok {
				return hopStreamFinding(a, b, s)
			}
			if s, ok := firstMissingTuple(union[b], union[a]); ok {
				return hopStreamFinding(b, a, s)
			}
		}
	}
	return nil
}

// streamTuple 是 RTP 流的方向性五元组（UDP 传输层固定，省略协议字段）。
type streamTuple struct {
	srcIP   string
	srcPort int
	dstIP   string
	dstPort int
}

func tupleOf(s rtp.StreamStats) streamTuple {
	return streamTuple{srcIP: s.SrcIP, srcPort: s.SrcPort, dstIP: s.DstIP, dstPort: s.DstPort}
}

func tupleLess(a, b streamTuple) bool {
	switch {
	case a.srcIP != b.srcIP:
		return a.srcIP < b.srcIP
	case a.srcPort != b.srcPort:
		return a.srcPort < b.srcPort
	case a.dstIP != b.dstIP:
		return a.dstIP < b.dstIP
	default:
		return a.dstPort < b.dstPort
	}
}

// firstMissingTuple 返回 present 中不在 other 里的首个流（按五元组排序，
// 保证确定性）。
func firstMissingTuple(present, other map[streamTuple]rtp.StreamStats) (rtp.StreamStats, bool) {
	var missing []streamTuple
	for t := range present {
		if _, ok := other[t]; !ok {
			missing = append(missing, t)
		}
	}
	if len(missing) == 0 {
		return rtp.StreamStats{}, false
	}
	sort.Slice(missing, func(i, j int) bool { return tupleLess(missing[i], missing[j]) })
	return present[missing[0]], true
}

func hopStreamFinding(from, to string, s rtp.StreamStats) *Finding {
	return &Finding{
		RuleID: "R-HOP-02", Category: categoryMedia,
		Severity: SeverityCritical, Confidence: 0.85,
		Text: "RTP 流 " + s.SrcIP + ":" + strconv.Itoa(s.SrcPort) + "→" +
			s.DstIP + ":" + strconv.Itoa(s.DstPort) + " 在 hop " + from +
			" 观测到，hop " + to + " 未观测到（媒体段缺失）",
		Evidence: []Evidence{{Type: "stream", Ref: "hop:" + from + "→" + to, Ts: s.LastTs}},
	}
}

// hopViewsForCall 取参与本通话跨 hop 比较的视图。Call 带 Call-ID 时只保留
// 同 Call-ID 的视图（B2BUA 对端腿是另一通话，不参与比较）；无 Call-ID
// 可用（裸构造/旧数据）时退回全量视图。
func hopViewsForCall(in Input) []HopView {
	if in.Call == nil || in.Call.CallID == "" {
		return in.Hops
	}
	matched := make([]HopView, 0, len(in.Hops))
	for _, v := range in.Hops {
		if v.Call != nil && v.Call.CallID == in.Call.CallID {
			matched = append(matched, v)
		}
	}
	if len(matched) == 0 {
		return in.Hops
	}
	return matched
}

// distinctHops 返回视图的 DISTINCT hop 名（升序；同 hop 多条视图只计一次）。
func distinctHops(views []HopView) []string {
	seen := map[string]bool{}
	for _, v := range views {
		seen[v.Hop] = true
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// joinHopNames 用逗号连接 hop 名（诊断文本用）。
func joinHopNames(hops []string) string {
	out := ""
	for i, h := range hops {
		if i > 0 {
			out += ","
		}
		out += h
	}
	return out
}
