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
// 上出现，若混入比较会对每个 B2BUA 通话产出假阳性。仅当视图全部未携带
// Call-ID（裸构造/旧数据）时退回全量视图；有 Call-ID 但无匹配时返回空，
// 绝不跨成员归属。
//
// 证据约定：跨 hop 证据 Ref 统一为 "hop:A→B"，表示"在 A 观测到、在 B 未
// 观测到"（观测侧/缺失侧 hop 名各自按字典序取首个），用于定位故障段；
// 箭头不表示信令/媒体流向。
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
//
// "预期 hop"只取含至少一条已解析 REQUEST 的视图所在 hop：收尾引擎对最早
// 消息不是 INVITE 请求（仅响应/空 Msgs）的 hop 仍会产出非空 Call，这类视图
// 是采集可见性产物，不是"请求在该 hop 丢失"的证据，必须从比较两侧同时排除，
// 否则会对该类 hop 报出每个请求都缺失。
//
// 已知局限：请求键只取（Method, CSeqMethod），忽略 CSeq 序号与方向——同向
// 多个 re-INVITE 合并为一个键，反方向的同方法请求（如对端 BYE）也可能掩盖
// 本方向该请求的缺失。M4 可按 CSeq 号/方向细化。
func ruleHop01(in Input) *Finding {
	views := hopViewsForCall(in)

	// 只保留含已解析请求的视图："有请求的 hop"既是预期 hop 集，也是观测集
	// 的来源；无请求视图（仅响应/空 Msgs）不参与本规则任何一侧。
	reqViews := make([]HopView, 0, len(views))
	for _, v := range views {
		if v.Call == nil {
			continue
		}
		for _, m := range v.Call.Msgs {
			if m != nil && m.IsRequest && m.Method != "" {
				reqViews = append(reqViews, v)
				break
			}
		}
	}
	hops := distinctHops(reqViews)
	if len(hops) < 2 {
		return nil // 少于 2 个"有请求"的 hop：无段间可比
	}

	type reqKey struct{ method, cseq string }
	seen := map[reqKey]map[string]bool{} // 请求 → 观测到它的 DISTINCT hop 集
	firstTs := map[reqKey]int64{}        // 请求在观测 hop 上的最早时间戳（证据用）
	for _, v := range reqViews {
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
			Hop:      missing[0], PeerHop: observed[0], Problem: true,
		}
	}
	return nil
}

// ruleHop02 媒体 hop 缺失：某条 RTP 流（五元组同向）在 hop A 观测到、
// hop B 未观测到，且该流本应可见于 B —— A↔B 媒体段故障
// （单向/丢包/路由）。
//
// 门控一（拓扑角色，Input.MediaHops）：信令代理（sip-proxy）旁路媒体，
// 没有媒体不是故障，不参与比较；nil 表示无角色信息，保持旧行为。
//
// 门控二（SDP 腿端点）：流只有「触碰」了 hop B 自己的 SDP 腿端点
// （LocalEP/RemoteEP），才对 B 构成预期可见。B2BUA/媒体中继拓扑里，各 hop
// 看到的是不同段的媒体（如 FS↔rtpengine 的内部段 vs 终端↔rtpengine 的接入
// 段），端点互不重叠——不看端点会把「别段的流」当成 B 缺媒体，对每个正常
// 通话产出假阳性。hop 无任何腿端点时（无 SDP/旧数据）保持旧行为全量比较。
//
// 先按 DISTINCT hop 归并流（同一 hop 的多条视图取并集、按五元组去重），
// 再对 hop 两两比较；因此同一 hop 的多条视图不会自比出"hop X→hop X"的
// 假结论，重复视图也不会产生重复结论。每个通话只出一条结论（首命中，
// 按 hop 名与五元组排序确定）。
func ruleHop02(in Input) *Finding {
	views := hopViewsForCall(in)

	// 只有观测到通话信令（Call 非空）的 hop 才参与媒体段比较；
	// 同 hop 多条视图的流取并集（五元组去重）、腿端点取并集。
	union := map[string]map[streamTuple]rtp.StreamStats{}
	legEPs := map[string]map[string]bool{} // hop → SDP 腿端点集合（"ip:port"）
	for _, v := range views {
		if v.Call == nil {
			continue
		}
		if in.MediaHops != nil && !in.MediaHops[v.Hop] {
			continue // 信令代理等旁路媒体的节点：没有媒体不是故障
		}
		if union[v.Hop] == nil {
			union[v.Hop] = map[streamTuple]rtp.StreamStats{}
		}
		if legEPs[v.Hop] == nil {
			legEPs[v.Hop] = map[string]bool{}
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
		for _, l := range v.Legs {
			for _, ep := range []string{l.LocalEP, l.RemoteEP} {
				if ep != "" {
					legEPs[v.Hop][ep] = true
				}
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
			if s, ok := firstMissingTuple(union[a], union[b], legEPs[b]); ok {
				return hopStreamFinding(a, b, s)
			}
			if s, ok := firstMissingTuple(union[b], union[a], legEPs[a]); ok {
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
// 保证确定性）。expectedEPs 是「other 侧 hop 的 SDP 腿端点集合」：流只有
// 触碰其中任一端点才对 other 构成预期可见；集合为空（无 SDP/旧数据）
// 保持旧行为全量比较。
func firstMissingTuple(present, other map[streamTuple]rtp.StreamStats, expectedEPs map[string]bool) (rtp.StreamStats, bool) {
	var missing []streamTuple
	for t := range present {
		if _, ok := other[t]; ok {
			continue
		}
		if len(expectedEPs) > 0 && !touchesEP(t, expectedEPs) {
			continue // 别段的媒体（端点不在 other 的腿上）：不构成 other 的缺失
		}
		missing = append(missing, t)
	}
	if len(missing) == 0 {
		return rtp.StreamStats{}, false
	}
	sort.Slice(missing, func(i, j int) bool { return tupleLess(missing[i], missing[j]) })
	return present[missing[0]], true
}

// touchesEP 判断流五元组的源/目的端点是否命中 SDP 腿端点集合。
func touchesEP(t streamTuple, eps map[string]bool) bool {
	return eps[t.srcIP+":"+strconv.Itoa(t.srcPort)] || eps[t.dstIP+":"+strconv.Itoa(t.dstPort)]
}

func hopStreamFinding(from, to string, s rtp.StreamStats) *Finding {
	return &Finding{
		RuleID: "R-HOP-02", Category: categoryMedia,
		Severity: SeverityCritical, Confidence: 0.85,
		Text: "RTP 流 " + s.SrcIP + ":" + strconv.Itoa(s.SrcPort) + "→" +
			s.DstIP + ":" + strconv.Itoa(s.DstPort) + " 在 hop " + from +
			" 观测到，hop " + to + " 未观测到（媒体段缺失）",
		Evidence: []Evidence{{Type: "stream", Ref: "hop:" + from + "→" + to, Ts: s.LastTs}},
		Hop:      to, PeerHop: from, SrcIP: s.SrcIP, DstIP: s.DstIP, Problem: true,
	}
}

// hopViewsForCall 取参与本通话跨 hop 比较的视图。
//
// 作用域（避免 B2BUA 组跨腿误归属）：
//   - 通话无 Call-ID（裸构造/旧数据）→ 无法收敛，返回全部视图；
//   - 所有视图都无 Call-ID（ID-less 旧数据/测试输入）→ 保留全量回退；
//   - 视图带 Call-ID 但没有一条匹配 → 返回 nil。绝不回退全量：对端腿是
//     另一通话，其信令/媒体不属于本通话，混入比较会产出假阳性。
func hopViewsForCall(in Input) []HopView {
	if in.Call == nil || in.Call.CallID == "" {
		return in.Hops
	}
	var matched []HopView
	anyID := false
	for _, v := range in.Hops {
		if v.Call == nil || v.Call.CallID == "" {
			continue
		}
		anyID = true
		if v.Call.CallID == in.Call.CallID {
			matched = append(matched, v)
		}
	}
	if !anyID {
		return in.Hops // 全部视图无 Call-ID：保留全量回退
	}
	return matched // 可能为 nil：有 Call-ID 但无匹配，不做跨成员归属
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
