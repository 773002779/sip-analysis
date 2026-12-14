// Package correlate 把同一逻辑通话的各 hop 观测（FreeSWITCH B2BUA 的 A/B 腿
// 使用不同 Call-ID）归并成组。默认按 Call-ID 各自成组；B2BUA 启发式：
// From/To URI 互换 + 起始时间差 ≤ 窗口 + 互为唯一互换伙伴（不要求观测 hop
// 不同，见 Groups 的规则说明）。
package correlate

import "sort"

// Summary 是一个通话的关联摘要：B2BUA 分组只依赖 From/To、起始时间与观测 hop。
type Summary struct {
	CallID    string
	From, To  string
	StartedAt int64
	Hops      []string
}

// Group 是一个逻辑通话组：GroupID 为组内字典序最小的 Call-ID——与候选集
// 组成无关，同一组件在成员增减时保持稳定。
type Group struct {
	GroupID string
	Members []Summary
}

// Groups 返回确定性分组：组 ID 取组内字典序最小的 Call-ID；组与成员均排序
// 输出（成员按 (StartedAt, CallID)）。
func Groups(calls []Summary, windowMs int64) []Group {
	sorted := append([]Summary(nil), calls...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].StartedAt != sorted[j].StartedAt {
			return sorted[i].StartedAt < sorted[j].StartedAt
		}
		return sorted[i].CallID < sorted[j].CallID
	})
	parent := map[string]string{}
	for _, c := range sorted {
		parent[c.CallID] = c.CallID
	}
	var find func(string) string
	find = func(x string) string {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b string) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	// B2BUA 配对采用“互为唯一伙伴”（mutual unique）规则：
	//
	//   a、b 的 From/To 互换，起始时间差 ≤ 窗口；
	//   a 在窗口内的互换候选只有 b，且 b 的互换候选只有 a。
	//
	// 不再要求两端观测于不同 hop：canonical 部署里 FreeSWITCH 只有一台 agent，
	// A-leg 与 B-leg 都落在同一个 hop；旧的 sameHop 排除会让 B2BUA 永远分不了组。
	// 代价是同一 hop 上“恰好只有一对互换 Call-ID”的重试/双向镜像抓包会被误并；
	// 用“唯一伙伴”约束把多候选歧义（如并发呼叫中的多组互换）直接排除，避免
	// 把无关通话串成一个大组。组内并查集保留传递/合并语义：多对互斥伙伴与既有
	// 组映射会在上层继续合并成等价类。
	cands := make(map[string][]string, len(sorted))
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			a, b := sorted[i], sorted[j]
			if a.From == "" || a.To == "" || a.CallID == b.CallID {
				continue
			}
			if a.From != b.To || a.To != b.From {
				continue
			}
			if b.StartedAt-a.StartedAt > windowMs {
				break // 已按时间排序，后续更远
			}
			cands[a.CallID] = append(cands[a.CallID], b.CallID)
			cands[b.CallID] = append(cands[b.CallID], a.CallID)
		}
	}
	for i := 0; i < len(sorted); i++ {
		a := sorted[i]
		as := cands[a.CallID]
		if len(as) != 1 {
			continue // 有多个互换候选：无法确定 B2BUA 对端，保守不并
		}
		b := as[0]
		if bs := cands[b]; len(bs) == 1 && bs[0] == a.CallID {
			union(a.CallID, b)
		}
	}
	members := map[string][]Summary{}
	for _, c := range sorted {
		r := find(c.CallID)
		members[r] = append(members[r], c)
	}
	out := make([]Group, 0, len(members))
	for _, ms := range members {
		// 组 ID：组内字典序最小的 Call-ID（与成员集合组成无关，稳定可复现）
		gid := ms[0].CallID
		for _, m := range ms[1:] {
			if m.CallID < gid {
				gid = m.CallID
			}
		}
		out = append(out, Group{GroupID: gid, Members: ms})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}
