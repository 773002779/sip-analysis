// Package correlate 把同一逻辑通话的各 hop 观测（FreeSWITCH B2BUA 的 A/B 腿
// 使用不同 Call-ID）归并成组。默认按 Call-ID 各自成组；B2BUA 启发式：
// From/To URI 互换 + 起始时间差 ≤ 窗口 + 两端点观测于不同 hop。
package correlate

import "sort"

// Summary 是一个通话的关联摘要：B2BUA 分组只依赖 From/To、起始时间与观测 hop。
type Summary struct {
	CallID    string
	From, To  string
	StartedAt int64
	Hops      []string
}

// Group 是一个逻辑通话组：GroupID 为组内最早起始的通话 ID。
type Group struct {
	GroupID string
	Members []Summary
}

// Groups 返回确定性分组：组 ID 取组内起始最早者（并列取 Call-ID 字典序最小），
// 组与成员均排序输出。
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
			if sameHop(a.Hops, b.Hops) {
				continue // 同一 hop 的互换对多为重试/双向镜像，不并按 B2BUA
			}
			union(a.CallID, b.CallID)
		}
	}
	members := map[string][]Summary{}
	for _, c := range sorted {
		r := find(c.CallID)
		members[r] = append(members[r], c)
	}
	out := make([]Group, 0, len(members))
	for _, ms := range members {
		// 组 ID：组内起始最早（排序已保证 ms[0] 即最早）
		gid := ms[0].CallID
		out = append(out, Group{GroupID: gid, Members: ms})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GroupID < out[j].GroupID })
	return out
}

func sameHop(a, b []string) bool {
	set := map[string]bool{}
	for _, h := range a {
		set[h] = true
	}
	for _, h := range b {
		if set[h] {
			return true
		}
	}
	return false
}
