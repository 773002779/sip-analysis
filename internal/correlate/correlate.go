// Package correlate 把同一逻辑通话的各 hop 观测（FreeSWITCH B2BUA 的 A/B 腿
// 使用不同 Call-ID）归并成组。默认按 Call-ID 各自成组；B2BUA 启发式支持两种
// 腿间关系（都要求起始时间差 ≤ 窗口 + 互为唯一伙伴）：
//
//  1. URI 互换：A 的 From/To 与 B 的 To/From 完全相等（SBC 常见）；
//  2. 同向改写：A/B 的 From/To 用户部分相同、但至少一侧 host 不同——FreeSWITCH
//     B2BUA 保留主被叫用户，只把 From 改写成 FS 自己的域、给 To 加端口/Contact。
//
// 同一终端对同一被叫的快速重试（用户部分相同且 host 也完全相同）不属于 B2BUA，
// 不会被第 2 条误并。
package correlate

import (
	"sort"
	"strings"
)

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
	//   a、b 满足 b2buaLegPair（URI 互换，或同向用户对 + host 改写），
	//   起始时间差 ≤ 窗口；a 在窗口内的候选只有 b，且 b 的候选只有 a。
	//
	// 不再要求两端观测于不同 hop：canonical 部署里 FreeSWITCH 只有一台 agent，
	// A-leg 与 B-leg 都落在同一个 hop；旧的 sameHop 排除会让 B2BUA 永远分不了组。
	// 代价是同一 hop 上“恰好只有一对候选 Call-ID”的重试/双向镜像抓包会被误并；
	// 用“唯一伙伴”约束把多候选歧义（如并发呼叫中的多组候选）直接排除，避免
	// 把无关通话串成一个大组。组内并查集保留传递/合并语义：多对互斥伙伴与既有
	// 组映射会在上层继续合并成等价类。
	cands := make(map[string][]string, len(sorted))
	for i := 0; i < len(sorted); i++ {
		for j := i + 1; j < len(sorted); j++ {
			a, b := sorted[i], sorted[j]
			if a.From == "" || a.To == "" || a.CallID == b.CallID {
				continue
			}
			if !b2buaLegPair(a, b) {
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

// b2buaLegPair 判断两条腿是否可能属于同一 B2BUA 呼叫。
func b2buaLegPair(a, b Summary) bool {
	// 1) URI 互换：SBC 常把主被叫整体对调。
	if a.From == b.To && a.To == b.From {
		return true
	}
	// 2) 同向改写：FreeSWITCH B2BUA 保留 From/To 的用户部分，只改 host
	//    （From 换成 FS 域、To 加注册 Contact 的端口）。要求至少一侧 host
	//    不同，避免把同一终端对同一被叫的快速重试当成 B2BUA。
	af, ah := splitURI(a.From)
	at, ath := splitURI(a.To)
	bf, bh := splitURI(b.From)
	bt, bth := splitURI(b.To)
	if af == "" || at == "" || bf == "" || bt == "" {
		return false
	}
	if af != bf || at != bt {
		return false
	}
	return ah != bh || ath != bth
}

// splitURI 从 "sip:user@host:port;params" 提取小写 user 与 host（去端口/参数）。
// 只服务于 B2BUA 启发式：解析失败返回空串，调用方保守不配对。
func splitURI(uri string) (user, host string) {
	if i := strings.IndexByte(uri, ':'); i >= 0 { // sip:/sips:/tel:
		uri = uri[i+1:]
	}
	uri = strings.TrimPrefix(uri, "//")
	if i := strings.IndexByte(uri, ';'); i >= 0 {
		uri = uri[:i]
	}
	at := strings.LastIndexByte(uri, '@')
	hostport := uri
	if at >= 0 {
		user = strings.ToLower(uri[:at])
		hostport = uri[at+1:]
	}
	if strings.HasPrefix(hostport, "[") { // IPv6 字面量 [::1]:5060
		if end := strings.IndexByte(hostport, ']'); end > 0 {
			return user, strings.ToLower(hostport[1:end])
		}
		return user, ""
	}
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		hostport = hostport[:i]
	}
	return user, strings.ToLower(hostport)
}
