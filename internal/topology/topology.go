// Package topology 把组件清单与通话观测拼成组件级拓扑：节点、信令边、
// 媒体边、节点顺序与信令阶梯事件。所有输出只在已有观测上聚合，缺数据的
// 位置不猜测；未知 IP 直接以 IP 作为节点，保证图不丢流量。
package topology

import (
	"sort"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

// RoleUnknown 是未在组件清单里标注的节点的角色。
const RoleUnknown = "unknown"

// Node 是拓扑图上的一个组件（或未知 IP）节点。
type Node struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Role    string   `json:"role"`
	IPs     []string `json:"ips"`
	Hops    []string `json:"hops"` // 以该组件为采集点的 agent_id（通常同名）
	FirstTs int64    `json:"firstTs"`
	Problem bool     `json:"problem"`
	Findings int     `json:"findings"`
}

// Edge 是信令/媒体边。信令边是单向观测（发送方 → 接收方），媒体边按
// 实际 RTP 五元组方向聚合，双向各一条。
type Edge struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Count      int      `json:"count"`   // 信令：消息条数
	Packets    int      `json:"packets"` // 媒体：包数
	Lost       int      `json:"lost"`
	Reordered  int      `json:"reordered"`
	MaxJitter  float64  `json:"maxJitterMs"`
	Methods    []string `json:"methods,omitempty"`
	FirstTs    int64    `json:"firstTs"`
	LastTs     int64    `json:"lastTs"`
	Problem    bool     `json:"problem"`
}

// Graph 是一次通话（或一组 B2BUA 腿）的组件拓扑。
type Graph struct {
	Nodes     []Node `json:"nodes"`
	Signaling []Edge `json:"signaling"`
	Media     []Edge `json:"media"`
	Order     []string `json:"order"`
}

// FindingRef 是拓扑需要的诊断结论子集，避免拓扑包依赖规则包。
// SrcIP/DstIP 可以是 IP，也可以是已映射的组件名（Web 层从库中的
// src_component/dst_component 直接传入）。
type FindingRef struct {
	RuleID   string
	Hop      string
	PeerHop  string
	SrcIP    string
	DstIP    string
	Segment  string
	Severity string
	Problem  bool
}

// Inventory 是组件清单的查询索引。
type Inventory struct {
	byName map[string]config.Component
	byIP   map[string]config.Component
}

// NewInventory 构造组件清单索引；nil/空清单表示全部节点按未知 IP 处理。
func NewInventory(components []config.Component) *Inventory {
	inv := &Inventory{byName: map[string]config.Component{}, byIP: map[string]config.Component{}}
	for _, c := range components {
		c.Role = normalizeRole(c.Role)
		inv.byName[c.Name] = c
		for _, ip := range c.IPs {
			inv.byIP[ip] = c
		}
	}
	return inv
}

func normalizeRole(role string) string {
	if role == "" {
		return config.RoleOther
	}
	return role
}

// ComponentByName 返回组件定义；未登记返回 false。
func (inv *Inventory) ComponentByName(name string) (config.Component, bool) {
	if inv == nil {
		return config.Component{}, false
	}
	c, ok := inv.byName[name]
	return c, ok
}

// ComponentForIP 返回该 IP 所属组件；未登记返回 false。
func (inv *Inventory) ComponentForIP(ip string) (config.Component, bool) {
	if inv == nil || ip == "" {
		return config.Component{}, false
	}
	c, ok := inv.byIP[ip]
	return c, ok
}

// NodeID 返回 IP 对应的节点 ID：已登记用组件名，未登记用 IP 本身。
func (inv *Inventory) NodeID(ip string) string {
	if ip == "" {
		return ""
	}
	if c, ok := inv.ComponentForIP(ip); ok {
		return c.Name
	}
	return ip
}

// NodeName 返回 hop/组件名的展示名（未登记原样返回）。
func (inv *Inventory) NodeName(hop string) string {
	if hop == "" {
		return ""
	}
	if c, ok := inv.ComponentByName(hop); ok {
		return c.Name
	}
	return hop
}

// Role 返回组件角色；hop 是 agent_id，通常与组件同名。
func (inv *Inventory) Role(hop string) string {
	if c, ok := inv.ComponentByName(hop); ok {
		return c.Role
	}
	return RoleUnknown
}

// MediaCapable 判断该 hop 是否应在通路上看到媒体。信令代理（sip-proxy）
// 旁路媒体，不参与“有信令就该有媒体”的跨 hop 比较；未知角色保持旧行为。
func (inv *Inventory) MediaCapable(hop string) bool {
	if c, ok := inv.ComponentByName(hop); ok && c.Role == config.RoleSIPProxy {
		return false
	}
	return true
}

// Components 返回清单内全部组件（按名称排序，输出确定）；覆盖度等需要
// 组件全集的调用方使用（Inventory 索引本身只做按名/按 IP 查询）。
func (inv *Inventory) Components() []config.Component {
	if inv == nil || len(inv.byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(inv.byName))
	for n := range inv.byName {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]config.Component, 0, len(names))
	for _, n := range names {
		out = append(out, inv.byName[n])
	}
	return out
}

// IsRelayIP 判断 IP 是否属于媒体中继/B2BUA 组件（R-NAT-01 白名单用）。
func (inv *Inventory) IsRelayIP(ip string) bool {
	c, ok := inv.ComponentForIP(ip)
	if !ok {
		return false
	}
	return c.Role == config.RoleMediaRelay || c.Role == config.RoleB2BUA
}

// Build 聚合组件拓扑。msgs/legs/streams 可以来自同一 B2BUA 组的多条腿，
// findings 是这些腿的诊断结论；空输入返回空图（节点为空切片）。
func Build(inv *Inventory, msgs []store.MsgRow, legs []store.LegRow, streams []store.StreamRow, findings []FindingRef) Graph {
	g := Graph{Nodes: []Node{}, Signaling: []Edge{}, Media: []Edge{}, Order: []string{}}
	nodes := map[string]*Node{}
	first := map[string]int64{}
	touch := func(id, role string, ts int64, ip, hop string) *Node {
		if id == "" {
			return nil
		}
		n := nodes[id]
		if n == nil {
			n = &Node{ID: id, Name: id, Role: role, IPs: []string{}, Hops: []string{}}
			nodes[id] = n
		}
		if role != "" && (n.Role == "" || n.Role == RoleUnknown) {
			n.Role = role
		}
		if ip != "" && !contains(n.IPs, ip) {
			n.IPs = append(n.IPs, ip)
		}
		if hop != "" && !contains(n.Hops, hop) {
			n.Hops = append(n.Hops, hop)
		}
		if ts > 0 && (first[id] == 0 || ts < first[id]) {
			first[id] = ts
		}
		return n
	}

	// sip 边聚合：key = from|to
	type edgeAgg struct {
		count   int
		methods map[string]bool
		first   int64
		last    int64
	}
	sigAgg := map[string]*edgeAgg{}
	for _, m := range msgs {
		from := inv.NodeID(m.SrcIP)
		to := inv.NodeName(m.Hop)
		if from == "" || to == "" {
			continue
		}
		touch(from, inv.roleOfNode(from), m.Ts, m.SrcIP, "")
		touch(to, inv.roleOfNode(to), m.Ts, "", m.Hop)
		if from == to {
			continue // 发送方自己的采集点：这条边由下一跳的观测补上
		}
		k := from + "|" + to
		a := sigAgg[k]
		if a == nil {
			a = &edgeAgg{methods: map[string]bool{}}
			sigAgg[k] = a
		}
		a.count++
		label := m.Method
		if label == "" {
			label = m.Status
		}
		if label != "" {
			a.methods[label] = true
		}
		if m.Ts > 0 {
			if a.first == 0 || m.Ts < a.first {
				a.first = m.Ts
			}
			if m.Ts > a.last {
				a.last = m.Ts
			}
		}
	}

	for _, l := range legs {
		// 腿端点只用于给未知 IP 建节点，不生成边（无包数不能证明媒体通过）。
		for _, ep := range []string{l.LocalEP, l.RemoteEP} {
			ip := hostOf(ep)
			if ip == "" {
				continue
			}
			touch(inv.NodeID(ip), inv.roleOfIP(ip), 0, ip, "")
		}
		if l.Hop != "" {
			touch(inv.NodeName(l.Hop), inv.Role(l.Hop), 0, "", l.Hop)
		}
	}

	// rtp 边聚合：按方向各一条（from→to）。
	type mediaAgg struct {
		packets, lost, reordered int
		maxJitter                float64
		first, last              int64
		hop                      string
	}
	mediaAggs := map[string]*mediaAgg{}
	for _, s := range streams {
		from, to := inv.NodeID(s.SrcIP), inv.NodeID(s.DstIP)
		if from == "" || to == "" || from == to {
			continue
		}
		touch(from, inv.roleOfIP(s.SrcIP), s.FirstTs, s.SrcIP, "")
		touch(to, inv.roleOfIP(s.DstIP), s.FirstTs, s.DstIP, "")
		k := from + "|" + to
		a := mediaAggs[k]
		if a == nil {
			a = &mediaAgg{hop: s.Hop}
			mediaAggs[k] = a
		}
		a.packets += s.Packets
		a.lost += s.Lost
		a.reordered += s.Reordered
		if s.MaxJitterMs > a.maxJitter {
			a.maxJitter = s.MaxJitterMs
		}
		if s.FirstTs > 0 && (a.first == 0 || s.FirstTs < a.first) {
			a.first = s.FirstTs
		}
		if s.LastTs > a.last {
			a.last = s.LastTs
		}
	}

	// 问题标注：按 finding 的 hop / 端点把相关节点和边标红。
	problemNodes := map[string]bool{}
	problemSig := map[string]bool{}
	problemMedia := map[string]bool{}
	for _, f := range findings {
		if !f.Problem {
			continue
		}
		for _, n := range []string{inv.NodeName(f.Hop), inv.NodeName(f.PeerHop)} {
			if n != "" {
				problemNodes[n] = true
			}
		}
		for _, ip := range []string{f.SrcIP, f.DstIP} {
			if id := inv.NodeID(ip); id != "" {
				problemNodes[id] = true
			}
		}
		problemSig[inv.NodeName(f.PeerHop)+"|"+inv.NodeName(f.Hop)] = true
		if i := indexArrow(f.Segment); i > 0 {
			problemSig[f.Segment[:i]+"|"+f.Segment[i+len("→"):]] = true
		}
		if f.SrcIP != "" && f.DstIP != "" {
			problemMedia[inv.NodeID(f.SrcIP)+"|"+inv.NodeID(f.DstIP)] = true
		}
	}

	for k, a := range sigAgg {
		parts := splitKey(k)
		if len(parts) != 2 {
			continue
		}
		methods := make([]string, 0, len(a.methods))
		for m := range a.methods {
			methods = append(methods, m)
		}
		sort.Strings(methods)
		g.Signaling = append(g.Signaling, Edge{From: parts[0], To: parts[1],
			Count: a.count, Methods: methods, FirstTs: a.first, LastTs: a.last,
			Problem: problemSig[k] || problemNodes[parts[1]]})
	}
	for k, a := range mediaAggs {
		parts := splitKey(k)
		if len(parts) != 2 {
			continue
		}
		g.Media = append(g.Media, Edge{From: parts[0], To: parts[1],
			Packets: a.packets, Lost: a.lost, Reordered: a.reordered,
			MaxJitter: a.maxJitter, FirstTs: a.first, LastTs: a.last,
			Problem: problemMedia[k] || problemNodes[parts[0]] || problemNodes[parts[1]]})
	}
	sort.Slice(g.Signaling, func(i, j int) bool {
		if g.Signaling[i].FirstTs != g.Signaling[j].FirstTs {
			return g.Signaling[i].FirstTs < g.Signaling[j].FirstTs
		}
		if g.Signaling[i].From != g.Signaling[j].From {
			return g.Signaling[i].From < g.Signaling[j].From
		}
		return g.Signaling[i].To < g.Signaling[j].To
	})
	sort.Slice(g.Media, func(i, j int) bool {
		if g.Media[i].From != g.Media[j].From {
			return g.Media[i].From < g.Media[j].From
		}
		return g.Media[i].To < g.Media[j].To
	})

	ids := make([]string, 0, len(nodes))
	for id := range nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		fi, fj := first[ids[i]], first[ids[j]]
		if fi != fj {
			if fi == 0 {
				return false
			}
			if fj == 0 {
				return true
			}
			return fi < fj
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		n := nodes[id]
		n.FirstTs = first[id]
		n.Problem = problemNodes[id]
		sort.Strings(n.IPs)
		sort.Strings(n.Hops)
		g.Nodes = append(g.Nodes, *n)
		g.Order = append(g.Order, id)
	}
	return g
}

func (inv *Inventory) roleOfNode(id string) string {
	if c, ok := inv.ComponentByName(id); ok {
		return c.Role
	}
	if c, ok := inv.ComponentForIP(id); ok {
		return c.Role
	}
	return RoleUnknown
}

func (inv *Inventory) roleOfIP(ip string) string {
	if c, ok := inv.ComponentForIP(ip); ok {
		return c.Role
	}
	return RoleUnknown
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

func splitKey(k string) []string {
	for i := 0; i < len(k); i++ {
		if k[i] == '|' {
			return []string{k[:i], k[i+1:]}
		}
	}
	return nil
}

// indexArrow 返回组件段箭头 "→" 的字节位置（无则 -1）。
func indexArrow(s string) int {
	for i := 0; i+len("→") <= len(s); i++ {
		if s[i:i+len("→")] == "→" {
			return i
		}
	}
	return -1
}

// hostOf 取 "ip:port" 的 host（IPv6 端点暂未出现在实验室）。
func hostOf(ep string) string {
	for i := len(ep) - 1; i >= 0; i-- {
		if ep[i] == ':' {
			return ep[:i]
		}
	}
	return ep
}
