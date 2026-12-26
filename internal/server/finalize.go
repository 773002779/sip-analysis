package server

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/analysis"
	"siptrace/internal/config"
	"siptrace/internal/correlate"
	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/metrics"
	"siptrace/internal/rtp"
	"siptrace/internal/rules"
	"siptrace/internal/sip"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

// Sweep 对空闲超过 idle_timeout 的通话做收尾；收尾成功才从脏表移除（失败保留待重试）。
func (r *Runtime) Sweep(now time.Time) error {
	idle := time.Duration(r.cfg.IdleTimeoutSec) * time.Second
	r.mu.Lock()
	var due []string
	for id, last := range r.lastActive {
		if now.Sub(last) >= idle {
			due = append(due, id)
		}
	}
	r.mu.Unlock()
	sort.Strings(due)
	for _, id := range due {
		if err := r.FinalizeNow(id); err != nil {
			log.Printf("收尾通话 %s 失败: %v", id, err)
			continue
		}
		r.mu.Lock()
		if last, ok := r.lastActive[id]; ok && now.Sub(last) >= idle {
			delete(r.lastActive, id)
		}
		r.mu.Unlock()
	}
	return nil
}

// FinalizeAll 停机时收尾全部脏通话。
func (r *Runtime) FinalizeAll(now time.Time) error {
	for _, id := range r.Dirty() {
		if err := r.FinalizeNow(id); err != nil {
			log.Printf("停机收尾通话 %s 失败: %v", id, err)
			continue
		}
		r.mu.Lock()
		delete(r.lastActive, id)
		r.mu.Unlock()
	}
	return nil
}

// MetricsActiveGroups 返回当前待收尾通话数（脏表大小，低基数指标）。
func (r *Runtime) MetricsActiveGroups() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.lastActive)
}

// FinalizeNow 收尾一个通话（含其 B2BUA 组）：关联分组 → 两遍（先为全组每个
// 成员建 per-hop 视图，再逐成员评估）→ 腿/流/结论幂等落库。
// 两遍是必须的：hop 规则要在“组”的 hop 视图上判断跨 hop 缺失（B2BUA 的 A/B
// 腿分别落在不同 hop），而腿/流/结论按成员各自落库。
func (r *Runtime) FinalizeNow(callID string) error {
	if err := r.correlate(callID); err != nil {
		return err
	}
	gid, members, err := r.st.GroupOf(callID)
	if err != nil {
		return err
	}
	var groupViews []rules.HopView
	perMember := map[string][]hopView{}
	for _, m := range members {
		views, err := r.buildViews(m)
		if err != nil {
			return err
		}
		perMember[m] = views
		groupViews = append(groupViews, toHopViews(views)...)
	}
	sortHopViews(groupViews)
	for _, m := range members {
		if err := r.finalizeMember(m, gid, perMember[m], groupViews); err != nil {
			return err
		}
	}
	// 组级问题标记：任一条腿判为问题，B2BUA 两腿都标红，列表/过滤才一致。
	if gid != "" {
		if hp, err := r.st.GroupHasProblem(gid); err != nil {
			log.Printf("读取组 %s 问题标记失败: %v", gid, err)
		} else if hp {
			if err := r.st.UpdateGroupProblem(gid, true); err != nil {
				log.Printf("同步组 %s 问题标记失败: %v", gid, err)
			}
		}
	}
	return nil
}

// correlate 以该通话为种子，在 ±B2BUAWindowMs 内找候选，跑启发式分组并把
// 映射写库（幂等）。候选 hop 集合取全部已登记 agent 的 hop：B2BUA 的 A/B 腿
// 分别落在不同 hop，只按种子自身 hop 查询永远找不到对端腿。
//
// 既有组映射与新鲜启发式结果都按等价关系合并（并查集），组 ID 统一取组内
// 字典序最小的 Call-ID：候选集只覆盖组的一部分时，也不会把成员降级成单例。
func (r *Runtime) correlate(callID string) error {
	msgs, err := r.st.ListMsgsByCall(callID)
	if err != nil || len(msgs) == 0 {
		return err
	}
	project, env := tenantOf(callID, msgs)
	msgs = filterTenant(msgs, project, env)
	self := summaryOf(callID, msgs)
	if self.From == "" || self.To == "" || len(self.Hops) == 0 {
		return nil
	}
	hops := append([]string(nil), self.Hops...)
	hops = append(hops, r.collectingHopsForTenant(project, env)...)
	seen := map[string]bool{}
	uniqHops := make([]string, 0, len(hops))
	for _, h := range hops {
		if h != "" && !seen[h] {
			seen[h] = true
			uniqHops = append(uniqHops, h)
		}
	}
	sort.Strings(uniqHops)
	ids, err := r.st.ListCallIDsByHopsTime(project, env, uniqHops, self.StartedAt-r.cfg.B2BUAWindowMs, self.StartedAt+r.cfg.B2BUAWindowMs)
	if err != nil {
		return err
	}

	sums := []correlate.Summary{self}
	present := map[string]bool{callID: true}
	add := func(id string) error {
		if present[id] {
			return nil
		}
		cms, cerr := r.st.ListMsgsByCall(id)
		if cerr != nil {
			return cerr
		}
		if len(cms) == 0 {
			return nil
		}
		present[id] = true
		sums = append(sums, summaryOf(id, filterTenant(cms, project, env)))
		return nil
	}
	for _, id := range ids {
		if err := add(id); err != nil {
			return err
		}
	}

	// 已分组成员必须进入候选集：只按时间窗查询会漏掉窗口外的同组成员，
	// 重算时把它从组里静默丢掉。逐个扩展（组成员关系可传递）。
	oldGroups := map[string][]string{}
	for i := 0; i < len(sums); i++ {
		id := sums[i].CallID
		_, mem, gerr := r.st.GroupOf(id)
		if gerr != nil {
			return gerr
		}
		oldGroups[id] = mem
		for _, m := range mem {
			if err := add(m); err != nil {
				return err
			}
		}
	}

	// 并查集：新鲜启发式组与既有组映射都是等价关系；合并后统一取组内
	// 字典序最小成员为组 ID（稳定，不依赖候选集组成）。
	parent := make(map[string]string, len(sums))
	allIDs := make([]string, 0, len(sums))
	for _, s := range sums {
		if _, ok := parent[s.CallID]; !ok {
			parent[s.CallID] = s.CallID
			allIDs = append(allIDs, s.CallID)
		}
	}
	// 旧组成员即使没有信令（无法生成 Summary）也要保留在等价类中。
	for _, mem := range oldGroups {
		for _, m := range mem {
			if _, ok := parent[m]; !ok {
				parent[m] = m
				allIDs = append(allIDs, m)
			}
		}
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
	for _, g := range correlate.Groups(sums, r.cfg.B2BUAWindowMs) {
		for _, m := range g.Members {
			union(g.Members[0].CallID, m.CallID)
		}
	}
	for id, mem := range oldGroups {
		for _, m := range mem {
			union(id, m)
		}
	}

	components := map[string][]string{}
	for _, id := range allIDs {
		root := find(id)
		components[root] = append(components[root], id)
	}
	roots := make([]string, 0, len(components))
	for root := range components {
		roots = append(roots, root)
	}
	sort.Strings(roots)

	seedGroup, _, err := r.st.GroupOf(callID)
	if err != nil {
		return err
	}
	pairs := map[string]string{}
	for _, root := range roots {
		ms := components[root]
		sort.Strings(ms) // 组 ID 取字典序最小成员
		gid := ms[0]
		if len(ms) > 1 {
			for _, id := range ms {
				pairs[id] = gid
			}
			continue
		}
		// 单例组：只为种子自身兜底写映射；种子已有非自身组映射时不得降级
		// 为自成一组的单例（候选集可能只覆盖组的一部分）。
		if ms[0] != callID || seedGroup != callID {
			continue
		}
		pairs[callID] = callID
	}
	if len(pairs) == 0 && seedGroup == callID {
		pairs[callID] = callID
	}
	return r.st.SaveGroups(pairs)
}

// hopView 是单 hop 重建后的观测集合。
type hopView struct {
	hop       string
	call      *dialog.Call
	ruleLegs  []media.LegRow    // offer/answer 视角（规则用）
	streams   []rtp.StreamStats // 已归属该通话的流
	offerAddr string            // 该 hop 首见 SDP（请求或响应）的会话级地址
	dbLegs    []store.LegRow
	dbStreams []store.StreamRow
}

// buildViews 为一个成员按 hop 重建观测视图（对话/腿/归属流），不落库。
func (r *Runtime) buildViews(callID string) ([]hopView, error) {
	msgs, err := r.st.ListMsgsByCall(callID)
	if err != nil || len(msgs) == 0 {
		return nil, err
	}
	project, env := tenantOf(callID, msgs)
	msgs = filterTenant(msgs, project, env)
	var views []hopView
	for _, hop := range hopsOf(msgs) {
		hopMsgs := filterHop(msgs, hop) // ListMsgsByCall 已按 (ts,id) 升序
		hc := rebuildCall(hopMsgs)
		reg := media.NewRegistry()
		// 每个成员、每个 hop 使用独立的 SDP 守卫：同一 hop 的视图不能共享
		// seen/offerAddr，否则跨成员/跨 hop 先见 INVITE 的视图会让后见 INVITE
		// 的视图丢掉 offer（B2BUA 的两条腿可能落在相同的观测 hop）。
		seen := map[string]struct{}{}
		offerAddr := map[string]string{}
		for _, row := range hopMsgs {
			m, perr := sip.Parse([]byte(row.Raw))
			if perr != nil {
				continue
			}
			// 与 M2 管线共享同一套候选/首见规则（重传 INVITE 不得成为 answer）。
			media.RegisterSDP(reg, callID, m, row.Ts, seen, offerAddr)
		}
		ruleLegs := reg.LegsOf(callID)
		for i := range ruleLegs {
			ruleLegs[i].Hop = hop
		}
		hopStats, err := hopStatsOf(r.st, project, env, hop)
		if err != nil {
			// 读库失败不能降级成空流列表：否则 R-HOP-02/R-MEDIA-04 会基于
			// 虚假的“无媒体”事实产出严重误报。返回错误让 Sweep 保留脏标记重试。
			return nil, err
		}
		for i := range hopStats {
			hopStats[i].Hop = hop
		}
		matched := reg.Match(hopStats)
		var mine []rtp.StreamStats
		var dbLegs []store.LegRow
		for i, l := range matched {
			if l.CallID != callID {
				continue
			}
			mine = append(mine, hopStats[i])
			dbLegs = append(dbLegs, store.LegRow{CallID: callID, Hop: hop,
				LocalEP: l.LocalEP, RemoteEP: l.RemoteEP, Codec: l.Codec, Direction: l.Direction})
		}
		if len(dbLegs) == 0 {
			for _, l := range ruleLegs {
				dbLegs = append(dbLegs, store.LegRow{CallID: callID, Hop: hop,
					LocalEP: l.LocalEP, RemoteEP: l.RemoteEP, Codec: l.Codec, Direction: l.Direction})
			}
		}
		var dbStreams []store.StreamRow
		for _, s := range mine {
			dbStreams = append(dbStreams, toStreamRow(callID, hop, s))
		}
		views = append(views, hopView{hop: hop, call: hc, ruleLegs: ruleLegs,
			streams: mine, offerAddr: offerAddr[callID], dbLegs: dbLegs, dbStreams: dbStreams})
	}
	// 媒体中继/NAT 节点通常没有 SIP（没有 Call-ID，进不了 hop 视图），但它们
	// 的 RTP 是拓扑上的关键一段。把与该通话腿端点匹配的流按 hop 入库，只用于
	// 拓扑/媒体边展示；不参与规则（避免同一路媒体被重复归因）。
	// M9 修复：appendRelayViews 会向视图切片追加中继 hop 视图，必须接住返回值
	// ——此前丢弃返回值，relay 视图（rtpengine 行）从未进入 ReplaceStreams，
	// 通话详情的 streams 永远缺中继展示行（M8.1 遗留现象的真正根因）。
	var relayErr error
	views, relayErr = r.appendRelayViews(callID, project, env, views)
	if relayErr != nil {
		return nil, relayErr
	}
	return views, nil
}

// appendRelayViews 为 media-relay/nat 组件补 hop 视图：只填 dbStreams。
// 只在本通话所属租户内找中继 hop，避免其他环境的同名 agent 混入。
// 返回值必须被使用：可能追加了新的视图（切片扩容后是新的头）。
func (r *Runtime) appendRelayViews(callID, project, env string, views []hopView) ([]hopView, error) {
		have := map[string]bool{}
		var legs []media.LegRow
		var winLo, winHi time.Time // 本通话的活跃时间窗，跨通话旧流过滤与 pending 判定用
		for _, v := range views {
			have[v.hop] = true
			legs = append(legs, v.ruleLegs...)
			if v.call != nil && !v.call.StartedAt.IsZero() {
				if winLo.IsZero() || v.call.StartedAt.Before(winLo) {
					winLo = v.call.StartedAt
				}
				if !v.call.EndedAt.IsZero() && v.call.EndedAt.After(winHi) {
					winHi = v.call.EndedAt
				}
			}
		}
		if len(legs) == 0 {
			return views, nil
		}
		// 中继流“待到齐”窗口：通话开始前 B2BUA 窗口到收尾后 2 分钟（覆盖 RTCP
		// 上报周期 + flush 延迟 + 收尾竞态）。
		pendingWindowLo := winLo.UnixMilli() - r.cfg.B2BUAWindowMs - 5000
		pendingWindowHi := winHi.UnixMilli() + 120_000
		if pendingWindowHi < pendingWindowLo {
			pendingWindowHi = pendingWindowLo + 60_000
		}
		inv := r.inv.For(project, env)
		for _, hopName := range r.collectingHopsForTenant(project, env) {
			if hopName == "" || have[hopName] {
				continue
			}
			role := inv.Role(hopName)
			if role != config.RoleMediaRelay && role != config.RoleNAT {
				continue
			}
			stats, err := hopStatsOf(r.st, project, env, hopName)
			if err != nil {
				return views, err
			}
			rows := []store.StreamRow{}
			relayPending := false
			for _, s := range stats {
				if s.Packets <= 0 {
					continue
				}
				// 时间窗过滤：rtpengine 等中继会跨通话复用端口，必须确认流与本
				// 通话活跃时间窗重叠，避免把几小时前的历史流挂进本通话。
				if !winLo.IsZero() && s.LastTs > 0 && s.LastTs < pendingWindowLo {
					continue
				}
				if !winHi.IsZero() && s.FirstTs > 0 && s.FirstTs > pendingWindowHi {
					continue
				}
				if touchesLegs(s, legs) || touchesLegsRelaxed(s, legs, inv) {
					rows = append(rows, toStreamRow(callID, hopName, s))
				}
			}
			// RTCP 上报周期（rtpengine 数秒一报，最后一包常在 BYE 之后才到）+
			// 攒批 flush 与 idle 收尾存在秒级竞态：matched=0 且该 hop 近期活跃
			// （last_ts 在通话窗内或更晚）时，按固定延迟重试一次收尾——幂等。
			maxLast := int64(0)
			for _, s := range stats {
				if s.LastTs > maxLast {
					maxLast = s.LastTs
				}
			}
			if len(rows) == 0 && maxLast >= pendingWindowLo {
				relayPending = true
			}
			log.Printf("relay view: call=%s hop=%s stats=%d matched=%d pending=%v", callID, hopName, len(stats), len(rows), relayPending)
			if relayPending {
				r.markDirtyAt(callID, time.Now().Add(relayRetryDelay))
			}
			if len(rows) > 0 {
				views = append(views, hopView{hop: hopName, dbStreams: rows})
			}
		}
	return views, nil
}

// touchesLegs 判断流是否匹配任一腿端点：腿双端齐全时要求流的两端（正向或反向）
// 精确匹配，避免只凭单端命中把其它通话流拉进来；仅单端已协商（无 answer SDP）时
// 退回单端精确匹配。
func touchesLegs(s rtp.StreamStats, legs []media.LegRow) bool {
	src, dst := s.SrcIP+":"+strconv.Itoa(s.SrcPort), s.DstIP+":"+strconv.Itoa(s.DstPort)
	for _, l := range legs {
		if l.LocalEP != "" && l.RemoteEP != "" {
			if (src == l.LocalEP && dst == l.RemoteEP) || (src == l.RemoteEP && dst == l.LocalEP) {
				return true
			}
			continue
		}
		for _, ep := range []string{l.LocalEP, l.RemoteEP} {
			if ep != "" && (src == ep || dst == ep) {
				return true
			}
		}
	}
	return false
}

// touchesLegsRelaxed 是中继 hop 的宽容匹配（用于 RTCP 端口 +1 偏移及 NAT 地址
// 改写）：双端齐全时要求流的两端同时满足端口差 ≤2，且至少一端主机 IP 精确相等，
// 另一端若为 NAT/中继/B2BUA 组件 IP（如 natsim 伪装对端地址）也允许匹配；
// 绝不再用单端 `||` 放行无关通话的流。只用于 appendRelayViews 的展示行。
func touchesLegsRelaxed(s rtp.StreamStats, legs []media.LegRow, inv *topology.Inventory) bool {
	if s.SrcPort <= 0 || s.DstPort <= 0 {
		return false
	}
	for _, l := range legs {
		lHost, lPort, lok := splitHostPort(l.LocalEP)
		rHost, rPort, rok := splitHostPort(l.RemoteEP)
		if lok && rok {
			if matchEndpointPair(s.SrcIP, s.SrcPort, s.DstIP, s.DstPort, lHost, lPort, rHost, rPort, inv) ||
				matchEndpointPair(s.SrcIP, s.SrcPort, s.DstIP, s.DstPort, rHost, rPort, lHost, lPort, inv) {
				return true
			}
			continue
		}
		// 仅单端已知（无 answer SDP）：要求该单端 IP 精确相等且端口差 ≤2。
		for _, ep := range []struct {
			host string
			port int
			ok   bool
		}{{lHost, lPort, lok}, {rHost, rPort, rok}} {
			if !ep.ok {
				continue
			}
			if (s.SrcIP == ep.host && abs(s.SrcPort-ep.port) <= 2) ||
				(s.DstIP == ep.host && abs(s.DstPort-ep.port) <= 2) {
				return true
			}
		}
	}
	return false
}

// matchEndpointPair 检查流的 (src, dst) 是否按宽容规则匹配 (h1:p1, h2:p2)。
func matchEndpointPair(srcIP string, srcPort int, dstIP string, dstPort int,
	h1 string, p1 int, h2 string, p2 int, inv *topology.Inventory) bool {
	if abs(srcPort-p1) > 2 || abs(dstPort-p2) > 2 {
		return false
	}
	m1 := srcIP == h1
	m2 := dstIP == h2
	if m1 && m2 {
		return true
	}
	// 一端精确匹配，另一端是清单中的 NAT/中继/B2BUA 组件（例如 natsim 把被叫
	// 172.21.0.3:5645 伪装为 172.20.0.50:5645，端口仍差 ≤2）。
	if m1 && !m2 && isNATOrRelayIP(inv, dstIP) {
		return true
	}
	if m2 && !m1 && isNATOrRelayIP(inv, srcIP) {
		return true
	}
	return false
}

func isNATOrRelayIP(inv *topology.Inventory, ip string) bool {
	if inv == nil || ip == "" {
		return false
	}
	role := inv.Role(inv.NodeID(ip))
	return role == config.RoleNAT || role == config.RoleMediaRelay || role == config.RoleB2BUA
}

func splitHostPort(ep string) (string, int, bool) {
	host, portStr, ok := strings.Cut(ep, ":")
	if !ok || host == "" {
		return "", 0, false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 {
		return "", 0, false
	}
	return host, port, true
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// relayRetryDelay 是中继流（RTCP-HEP）与收尾竞态的重试间隔：把通话重新标记
// 脏，延迟后 Sweep 重跑收尾（ReplaceStreams/ReplaceLegs/规则全部幂等）。
const relayRetryDelay = 20 * time.Second

// markDirtyAt 把通话重新放入脏表（延迟重试收尾用）。now 即“最早可重收尾
// 时刻”——Sweep 只对空闲超过 idle_timeout 的通话收尾，这里把 lastActive
// 推到未来时刻实现延迟。
func (r *Runtime) markDirtyAt(callID string, at time.Time) {
	r.mu.Lock()
	r.lastActive[callID] = at
	r.mu.Unlock()
}

// sameHost 判断 IP 是否与任一腿端点的主机部分相同（中继流窗口判定用）。
func sameHost(ip string, legs []media.LegRow) bool {
	for _, l := range legs {
		for _, ep := range []string{l.LocalEP, l.RemoteEP} {
			if host, _, ok := strings.Cut(ep, ":"); ok && host == ip {
				return true
			}
		}
	}
	return false
}

// finalizeMember 用 buildViews 的结果为本成员跑规则并落库；
// groupViews 是整组（含 B2BUA 各腿）的 hop 视图，供 R-HOP 规则判断跨 hop 缺失。
func (r *Runtime) finalizeMember(callID, gid string, views []hopView, groupViews []rules.HopView) error {
	msgs, err := r.st.ListMsgsByCall(callID)
	if err != nil || len(msgs) == 0 {
		return err
	}
	project, env := tenantOf(callID, msgs)
	msgs = filterTenant(msgs, project, env)
	inv := r.inv.For(project, env)
	var allRuleLegs []media.LegRow
	var allStreams []rtp.StreamStats
	merged := rebuildCall(msgs)
	// 非 INVITE 开局（REGISTER/OPTIONS/MESSAGE 等）没有通话语义：信令照常入库
	// 供证据使用，但不建 calls 行、不跑诊断。否则每个终端的 REGISTER Call-ID
	// 都会在列表里留下 From/To 为空、state=null 的“伪通话”。
	if merged.StartedAt.IsZero() && merged.From == "" && merged.To == "" {
		return nil
	}
	// offer 地址与 pipeline.onSDP 同口径：取首个 SDP（请求或响应）的会话级
	// 地址。每个 hop 的守卫独立，按确定性 hop 顺序取首个非空值。
	var offerAddr string
	for _, v := range views {
		if v.offerAddr != "" {
			offerAddr = v.offerAddr
			break
		}
	}
	for _, v := range views {
		allRuleLegs = append(allRuleLegs, v.ruleLegs...)
		allStreams = append(allStreams, v.streams...)
	}

	builtinOvs, _ := r.st.EffectiveBuiltinOverrides(project)
	inp := rules.Input{
		Call:             merged,
		Legs:             allRuleLegs,
		Streams:          allStreams,
		Msgs:             merged.Msgs,
		SDPOfferAddr:     offerAddr,
		StreamIPs:        rules.StreamIPs(allStreams),
		Hops:             groupViews,
		MediaHops:        r.mediaHops(project, env),
		RelayIPs:         r.relayIPs(project, env),
		BuiltinOverrides: builtinOvs,
	}
	findings := rules.Evaluate(inp)
	// 自定义规则（知识库反馈「写入规则」生成）：按通话项目加载，条件命中
	// 则追加结论，与内置规则同一套落库/根因链路。
	findings = append(findings, r.evalCustomRules(inp, findings, inv, project)...)
	// server 侧没有本地采集管线，规则命中计数在这里补齐（与 pipeline 同口径：
	// 每条 finding 一次，低基数 rule_id × severity）。重复收尾会重复计数，
	// 与幂等落库不同——计数器语义是“评估次数”而非“去重后的结论数”。
	for _, f := range findings {
		metrics.IncRuleHits(f.RuleID, f.Severity)
	}

	for _, v := range views {
		if err := r.st.ReplaceLegs(callID, v.hop, v.dbLegs); err != nil {
			log.Printf("保存通话 %s hop %s 媒体腿失败: %v", callID, v.hop, err)
			return err
		}
		if err := r.st.ReplaceStreams(callID, v.hop, v.dbStreams); err != nil {
			log.Printf("保存通话 %s hop %s 流统计失败: %v", callID, v.hop, err)
			return err
		}
	}
	rows := make([]store.FindingRow, 0, len(findings))
	ts := findingsTs(merged)
	hasProblem := merged.HasProblem
	for _, f := range findings {
		if f.Problem {
			hasProblem = true
		}
		ev := []byte("[]")
		if f.Evidence != nil {
			if b, err := json.Marshal(f.Evidence); err == nil {
				ev = b
			}
		}
		rows = append(rows, store.FindingRow{CallID: callID, RuleID: f.RuleID, Category: f.Category,
			Severity: f.Severity, Confidence: f.Confidence, Text: f.Text,
			EvidenceJSON: string(ev), Source: "rule", Ts: ts,
			Hop:          f.Hop,
			SrcComponent: inv.NodeID(f.SrcIP),
			DstComponent: inv.NodeID(f.DstIP),
			Segment:      analysis.SegmentOf(f, inv),
			Cause:        analysis.CauseFor(f, inv),
			Problem:      f.Problem,
		})
	}
	if err := r.st.ReplaceFindings(callID, rows); err != nil {
		log.Printf("保存通话 %s 诊断失败: %v", callID, err)
		return err
	}
	// 根因分析：规则现象 → 组件段/因果链/下一步；随通话落库，列表可直接展示。
	res := analysis.Analyze(merged, findings, inv)
	// 采集覆盖面：无问题结论且覆盖不全时，摘要改述为“已采集段正常；未采集段
	// 不在判定范围”——无法采集全链路时不再给出含糊的“未发现故障”。
	if res.Primary == nil && !merged.HasProblem {
		if cov := r.coverageOf(project, env, groupViews); cov != nil {
			if note := cov.UncoveredNote(); note != "" {
				res.Summary = note
			}
		}
	}
	rootJSON := "{}"
	if b, err := json.Marshal(res); err == nil {
		rootJSON = string(b)
	}
	cr := callRow(merged, gid, hasProblem, project, env)
	if err := r.st.UpsertCall(cr); err != nil {
		return err
	}
	if err := r.st.UpdateCallAnalysis(callID, res.Summary, rootJSON); err != nil {
		log.Printf("回写通话 %s 根因失败: %v", callID, err)
	}
	if len(findings) > 0 {
		if err := r.st.UpdateDiagSummary(callID, rules.Summarize(findings)); err != nil {
			log.Printf("回写通话 %s 诊断摘要失败: %v", callID, err)
		}
	} else if err := r.st.UpdateDiagSummary(callID, ""); err != nil {
		// 二次收尾结论被清空时同步清摘要，避免旧摘要继续声称已删除的结论。
		log.Printf("清空通话 %s 诊断摘要失败: %v", callID, err)
	}
	// 覆盖度评估：规则已精准定位（Problem 且置信度达标）或知识库命中
	// 已知根因时不再送 AI；未覆盖的问题通话按 ai.trigger 策略自动入队。
	// 知识库指纹按与详情/反馈一致的 B2BUA 全组结论计算（避免双腿收尾期漏命中）。
	fpRows := rows
	if gd, _, _, _, err := r.st.LoadGroup(callID); err == nil && len(gd.Findings) > 0 {
		fpRows = gd.Findings
	}
	r.autoEnqueueAI(callID, project, hasProblem, analysis.CoveredByRules(findings), store.Fingerprint(fpRows))
	return nil
}

// autoEnqueueAI 在知识库命中（计为已覆盖并累加命中数）后按策略触发 AI。
// 知识库两层回落（M9）：项目未命中时查全局默认（__global__）；命中计数仍
// 只累计到项目层（BumpKBHits 的 project 维度），全局条目只读。
func (r *Runtime) autoEnqueueAI(callID, project string, hasProblem, covered bool, fp string) {
	if r.aiq == nil || !hasProblem {
		return
	}
	if !covered && fp != "" {
		if hits, err := r.st.KBByFingerprintEffective(project, fp); err != nil {
			log.Printf("知识库匹配失败（Call-ID=%s）：%v", callID, err)
		} else if len(hits) > 0 {
			covered = true
			if err := r.st.BumpKBHits(project, fp); err != nil {
				log.Printf("知识库命中计数失败（Call-ID=%s）：%v", callID, err)
			}
		}
	}
	r.aiq.AutoEnqueue(callID, project, hasProblem, covered)
}

// coverageOf 计算本次诊断的采集覆盖面（该租户拓扑组件全集 × 本租户所有在线 Agent
// 绑定的组件名与同名旧 Agent × 组内实际观测 hop）。
func (r *Runtime) coverageOf(project, env string, groupViews []rules.HopView) *topology.Coverage {
	comps := r.inv.For(project, env).Components()
	if len(comps) == 0 {
		return nil
	}
	ids := r.collectingComponentNames(project, env, comps)
	if len(ids) == 0 {
		return nil
	}
	hops := make([]string, 0, len(groupViews))
	for _, v := range groupViews {
		hops = append(hops, v.Hop)
	}
	cov := topology.BuildCoverage(comps, ids, hops)
	return &cov
}

// mediaHops 标记本租户每个采集 hop（含单 Agent 托管的各组件）是否应看到媒体（信令代理为 false）。
func (r *Runtime) mediaHops(project, env string) map[string]bool {
	hops := r.collectingHopsForTenant(project, env)
	if len(hops) == 0 {
		return nil // 无拓扑信息：保持旧行为（所有 hop 都参与 R-HOP-02）
	}
	inv := r.inv.For(project, env)
	m := make(map[string]bool, len(hops))
	for _, h := range hops {
		m[h] = inv.MediaCapable(h)
	}
	return m
}

// collectingComponentNames 返回本租户所有在线采集组件名（单 Agent 托管多组件 ∪ 同名 HEP/旧 Agent）。
func (r *Runtime) collectingComponentNames(project, env string, comps []config.Component) []string {
	names, _ := r.st.CollectingComponentNames(project, env, comps, time.Now().UnixMilli())
	return names
}

// collectingHopsForTenant 返回本租户全部可观测 hop（已绑定组件名 ∪ 已登记 agent_id），去重升序。
func (r *Runtime) collectingHopsForTenant(project, env string) []string {
	comps := r.inv.For(project, env).Components()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	if names, err := r.st.CollectingComponentNames(project, env, comps, time.Now().UnixMilli()); err == nil {
		for _, n := range names {
			add(n)
		}
	}
	if ags, err := r.st.ListAgentsByTenant(project, env); err == nil {
		for _, a := range ags {
			add(a.AgentID)
		}
	}
	sort.Strings(out)
	return out
}

// relayIPs 返回媒体中继/B2BUA 的地址集合（R-NAT-01 白名单），
// 组件清单按 (project, env) 解析：环境覆盖后用该环境的组件地址。
func (r *Runtime) relayIPs(project, env string) map[string]bool {
	m := map[string]bool{}
	for _, c := range r.inv.For(project, env).Components() {
		if c.Role != config.RoleMediaRelay && c.Role != config.RoleB2BUA {
			continue
		}
		for _, ip := range c.IPs {
			m[ip] = true
		}
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// rebuildCall 从库中信令重建对话状态（时间升序喂入状态机）。
func rebuildCall(msgs []store.MsgRow) *dialog.Call {
	if len(msgs) == 0 {
		return &dialog.Call{}
	}
	tr := dialog.NewTracker()
	sorted := append([]store.MsgRow(nil), msgs...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Ts < sorted[j].Ts })
	for _, row := range sorted {
		m, err := sip.Parse([]byte(row.Raw))
		if err != nil {
			continue
		}
		m.Ts = row.Ts
		m.SrcIP = row.SrcIP
		m.Hop = row.Hop
		tr.FeedAt(m, time.UnixMilli(row.Ts))
	}
	if c := tr.CallByID(sorted[0].CallID); c != nil {
		return c
	}
	return &dialog.Call{CallID: sorted[0].CallID}
}

// hopsOf 返回消息中出现过的非空 hop（去重、升序）。
func hopsOf(msgs []store.MsgRow) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range msgs {
		if m.Hop == "" || seen[m.Hop] {
			continue
		}
		seen[m.Hop] = true
		out = append(out, m.Hop)
	}
	sort.Strings(out)
	return out
}

func filterHop(msgs []store.MsgRow, hop string) []store.MsgRow {
	var out []store.MsgRow
	for _, m := range msgs {
		if m.Hop == hop {
			out = append(out, m)
		}
	}
	return out
}

// tenantOf 取通话的租户归属。规格 §4.4 沿用 RFC 3261「Call-ID 全局唯一」的
// 假设：正常情况同一 Call-ID 的消息只属于一个租户。若消息跨租户出现（同一
// pcap 被回放到两个环境、或 agent 配置错误），按多数归属并告警，绝不跨租户
// 合并；平票时取字典序最小的租户，保证重算结果稳定。
func tenantOf(callID string, msgs []store.MsgRow) (project, env string) {
	type key struct{ project, env string }
	counts := map[key]int{}
	for _, m := range msgs {
		k := key{defaultIfEmpty(m.Project), defaultIfEmpty(m.Env)}
		counts[k]++
	}
	project, env = "default", "default"
	best := 0
	for k, n := range counts {
		if n > best || (n == best && (k.project < project ||
			(k.project == project && k.env < env))) {
			project, env, best = k.project, k.env, n
		}
	}
	if len(counts) > 1 {
		log.Printf("Call-ID %s 的消息跨租户出现（%d 个租户），按多数归属 %s/%s；"+
			"Call-ID 应全局唯一（RFC 3261），请检查 agent project/env 配置",
			callID, len(counts), project, env)
	}
	return project, env
}

// filterTenant 只保留指定租户的消息：收尾/合组/详情都按通话归属租户计算，
// 避免跨租户合并出错误的 hop 链与诊断结论。
func filterTenant(msgs []store.MsgRow, project, env string) []store.MsgRow {
	out := make([]store.MsgRow, 0, len(msgs))
	for _, m := range msgs {
		if defaultIfEmpty(m.Project) == project && defaultIfEmpty(m.Env) == env {
			out = append(out, m)
		}
	}
	return out
}

func defaultIfEmpty(v string) string {
	if v == "" {
		return "default"
	}
	return v
}

func summaryOf(callID string, msgs []store.MsgRow) correlate.Summary {
	c := rebuildCall(msgs)
	var started int64
	if !c.StartedAt.IsZero() {
		started = c.StartedAt.UnixMilli()
	}
	return correlate.Summary{CallID: callID, From: c.From, To: c.To,
		StartedAt: started, Hops: hopsOf(msgs)}
}

// hopStatsOf 读取某租户某 hop 的跳级流统计。读失败必须返回错误向上传播：
// 把失败吞成空列表会让规则误判“无媒体”，产出假的 R-HOP-02/R-MEDIA-04。
func hopStatsOf(st *store.Store, project, env, hop string) ([]rtp.StreamStats, error) {
	rows, err := st.ListHopStreams(project, env, hop)
	if err != nil {
		return nil, fmt.Errorf("读取 hop %s 流统计: %w", hop, err)
	}
	out := make([]rtp.StreamStats, 0, len(rows))
	for _, r := range rows {
		out = append(out, rtp.StreamStats{SrcIP: r.SrcIP, DstIP: r.DstIP, SrcPort: r.SrcPort, DstPort: r.DstPort,
			SSRC: r.SSRC, Packets: r.Packets, Lost: r.Lost, Reordered: r.Reordered,
			MaxJitterMs: r.MaxJitter, AvgJitterMs: r.AvgJitter, FirstTs: r.FirstTs, LastTs: r.LastTs})
	}
	return out, nil
}

func toHopViews(views []hopView) []rules.HopView {
	out := make([]rules.HopView, 0, len(views))
	for _, v := range views {
		out = append(out, rules.HopView{Hop: v.hop, Call: v.call, Legs: v.ruleLegs, Streams: v.streams})
	}
	return out
}

// sortHopViews 按 (Hop, Call.CallID) 稳定排序整组视图：同一 Hop 可能有多条
// 视图（B2BUA 组内每个成员在该 hop 各一条），规则侧不能依赖追加顺序。
func sortHopViews(views []rules.HopView) {
	sort.SliceStable(views, func(i, j int) bool {
		if views[i].Hop != views[j].Hop {
			return views[i].Hop < views[j].Hop
		}
		return hopViewCallID(views[i]) < hopViewCallID(views[j])
	})
}

func hopViewCallID(v rules.HopView) string {
	if v.Call == nil {
		return ""
	}
	return v.Call.CallID
}

// callRow 由重建后的对话生成 calls 入库行；project/env 是收尾时按消息租户
// （tenantOf）解析出的通话归属租户。
func callRow(c *dialog.Call, gid string, hasProblem bool, project, env string) store.CallRow {
	row := store.CallRow{CallID: c.CallID, From: c.From, To: c.To, State: c.State.String(),
		HasProblem: hasProblem, GroupID: gid, Project: project, Env: env}
	if !c.StartedAt.IsZero() {
		row.StartedAt = c.StartedAt.UnixMilli()
	}
	if !c.EndedAt.IsZero() {
		row.EndedAt = c.EndedAt.UnixMilli()
	}
	return row
}

func findingsTs(c *dialog.Call) int64 {
	if !c.EndedAt.IsZero() {
		return c.EndedAt.UnixMilli()
	}
	if len(c.Msgs) > 0 {
		return c.Msgs[len(c.Msgs)-1].Ts
	}
	return 0
}

// toStreamRow 把 RTP 流统计转为带 hop 的入库行。
func toStreamRow(callID, hop string, s rtp.StreamStats) store.StreamRow {
	return store.StreamRow{
		CallID:      callID,
		Hop:         hop,
		SrcIP:       s.SrcIP,
		DstIP:       s.DstIP,
		SrcPort:     s.SrcPort,
		DstPort:     s.DstPort,
		SSRC:        int(s.SSRC),
		Packets:     s.Packets,
		Lost:        s.Lost,
		Reordered:   s.Reordered,
		MaxJitterMs: s.MaxJitterMs,
		AvgJitterMs: s.AvgJitterMs,
		FirstTs:     s.FirstTs,
		LastTs:      s.LastTs,
	}
}
