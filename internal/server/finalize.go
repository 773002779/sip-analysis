package server

import (
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"time"

	"siptrace/internal/correlate"
	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/metrics"
	"siptrace/internal/rtp"
	"siptrace/internal/rules"
	"siptrace/internal/sip"
	"siptrace/internal/store"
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
	self := summaryOf(callID, msgs)
	if self.From == "" || self.To == "" || len(self.Hops) == 0 {
		return nil
	}
	hops := append([]string(nil), self.Hops...)
	if ags, aerr := r.st.ListAgents(); aerr == nil {
		seen := map[string]bool{}
		for _, h := range hops {
			seen[h] = true
		}
		for _, a := range ags {
			if a.AgentID != "" && !seen[a.AgentID] {
				seen[a.AgentID] = true
				hops = append(hops, a.AgentID)
			}
		}
	}
	sort.Strings(hops)
	ids, err := r.st.ListCallIDsByHopsTime(hops, self.StartedAt-r.cfg.B2BUAWindowMs, self.StartedAt+r.cfg.B2BUAWindowMs)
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
		sums = append(sums, summaryOf(id, cms))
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
		hopStats, err := hopStatsOf(r.st, hop)
		if err != nil {
			// 读库失败不能降级成空流列表：否则 R-HOP-02/R-MEDIA-04 会基于
			// 虚假的“无媒体”事实产出严重误报。返回错误让 Sweep 保留脏标记重试。
			return nil, err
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
	return views, nil
}

// finalizeMember 用 buildViews 的结果为本成员跑规则并落库；
// groupViews 是整组（含 B2BUA 各腿）的 hop 视图，供 R-HOP 规则判断跨 hop 缺失。
func (r *Runtime) finalizeMember(callID, gid string, views []hopView, groupViews []rules.HopView) error {
	msgs, err := r.st.ListMsgsByCall(callID)
	if err != nil || len(msgs) == 0 {
		return err
	}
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

	inp := rules.Input{
		Call:         merged,
		Legs:         allRuleLegs,
		Streams:      allStreams,
		Msgs:         merged.Msgs,
		SDPOfferAddr: offerAddr,
		StreamIPs:    rules.StreamIPs(allStreams),
		Hops:         groupViews,
	}
	findings := rules.Evaluate(inp)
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
	for _, f := range findings {
		ev := []byte("[]")
		if f.Evidence != nil {
			if b, err := json.Marshal(f.Evidence); err == nil {
				ev = b
			}
		}
		rows = append(rows, store.FindingRow{CallID: callID, RuleID: f.RuleID, Category: f.Category,
			Severity: f.Severity, Confidence: f.Confidence, Text: f.Text,
			EvidenceJSON: string(ev), Source: "rule", Ts: ts})
	}
	if err := r.st.ReplaceFindings(callID, rows); err != nil {
		log.Printf("保存通话 %s 诊断失败: %v", callID, err)
		return err
	}
	cr := callRow(merged, gid)
	if err := r.st.UpsertCall(cr); err != nil {
		return err
	}
	if len(findings) > 0 {
		if err := r.st.UpdateDiagSummary(callID, rules.Summarize(findings)); err != nil {
			log.Printf("回写通话 %s 诊断摘要失败: %v", callID, err)
		}
	} else if err := r.st.UpdateDiagSummary(callID, ""); err != nil {
		// 二次收尾结论被清空时同步清摘要，避免旧摘要继续声称已删除的结论。
		log.Printf("清空通话 %s 诊断摘要失败: %v", callID, err)
	}
	return nil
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

func summaryOf(callID string, msgs []store.MsgRow) correlate.Summary {
	c := rebuildCall(msgs)
	var started int64
	if !c.StartedAt.IsZero() {
		started = c.StartedAt.UnixMilli()
	}
	return correlate.Summary{CallID: callID, From: c.From, To: c.To,
		StartedAt: started, Hops: hopsOf(msgs)}
}

// hopStatsOf 读取某 hop 的跳级流统计。读失败必须返回错误向上传播：
// 把失败吞成空列表会让规则误判“无媒体”，产出假的 R-HOP-02/R-MEDIA-04。
func hopStatsOf(st *store.Store, hop string) ([]rtp.StreamStats, error) {
	rows, err := st.ListHopStreams(hop)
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

func callRow(c *dialog.Call, gid string) store.CallRow {
	row := store.CallRow{CallID: c.CallID, From: c.From, To: c.To, State: c.State.String(), HasProblem: c.HasProblem, GroupID: gid}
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
