// Package pipeline 从 pcap 包源驱动整条分析流水线：
// 5060 信令分流 → SIP 解析 → 对话状态机 → SDP 媒体腿注册，
// 非 5060 UDP 走 RTP 流表；结束合并腿/流入库后触发规则评估，
// 结论与证据入 diagnoses 并回写 calls.diag_summary，原始包同步写证据环。
package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"siptrace/internal/capture"
	"siptrace/internal/dialog"
	"siptrace/internal/media"
	"siptrace/internal/metrics"
	"siptrace/internal/pcapring"
	"siptrace/internal/rtp"
	"siptrace/internal/rules"
	"siptrace/internal/sdp"
	"siptrace/internal/sip"
	"siptrace/internal/store"
)

// Deps 是流水线的依赖注入集合（测试替换用）。
type Deps struct {
	Store   *store.Store
	Tracker *dialog.Tracker
	Ring    *pcapring.Ring    // 证据环，可为 nil（测试场景）
	RTP     *rtp.Table        // RTP 流表（媒体统计）
	Media   *media.Registry   // SDP 媒体腿注册
	Rules   rules.RulesEngine // 规则引擎（Run 默认注入 rulesEngine；测试可换 NullEngine）
}

// rulesEngine 把包级 rules.Evaluate 适配为 RulesEngine 依赖（Run 默认注入；
// NullEngine 留在 rules 包作测试替身）。
type rulesEngine struct{}

func (rulesEngine) Evaluate(in rules.Input) []rules.Finding { return rules.Evaluate(in) }

// DefaultDeps 构造默认依赖集合（新 RTP 流表 + 新媒体注册 + 真实规则引擎），
// 供 cmd 等包外调用方组装 Deps 后走 RunWith（Run 薄壳之外的场景，如 live）。
func DefaultDeps(st *store.Store, tr *dialog.Tracker, ring *pcapring.Ring) Deps {
	return Deps{
		Store:   st,
		Tracker: tr,
		Ring:    ring,
		RTP:     rtp.NewTable(),
		Media:   media.NewRegistry(),
		Rules:   rulesEngine{},
	}
}

// Run 以默认依赖（新 RTP 流表 + 新媒体注册 + 真实规则引擎）驱动整条流水线（薄壳）。
// ring 可为 nil（测试场景）。
func Run(ctx context.Context, src gopacket.PacketDataSource,
	st *store.Store, tr *dialog.Tracker, ring *pcapring.Ring) error {
	return RunWith(ctx, src, DefaultDeps(st, tr, ring))
}

// RunWith 以给定依赖驱动整条流水线：信令路径（SIP→状态机→攒批入库）
// 与媒体路径（RTP 流表、SDP 腿注册），EOF/读错 flush 后做收尾合并入库。
func RunWith(ctx context.Context, src gopacket.PacketDataSource, deps Deps) error {
	st, tr, ring := deps.Store, deps.Tracker, deps.Ring
	rtpTable, mediaReg, rulesEngine := deps.RTP, deps.Media, deps.Rules
	if rtpTable == nil {
		rtpTable = rtp.NewTable()
	}
	if mediaReg == nil {
		mediaReg = media.NewRegistry()
	}
	if rulesEngine == nil {
		rulesEngine = rules.NullEngine{}
	}

	var mu sync.Mutex // 保护 msgBuf 并发安全（单 goroutine 内实际无竞争，防御未来）
	msgBuf := make([]store.MsgRow, 0, 128)
	changed := map[string]struct{}{}
	// 以下状态仅由包循环所在 goroutine 读写（收尾合并也在该 goroutine），
	// 不与 ticker flush 共享，无需加锁。
	callsSeen := map[string]struct{}{} // 信令路径累计见过的通话（收尾合并遍历用）
	sdpSeen := map[string]struct{}{}   // 已见首个 SDP 的通话（offer/answer 判定与 Registry 一致）
	offerAddr := map[string]string{}   // callID → offer SDP 会话级地址（规则输入）

	flush := func() {
		mu.Lock()
		defer mu.Unlock()
		if len(msgBuf) == 0 {
			return
		}
		metrics.ObserveFlushBatchSize(len(msgBuf)) // 攒批大小观测（非空批才计）
		if err := st.SaveMsgs(msgBuf); err != nil {
			// 存储 IO 错误在 M1 记日志后继续（丢这一批比停整条流水线代价小）
			// TODO(M2): 接入结构化日志
		}
		msgBuf = msgBuf[:0]
		for callID := range changed {
			if c := tr.CallByID(callID); c != nil {
				st.UpsertCall(toCallRow(c))
			}
		}
		changed = map[string]struct{}{}
	}

	// finalize 是收尾合并：RTP 流归属到媒体腿（Match），
	// 按通话落库腿与流，未知流以 CallID="" 单独成组；并逐通话构造规则输入
	// 评估，结论与证据入 diagnoses、摘要回写 calls.diag_summary。
	finalize := func() {
		stats := sortedStats(rtpTable.Snapshot()) // Snapshot 顺序为 map 随机，排序保证落库确定
		metrics.SetActiveStreams(len(stats))      // 活跃流 gauge：收尾时点流表长度
		legs := mediaReg.Match(stats)

		legRows := map[string][]store.LegRow{}
		streamRows := map[string][]store.StreamRow{}
		statsByCall := map[string][]rtp.StreamStats{}
		unknown := []store.StreamRow{}
		for i, l := range legs {
			if l.CallID == "" { // 未知流：无归属腿，CallID="" 单独成组落库（供规则引用）
				unknown = append(unknown, toStreamRow("", stats[i]))
				continue
			}
			legRows[l.CallID] = append(legRows[l.CallID], toStoreLegRow(l))
			streamRows[l.CallID] = append(streamRows[l.CallID], toStreamRow(l.CallID, stats[i]))
			statsByCall[l.CallID] = append(statsByCall[l.CallID], stats[i])
		}
		callIDs := sortedKeys(callsSeen)
		for _, callID := range callIDs {
			if _, ok := legRows[callID]; ok {
				continue // 已有 Match 腿，不再重复落 LegsOf 腿
			}
			for _, l := range mediaReg.LegsOf(callID) { // 无 RTP 的通话也要落 SDP 腿
				legRows[callID] = append(legRows[callID], toStoreLegRow(l))
			}
		}
		for callID := range legRows {
			if err := st.SaveLegs(callID, legRows[callID]); err != nil {
				// 落库失败与信令批同策略：不中断收尾，但记录真实错误。
				log.Printf("落库媒体腿失败（Call-ID=%s）：%v", callID, err)
			}
		}
		for callID := range streamRows {
			if err := st.SaveStreams(callID, streamRows[callID]); err != nil {
				log.Printf("落库 RTP 流失败（Call-ID=%s）：%v", callID, err)
			}
		}
		if len(unknown) > 0 {
			if err := st.SaveStreams("", unknown); err != nil {
				log.Printf("落库未知 RTP 流失败（未知流）：%v", err)
			}
		}
		// 规则引擎评估：逐通话构造输入，结论与证据入 diagnoses（Source="rule"），
		// 并把分级计数摘要回写 calls.diag_summary。
		for _, callID := range callIDs {
			c := tr.CallByID(callID)
			if c == nil {
				continue
			}
			inp := rules.Input{
				Call:         c,
				Legs:         mediaReg.LegsOf(callID),
				Streams:      statsByCall[callID],
				Msgs:         c.Msgs,
				SDPOfferAddr: offerAddr[callID],
				StreamIPs:    streamIPs(statsByCall[callID]),
			}
			findings := rulesEngine.Evaluate(inp)
			if len(findings) == 0 {
				continue // 无命中不写摘要：空 diag_summary 即"无诊断"
			}
			ts := findingsTs(c)
			rows := make([]store.FindingRow, 0, len(findings))
			for _, f := range findings {
				metrics.IncRuleHits(f.RuleID, f.Severity) // 命中即计数（低基数：rule_id × severity）
				ev := []byte("[]")
				if f.Evidence != nil {
					if b, err := json.Marshal(f.Evidence); err == nil {
						ev = b
					} // 序列化失败降级为空证据数组，结论本体仍入库
				}
				rows = append(rows, store.FindingRow{
					CallID:       callID,
					RuleID:       f.RuleID,
					Category:     f.Category,
					Severity:     f.Severity,
					Confidence:   f.Confidence,
					Text:         f.Text,
					EvidenceJSON: string(ev),
					Source:       "rule",
					Ts:           ts,
				})
			}
			if err := st.SaveFindings(rows); err != nil {
				// 存储错误沿用流水线宽松策略：丢这一批结论但不中断其余收尾；
				// 此时不回写摘要——摘要不得声称未入库的结论。
				log.Printf("落库诊断结论失败（Call-ID=%s）：%v", callID, err)
			} else if err := st.UpdateDiagSummary(callID, summarizeFindings(findings)); err != nil {
				log.Printf("回写诊断摘要失败（Call-ID=%s）：%v", callID, err)
			}
		}
	}

	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				flush()
			}
		}
	}()

	for {
		// 取消检查点：live 读超时唤醒后在此收尾退出（replay 的 ctx 仅在
		// Run 返回后取消，故回放语义不变）。
		select {
		case <-ctx.Done():
			flush()
			finalize()
			return nil
		default:
		}
		data, ci, err := src.ReadPacketData()
		if errors.Is(err, capture.ErrReadTimeout) { // 超时窗口内无包：非致命，继续读
			continue
		}
		if err == io.EOF { // 干净读尽（pcapgo 经 io.ReadFull 返回裸 io.EOF 哨兵）
			flush()
			finalize()
			return nil
		}
		if err != nil { // 截断/损坏等读错误：报错而非静默当作正常结束
			flush()
			finalize()
			return err
		}
		if ring != nil {
			if err := ring.WritePacket(ci, data); err != nil {
				// 证据环写失败不阻断分析路径
			}
		}
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			metrics.IncPackets("other") // 非 UDP 载荷：既非信令也非媒体
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)
		if udp.SrcPort != 5060 && udp.DstPort != 5060 {
			// 媒体路径：非 5060 UDP 尝试按 RTP 头解析入流表（feedRTP 内计 rtp/other/dropped_parse）
			feedRTP(pkt, udp, ci, rtpTable)
			continue
		}
		msg, err := sip.Parse(udp.Payload)
		if err != nil {
			metrics.IncPackets("other") // 5060 上非 SIP/畸形：归入 other
			continue
		}
		metrics.IncPackets("sip")
		// 规则输入字段赋值（必须在 FeedAt 前）：Call.Msgs 存的是同一
		// *sip.Message 指针，规则经 Msgs 读 Ts（R-SIG-04/05）与 SrcIP（R-NAT-01）。
		msg.Ts = ci.Timestamp.UnixMilli()
		if nl := pkt.NetworkLayer(); nl != nil {
			msg.SrcIP = nl.NetworkFlow().Src().String()
		}
		onSDP(mediaReg, msg, ci.Timestamp, sdpSeen, offerAddr)
		c := tr.FeedAt(msg, ci.Timestamp) // 用抓包时间戳驱动状态机，避免时钟域分裂
		if c == nil {
			continue
		}
		callsSeen[msg.CallID] = struct{}{}
		mu.Lock()
		msgBuf = append(msgBuf, store.MsgRow{
			CallID: msg.CallID, Ts: ci.Timestamp.UnixMilli(),
			Method: msg.Method, Status: msg.Status,
			IsRequest: msg.IsRequest, Raw: msg.Raw,
		})
		changed[msg.CallID] = struct{}{}
		bufLen := len(msgBuf) // 在锁内取长度，避免与 ticker goroutine 的 flush 竞争
		mu.Unlock()
		if bufLen >= 100 {
			flush()
		}
	}
}

// feedRTP 是媒体路径分流：非 5060 的 UDP 尝试按 RTP 头解析，成功则喂流表。
// RTCP（IsRTCP 判定）跳过统计并计入 other——M2 不解析 RTCP 体；
// 解析失败计 dropped_parse（视为非媒体载荷丢弃），成功计 rtp。
func feedRTP(pkt gopacket.Packet, udp *layers.UDP, ci gopacket.CaptureInfo, table *rtp.Table) {
	if rtp.IsRTCP(udp.Payload) {
		metrics.IncPackets("other")
		return
	}
	h, err := rtp.ParseHeader(udp.Payload)
	if err != nil {
		metrics.IncPackets("dropped_parse")
		return
	}
	metrics.IncPackets("rtp")
	nl := pkt.NetworkLayer()
	if nl == nil {
		return
	}
	f := nl.NetworkFlow()
	table.Feed(f.Src().String(), f.Dst().String(),
		int(udp.SrcPort), int(udp.DstPort), h, ci.Timestamp)
}

// onSDP 提取 SIP 消息体内的 SDP 并喂给媒体腿注册。
// 仅 INVITE 请求与 CSeq 为 INVITE 的 2xx 响应携带需注册的 SDP（对话建立路径）；
// sdpSeen/offerAddr 镜像记录 offer 侧会话级地址（规则输入用），判定与 Registry 一致。
func onSDP(reg *media.Registry, m *sip.Message, pktTs time.Time,
	sdpSeen map[string]struct{}, offerAddr map[string]string) {
	if !isSdpCandidate(m) {
		return
	}
	i := strings.Index(m.Raw, "\r\n\r\n")
	if i < 0 {
		return
	}
	body := m.Raw[i+4:]
	if !strings.HasPrefix(body, "v=0") {
		return
	}
	sess, err := sdp.Parse([]byte(body))
	if err != nil {
		return
	}
	_, seen := sdpSeen[m.CallID]
	// 请求侧（INVITE）SDP 只注册首个：200 之前到达的重传 INVITE 会被
	// media.Registry.OnSDP 当作 answer，导致腿端点自指、流全部失配并误报
	// R-MEDIA-04。响应侧（200+SDP）始终注册，作为 answer。
	if m.IsRequest && seen && len(sess.Media) > 0 {
		return
	}
	if !seen && len(sess.Media) > 0 {
		sdpSeen[m.CallID] = struct{}{}
		offerAddr[m.CallID] = sess.ConnAddr
	}
	reg.OnSDP(m.CallID, sess, pktTs.UnixMilli())
}

// isSdpCandidate 判断消息是否属于携带需注册 SDP 的对话建立路径。
func isSdpCandidate(m *sip.Message) bool {
	if m.IsRequest {
		return m.Method == "INVITE"
	}
	code := statusCode(m.Status)
	return code >= 200 && code < 300 && m.CSeqMethod == "INVITE"
}

// statusCode 取响应行状态码数值（"200 OK" → 200；畸形返回 0）。
func statusCode(status string) int {
	f := strings.Fields(status)
	if len(f) == 0 {
		return 0
	}
	n, _ := strconv.Atoi(f[0])
	return n
}

// toStoreLegRow 把媒体腿关联行转为入库行。
// media.LegRow 的 OfferCodec/AnswerCodec 仅供规则侧拆分判断，store 不存（仅存展示 Codec）。
func toStoreLegRow(l media.LegRow) store.LegRow {
	return store.LegRow{
		CallID:    l.CallID,
		LocalEP:   l.LocalEP,
		RemoteEP:  l.RemoteEP,
		Codec:     l.Codec,
		Direction: l.Direction,
	}
}

func toStreamRow(callID string, s rtp.StreamStats) store.StreamRow {
	return store.StreamRow{
		CallID:      callID,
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

// sortedStats 给流表快照定序（Snapshot 顺序为 map 随机，落库顺序需确定）。
func sortedStats(stats []rtp.StreamStats) []rtp.StreamStats {
	sort.Slice(stats, func(i, j int) bool {
		a, b := stats[i], stats[j]
		if a.SrcIP != b.SrcIP {
			return a.SrcIP < b.SrcIP
		}
		if a.SrcPort != b.SrcPort {
			return a.SrcPort < b.SrcPort
		}
		if a.DstIP != b.DstIP {
			return a.DstIP < b.DstIP
		}
		if a.DstPort != b.DstPort {
			return a.DstPort < b.DstPort
		}
		return a.SSRC < b.SSRC
	})
	return stats
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// streamIPs 汇总流端去重 IP（保持出现顺序），供规则输入 StreamIPs。
func streamIPs(stats []rtp.StreamStats) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range stats {
		for _, ip := range []string{s.SrcIP, s.DstIP} {
			if ip == "" {
				continue
			}
			if _, ok := seen[ip]; ok {
				continue
			}
			seen[ip] = struct{}{}
			out = append(out, ip)
		}
	}
	return out
}

// findingsTs 取诊断入库时间戳：优先通话结束时刻（EndedAt），未结束的通话
// 退回末条消息时刻（msg.Ts 已在喂包时赋值），均无则 0。
func findingsTs(c *dialog.Call) int64 {
	if !c.EndedAt.IsZero() {
		return c.EndedAt.UnixMilli()
	}
	if len(c.Msgs) > 0 {
		return c.Msgs[len(c.Msgs)-1].Ts
	}
	return 0
}

// summarizeFindings 构造 calls.diag_summary 的摘要文本（分级计数）。
func summarizeFindings(fs []rules.Finding) string {
	var crit, imp, info int
	for _, f := range fs {
		switch f.Severity {
		case rules.SeverityCritical:
			crit++
		case rules.SeverityImportant:
			imp++
		case rules.SeverityInfo:
			info++
		}
	}
	return strconv.Itoa(len(fs)) + " 条诊断（" +
		strconv.Itoa(crit) + " 严重 / " + strconv.Itoa(imp) + " 重要 / " + strconv.Itoa(info) + " 提示）"
}

func toCallRow(c *dialog.Call) store.CallRow {
	r := store.CallRow{
		CallID: c.CallID, From: c.From, To: c.To,
		State: c.State.String(),
		StartedAt: c.StartedAt.UnixMilli(), EndedAt: c.EndedAt.UnixMilli(),
		HasProblem: c.HasProblem,
	}
	return r
}
