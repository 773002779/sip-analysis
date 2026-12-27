// hepserver.go：HEP3 UDP 入口。监听 UDP，解析 HEP3 报文，按 capture-id 映射
// 租户后转成与 agent 批次同形的数据进 IngestFunc（= Runtime.Ingest）：
//   - ProtoType=1（SIP）→ SipRecord（复用 sip.Parse，server 侧 ToValidUTF8）；
//   - ProtoType=5（RTCP）→ StreamDelta（SR/RR 报告块 → hop 流表，来源=hep，
//     由 store 的 last-writer-wins 语义防双计，本层不做差分）。
//
// 限流：全局令牌桶（max_msgs_per_sec），超限静默丢 + 计数 + 限频日志。
// 攒批：每租户独立缓冲，满 100 条或 200ms 转一批——多 capture-id 异租户
// 共用一个监听口时互不混淆。
package hep

import (
	"context"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/metrics"
	"siptrace/internal/sip"
	"siptrace/internal/store"
)

// 攒批口径与 agent 一致：满 100 条即发，或 200ms tick。
const (
	sipBatchFlush  = 100
	batchFlushTime = 200 * time.Millisecond
)

// IngestFunc 是 HEP 批次的出口：server 侧接 Runtime.Ingest 的适配闭包，
// 与 agent gRPC 批次走完全相同的落库路径。captureIP 是 UDP 链路的对端地址
//（HEP 直报组件的采集端 IP，管理台采集点列表展示）。
type IngestFunc func(agentID, project, env, captureIP string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error

// tokenBucket 是按事件计数的简单令牌桶（M8 全局限流：报文/秒）。
type tokenBucket struct {
	mu       sync.Mutex
	rate     float64
	tokens   float64
	lastFill time.Time
}

func newTokenBucket(rate int, now time.Time) *tokenBucket {
	return &tokenBucket{rate: float64(rate), tokens: float64(rate), lastFill: now}
}

// allow 消费一个令牌；不足返回 false。
func (b *tokenBucket) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	elapsed := now.Sub(b.lastFill).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.rate {
			b.tokens = b.rate
		}
		b.lastFill = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true
	}
	return false
}

// pendingBuf 是一个租户的批缓冲。captureIP 是本批报文的 UDP 对端地址
//（同租户报文来自同一 capture-id → 同一上报源；变化时以后到者为准）。
type pendingBuf struct {
	sip       []*ingestpb.SipRecord
	deltas    []*ingestpb.StreamDelta
	captureIP string
}

// Server 是 HEP3 UDP 入口。Start 异步启动；ctx 取消后冲批退出。
type Server struct {
	cfg    config.HEPConfig
	ingest IngestFunc
	conn   *net.UDPConn
	bucket *tokenBucket
	wg     sync.WaitGroup

	mu      sync.Mutex
	pend    map[string]*pendingBuf // 键 = agentID|project|env
	lastLog time.Time
	unregLog map[string]time.Time // 未登记租户的限频日志（键=租户键）
}

// NewServer 构造 HEP 入口（不监听）。ingest 是落库出口。
func NewServer(cfg config.HEPConfig, ingest IngestFunc) *Server {
	rate := cfg.MaxMsgsPerSec
	if rate <= 0 {
		rate = 500
	}
	return &Server{cfg: cfg, ingest: ingest, bucket: newTokenBucket(rate, time.Now()),
		pend: map[string]*pendingBuf{}}
}

// Start 在 goroutine 里监听并服务，直到 ctx 取消。监听失败立即返回错误。
func (s *Server) Start(ctx context.Context) error {
	addr, err := net.ResolveUDPAddr("udp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	s.conn = conn
	s.wg.Add(2)
	go s.readLoop(ctx)
	go s.flushLoop(ctx)
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	return nil
}

// Wait 等待内部 goroutine 退出（cmd 收尾时在 ctx 取消后调用）。
func (s *Server) Wait() { s.wg.Wait() }

// readLoop 读 UDP 报文直至连接关闭。对端地址随报文传入 handle：
// 它就是 HEP 直报组件的采集端 IP（部署组件的主机/容器出口 IP）。
func (s *Server) readLoop(ctx context.Context) {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, from, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return // 主动关闭：正常退出
			}
			continue // 瞬时读错误（如 Windows UDP 连接复位）：继续
		}
		captureIP := ""
		if from != nil {
			captureIP = from.IP.String()
		}
		s.handle(buf[:n], captureIP)
	}
}

// handle 处理一个报文：限流 → 解析 → capture-id 映射 → 分类。
func (s *Server) handle(dgram []byte, captureIP string) {
	now := time.Now()
	if !s.bucket.allow(now) {
		metrics.IncHEPDgram("rate_limited")
		s.logLimited(now)
		return
	}
	pkt, err := Parse(dgram)
	if err != nil {
		metrics.IncHEPDgram("malformed")
		return
	}
	m, ok := s.cfg.CaptureIDs[strconv.FormatUint(uint64(pkt.CaptureID), 10)]
	if !ok {
		metrics.IncHEPDgram("unknown_cid")
		return
	}
	switch pkt.ProtoType {
	case ProtoTypeSIP:
		s.handleSIP(pkt, m, captureIP, now)
	case ProtoTypeRTCP:
		s.handleRTCP(pkt, m, captureIP, now)
	default:
		metrics.IncHEPDgram("non_sip")
	}
}

// handleSIP 把 HEP SIP 载荷转成 SipRecord 入对应租户的批缓冲。
func (s *Server) handleSIP(pkt *Packet, m config.HEPCaptureID, captureIP string, now time.Time) {
	msg, err := sip.Parse(pkt.Payload)
	if err != nil || msg.CallID == "" {
		metrics.IncHEPDgram("non_sip") // 5060 上的非 SIP/无 Call-ID：不落库
		return
	}
	ts := pkt.TS()
	if ts == 0 {
		ts = now.UnixMilli() // 时间戳 TLV 缺失：接收时间兜底
	}
	rec := &ingestpb.SipRecord{
		CallId:    toValidUTF8(msg.CallID),
		TsMs:      ts,
		Method:    toValidUTF8(msg.Method),
		Status:    toValidUTF8(msg.Status),
		IsRequest: msg.IsRequest,
		// 端点存裸 IP（与 agent 抓包路径同一口径）：组件清单按 IP 匹配，
		// "ip:port" 会让 HEP 观测永远落 unknown（M9 修复）。
		SrcIp:     bareIP(pkt.SrcIP.String()),
		DstIp:     bareIP(pkt.DstIP.String()),
		DstPort:   int32(pkt.DstPort),
		Raw:       toValidUTF8(msg.Raw),
	}
	key := m.AgentID + "|" + m.Project + "|" + m.Env
	s.mu.Lock()
	b := s.pend[key]
	if b == nil {
		b = &pendingBuf{}
		s.pend[key] = b
	}
	b.sip = append(b.sip, rec)
	b.captureIP = captureIP
	flush := len(b.sip) >= sipBatchFlush
	s.mu.Unlock()
	metrics.IncHEPDgram("ok")
	if flush {
		s.flushKey(key)
	}
}

// handleRTCP 把 ProtoType=5 的 payload 转成 StreamDelta 入对应租户的批缓冲。
// RTCP 无 call_id：归属完全按 capture-id（agent_id 即 hop）+ 四元组 + SSRC。
// 统计是周期性累计值，防双计交给 store 的 last-writer-wins。
// payload 两种来源（实测 rtpengine 10.5.3 的 Homer 出口是 JSON-over-HEP，
// 不是标准 RTCP 复合包）：
//   - rtpengine JSON：{"sender_information":{"packets":...,"octets":...},
//     "ssrc":N,"type":200,"report_blocks":[{"source_ssrc":N,"fraction_lost":N,
//     "ia_jitter":N,"packets_lost":N,"highest_seq_no":N}]}——首选路径；
//   - 标准 RTCP 复合包（SR/RR，Homer capture 生态）：二进制解析兜底。
func (s *Server) handleRTCP(pkt *Packet, m config.HEPCaptureID, captureIP string, now time.Time) {
	rep := parseRTCPPayload(pkt.Payload)
	if rep == nil {
		metrics.IncHEPDgram("rtcp_bad")
		return
	}
	ts := pkt.TS()
	if ts == 0 {
		ts = now.UnixMilli()
	}
	var deltas []*ingestpb.StreamDelta
	for _, blk := range rep.Blocks {
		if blk.SSRC == 0 {
			continue
		}
		// 方向：报告块描述的是 sender 收到的（RR 语义）或 sender 发出的
		// （SR 语义）。rtpengine 以自身 SSRC 发 SR——按「SR=src→dst、
		// RR=dst→src」取方向，让流表四元组与 agent 观测的发送方向一致。
		// 流表 IP 存裸 IP（与 agent 路径同口径，M9）。
		srcIP, dstIP, sp, dp := bareIP(pkt.SrcIP.String()), bareIP(pkt.DstIP.String()), pkt.SrcPort, pkt.DstPort
		if !rep.HasSenderInfo {
			srcIP, dstIP, sp, dp = dstIP, srcIP, dp, sp
		}
		sd := &ingestpb.StreamDelta{
			SrcIp: srcIP, DstIp: dstIP, SrcPort: int32(sp), DstPort: int32(dp),
			Ssrc:        blk.SSRC,
			MaxJitterMs: blk.MaxJitter,
			FirstTsMs:   ts, LastTsMs: ts,
		}
		if rep.SenderPackets > 0 {
			sd.Packets = int32(rep.SenderPackets)
		}
		if blk.FractionLost > 0 && sd.Packets > 0 {
			// fraction 是 8 位定点（/256）；累计值场景（CumLost>0）优先用精确值。
			sd.Lost = int32(uint64(blk.FractionLost) * uint64(sd.Packets) / 256)
		}
		if blk.CumLost > 0 {
			sd.Lost = int32(blk.CumLost)
		}
		if blk.AvgJitterXR > 0 {
			sd.AvgJitterMs = blk.AvgJitterXR
		}
		deltas = append(deltas, sd)
	}
	if len(deltas) == 0 {
		metrics.IncHEPDgram("rtcp_bad")
		return
	}
	key := m.AgentID + "|" + m.Project + "|" + m.Env
	s.mu.Lock()
	b := s.pend[key]
	if b == nil {
		b = &pendingBuf{}
		s.pend[key] = b
	}
	b.deltas = append(b.deltas, deltas...)
	b.captureIP = captureIP
	s.mu.Unlock()
	metrics.IncHEPDgram("rtcp_ok")
}

// flushLoop 周期冲批（200ms）；ctx 取消后冲残留退出。
func (s *Server) flushLoop(ctx context.Context) {
	defer s.wg.Done()
	t := time.NewTicker(batchFlushTime)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.mu.Lock()
			keys := make([]string, 0, len(s.pend))
			for k := range s.pend {
				keys = append(keys, k)
			}
			s.mu.Unlock()
			for _, k := range keys {
				s.flushKey(k)
			}
			return
		case <-t.C:
			s.flushAll()
		}
	}
}

// flushAll 冲全部租户缓冲（ticker 路径）。
func (s *Server) flushAll() {
	s.mu.Lock()
	keys := make([]string, 0, len(s.pend))
	for k := range s.pend {
		keys = append(keys, k)
	}
	s.mu.Unlock()
	for _, k := range keys {
		s.flushKey(k)
	}
}

// flushKey 把一个租户的缓冲转成批次上送。
func (s *Server) flushKey(key string) {
	s.mu.Lock()
	b := s.pend[key]
	if b == nil || (len(b.sip) == 0 && len(b.deltas) == 0) {
		s.mu.Unlock()
		return
	}
	sipRecs, deltas := b.sip, b.deltas
	s.pend[key] = &pendingBuf{}
	s.mu.Unlock()
	parts := strings.SplitN(key, "|", 3)
	if len(parts) != 3 {
		return
	}
	if err := s.ingest(parts[0], parts[1], parts[2], b.captureIP,
		pbSIPToRows(sipRecs), pbDeltasToRows(deltas), time.Now()); err != nil {
		// 未登记租户（M12）属于永久性错误：重试无意义，直接丢弃该批并限频提示。
		if errors.Is(err, store.ErrTenantNotRegistered) {
			s.logUnregistered(parts[0] + "/" + parts[1] + "/" + parts[2])
			return
		}
		log.Printf("hep: 批次入库失败（丢弃 %d 条 SIP / %d 条流增量）: %v", len(sipRecs), len(deltas), err)
	}
}

// pbSIPToRows / pbDeltasToRows 与 grpc.go 的转换同构（hop 由 Ingest 覆盖）。
func pbSIPToRows(in []*ingestpb.SipRecord) []store.MsgRow {
	out := make([]store.MsgRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.MsgRow{CallID: r.GetCallId(), Ts: r.GetTsMs(), Method: r.GetMethod(),
			Status: r.GetStatus(), IsRequest: r.GetIsRequest(), SrcIP: r.GetSrcIp(),
			DstIP: r.GetDstIp(), DstPort: int(r.GetDstPort()), Raw: r.GetRaw()})
	}
	return out
}

func pbDeltasToRows(in []*ingestpb.StreamDelta) []store.HopStreamRow {
	out := make([]store.HopStreamRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.HopStreamRow{SrcIP: r.GetSrcIp(), DstIP: r.GetDstIp(),
			SrcPort: int(r.GetSrcPort()), DstPort: int(r.GetDstPort()), SSRC: r.GetSsrc(),
			Packets: int(r.GetPackets()), Lost: int(r.GetLost()), Reordered: int(r.GetReordered()),
			MaxJitter: r.GetMaxJitterMs(), AvgJitter: r.GetAvgJitterMs(),
			FirstTs: r.GetFirstTsMs(), LastTs: r.GetLastTsMs()})
	}
	return out
}

// logLimited 限频打印限流日志（每秒最多一条）。
func (s *Server) logLimited(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Sub(s.lastLog) >= time.Second {
		s.lastLog = now
		log.Printf("hep: 报文超限丢弃（限速 %d/s）", s.cfg.MaxMsgsPerSec)
	}
}

// logUnregistered 限频打印未登记租户提示（每租户键 10s 一次）：capture-id
// 映射的 (project, env) 未在服务端登记，数据无法落库。
func (s *Server) logUnregistered(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unregLog == nil {
		s.unregLog = map[string]time.Time{}
	}
	now := time.Now()
	if t, ok := s.unregLog[key]; ok && now.Sub(t) < 10*time.Second {
		return
	}
	s.unregLog[key] = now
	log.Printf("hep: 租户 %s 未在服务端登记（先在管理台创建项目与环境，或将 capture-id 指到已登记租户），本批数据已丢弃", key)
}

// toValidUTF8 与 agent 同口径：HEP 打破「wire 生产侧是 agent」的前提，
// server 入口对一切载荷字符串做 UTF-8 规整。
func toValidUTF8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

// bareIP 把 "ip:port" 端点折回裸 IP（组件清单/候选表按 IP 匹配）；已经是
// 裸 IP（无端口部分）原样返回。IPv6 字面量含多个冒号：用 net.SplitHostPort
// 解析，失败视为已是裸 IP。
func bareIP(ep string) string {
	if ep == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(ep); err == nil && host != "" {
		return host
	}
	return ep
}
