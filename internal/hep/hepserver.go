// hepserver.go：HEP3 入口。UDP 报文 + TCP/TCP+TLS 流（M12.2）双通道监听，
// 解析 HEP3 报文，按 capture-id 映射租户后转成与 agent 批次同形的数据进
// IngestFunc（= Runtime.Ingest）：
//   - ProtoType=1（SIP）→ SipRecord（复用 sip.Parse，server 侧 ToValidUTF8）；
//   - ProtoType=5（RTCP）→ StreamDelta（SR/RR 报告块 → hop 流表，来源=hep，
//     由 store 的 last-writer-wins 语义防双计，本层不做差分）。
//
// TCP 流分帧：HEP3 报文自带「魔数 + TLV 长度」自描述边界，逐条读出；兼容
// homer/heplifier 的 2 字节大端长度前缀变体（前缀值 = 后续报文总长时按前缀分帧）。
// 单连接限一个并发读循环；单条报文上限 max_msg_bytes（默认 65535，防伪造长度
// 撑爆内存）；单连接报文错误只断该连接，不影响其他连接。
//
// 限流：全局令牌桶（max_msgs_per_sec），超限静默丢 + 计数 + 限频日志。
// 攒批：每租户独立缓冲，满 100 条或 200ms 转一批——多 capture-id 异租户
// 共用一个监听口时互不混淆。
package hep

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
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

// Server 是 HEP3 入口。Start 异步启动；ctx 取消后冲批退出。
type Server struct {
	cfg    config.HEPConfig
	ingest IngestFunc
	conn   *net.UDPConn
	tcpLis net.Listener
	tlsLis net.Listener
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
// UDP 之外按配置并行启动 TCP 明文与 TCP+TLS 监听（互不影响：一个通道启动
// 失败返回错误，其余通道随 ctx 取消统一收尾）。
func (s *Server) Start(ctx context.Context) error {
	// 攒批冲刷循环与通道解耦：UDP/TCP/TLS 任一启用都需要（M12.2）。
	if s.cfg.ListenAddr != "" || s.cfg.TCPListenAddr != "" || s.cfg.TLSListenAddr != "" {
		s.wg.Add(1)
		go s.flushLoop(ctx)
	}
	if s.cfg.ListenAddr != "" {
		addr, err := net.ResolveUDPAddr("udp", s.cfg.ListenAddr)
		if err != nil {
			return err
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			return err
		}
		s.conn = conn
		s.wg.Add(1)
		go s.readLoop(ctx)
		go func() {
			<-ctx.Done()
			conn.Close()
		}()
	}
	if s.cfg.TCPListenAddr != "" {
		if err := s.startStreamListener(ctx, s.cfg.TCPListenAddr, false); err != nil {
			return err
		}
	}
	if s.cfg.TLSListenAddr != "" {
		if err := s.startStreamListener(ctx, s.cfg.TLSListenAddr, true); err != nil {
			return err
		}
	}
	return nil
}

// startStreamListener 起一个 TCP（或 TLS）监听：每个连接独立 goroutine 按流
// 分帧读 HEP3 报文，对端地址作为 captureIP（采集端 IP 展示口径与 UDP 一致）。
func (s *Server) startStreamListener(ctx context.Context, addr string, useTLS bool) error {
	var tlsConf *tls.Config
	if useTLS {
		var err error
		tlsConf, err = buildTLSConfig(s.cfg)
		if err != nil {
			return err
		}
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("HEP %s 监听 %s 失败: %w", map[bool]string{false: "TCP", true: "TLS"}[useTLS], addr, err)
	}
	if useTLS {
		s.tlsLis = lis
	} else {
		s.tcpLis = lis
	}
	proto := "TCP"
	if useTLS {
		proto = "TLS"
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		lis.Close()
	}()
	go func() {
		for {
			conn, err := lis.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				log.Printf("hep: %s accept 失败（监听继续）: %v", proto, err)
				continue
			}
			c := conn
			if useTLS {
				c = tls.Server(conn, tlsConf)
			}
			go s.serveStream(c)
		}
	}()
	return nil
}

// buildTLSConfig 组装 HEP TLS 服务端配置：证书对必配；ca_file 非空时启用
// mTLS（要求并校验客户端证书）。
func buildTLSConfig(cfg config.HEPConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("加载 HEP TLS 证书失败: %w", err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if cfg.TLSCAFile != "" {
		pem, err := os.ReadFile(cfg.TLSCAFile)
		if err != nil {
			return nil, fmt.Errorf("读取 HEP TLS CA 失败: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("HEP TLS CA 文件无有效证书（PEM）")
		}
		conf.ClientAuth = tls.RequireAndVerifyClientCert
		conf.ClientCAs = pool
	}
	return conf, nil
}

// serveStream 服务一个 TCP/TLS 连接直到对端关闭或出错：流式分帧读 HEP3 报文
// 并复用 UDP 的 handle（限流/解析/攒批完全同一路径）。captureIP 用对端地址。
// 连接级读超时放宽到 5 分钟：正常采集器周期性有报文；空闲断开后由采集器重连。
func (s *Server) serveStream(conn net.Conn) {
	defer conn.Close()
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	}
	maxMsg := s.cfg.MaxMsgBytes
	if maxMsg <= 0 {
		maxMsg = 65535
	}
	fr := newStreamFramer(conn, maxMsg)
	for {
		dgram, err := fr.next()
		if err != nil {
			if err != io.EOF && ctxAlive(err) {
				metrics.IncHEPDgram("stream_error")
			}
			return
		}
		captureIP := ""
		if ra, ok := conn.RemoteAddr().(*net.TCPAddr); ok && ra != nil {
			captureIP = ra.IP.String()
		}
		// 有报文即活跃：顺延空闲超时。
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadDeadline(time.Now().Add(5 * time.Minute))
		}
		s.handle(dgram, captureIP)
	}
}

// ctxAlive 判断错误是否为值得计数的真实读错误（对端正常关闭/超时不计）。
func ctxAlive(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return false
	}
	return !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF)
}

// streamFramer 把 TCP/TLS 字节流切回 HEP3 报文序列。两种分帧兼容：
//   - 标准：直接读「HEP3 魔数 + TLV 链」，报文长度由 TLV 链自身闭合；
//   - 2B 长度前缀变体（部分 homer/heplifier 部署）：先读 2 字节大端总长，
//     再读该长度的报文体。
//
// 探测：缓冲以魔数开头按标准分帧；否则若前 2 字节是合理长度前缀（指向的
// 数据以魔数开头）按前缀分帧。解析失败（魔数错/TLV 越界）报错断连——流式
// 通道一旦失步无法恢复，重连是唯一正确动作。
type streamFramer struct {
	r      io.Reader
	maxMsg int
	buf    []byte // 待解析缓冲
}

func newStreamFramer(r io.Reader, maxMsg int) *streamFramer {
	return &streamFramer{r: r, maxMsg: maxMsg}
}

// next 返回下一条完整 HEP3 报文；对端关闭且无残留数据时返回 io.EOF。
func (f *streamFramer) next() ([]byte, error) {
	for {
		if msg, ok, err := f.tryFrame(); ok || err != nil {
			return msg, err
		}
		// 缓冲不足：再读一段（8KB 步长，超上限立即失败防内存膨胀）。
		if len(f.buf) > f.maxMsg {
			return nil, fmt.Errorf("hep: 流缓冲超过单报文上限 %d 字节（失步或恶意流）", f.maxMsg)
		}
		chunk := make([]byte, 8192)
		n, err := f.r.Read(chunk)
		if n > 0 {
			f.buf = append(f.buf, chunk[:n]...)
			continue
		}
		if err != nil {
			if err == io.EOF && len(f.buf) == 0 {
				return nil, io.EOF
			}
			if err == io.EOF {
				return nil, fmt.Errorf("hep: 连接关闭时残留 %d 字节不完整报文", len(f.buf))
			}
			return nil, err
		}
	}
}

// tryFrame 尝试从缓冲切出一条完整报文：ok=false 表示还需要更多数据。
func (f *streamFramer) tryFrame() ([]byte, bool, error) {
	// 对齐到魔数：长度前缀变体的前缀字节（或杂散字节）在魔数之前，跳过
	// 直到看到 "HEP3"（或数据不足以判断）。
	for len(f.buf) > 0 && !bytesHaveMagic(f.buf) {
		// 可能是 2B 长度前缀：值 = 后续报文总长且指向数据以魔数开头 → 按前缀分帧。
		if len(f.buf) >= 2 {
			total := int(f.buf[0])<<8 | int(f.buf[1])
			if total >= 8 && total <= f.maxMsg && len(f.buf) >= 2+4 &&
				string(f.buf[2:6]) == "HEP3" && len(f.buf) >= 2+total {
				body := f.buf[2 : 2+total]
				f.buf = f.buf[2+total:]
				out := make([]byte, total)
				copy(out, body)
				return out, true, nil
			}
			if total >= 8 && total <= f.maxMsg && len(f.buf) >= 2+4 &&
				string(f.buf[2:6]) == "HEP3" {
				return nil, false, nil // 前缀指向的报文未到齐
			}
		}
		f.buf = f.buf[1:] // 杂散字节：丢弃并对齐
		if len(f.buf) < 4 {
			return nil, false, nil
		}
	}
	if len(f.buf) < 4 {
		return nil, false, nil
	}
	// 标准分帧：魔数在头上，解析 TLV 链累计长度直到闭合或需要更多数据。
	total, complete, err := hepFrameLen(f.buf[4:], f.maxMsg)
	if err != nil {
		return nil, false, err
	}
	if !complete {
		if 4+total > f.maxMsg {
			return nil, false, fmt.Errorf("hep: 报文 TLV 长度超上限 %d", f.maxMsg)
		}
		return nil, false, nil
	}
	out := make([]byte, 4+total)
	copy(out, f.buf[:4+total])
	f.buf = f.buf[4+total:]
	return out, true, nil
}

// bytesHaveMagic 判断缓冲是否以 HEP3 魔数开头。
func bytesHaveMagic(b []byte) bool {
	return len(b) >= 4 && b[0] == 'H' && b[1] == 'E' && b[2] == 'P' && b[3] == '3'
}

// hepFrameLen 计算从 rest（魔数之后）开始的 TLV 链总长；complete=false 表示
// 数据不足。布局探测与 hep.go 的 detectChunkHeader 同思路（4B Homer /
// 6B kamailio），但不直接复用它：TCP 分片下 rest 可能只有几个字节，
// detectChunkHeader 的「l4 ≤ len(rest)」条件会把标准 4B 布局误判成
// kamailio 6B（首块长度越界 → 畸形）。这里改为：rest[0:2] 满足 kamailio
// 总长特征（= len(rest)+4）才走 6B，否则一律 4B 标准。
func hepFrameLen(rest []byte, maxMsg int) (total int, complete bool, err error) {
	if len(rest) < 4 { // 至少要能读一个 4B chunk 头
		return 0, false, nil
	}
	chunkHdr, skip := 4, 0
	if kamTotal := int(binary.BigEndian.Uint16(rest[0:2])); len(rest)+4 == kamTotal && len(rest) >= 8 {
		// kamailio：rest[0:2] 是整个报文总长（含 4 字节魔数），chunk 从 rest[2:] 开始。
		chunkHdr, skip = 6, 2
	}
	pos := skip
	sawPayload := false
	for pos+chunkHdr <= len(rest) {
		// HEP3 报文以魔数开头：游标走到下一条报文的 "HEP3" 上说明本条已闭合
		//（TCP 流上多条报文粘连时 TLV 链必须在此截断，否则报文 2 的魔数会被
		// 当成 chunk 头读出天文数字长度）。首块位置（pos==skip）不判魔数。
		if pos > skip && bytesHaveMagic(rest[pos:]) {
			break
		}
		var l int
		var typ uint16
		if chunkHdr == 6 {
			typ = binary.BigEndian.Uint16(rest[pos+2 : pos+4])
			l = int(binary.BigEndian.Uint16(rest[pos+4 : pos+6]))
		} else {
			typ = binary.BigEndian.Uint16(rest[pos : pos+2])
			l = int(binary.BigEndian.Uint16(rest[pos+2 : pos+4]))
		}
		if l < chunkHdr {
			return 0, false, ErrMalformed
		}
		if pos+l > len(rest) {
			return pos + l - skip, false, nil // 需要更多数据（total 不含 skip 的总长字段）
		}
		if typ == tlvPayload {
			sawPayload = true
		}
		pos += l
	}
	// TCP 流定界：TLV 链可能在分片边界「巧合闭合」（链恰好在某 TLV 边界走完
	// 可见数据，真实链还有后续块）。HEP3 规范 payload TLV(22) 必存且排在链尾
	//（kamailio/Homer 实现均如此）——闭合链里没见到 payload 说明还在半条，
	// 继续等更多数据。
	if !sawPayload {
		return pos - skip, false, nil
	}
	if 4+pos > maxMsg {
		return 0, false, fmt.Errorf("hep: 报文总长 %d 超上限 %d", 4+pos, maxMsg)
	}
	return pos, true, nil
}

// Wait 等待内部 goroutine 退出（cmd 收尾时在 ctx 取消后调用）。
func (s *Server) Wait() { s.wg.Wait() }

// tcpAddr / tlsAddr 返回流式监听的实际地址（:0 分配后回读；未启用返回空）。
// 暴露给测试与 cmd 启动横幅。
func (s *Server) tcpAddr() string { return streamAddr(s.tcpLis) }

func (s *Server) tlsAddr() string { return streamAddr(s.tlsLis) }

func streamAddr(l net.Listener) string {
	if l == nil {
		return ""
	}
	return l.Addr().String()
}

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
