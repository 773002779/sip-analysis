// Package agent 是采集侧：抓包/回放 → SIP/RTP 解析 → 有界批次队列 → Sink 上报。
// 不落库、不跑规则——诊断全部在 server 侧完成。
package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"io"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"siptrace/internal/buildinfo"
	"siptrace/internal/capture"
	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/metrics"
	"siptrace/internal/pcapring"
	"siptrace/internal/rtp"
	"siptrace/internal/sip"
)

// sipBatchFlush 是 SIP 攒批的即时触发阈值：一满即发，不等 BatchMs ticker。
const sipBatchFlush = 100

const (
	// sendTimeout 是单批上报的时间上限。收尾时父 ctx 已被取消（或读尽），
	// 上报必须使用脱离取消但仍有界的 ctx，否则 Send 会立即 Canceled 丢批；
	// 正常运行时也能避免单次发送永久阻塞停机。
	sendTimeout = 5 * time.Second
	// shutdownWait 是收尾等待发送 goroutine 的上限，避免停机无限阻塞。
	shutdownWait = 5 * time.Second
)

// Sink 是上报出口：gRPC 客户端或 standalone 的本进程直连。
type Sink interface {
	Ingest(ctx context.Context, b *ingestpb.Batch) error
}

// HeartbeatSink 是可选的状态心跳与归属下发接口（GRPCSink 实现）。
type HeartbeatSink interface {
	Heartbeat(ctx context.Context, req *ingestpb.HeartbeatReq) (*ingestpb.HeartbeatAck, error)
}

// AckSink 是可选的带 Ack 回传接口，用于在批次响应中热更新控制台修改的归属项目/环境。
type AckSink interface {
	SendBatch(ctx context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error)
}

// tenantState 维护 agent 运行期的并发安全 (project, env) 归属：控制台修改后由
// HeartbeatAck / Ack 实时下发，agent 无需重启即可热切换上报租户。
type tenantState struct {
	mu      sync.RWMutex
	project string
	env     string
}

func newTenantState(project, env string) *tenantState {
	return &tenantState{project: project, env: env}
}

func (t *tenantState) Get() (string, string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.project, t.env
}

func (t *tenantState) Update(project, env, source string) {
	if project == "" && env == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := false
	if project != "" && project != t.project {
		t.project = project
		changed = true
	}
	if env != "" && env != t.env {
		t.env = env
		changed = true
	}
	if changed {
		log.Printf("agent 归属已按控制台配置热更新（来源=%s）：project=%s env=%s", source, t.project, t.env)
	}
}

// GRPCSink 实现 Sink；静态断言避免客户端实现与运行时接口漂移。
var _ Sink = (*GRPCSink)(nil)

// Run 驱动 agent 主循环，直到读尽（回放）或 ctx 取消（live）。
// 每个包先写证据环（失败不阻断），SIP 消息立即入待发缓冲（满 100 条即发），
// RTP 喂流表；待发缓冲每 BatchMs 发一批，流表每 StreamIntervalSec Drain 上报。
// 发送走有界队列，队列满即丢弃并计数，绝不阻塞抓包。
//
// M8 原始包上送：每个包（写本地环之后、分类之前）copy 进 pendingPackets，
// 攒满 PacketBatchBytes 或 200ms 经独立的包批通道上送——与 SIP/流批分离，
// 内存上界扎死（PacketsQueueBytes），满即丢整批计数；出口令牌桶限速，超限
// 的包只留在本地环（本地环是限流丢包的唯一可靠副本）。packets_enabled=false
// 时整个包路径零开销。
func Run(ctx context.Context, cfg config.AgentConfig, src gopacket.PacketDataSource, ring *pcapring.Ring, sink Sink) error {
	if cfg.AgentID == "" {
		return errors.New("agent_id 为空")
	}
	if cfg.BatchMs <= 0 || cfg.StreamIntervalSec <= 0 || cfg.QueueSize <= 0 {
		return errors.New("取值非法：batch_ms/stream_interval_sec/queue_size 必须为正数")
	}
	// 包字段允许零值直入（测试/编程调用不经 config.LoadAgent 的默认值填充），
	// Run 内统一填充与 setAgentDefaults 相同的默认。
	if cfg.PacketBatchBytes <= 0 {
		cfg.PacketBatchBytes = 1 << 20
	}
	if cfg.PacketsQueueBytes <= 0 {
		cfg.PacketsQueueBytes = 32 << 20
	}
	if cfg.PacketsRateLimitByteSec <= 0 {
		cfg.PacketsRateLimitByteSec = 8 << 20
	}
	// M10/M11：启动时探测本机 IP、SIP 端口与多组件，构建按组件分流路由器（支持控制台热更新）。
	disc := DiscoverLocal()
	router := NewComponentRouter(cfg, disc)
	startedAt := time.Now().UnixMilli()
	tenant := newTenantState(cfg.Project, cfg.Env)
	// M12 停止采集：控制台下发 captureDisabled 后，抓包继续但信令/媒体全部
	// 丢弃（不组批、不上报），仅维持心跳；恢复后自动继续上报。
	var captureDisabled atomic.Bool

	applyHeartbeatAck := func(ack *ingestpb.HeartbeatAck, source string) {
		if ack == nil {
			return
		}
		tenant.Update(ack.Project, ack.Env, source)
		router.UpdateApplied(ack.AssignedComponents)
		captureDisabled.Store(ack.GetCaptureDisabled())
	}

	// 启动立即上报一次状态与项目信息（不等待任何通话包），收到覆盖归属与分流规则即刻热生效；
	// 若服务端同时启动尚未就绪，后台按 1s/2s/4s 快速补报一次，避免等到首个 15s 周期。
	if hbSink, ok := sink.(HeartbeatSink); ok && cfg.ServerAddr != "" {
		if ack, err := hbSink.Heartbeat(ctx, buildHeartbeat(cfg, disc, "capturing", "", startedAt)); err != nil {
			log.Printf("agent 启动首次状态上报失败（将快速重试）: %v", err)
			go func() {
				for _, delay := range []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second} {
					select {
					case <-ctx.Done():
						return
					case <-time.After(delay):
					}
					rctx, cancel := context.WithTimeout(ctx, sendTimeout)
					ack, err := hbSink.Heartbeat(rctx, buildHeartbeat(cfg, disc, "capturing", "", startedAt))
					cancel()
					if err == nil {
						applyHeartbeatAck(ack, "heartbeat")
						return
					}
				}
			}()
		} else {
			applyHeartbeatAck(ack, "heartbeat")
		}
	}

	// M11：按组件独立的 RTP 流表（key=componentName，空串为默认兜底桶）。
	rtpTables := map[string]*rtp.Table{}
	tableFor := func(comp string) *rtp.Table {
		t, ok := rtpTables[comp]
		if !ok {
			t = rtp.NewTable()
			rtpTables[comp] = t
		}
		return t
	}
	queue := make(chan *ingestpb.Batch, cfg.QueueSize)
	// 包批通道：容量 = 队列字节上界 / 批阈值（+1 收尾余量），满即丢整批。
	pktQueueCap := int(cfg.PacketsQueueBytes/cfg.PacketBatchBytes) + 1
	pktQueue := make(chan *ingestpb.Batch, pktQueueCap)
	var pktBucket *byteBucket
	if cfg.ArePacketsEnabled() {
		pktBucket = newByteBucket(cfg.PacketsRateLimitByteSec, time.Now())
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 单批上报失败只计数并丢弃该批，不终止抓包/后续批次。
		// 每批都用脱离取消的 ctx：收尾时父 ctx 已取消，仍要把最后一批送达；
		// 同时保留 5s 上限，挂死的发送不会无限阻塞停机。
		for b := range queue {
			metrics.SetAgentQueueDepth(len(queue))
			sendBatch(ctx, sink, b, len(b.Sip)+len(b.Streams), tenant)
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 包批独立发送循环：与 SIP/流批互不阻塞——1MB 级包批的失败重试
		// 不能连累信令送达（信令与诊断结论永不受包通道影响）。
		for b := range pktQueue {
			sendBatch(ctx, sink, b, len(b.Packets), tenant)
		}
	}()

	var pendingSIP = map[string][]*ingestpb.SipRecord{}
	pendingCount := 0
	var pendingPackets []*ingestpb.PacketRecord
	pendingPacketBytes := 0
	packetTicker := time.NewTicker(200 * time.Millisecond)
	defer packetTicker.Stop()
	// enqueue 把按组件分组的待发 SIP 与新流增量分别打包入队（单 Agent 多组件各自独立上报 component/hop）。
	enqueue := func(streams []*ingestpb.StreamDelta) {
		if pendingCount == 0 && len(streams) == 0 {
			return
		}
		proj, env := tenant.Get()
		if pendingCount == 0 {
			// 纯流增量批次（已带各自 Component）
			b := &ingestpb.Batch{
				AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
				Project: toValidUTF8(proj), Env: toValidUTF8(env),
				SentAtMs: time.Now().UnixMilli(), Streams: streams,
			}
			select {
			case queue <- b:
				metrics.IncAgentBatches()
			default:
				metrics.IncAgentDroppedBatches()
				log.Printf("agent 发送队列已满，丢弃一批（%d 条）", len(b.Streams))
			}
			metrics.SetAgentQueueDepth(len(queue))
			return
		}
		// 为每个组件发出独立 Batch（单组件时与原行为一致，多组件时各组件清晰携带 component）。
		comps := make([]string, 0, len(pendingSIP))
		for comp := range pendingSIP {
			comps = append(comps, comp)
		}
		sort.Strings(comps)
		for idx, comp := range comps {
			recs := pendingSIP[comp]
			var batchStreams []*ingestpb.StreamDelta
			if idx == 0 && len(streams) > 0 {
				batchStreams = streams
			}
			b := &ingestpb.Batch{
				AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
				Project: toValidUTF8(proj), Env: toValidUTF8(env),
				SentAtMs: time.Now().UnixMilli(), Sip: recs, Streams: batchStreams,
			}
			select {
			case queue <- b:
				metrics.IncAgentBatches()
			default:
				metrics.IncAgentDroppedBatches()
				log.Printf("agent 发送队列已满，丢弃一批（%d 条）", len(b.Sip)+len(b.Streams))
			}
		}
		pendingSIP = map[string][]*ingestpb.SipRecord{}
		pendingCount = 0
		metrics.SetAgentQueueDepth(len(queue))
	}
	// enqueuePackets 把当前包批入独立通道；闸门两道：出口令牌桶在入批时
	// 按字节扣，超限的包不入批（本地环保留）；通道满丢整批并计数。
	enqueuePackets := func() {
		if len(pendingPackets) == 0 {
			return
		}
		proj, env := tenant.Get()
		b := &ingestpb.Batch{
			AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
			Project: toValidUTF8(proj), Env: toValidUTF8(env),
			SentAtMs: time.Now().UnixMilli(), Packets: pendingPackets,
		}
		pendingPackets = nil
		pendingPacketBytes = 0
		select {
		case pktQueue <- b:
			metrics.IncAgentPackets("ok")
		default:
			metrics.IncAgentPackets("queue_full")
			log.Printf("agent 包队列已满（上界 %d 字节），丢弃一包批（%d 包）", cfg.PacketsQueueBytes, len(b.Packets))
		}
	}
	// addPacket 把一个包追加进包批：copy（gopacket NoCopy 缓冲会复用，不拷
	// 必踩脏内存）→ 令牌桶按帧长扣（不足丢包计数，本地环保留）→ 攒满阈值即发。
	addPacket := func(data []byte, tsUs int64, origLen uint32) {
		if !cfg.ArePacketsEnabled() {
			return
		}
		now := time.Now()
		if !pktBucket.take(len(data), now) {
			metrics.IncAgentPackets("rate_limited")
			return
		}
		d := make([]byte, len(data))
		copy(d, data)
		pendingPackets = append(pendingPackets, &ingestpb.PacketRecord{TsUs: tsUs, OrigLen: origLen, Data: d})
		pendingPacketBytes += len(data)
		if int64(pendingPacketBytes) >= cfg.PacketBatchBytes {
			enqueuePackets()
		}
	}
	// drainStreams 取走并清空各组件流表，转成带 Component 标识的 StreamDelta 随批上报。
	drainStreams := func() {
		comps := make([]string, 0, len(rtpTables))
		for comp := range rtpTables {
			comps = append(comps, comp)
		}
		sort.Strings(comps)
		ds := make([]*ingestpb.StreamDelta, 0)
		for _, comp := range comps {
			stats := rtpTables[comp].Drain()
			for _, s := range stats {
				ds = append(ds, &ingestpb.StreamDelta{
					SrcIp: s.SrcIP, DstIp: s.DstIP,
					SrcPort: int32(s.SrcPort), DstPort: int32(s.DstPort), Ssrc: s.SSRC,
					Packets: int32(s.Packets), Lost: int32(s.Lost), Reordered: int32(s.Reordered),
					MaxJitterMs: s.MaxJitterMs, AvgJitterMs: s.AvgJitterMs,
					FirstTsMs: s.FirstTs, LastTsMs: s.LastTs,
					Component: toValidUTF8(comp),
				})
			}
		}
		enqueue(ds)
	}
	// shutdown 统一收尾：Drain 流表并连同残留 SIP、残留包批发最后一批，关闭
	// 队列后等发送 goroutine 退出。等待有上限，超时返回错误由调用方记录；
	// 正常收尾返回 nil。
	shutdown := func() error {
		drainStreams()
		enqueue(nil)
		enqueuePackets()
		close(queue)
		close(pktQueue)
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
			metrics.SetAgentQueueDepth(0)
			return nil
		case <-time.After(shutdownWait):
			log.Printf("agent 上报收尾超时（%s）：部分批次可能未送达", shutdownWait)
			return errors.New("上报收尾超时（部分批次可能未送达）")
		}
	}

	batchTicker := time.NewTicker(time.Duration(cfg.BatchMs) * time.Millisecond)
	defer batchTicker.Stop()
	streamTicker := time.NewTicker(time.Duration(cfg.StreamIntervalSec) * time.Second)
	defer streamTicker.Stop()
	hbSec := cfg.HeartbeatIntervalSec
	if hbSec <= 0 {
		hbSec = 15
	}
	heartbeatTicker := time.NewTicker(time.Duration(hbSec) * time.Second)
	defer heartbeatTicker.Stop()

	linkType := capture.SourceLinkType(src)
	var dedup *anyPacketDeduper
	if strings.EqualFold(strings.TrimSpace(cfg.Iface), "any") {
		dedup = newAnyPacketDeduper(50*time.Millisecond, 4096)
	}
	// M12.2 SIP over TCP 流重组：TCP 段按四元组重组回完整消息（明文 SIP；
	// TLS 密文自然被 looksLikeSIP 挡在缓冲外）。
	tcpReasm := newTCPReassembler()

	for {
		// 非阻塞检查点：live 读超时唤醒后在此响应取消与定时上报。
		select {
		case <-ctx.Done():
			return shutdown()
		case <-batchTicker.C:
			enqueue(nil) // 定时把全部待发 SIP 发一批
		case <-streamTicker.C:
			drainStreams()
		case <-packetTicker.C:
			enqueuePackets() // 200ms 包批定时冲刷
		case <-heartbeatTicker.C:
			if hbSink, ok := sink.(HeartbeatSink); ok && cfg.ServerAddr != "" {
				hbCtx, cancel := context.WithTimeout(ctx, sendTimeout)
				if ack, err := hbSink.Heartbeat(hbCtx, buildHeartbeat(cfg, disc, "capturing", "", startedAt)); err == nil {
					applyHeartbeatAck(ack, "heartbeat")
				}
				cancel()
			}
		default:
		}

		data, ci, err := src.ReadPacketData()
		if errors.Is(err, capture.ErrReadTimeout) {
			continue // live 读超时：回到 select 检查取消
		}
		if errors.Is(err, io.EOF) { // 回放读尽
			return shutdown()
		}
		if err != nil { // 截断/损坏等读错误：收尾后如实返回
			if serr := shutdown(); serr != nil {
				return errors.Join(err, serr)
			}
			return err
		}
		// 控制台停止采集（M12）：抓包与证据环继续，但不解析、不组批、不上报。
		if captureDisabled.Load() {
			metrics.IncPackets("stopped")
			continue
		}
		pkt := capture.DecodePacket(data, linkType)
		nl := pkt.NetworkLayer()
		if nl == nil {
			metrics.IncPackets("other")
			continue
		}
		flow := nl.NetworkFlow()
		srcIP, dstIP := flow.Src().String(), flow.Dst().String()

		// M12.2 SIP over TCP：TCP 段交重组器按 Content-Length 重组出完整消息
		//（可能一段多消息/一条消息多段）。TLS 密文不是合法 SIP 首部，重组器
		// 自然丢弃；UDP 路径在下方原样处理。
		if tcpLayer := pkt.Layer(layers.LayerTypeTCP); tcpLayer != nil {
			tcpSeg := tcpLayer.(*layers.TCP)
			handleSIPMessage := func(raw []byte) {
				m, perr := sip.Parse(raw)
				if perr != nil {
					metrics.IncPackets("other")
					return
				}
				metrics.IncPackets("sip")
				comp := router.ClassifySIP(srcIP, int(tcpSeg.SrcPort), dstIP, int(tcpSeg.DstPort))
				pendingSIP[comp] = append(pendingSIP[comp], &ingestpb.SipRecord{
					CallId: toValidUTF8(m.CallID), TsMs: ci.Timestamp.UnixMilli(),
					Method: toValidUTF8(m.Method), Status: toValidUTF8(m.Status), IsRequest: m.IsRequest,
					SrcIp: toValidUTF8(srcIP), DstIp: toValidUTF8(dstIP), DstPort: int32(tcpSeg.DstPort),
					Raw: toValidUTF8(m.Raw), Component: toValidUTF8(comp),
				})
				pendingCount++
				if pendingCount >= sipBatchFlush {
					enqueue(nil)
				}
			}
			if looksLikeSIP(tcpSeg.Payload) || tcpReasm != nil && tcpReasm.has(tcpStreamKey(srcIP, int(tcpSeg.SrcPort), int(tcpSeg.DstPort), dstIP)) {
				for _, raw := range tcpReasm.feed(tcpStreamKey(srcIP, int(tcpSeg.SrcPort), int(tcpSeg.DstPort), dstIP), tcpSeg.Payload, ci.Timestamp) {
					handleSIPMessage(raw)
				}
			}
			continue // TCP 段不做 RTP（RTP over TCP 复杂且罕见，M12.2 不支持）
		}

		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			metrics.IncPackets("other") // 其他协议载荷：既非信令也非媒体
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)
		if dedup != nil && dedup.seenRecently(pkt, udp, ci.Timestamp) {
			continue // Linux "any" 伪网卡跨 bridge/veth 重复投递的同一帧：跳过副本
		}
		if ring != nil {
			if werr := ring.WritePacket(ci, data); werr != nil {
				// 证据环写失败不阻断采集：解析与上报继续。
			}
		}
		// 包上送：写本地环之后、分类之前。copy 在 addPacket 内做。
		addPacket(data, ci.Timestamp.UnixMicro(), uint32(ci.Length))
		sipPorts := router.AllSIPPorts()
		if !sipPorts[int(udp.SrcPort)] && !sipPorts[int(udp.DstPort)] && !looksLikeSIP(udp.Payload) {
			comp := router.ClassifyRTP(srcIP, int(udp.SrcPort), dstIP, int(udp.DstPort))
			feedRTPAgent(pkt, udp, ci, tableFor(comp))
			continue
		}
		m, perr := sip.Parse(udp.Payload)
		if perr != nil {
			metrics.IncPackets("other") // 5060 上非 SIP/畸形：归入 other
			continue
		}
		metrics.IncPackets("sip")
		comp := router.ClassifySIP(srcIP, int(udp.SrcPort), dstIP, int(udp.DstPort))
		pendingSIP[comp] = append(pendingSIP[comp], &ingestpb.SipRecord{
			CallId: toValidUTF8(m.CallID), TsMs: ci.Timestamp.UnixMilli(),
			Method: toValidUTF8(m.Method), Status: toValidUTF8(m.Status), IsRequest: m.IsRequest,
			SrcIp: toValidUTF8(srcIP), DstIp: toValidUTF8(dstIP), DstPort: int32(udp.DstPort),
			Raw: toValidUTF8(m.Raw), Component: toValidUTF8(comp),
		})
		pendingCount++
		if pendingCount >= sipBatchFlush {
			enqueue(nil) // 满 100 条立即发一批，不等 ticker
		}
	}
}

// sendBatch 上送一个批次：失败计数并丢弃，不终止抓包/后续批次。
// 每批都用脱离取消的 ctx：收尾时父 ctx 已取消，仍要把最后一批送达；
// 同时保留 5s 上限，挂死的发送不会无限阻塞停机。
func sendBatch(ctx context.Context, sink Sink, b *ingestpb.Batch, n int, tenant *tenantState) {
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	var err error
	if as, ok := sink.(AckSink); ok {
		var ack *ingestpb.Ack
		ack, err = as.SendBatch(bctx, b)
		if err == nil && ack != nil && tenant != nil {
			tenant.Update(ack.Project, ack.Env, "ack")
		}
	} else {
		err = sink.Ingest(bctx, b)
	}
	cancel()
	if err != nil {
		metrics.IncAgentSendErrors()
		log.Printf("agent 上报失败（已丢弃该批 %d 条）: %v", n, err)
	}
}

// buildHeartbeat 组装 agent 状态心跳消息（含本机 IP 与自动识别到的多组件列表）。
func buildHeartbeat(cfg config.AgentConfig, disc DiscoveryResult, status, detail string, startedAt int64) *ingestpb.HeartbeatReq {
	proj, env := cfg.Project, cfg.Env
	dcs := make([]*ingestpb.DetectedComponent, 0, len(disc.Components))
	for _, c := range disc.Components {
		ps := make([]int32, 0, len(c.Ports))
		for _, p := range c.Ports {
			ps = append(ps, int32(p))
		}
		ips := c.IPs
		if len(ips) == 0 && c.IP != "" {
			ips = []string{c.IP}
		}
		cid := c.ID
		if cid == "" {
			cid = c.Name
		}
		dcs = append(dcs, &ingestpb.DetectedComponent{
			ComponentId: toValidUTF8(cid),
			Ip:          toValidUTF8(c.IP),
			Ips:         ips,
			Name:        toValidUTF8(c.Name),
			Role:        toValidUTF8(c.Role),
			Ports:       ps,
			Evidence:    toValidUTF8(c.Evidence),
		})
	}
	return &ingestpb.HeartbeatReq{
		AgentId:            toValidUTF8(cfg.AgentID),
		Host:               toValidUTF8(cfg.Host),
		Project:            toValidUTF8(proj),
		Env:                toValidUTF8(env),
		Iface:              toValidUTF8(cfg.Iface),
		Bpf:                toValidUTF8(cfg.BPF),
		Status:             status,
		StatusDetail:       toValidUTF8(detail),
		Version:            toValidUTF8(buildinfo.Version),
		LocalIps:           disc.LocalIPs,
		StartedAtMs:        startedAt,
		DetectedComponents: dcs,
	}
}

// toValidUTF8 把任意字节串规整为合法 UTF-8。proto3 的 string 字段在
// proto.Marshal 时校验 UTF-8：GBK/Latin-1 的 From 显示名等原始 SIP 字节会让
// 整批 marshal 失败，从而连累同批的流增量被重试后丢弃。无效字节替换为
// U+FFFD，其余可读内容保留；server 侧仍按 TEXT 存清洗后的原文。
// 清洗点放在 agent（wire 的生产侧）即可：server 收到的一定是合法 UTF-8，
// 无需在 grpc.go 再做防御性清洗。
func toValidUTF8(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

// feedRTPAgent 是媒体路径分流，口径与 pipeline.feedRTP 一致：
// RTCP 计入 other，解析失败计 dropped_parse，成功计 rtp 并喂流表。
func feedRTPAgent(pkt gopacket.Packet, udp *layers.UDP, ci gopacket.CaptureInfo, tbl *rtp.Table) {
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
	tbl.Feed(f.Src().String(), f.Dst().String(), int(udp.SrcPort), int(udp.DstPort), h, ci.Timestamp)
}

type dedupKey struct {
	srcIP   [4]byte
	dstIP   [4]byte
	srcPort uint16
	dstPort uint16
	ipID    uint16
	length  uint16
	hash    uint64
}

type dedupEntry struct {
	k  dedupKey
	ts time.Time
}

// anyPacketDeduper 消除 Linux "any" 伪网卡在 bridge/veth 路径上对同一 UDP 帧的重复投递：
// 仅当 50ms 窗口内出现完全相同的 (四元组 + IPv4 ID + 载荷长度 + 载荷哈希) 才视为副本，
// 真实重传与不同 RTP 包拥有不同 IPID/Seq，绝不会被误去重。
type anyPacketDeduper struct {
	window time.Duration
	limit  int
	ring   []dedupEntry
	seen   map[dedupKey]time.Time
}

func newAnyPacketDeduper(window time.Duration, limit int) *anyPacketDeduper {
	if window <= 0 {
		window = 50 * time.Millisecond
	}
	if limit <= 0 {
		limit = 4096
	}
	return &anyPacketDeduper{
		window: window,
		limit:  limit,
		ring:   make([]dedupEntry, 0, limit),
		seen:   make(map[dedupKey]time.Time, limit),
	}
}

func (d *anyPacketDeduper) seenRecently(pkt gopacket.Packet, udp *layers.UDP, now time.Time) bool {
	if udp == nil {
		return false
	}
	var k dedupKey
	k.srcPort = uint16(udp.SrcPort)
	k.dstPort = uint16(udp.DstPort)
	k.length = uint16(len(udp.Payload))
	if ip4, ok := pkt.NetworkLayer().(*layers.IPv4); ok {
		if len(ip4.SrcIP) >= 4 {
			copy(k.srcIP[:], ip4.SrcIP[:4])
		}
		if len(ip4.DstIP) >= 4 {
			copy(k.dstIP[:], ip4.DstIP[:4])
		}
		k.ipID = ip4.Id
	} else {
		h := fnv.New64a()
		if nl := pkt.NetworkLayer(); nl != nil {
			f := nl.NetworkFlow()
			_, _ = h.Write([]byte(f.Src().String() + ">" + f.Dst().String()))
		}
		_, _ = h.Write(udp.Payload)
		k.hash = h.Sum64()
	}
	if k.hash == 0 {
		h := fnv.New64a()
		_, _ = h.Write(udp.Payload)
		k.hash = h.Sum64()
	}
	cutoff := now.Add(-d.window)
	if last, ok := d.seen[k]; ok && now.Sub(last) <= d.window {
		return true
	}
	if len(d.ring) >= d.limit {
		for len(d.ring) > 0 && d.ring[0].ts.Before(cutoff) {
			old := d.ring[0]
			d.ring = d.ring[1:]
			if t, ok := d.seen[old.k]; ok && !t.After(old.ts) {
				delete(d.seen, old.k)
			}
		}
		if len(d.ring) >= d.limit {
			old := d.ring[0]
			d.ring = d.ring[1:]
			delete(d.seen, old.k)
		}
	}
	d.seen[k] = now
	d.ring = append(d.ring, dedupEntry{k: k, ts: now})
	// 避免长期运行 ring 底层数组只增不减
	if len(d.ring) == 0 && cap(d.ring) > d.limit*2 {
		d.ring = make([]dedupEntry, 0, d.limit)
	}
	_ = binary.BigEndian
	return false
}
