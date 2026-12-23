// Package agent 是采集侧：抓包/回放 → SIP/RTP 解析 → 有界批次队列 → Sink 上报。
// 不落库、不跑规则——诊断全部在 server 侧完成。
package agent

import (
	"context"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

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
	tbl := rtp.NewTable()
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
			sendBatch(ctx, sink, b, len(b.Sip)+len(b.Streams))
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 包批独立发送循环：与 SIP/流批互不阻塞——1MB 级包批的失败重试
		// 不能连累信令送达（信令与诊断结论永不受包通道影响）。
		for b := range pktQueue {
			sendBatch(ctx, sink, b, len(b.Packets))
		}
	}()

	var pending []*ingestpb.SipRecord
	var pendingPackets []*ingestpb.PacketRecord
	pendingPacketBytes := 0
	packetTicker := time.NewTicker(200 * time.Millisecond)
	defer packetTicker.Stop()
	// enqueue 把当前待发 SIP 与新流增量打包入队；无内容时直接返回。
	// 非阻塞入队：队列满则丢弃该批并计数，抓包线程继续。
	enqueue := func(streams []*ingestpb.StreamDelta) {
		if len(pending) == 0 && len(streams) == 0 {
			return
		}
		b := &ingestpb.Batch{
			AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
			Project: toValidUTF8(cfg.Project), Env: toValidUTF8(cfg.Env),
			SentAtMs: time.Now().UnixMilli(), Sip: pending, Streams: streams,
		}
		pending = nil
		select {
		case queue <- b:
			metrics.IncAgentBatches()
		default:
			metrics.IncAgentDroppedBatches()
			log.Printf("agent 发送队列已满，丢弃一批（%d 条）", len(b.Sip)+len(b.Streams))
		}
		metrics.SetAgentQueueDepth(len(queue))
	}
	// enqueuePackets 把当前包批入独立通道；闸门两道：出口令牌桶在入批时
	// 按字节扣，超限的包不入批（本地环保留）；通道满丢整批并计数。
	enqueuePackets := func() {
		if len(pendingPackets) == 0 {
			return
		}
		b := &ingestpb.Batch{
			AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
			Project: toValidUTF8(cfg.Project), Env: toValidUTF8(cfg.Env),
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
	// drainStreams 取走并清空流表，转成 StreamDelta 随当前待发 SIP 一起上报。
	drainStreams := func() {
		stats := tbl.Drain()
		ds := make([]*ingestpb.StreamDelta, 0, len(stats))
		for _, s := range stats {
			ds = append(ds, &ingestpb.StreamDelta{
				SrcIp: s.SrcIP, DstIp: s.DstIP,
				SrcPort: int32(s.SrcPort), DstPort: int32(s.DstPort), Ssrc: s.SSRC,
				Packets: int32(s.Packets), Lost: int32(s.Lost), Reordered: int32(s.Reordered),
				MaxJitterMs: s.MaxJitterMs, AvgJitterMs: s.AvgJitterMs,
				FirstTsMs: s.FirstTs, LastTsMs: s.LastTs,
			})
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
		if ring != nil {
			if werr := ring.WritePacket(ci, data); werr != nil {
				// 证据环写失败不阻断采集：解析与上报继续。
			}
		}
		// 包上送：写本地环之后、分类之前。copy 在 addPacket 内做。
		addPacket(data, ci.Timestamp.UnixMicro(), uint32(ci.Length))
		pkt := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.NoCopy)
		udpLayer := pkt.Layer(layers.LayerTypeUDP)
		if udpLayer == nil {
			metrics.IncPackets("other") // 非 UDP 载荷：既非信令也非媒体
			continue
		}
		udp, _ := udpLayer.(*layers.UDP)
		if udp.SrcPort != 5060 && udp.DstPort != 5060 {
			feedRTPAgent(pkt, udp, ci, tbl)
			continue
		}
		m, perr := sip.Parse(udp.Payload)
		if perr != nil {
			metrics.IncPackets("other") // 5060 上非 SIP/畸形：归入 other
			continue
		}
		metrics.IncPackets("sip")
		srcIP, dstIP := "", ""
		if nl := pkt.NetworkLayer(); nl != nil {
			f := nl.NetworkFlow()
			srcIP, dstIP = f.Src().String(), f.Dst().String()
		}
		pending = append(pending, &ingestpb.SipRecord{
			CallId: toValidUTF8(m.CallID), TsMs: ci.Timestamp.UnixMilli(),
			Method: toValidUTF8(m.Method), Status: toValidUTF8(m.Status), IsRequest: m.IsRequest,
			SrcIp: toValidUTF8(srcIP), DstIp: toValidUTF8(dstIP), DstPort: int32(udp.DstPort),
			Raw: toValidUTF8(m.Raw),
		})
		if len(pending) >= sipBatchFlush {
			enqueue(nil) // 满 100 条立即发一批，不等 ticker
		}
	}
}

// sendBatch 上送一个批次：失败计数并丢弃，不终止抓包/后续批次。
// 每批都用脱离取消的 ctx：收尾时父 ctx 已取消，仍要把最后一批送达；
// 同时保留 5s 上限，挂死的发送不会无限阻塞停机。
func sendBatch(ctx context.Context, sink Sink, b *ingestpb.Batch, n int) {
	bctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sendTimeout)
	err := sink.Ingest(bctx, b)
	cancel()
	if err != nil {
		metrics.IncAgentSendErrors()
		log.Printf("agent 上报失败（已丢弃该批 %d 条）: %v", n, err)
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
