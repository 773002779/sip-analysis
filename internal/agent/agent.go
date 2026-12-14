// Package agent 是采集侧：抓包/回放 → SIP/RTP 解析 → 有界批次队列 → Sink 上报。
// 不落库、不跑规则——诊断全部在 server 侧完成。
package agent

import (
	"context"
	"errors"
	"io"
	"log"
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
func Run(ctx context.Context, cfg config.AgentConfig, src gopacket.PacketDataSource, ring *pcapring.Ring, sink Sink) error {
	if cfg.AgentID == "" {
		return errors.New("agent_id 为空")
	}
	tbl := rtp.NewTable()
	queue := make(chan *ingestpb.Batch, cfg.QueueSize)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		// 单批上报失败只计数并丢弃该批，不终止抓包/后续批次。
		for b := range queue {
			if err := sink.Ingest(ctx, b); err != nil {
				metrics.IncAgentSendErrors()
				log.Printf("agent 上报失败（已丢弃该批 %d 条）: %v", len(b.Sip)+len(b.Streams), err)
			}
		}
	}()

	var pending []*ingestpb.SipRecord
	// enqueue 把当前待发 SIP 与新流增量打包入队；无内容时直接返回。
	// 非阻塞入队：队列满则丢弃该批并计数，抓包线程继续。
	enqueue := func(streams []*ingestpb.StreamDelta) {
		if len(pending) == 0 && len(streams) == 0 {
			return
		}
		b := &ingestpb.Batch{
			AgentId: cfg.AgentID, Host: cfg.Host,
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
	// shutdown 统一收尾：Drain 流表并连同残留 SIP 发最后一批，关闭队列后
	// 等发送 goroutine 退出（单批重试耗尽即返回，不会无限等待）。
	shutdown := func() {
		drainStreams()
		close(queue)
		wg.Wait()
	}

	batchTicker := time.NewTicker(time.Duration(cfg.BatchMs) * time.Millisecond)
	defer batchTicker.Stop()
	streamTicker := time.NewTicker(time.Duration(cfg.StreamIntervalSec) * time.Second)
	defer streamTicker.Stop()

	for {
		// 非阻塞检查点：live 读超时唤醒后在此响应取消与定时上报。
		select {
		case <-ctx.Done():
			shutdown()
			return nil
		case <-batchTicker.C:
			enqueue(nil) // 定时把全部待发 SIP 发一批
		case <-streamTicker.C:
			drainStreams()
		default:
		}

		data, ci, err := src.ReadPacketData()
		if errors.Is(err, capture.ErrReadTimeout) {
			continue // live 读超时：回到 select 检查取消
		}
		if errors.Is(err, io.EOF) { // 回放读尽
			shutdown()
			return nil
		}
		if err != nil { // 截断/损坏等读错误：收尾后如实返回
			shutdown()
			return err
		}
		if ring != nil {
			if werr := ring.WritePacket(ci, data); werr != nil {
				// 证据环写失败不阻断采集：解析与上报继续。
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
			feedRTPAgent(pkt, udp, ci, tbl)
			continue
		}
		m, perr := sip.Parse(udp.Payload)
		if perr != nil {
			metrics.IncPackets("other") // 5060 上非 SIP/畸形：归入 other
			continue
		}
		metrics.IncPackets("sip")
		srcIP := ""
		if nl := pkt.NetworkLayer(); nl != nil {
			srcIP = nl.NetworkFlow().Src().String()
		}
		pending = append(pending, &ingestpb.SipRecord{
			CallId: m.CallID, TsMs: ci.Timestamp.UnixMilli(),
			Method: m.Method, Status: m.Status, IsRequest: m.IsRequest,
			SrcIp: srcIP, Raw: m.Raw,
		})
		if len(pending) >= sipBatchFlush {
			enqueue(nil) // 满 100 条立即发一批，不等 ticker
		}
	}
}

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
