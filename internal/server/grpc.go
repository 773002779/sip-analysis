package server

import (
	"context"
	"time"

	"github.com/google/gopacket"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/store"
)

type grpcService struct {
	ingestpb.UnimplementedIngestServer
	rt *Runtime
}

// NewGRPC 返回 gRPC 上报服务实现。hop 一律取自 batch.agent_id：
// 服务器以连接的 agent 身份为准，不信任载荷内的任何 hop。
func NewGRPC(rt *Runtime) ingestpb.IngestServer { return &grpcService{rt: rt} }

// Send 校验 agent_id/project/env、按需登记 agent 主机名，并把批次转换为
// store 行后交给 Runtime.Ingest（同步写 SQLite；M3 规模下可接受）。
// M8：Batch.packets 在 SIP/流落库之外写入服务端证据环（未配置 evidence 段
// 时忽略）；包的上送尽力而为，限流丢弃不影响本批信令与流统计的 Ack。
func (g *grpcService) Send(ctx context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error) {
	if err := config.ValidateAgentID(b.GetAgentId()); err != nil {
		return nil, err
	}
	if err := config.ValidateTenantName("project", b.GetProject()); err != nil {
		return nil, err
	}
	if err := config.ValidateTenantName("env", b.GetEnv()); err != nil {
		return nil, err
	}
	if b.GetHost() != "" {
		if err := g.rt.st.UpsertAgent(b.GetProject(), b.GetEnv(), b.GetAgentId(), b.GetHost(), time.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	if err := g.rt.Ingest(b.GetAgentId(), b.GetProject(), b.GetEnv(), sipRecordsToRows(b.GetSip()), deltasToRows(b.GetStreams()), time.Now()); err != nil {
		return nil, err
	}
	// 包落服务端证据环：每 agent 一对分片轮转，写入失败/限流不影响 Ack
	//（包上送尽力而为，本地环是唯一可靠副本）。
	if ev := g.rt.Evidence(); ev != nil && len(b.GetPackets()) > 0 {
		now := time.Now()
		for _, p := range b.GetPackets() {
			ts := time.UnixMicro(p.GetTsUs())
			ev.WritePacket(b.GetProject(), b.GetEnv(), b.GetAgentId(),
				gopacket.CaptureInfo{Timestamp: ts, CaptureLength: len(p.GetData()), Length: int(p.GetOrigLen())},
				p.GetData(), now)
		}
	}
	// 与 proto 注释一致：按收到的记录数计（去重/畸形行丢弃不影响计数）。
	return &ingestpb.Ack{Accepted: int64(len(b.GetSip()) + len(b.GetStreams()) + len(b.GetPackets()))}, nil
}

// sipRecordsToRows 把 pb 信令记录转换为 store 行。Hop 不在此填写，
// 由 Runtime.Ingest 统一覆盖为服务器认定的 agent_id。
func sipRecordsToRows(in []*ingestpb.SipRecord) []store.MsgRow {
	out := make([]store.MsgRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.MsgRow{CallID: r.GetCallId(), Ts: r.GetTsMs(), Method: r.GetMethod(),
			Status: r.GetStatus(), IsRequest: r.GetIsRequest(), SrcIP: r.GetSrcIp(),
			DstIP: r.GetDstIp(), DstPort: int(r.GetDstPort()), Raw: r.GetRaw()})
	}
	return out
}

// deltasToRows 把 pb 跳流增量转换为 store 行（宽类型 int32 → int 显式转换）。
func deltasToRows(in []*ingestpb.StreamDelta) []store.HopStreamRow {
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
