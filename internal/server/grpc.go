package server

import (
	"context"
	"errors"
	"fmt"
	"time"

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

// maxAgentIDLen 是 agent_id 的最大字节长度：它同时是落库的 hop 名与 Web 展示
// 值，限制长度避免畸形客户端写入超长键。
const maxAgentIDLen = 64

// validateAgentID 校验 agent_id：非空、长度 ≤ 64、字符集 [A-Za-z0-9._-]。
// 返回中文错误，便于采集侧直接定位配置问题。
func validateAgentID(id string) error {
	if id == "" {
		return errors.New("agent_id 为空")
	}
	if len(id) > maxAgentIDLen {
		return fmt.Errorf("agent_id 过长（%d 字节，最多 %d）", len(id), maxAgentIDLen)
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' {
			continue
		}
		return fmt.Errorf("agent_id 含非法字符 %q（仅允许字母、数字、'.'、'_'、'-'）", string(c))
	}
	return nil
}

// Send 校验 agent_id、按需登记 agent 主机名，并把批次转换为 store 行后
// 交给 Runtime.Ingest（同步写 SQLite；M3 规模下可接受）。
func (g *grpcService) Send(ctx context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error) {
	if err := validateAgentID(b.GetAgentId()); err != nil {
		return nil, err
	}
	if b.GetHost() != "" {
		if err := g.rt.st.UpsertAgent(b.GetAgentId(), b.GetHost(), time.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	if err := g.rt.Ingest(b.GetAgentId(), sipRecordsToRows(b.GetSip()), deltasToRows(b.GetStreams()), time.Now()); err != nil {
		return nil, err
	}
	// 与 proto 注释一致：按收到的记录数计（去重/畸形行丢弃不影响计数）。
	return &ingestpb.Ack{Accepted: int64(len(b.GetSip()) + len(b.GetStreams()))}, nil
}

// sipRecordsToRows 把 pb 信令记录转换为 store 行。Hop 不在此填写，
// 由 Runtime.Ingest 统一覆盖为服务器认定的 agent_id。
func sipRecordsToRows(in []*ingestpb.SipRecord) []store.MsgRow {
	out := make([]store.MsgRow, 0, len(in))
	for _, r := range in {
		out = append(out, store.MsgRow{CallID: r.GetCallId(), Ts: r.GetTsMs(), Method: r.GetMethod(),
			Status: r.GetStatus(), IsRequest: r.GetIsRequest(), SrcIP: r.GetSrcIp(), Raw: r.GetRaw()})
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
