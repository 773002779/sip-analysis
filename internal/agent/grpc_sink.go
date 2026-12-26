// Package agent 是采集侧：抓包/回放 → 解析 → 有界队列 → Sink 批量上报。
package agent

import (
	"context"
	"fmt"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"siptrace/internal/ingestpb"
)

// 单批上报的重试参数：共 3 次尝试，失败间隔 200ms、400ms。
const (
	sinkAttempts    = 3
	sinkBaseBackoff = 200 * time.Millisecond
	// sinkAttemptTimeout 是单次 RPC 的上限：server 接受 TCP 却不应答时，
	// 单次尝试也不会挂死（整批仍由调用方的 5s 脱离取消 ctx 兜底）。
	sinkAttemptTimeout = 2 * time.Second
)

// GRPCSink 把批次发给 server。某批失败时按 200ms→400ms 退避重试（最多 3 次），
// 仍失败则把错误交给调用方计数——不阻塞抓包主循环，也不丢后续批次。
type GRPCSink struct {
	conn *grpc.ClientConn
	cli  ingestpb.IngestClient
}

// DialSink 创建到 server 的 gRPC 客户端。grpc.NewClient 惰性建连，
// 首次 RPC 时才真正拨号（连接错误在 Ingest 中暴露并走重试）。
// 明文传输：M3 为内网部署，客户端使用 insecure 凭据且不做 TLS 校验；
// 生产环境应依赖网络隔离，或在后续版本引入 TLS/mTLS。
func DialSink(addr string) (*GRPCSink, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, fmt.Errorf("连接 server %s 失败: %w", addr, err)
	}
	return &GRPCSink{conn: conn, cli: ingestpb.NewIngestClient(conn)}, nil
}

// Ingest 上报一个批次；仅在两次尝试之间退避，最后一次失败立即返回，
// 等待期间响应 ctx 取消（调用方停机时无需等满退避）。
func (s *GRPCSink) Ingest(ctx context.Context, b *ingestpb.Batch) error {
	_, err := s.SendBatch(ctx, b)
	return err
}

// SendBatch 上报一个批次并返回服务端 Ack（含控制台覆盖后的生效 project/env）。
func (s *GRPCSink) SendBatch(ctx context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error) {
	var ack *ingestpb.Ack
	var err error
	backoff := sinkBaseBackoff
	for attempt := 0; attempt < sinkAttempts; attempt++ {
		actx, cancel := context.WithTimeout(ctx, sinkAttemptTimeout)
		ack, err = s.cli.Send(actx, b)
		cancel()
		if err == nil {
			return ack, nil
		}
		if attempt == sinkAttempts-1 {
			break // 最后一次失败：不再退避，直接交给调用方
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
	}
	return nil, fmt.Errorf("上报失败（%d 次重试）: %w", sinkAttempts, err)
}

// Heartbeat 上报一次 agent 状态与本机自识别结果，并返回服务端生效的 (project, env)。
func (s *GRPCSink) Heartbeat(ctx context.Context, req *ingestpb.HeartbeatReq) (*ingestpb.HeartbeatAck, error) {
	hctx, cancel := context.WithTimeout(ctx, sinkAttemptTimeout)
	defer cancel()
	return s.cli.Heartbeat(hctx, req)
}

// Close 关闭底层连接。
func (s *GRPCSink) Close() error { return s.conn.Close() }
