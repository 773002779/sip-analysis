package server

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

// TestEvidenceWriteAndShards：包经 grpcService.Send 落服务端证据环，
// 分片文件在 <dir>/<project>/<env>/<agent>/ 下。
func TestEvidenceWriteAndShards(t *testing.T) {
	dir := t.TempDir()
	st := openTestStore(t)
	cfg := testServerConfig()
	cfg.Evidence.Dir = filepath.Join(dir, "evidence")
	cfg.Evidence.RingBytes = 1 << 20
	cfg.Evidence.IngestRateLimitByteSec = 32 << 20
	cfg.Evidence.MaxOpenRings = 16
	rt := NewRuntime(st, cfg)
	defer rt.CloseEvidence()
	defer st.Close()

	svc := NewGRPC(rt).(*grpcService)
	data := make([]byte, 64)
	b := &ingestpb.Batch{AgentId: "kam1", Project: "p", Env: "e", Host: "h",
		Packets: []*ingestpb.PacketRecord{{TsUs: time.Now().UnixMicro(), OrigLen: uint32(len(data)), Data: data}}}
	if _, err := svc.Send(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	shard := filepath.Join(dir, "evidence", "p", "e", "kam1", "ring-0.pcap")
	fi, err := os.Stat(shard)
	if err != nil {
		t.Fatalf("证据分片应存在: %v", err)
	}
	if fi.Size() <= 24 {
		t.Fatal("分片应包含 pcap 头 + 数据包")
	}
}

// TestEvidenceDisabledIgnoresPackets：未配置 evidence.dir 时 packets 被忽略
//（不落盘、不报错），SIP/流统计照常。
func TestEvidenceDisabledIgnoresPackets(t *testing.T) {
	st := openTestStore(t)
	cfg := testServerConfig()
	rt := NewRuntime(st, cfg) // Evidence.Dir 留空
	defer st.Close()
	svc := NewGRPC(rt).(*grpcService)
	b := &ingestpb.Batch{AgentId: "kam1", Project: "p", Env: "e",
		Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 1, Raw: "INVITE x SIP/2.0\r\n\r\n"}},
		Packets: []*ingestpb.PacketRecord{{TsUs: 1, OrigLen: 8, Data: make([]byte, 8)}}}
	ack, err := svc.Send(context.Background(), b)
	if err != nil {
		t.Fatal(err)
	}
	if ack.Accepted != 2 {
		t.Fatalf("accepted=%d", ack.Accepted)
	}
	if rt.Evidence() != nil {
		t.Fatal("未配置 evidence 应为 nil")
	}
}

// TestEvidenceRateLimited：server 侧每 agent 限速——超限只丢包，SIP 照常入库。
func TestEvidenceRateLimited(t *testing.T) {
	dir := t.TempDir()
	st := openTestStore(t)
	cfg := testServerConfig()
	cfg.Evidence.Dir = filepath.Join(dir, "evidence")
	cfg.Evidence.RingBytes = 1 << 20
	cfg.Evidence.IngestRateLimitByteSec = 100 // 极低：每包 64B，最多放 1-2 个
	rt := NewRuntime(st, cfg)
	defer rt.CloseEvidence()
	defer st.Close()
	svc := NewGRPC(rt).(*grpcService)
	for i := 0; i < 5; i++ {
		b := &ingestpb.Batch{AgentId: "kam1", Project: "p", Env: "e",
			Packets: []*ingestpb.PacketRecord{{TsUs: time.Now().UnixMicro(), OrigLen: 64, Data: make([]byte, 64)}}}
		if _, err := svc.Send(context.Background(), b); err != nil {
			t.Fatal(err)
		}
	}
	// 全部丢也行（100B/s 桶只放 1 个），关键是不报错且信令路径可用。
	b := &ingestpb.Batch{AgentId: "kam1", Project: "p", Env: "e",
		Sip: []*ingestpb.SipRecord{{CallId: "c1", TsMs: 1, Raw: "INVITE x SIP/2.0\r\n\r\n"}}}
	if _, err := svc.Send(context.Background(), b); err != nil {
		t.Fatalf("限流后信令应照常入库: %v", err)
	}
}

// TestEvidenceLRUEviction：环数超过 max_open_rings 时最久未用的环被关闭，
// 再次写入会重建（懒建语义）。
func TestEvidenceLRUEviction(t *testing.T) {
	dir := t.TempDir()
	m := NewEvidenceManager(config.EvidenceConfig{
		Dir: filepath.Join(dir, "evidence"), RingBytes: 1 << 20,
		IngestRateLimitByteSec: 32 << 20, MaxOpenRings: 2,
	})
	defer m.Close()
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: 32, Length: 32}
	// 3 个 agent 轮流写：上限 2，第 3 个环建后最早的被关。
	agents := []string{"a", "b", "c", "a"}
	for _, ag := range agents {
		m.WritePacket("p", "e", ag, ci, make([]byte, 32), time.Now())
	}
	refs, err := m.ListAgents()
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 3 {
		t.Fatalf("目录枚举应有 3 个 agent：%+v", refs)
	}
}

// TestEvidenceShardFileTraversal：shardFile 拒绝路径穿越与非法 shard。
func TestEvidenceShardFileTraversal(t *testing.T) {
	dir := t.TempDir()
	m := NewEvidenceManager(config.EvidenceConfig{Dir: filepath.Join(dir, "evidence"), RingBytes: 1 << 20})
	if _, err := m.ShardFile("p", "e", "a", 2); err == nil {
		t.Fatal("shard=2 应被拒绝")
	}
	if _, err := m.ShardFile("p", "e", "..", 0); err == nil {
		t.Fatal("agent=.. 应被 sanitize/越界检查拒绝")
	}
	if _, err := m.ShardFile("p", "e", "a", 0); !os.IsNotExist(err) {
		t.Fatalf("不存在的分片应 ErrNotExist，got %v", err)
	}
	// 合法路径：建环后可打开。
	m.WritePacket("p", "e", "a", gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: 16, Length: 16}, make([]byte, 16), time.Now())
	m.Close()
	f, err := m.ShardFile("p", "e", "a", 0)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
}
