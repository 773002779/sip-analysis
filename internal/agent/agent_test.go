package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
	"siptrace/internal/pcapring"
	"siptrace/internal/testutil"
)

// fakeSink 记录收到的批次，供断言上报内容与批次数。
type fakeSink struct {
	mu      sync.Mutex
	batches []*ingestpb.Batch
	err     error
}

func (f *fakeSink) Ingest(ctx context.Context, b *ingestpb.Batch) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.batches = append(f.batches, b)
	return f.err
}

func (f *fakeSink) all() []*ingestpb.Batch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*ingestpb.Batch(nil), f.batches...)
}

// openPCAP 打开测试生成的 pcap 并返回 pcapgo 读源。
func openPCAP(t *testing.T, path string) *pcapgo.Reader {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	h, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestRunSendsSIPAndStreams(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "in.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, []testutil.UDPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060,
		Payload: []byte("INVITE sip:200@10.0.0.2 SIP/2.0\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"),
		Ts:      time.Unix(1700000000, 0),
	}}); err != nil {
		t.Fatal(err)
	}
	h := openPCAP(t, pcapPath)

	ring, err := pcapring.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	sink := &fakeSink{}
	cfg := config.AgentConfig{AgentID: "kam1", Host: "h", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20}
	if err := Run(context.Background(), cfg, h, ring, sink); err != nil {
		t.Fatal(err)
	}
	var sipRecords int
	for _, b := range sink.all() {
		if b.AgentId != "kam1" {
			t.Fatalf("batch agent=%q", b.AgentId)
		}
		sipRecords += len(b.Sip)
	}
	if sipRecords != 1 {
		t.Fatalf("应上报 1 条 SIP，got %d", sipRecords)
	}
}

// TestRunSendsStreamDeltas 验证 RTP 包入流表、读尽时 Drain 成 StreamDelta 上报。
func TestRunSendsStreamDeltas(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "rtp.pcap")
	// 12 字节 RTP 头（V=2、PT=0、seq=1、ssrc=1）+ 1 字节载荷。
	rtpPayload := []byte{0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xaa}
	if err := testutil.WriteRTPPCAP(pcapPath, []testutil.RTPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 40000, DstPort: 40002,
		Payload: rtpPayload,
	}}); err != nil {
		t.Fatal(err)
	}
	h := openPCAP(t, pcapPath)

	ring, err := pcapring.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	sink := &fakeSink{}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20}
	if err := Run(context.Background(), cfg, h, ring, sink); err != nil {
		t.Fatal(err)
	}
	var deltas []*ingestpb.StreamDelta
	for _, b := range sink.all() {
		deltas = append(deltas, b.Streams...)
	}
	if len(deltas) != 1 {
		t.Fatalf("应上报 1 条流增量，got %d", len(deltas))
	}
	d := deltas[0]
	if d.SrcIp != "10.0.0.1" || d.DstIp != "10.0.0.2" || d.SrcPort != 40000 || d.DstPort != 40002 || d.Ssrc != 1 || d.Packets != 1 {
		t.Fatalf("流增量字段不符: %+v", d)
	}
}

func TestRunFlushesOnCancel(t *testing.T) {
	dir := t.TempDir()
	ring, err := pcapring.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	sink := &fakeSink{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // 立即取消：读循环顶部检查点应直接收尾返回
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20}
	if err := Run(ctx, cfg, &blockingSource{}, ring, sink); err != nil {
		t.Fatalf("取消应干净返回，got %v", err)
	}
}

// blockingSource 在取消检查点之后才被读到；返回 io.EOF 表示读尽。
type blockingSource struct{}

func (blockingSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	time.Sleep(5 * time.Millisecond)
	return nil, gopacket.CaptureInfo{}, io.EOF
}
