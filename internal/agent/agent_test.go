package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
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
	var sipRecords []*ingestpb.SipRecord
	for _, b := range sink.all() {
		if b.AgentId != "kam1" {
			t.Fatalf("batch agent=%q", b.AgentId)
		}
		if b.SentAtMs <= 0 {
			t.Fatalf("批次 SentAtMs 应为正数，got %d", b.SentAtMs)
		}
		sipRecords = append(sipRecords, b.Sip...)
	}
	if len(sipRecords) != 1 {
		t.Fatalf("应上报 1 条 SIP，got %d", len(sipRecords))
	}
	rec := sipRecords[0]
	if rec.CallId != "c1" || rec.Method != "INVITE" || !rec.IsRequest {
		t.Fatalf("SIP 记录字段不符: %+v", rec)
	}
	if rec.SrcIp != "10.0.0.1" {
		t.Fatalf("SrcIp=%q，应为 10.0.0.1", rec.SrcIp)
	}
	if !strings.Contains(rec.Raw, "INVITE") {
		t.Fatalf("Raw 应包含 INVITE: %q", rec.Raw)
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

// ctxErrSink 记录每次上报时 ctx.Err()，用于验证收尾批次未使用已取消的 ctx。
type ctxErrSink struct {
	mu      sync.Mutex
	errs    []error
	batches []*ingestpb.Batch
}

func (s *ctxErrSink) Ingest(ctx context.Context, b *ingestpb.Batch) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, ctx.Err())
	s.batches = append(s.batches, b)
	return nil
}

// eofCancelSource 首次返回一条 SIP 包，第二次读取时取消 ctx 并返回 io.EOF，
// 模拟“收尾时父 ctx 已被取消”的停机路径。
type eofCancelSource struct {
	data   []byte
	ci     gopacket.CaptureInfo
	cancel context.CancelFunc
	n      int
}

func (s *eofCancelSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	s.n++
	if s.n == 1 {
		return s.data, s.ci, nil
	}
	s.cancel()
	return nil, gopacket.CaptureInfo{}, io.EOF
}

// TestShutdownSendUsesLiveContext 验证收尾批次用脱离取消的 ctx 发送：
// 即使读尽时父 ctx 已被取消，sink 观察到的 ctx.Err() 也必须为 nil。
func TestShutdownSendUsesLiveContext(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "in.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, []testutil.UDPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060,
		Payload: []byte("INVITE sip:200@10.0.0.2 SIP/2.0\r\nCall-ID: c1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"),
		Ts:      time.Unix(1700000000, 0),
	}}); err != nil {
		t.Fatal(err)
	}
	h := openPCAP(t, pcapPath)
	data, ci, err := h.ReadPacketData()
	if err != nil {
		t.Fatal(err)
	}

	ring, err := pcapring.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()

	ctx, cancel := context.WithCancel(context.Background())
	src := &eofCancelSource{data: data, ci: ci, cancel: cancel}
	sink := &ctxErrSink{}
	// BatchMs 取大值，确保只有收尾时的一批，避免 ticker 提前发批。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 1000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20}
	if err := Run(ctx, cfg, src, ring, sink); err != nil {
		t.Fatalf("EOF 收尾应返回 nil，got %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.batches) != 1 {
		t.Fatalf("应上报 1 批（收尾批），got %d", len(sink.batches))
	}
	if len(sink.batches[0].Sip) != 1 {
		t.Fatalf("收尾批应含 1 条 SIP，got %d", len(sink.batches[0].Sip))
	}
	for i, e := range sink.errs {
		if e != nil {
			t.Fatalf("第 %d 批上报 ctx 已失效: %v（收尾必须脱离取消）", i, e)
		}
	}
}

// TestRunValidatesConfig 验证 BatchMs/QueueSize/StreamIntervalSec 非正数时
// 在启动前返回中文错误，避免 time.NewTicker 崩溃或无缓冲队列静默丢弃。
func TestRunValidatesConfig(t *testing.T) {
	base := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1}
	cases := []struct {
		name string
		cfg  config.AgentConfig
		want string
	}{
		{"batch_ms", func() config.AgentConfig { c := base; c.BatchMs = 0; return c }(), "batch_ms"},
		{"queue_size", func() config.AgentConfig { c := base; c.QueueSize = 0; return c }(), "queue_size"},
		{"stream_interval_sec", func() config.AgentConfig { c := base; c.StreamIntervalSec = 0; return c }(), "stream_interval_sec"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := Run(context.Background(), tc.cfg, &blockingSource{}, nil, &fakeSink{})
			if err == nil {
				t.Fatalf("%s=0 应返回错误", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误应包含 %q，got %v", tc.want, err)
			}
		})
	}
}
