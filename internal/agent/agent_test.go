package agent

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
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

// manyInvites 生成 n 条 Call-ID 各异的 INVITE，用于制造多批流量。
func manyInvites(n int) []testutil.UDPPacket {
	out := make([]testutil.UDPPacket, 0, n)
	for i := 0; i < n; i++ {
		raw := "INVITE sip:200@10.0.0.2 SIP/2.0\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\nCall-ID: c" + strconv.Itoa(i) +
			"\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
		out = append(out, testutil.UDPPacket{
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060,
			Payload: []byte(raw), Ts: time.Unix(100+int64(i), 0),
		})
	}
	return out
}

// countingSource 统计成功读取的包数，读满 total 后关闭 all，
// 供测试确认主循环已消费完全部包（即没有卡在入队处）。
type countingSource struct {
	inner gopacket.PacketDataSource
	total int
	n     int
	all   chan struct{}
}

func (s *countingSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := s.inner.ReadPacketData()
	if err == nil {
		s.n++
		if s.n == s.total {
			close(s.all)
		}
	}
	return data, ci, err
}

// blockingSink 模拟慢上报端：记录批次后一直阻塞，直到 release 关闭或 ctx 结束。
type blockingSink struct {
	mu      sync.Mutex
	batches []*ingestpb.Batch
	release chan struct{}
}

func (s *blockingSink) Ingest(ctx context.Context, b *ingestpb.Batch) error {
	s.mu.Lock()
	s.batches = append(s.batches, b)
	s.mu.Unlock()
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *blockingSink) all() []*ingestpb.Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*ingestpb.Batch(nil), s.batches...)
}

// TestRunDropsWhenQueueFull 钉住“队列满不阻塞抓包”语义：
// 慢 Sink 占住唯一队列槽后，主循环仍须读完全部包（否则会卡在入队），
// 阈值路径产生的多余批次被丢弃，最终至少有一批送达且送达批数受限。
func TestRunDropsWhenQueueFull(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "many.pcap")
	const total = 500 // 5 个满 100 条的阈值批
	if err := testutil.WriteSIPPCAP(pcapPath, manyInvites(total)); err != nil {
		t.Fatal(err)
	}
	src := &countingSource{inner: openPCAP(t, pcapPath), total: total, all: make(chan struct{})}

	release := make(chan struct{})
	slow := &blockingSink{release: release}
	// QueueSize=1：1 个在途 + 1 个槽位，其余批次必被丢弃。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 1, QueueSize: 1, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, src, nil, slow) }()

	select {
	case <-src.all:
		// 全部包已读入：入队未阻塞主循环（阻塞时不可能读满 total 个包）。
	case <-time.After(time.Second):
		close(release)
		t.Fatal("队列满时 Run 主循环被阻塞：未能读完全部包")
	}
	close(release) // 放行慢 Sink，让收尾完成

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("队列满不应导致非超时错误：%v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("释放慢 Sink 后 Run 仍未返回")
	}

	got := len(slow.all())
	if got == 0 {
		t.Fatal("慢 Sink 至少应收到一批（满队列的首批不能被丢弃）")
	}
	// 1 个在途 + 1 个缓冲槽：送达批数不可能超过 2，其余 3 批必须走丢弃路径。
	if got > 2 {
		t.Fatalf("QueueSize=1 时送达批数应 ≤2，got %d（丢弃路径未生效）", got)
	}
}

// holdAfterSource 在第 at 个包被 Run 处理完后阻塞，直到 hold 关闭，
// 把 BatchMs ticker 排除在证据之外（测试期间不可能到期）。
type holdAfterSource struct {
	inner gopacket.PacketDataSource
	n, at int
	hold  chan struct{}
}

func (s *holdAfterSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.n >= s.at {
		<-s.hold
	}
	data, ci, err := s.inner.ReadPacketData()
	if err == nil {
		s.n++
	}
	return data, ci, err
}

// signalSink 记录批次并向 ch 发通知，供测试在 Run 尚未结束时观察上报。
type signalSink struct {
	mu      sync.Mutex
	batches []*ingestpb.Batch
	ch      chan *ingestpb.Batch
}

func (s *signalSink) Ingest(_ context.Context, b *ingestpb.Batch) error {
	s.mu.Lock()
	s.batches = append(s.batches, b)
	s.mu.Unlock()
	select {
	case s.ch <- b:
	default:
	}
	return nil
}

func (s *signalSink) all() []*ingestpb.Batch {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*ingestpb.Batch(nil), s.batches...)
}

// TestRunFlushesOnSIPThreshold 验证满 100 条 SIP 立即发批，不依赖 BatchMs。
// BatchMs=60s 使 ticker 在测试时间内不可能触发；source 在第 100 个包处理后
// 阻塞，此时 sink 若已收到 100 条批次，就只能是阈值路径。
func TestRunFlushesOnSIPThreshold(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "hundred.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, manyInvites(sipBatchFlush)); err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	var holdOnce sync.Once
	open := func() { holdOnce.Do(func() { close(hold) }) }
	defer open()

	src := &holdAfterSource{inner: openPCAP(t, pcapPath), at: sipBatchFlush, hold: hold}
	sink := &signalSink{ch: make(chan *ingestpb.Batch, 8)}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20}

	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), cfg, src, nil, sink) }()

	select {
	case b := <-sink.ch:
		if got := len(b.Sip); got != sipBatchFlush {
			t.Fatalf("阈值批应含 %d 条 SIP，got %d", sipBatchFlush, got)
		}
	case <-time.After(2 * time.Second):
		open()
		t.Fatal("100 条 SIP 未立即发批（BatchMs=60s，ticker 不可能触发）")
	}
	open() // 放行 source 读尽，Run 收尾

	if err := <-done; err != nil {
		t.Fatalf("EOF 收尾应返回 nil，got %v", err)
	}
	if n := len(sink.all()); n != 1 {
		t.Fatalf("阈值批已清空 pending，收尾不应再发批；got %d 批", n)
	}
}

// errAfterSource 成功返回给定包后，稳定返回给定错误（非 EOF）。
type errAfterSource struct {
	pkts [][]byte
	cis  []gopacket.CaptureInfo
	i    int
	err  error
}

func (s *errAfterSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.i >= len(s.pkts) {
		return nil, gopacket.CaptureInfo{}, s.err
	}
	data, ci := s.pkts[s.i], s.cis[s.i]
	s.i++
	return data, ci, nil
}

// TestRunPropagatesReadError 验证非 EOF 读错误如实返回，且读错误前缓冲的
// SIP 记录在收尾批中仍然送达（不吞错误，也不丢已采集数据）。
func TestRunPropagatesReadError(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "two.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, manyInvites(2)); err != nil {
		t.Fatal(err)
	}
	h := openPCAP(t, pcapPath)
	var pkts [][]byte
	var cis []gopacket.CaptureInfo
	for {
		data, ci, err := h.ReadPacketData()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		pkts = append(pkts, data)
		cis = append(cis, ci)
	}

	sentinel := errors.New("pcap 读取损坏")
	src := &errAfterSource{pkts: pkts, cis: cis, err: sentinel}
	sink := &fakeSink{}
	// BatchMs 取大值：只允许收尾批，读错误路径负责 flush。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20}
	err := Run(context.Background(), cfg, src, nil, sink)
	if !errors.Is(err, sentinel) {
		t.Fatalf("读错误应原样返回，got %v", err)
	}
	var recs []*ingestpb.SipRecord
	for _, b := range sink.all() {
		recs = append(recs, b.Sip...)
	}
	if len(recs) != 2 {
		t.Fatalf("读错误前缓冲的 2 条 SIP 应在收尾批送达，got %d", len(recs))
	}
}
