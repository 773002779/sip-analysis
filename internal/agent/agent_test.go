package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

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

// counterValue 从默认注册表读取指定 Counter 的当前值。agent 指标是进程级
// 全局状态，测试只能断言运行前后的增量，不能假设绝对初值。
func counterValue(t *testing.T, name string) float64 {
	t.Helper()
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("采集指标失败: %v", err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			if c := m.GetCounter(); c != nil {
				return c.GetValue()
			}
		}
	}
	t.Fatalf("未找到 Counter %s", name)
	return 0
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
	cfg := config.AgentConfig{AgentID: "kam1", Host: "h", Project: "demo", Env: "lab",
		BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
	batchesBefore := counterValue(t, "siptrace_agent_batches_total")
	if err := Run(context.Background(), cfg, h, ring, sink); err != nil {
		t.Fatal(err)
	}
	// F3：收尾批经 enqueue 入队时必须调用 IncAgentBatches。
	if delta := counterValue(t, "siptrace_agent_batches_total") - batchesBefore; delta < 1 {
		t.Fatalf("正常入队应递增 siptrace_agent_batches_total，delta=%v", delta)
	}
	var sipRecords []*ingestpb.SipRecord
	for _, b := range sink.all() {
		if b.AgentId != "kam1" {
			t.Fatalf("batch agent=%q", b.AgentId)
		}
		if b.SentAtMs <= 0 {
			t.Fatalf("批次 SentAtMs 应为正数，got %d", b.SentAtMs)
		}
		if b.Project != "demo" || b.Env != "lab" {
			t.Fatalf("批次租户应为 demo/lab，got %q/%q", b.Project, b.Env)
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

// TestRunSanitizesNonUTF8SIP C2 回归：GBK 的 From 显示名（无效 UTF-8）不得
// 让整批 proto.Marshal 失败。agent 必须清洗所有字符串字段，记录仍会上报。
func TestRunSanitizesNonUTF8SIP(t *testing.T) {
	// GBK「赵」= 0xD5 0xD4；放在 From 显示名里，Call-ID 保持 ASCII。
	payload := []byte("INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
		"From: \"\xd5\xd4\" <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>\r\nCall-ID: c-gbk\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	if utf8.Valid(payload) {
		t.Fatal("夹具必须包含非法 UTF-8 字节")
	}
	// 先证明未清洗的原始字段确实会让 proto.Marshal 失败（问题存在）。
	if _, err := proto.Marshal(&ingestpb.Batch{AgentId: "kam1", Sip: []*ingestpb.SipRecord{{
		CallId: "c-gbk", Raw: string(payload), SrcIp: "10.0.0.1",
	}}}); err == nil {
		t.Fatal("未清洗的原始 SIP 应无法 marshal（夹具未覆盖 C2 场景）")
	}

	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "gbk.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, []testutil.UDPPacket{{
		SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 5060, DstPort: 5060,
		Payload: payload, Ts: time.Unix(1700000000, 0),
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
	cfg := config.AgentConfig{AgentID: "kam1", Host: "h", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
	if err := Run(context.Background(), cfg, h, ring, sink); err != nil {
		t.Fatal(err)
	}

	var rec *ingestpb.SipRecord
	for _, b := range sink.all() {
		if _, err := proto.Marshal(b); err != nil {
			t.Fatalf("清洗后批次仍无法 marshal: %v", err)
		}
		for _, r := range b.Sip {
			rec = r
		}
	}
	if rec == nil {
		t.Fatal("清洗后记录仍应上报，got 0 条 SIP")
	}
	if rec.CallId != "c-gbk" || rec.Method != "INVITE" || rec.SrcIp != "10.0.0.1" {
		t.Fatalf("ASCII 字段不应被破坏: %+v", rec)
	}
	if !utf8.ValidString(rec.Raw) {
		t.Fatal("Raw 应为合法 UTF-8")
	}
	if !strings.Contains(rec.Raw, "\uFFFD") {
		t.Fatalf("非法字节应替换为 U+FFFD: %q", rec.Raw)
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
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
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

// makeRTPPayload 构造 12 字节 RTP 固定头（V=2/PT=8）+ 1 字节载荷。
func makeRTPPayload(seq uint16, ts, ssrc uint32) []byte {
	b := make([]byte, 13)
	b[0] = 0x80 // V=2
	b[1] = 0x08 // PT=8（PCMA）
	binary.BigEndian.PutUint16(b[2:4], seq)
	binary.BigEndian.PutUint32(b[4:8], ts)
	binary.BigEndian.PutUint32(b[8:12], ssrc)
	b[12] = 0xaa
	return b
}

// timestampSource 按固定步长补齐捕获时间戳。testutil.WriteRTPPCAP 不暴露
// Ts 字段，包间隔只能在这里模拟（RTP 头时间戳已同步按 20ms 步进）。
type timestampSource struct {
	inner gopacket.PacketDataSource
	base  time.Time
	step  time.Duration
	n     int
}

func (s *timestampSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	data, ci, err := s.inner.ReadPacketData()
	if err == nil {
		ci.Timestamp = s.base.Add(time.Duration(s.n) * s.step)
		s.n++
	}
	return data, ci, err
}

// TestRunSendsMultiPacketStreamDelta 覆盖多包流增量：10 个 20ms 间隔、
// 同 SSRC 的 RTP 包必须在收尾时聚合成 1 条 Packets=10 的 StreamDelta。
func TestRunSendsMultiPacketStreamDelta(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "rtp10.pcap")
	const ssrc = 0x11223344
	pkts := make([]testutil.RTPPacket, 0, 10)
	for i := 0; i < 10; i++ {
		pkts = append(pkts, testutil.RTPPacket{
			SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000,
			Payload: makeRTPPayload(uint16(i+1), uint32(i*160), ssrc),
		})
	}
	if err := testutil.WriteRTPPCAP(pcapPath, pkts); err != nil {
		t.Fatal(err)
	}
	src := &timestampSource{inner: openPCAP(t, pcapPath), base: time.Unix(1700000000, 0), step: 20 * time.Millisecond}

	ring, err := pcapring.New(dir, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	sink := &fakeSink{}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
	if err := Run(context.Background(), cfg, src, ring, sink); err != nil {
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
	if d.Packets != 10 || d.SrcPort != 16384 || d.DstPort != 20000 || d.Ssrc != ssrc {
		t.Fatalf("多包流增量字段不符: %+v", d)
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
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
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
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 1000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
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
	base := config.AgentConfig{AgentID: "kam1", BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, PacketsEnabled: boolPtr(false)}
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

// countingSource 统计成功读取的包数：第 total 次成功读取后关闭 all。
// 信号只表示主循环已从源读到第 total 个包（尚未保证处理完），
// 用于证明入队路径没有把读循环阻塞住。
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

// TestRunDropsWhenQueueFull 钉住“队列满不阻塞抓包、丢弃走计数”语义：
// 慢 Sink 占住首批 Ingest 后，主循环仍须读完全部包（否则会卡在入队）；
// 期间多余批次进入丢弃路径并递增 siptrace_agent_dropped_batches_total，
// 最终送达记录数必然少于总包数。
func TestRunDropsWhenQueueFull(t *testing.T) {
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "many.pcap")
	const total = 500
	if err := testutil.WriteSIPPCAP(pcapPath, manyInvites(total)); err != nil {
		t.Fatal(err)
	}
	src := &countingSource{inner: openPCAP(t, pcapPath), total: total, all: make(chan struct{})}

	release := make(chan struct{})
	slow := &blockingSink{release: release}
	// QueueSize=1：1 个在途 + 1 个缓冲槽，其余批次必被丢弃。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 1, QueueSize: 1, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}

	droppedBefore := counterValue(t, "siptrace_agent_dropped_batches_total")

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, src, nil, slow) }()

	select {
	case <-src.all:
		// 全部包已读入：入队未阻塞主循环（阻塞时不可能读满 total 个包）。
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("队列满时 Run 主循环被阻塞：未能读完全部包")
	}

	// 慢 Sink 仍阻塞在首批 Ingest 上：此刻已送达（进入 Ingest）的批数至多 1。
	// 队列里等待的批次不算送达，因此这是真实的瞬时在途上界。
	if delivered := len(slow.all()); delivered > 1 {
		close(release)
		t.Fatalf("慢 Sink 阻塞期间已送达批数应 ≤1，got %d", delivered)
	}
	// 读满 total 个包期间，阈值/ticker 入队必然已撞上满队列：丢弃计数必须增长。
	if delta := counterValue(t, "siptrace_agent_dropped_batches_total") - droppedBefore; delta <= 0 {
		close(release)
		t.Fatalf("队列满应递增 siptrace_agent_dropped_batches_total，delta=%v", delta)
	}

	close(release) // 放行慢 Sink，让收尾完成

	select {
	case err := <-done:
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("队列满不应导致非超时错误：%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("释放慢 Sink 后 Run 仍未返回")
	}

	// 至少一批非空批次被丢弃，送达记录数必然小于总包数。
	delivered := 0
	for _, b := range slow.all() {
		delivered += len(b.Sip)
	}
	if delivered >= total {
		t.Fatalf("应有批次被丢弃，送达记录数=%d，应 < %d", delivered, total)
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
// 夹具用字面量 100 条（不引用 sipBatchFlush）并把常量本身也钉住，任何一侧
// 改动都会失败。BatchMs=60s 使 ticker 不可能触发；source 在读完第 100 个包后、
// 第 101 次读取（EOF）前阻塞，此时收到的批次只可能来自阈值路径。
func TestRunFlushesOnSIPThreshold(t *testing.T) {
	if sipBatchFlush != 100 {
		t.Fatalf("sipBatchFlush=%d，测试钉住阈值为 100", sipBatchFlush)
	}
	dir := t.TempDir()
	pcapPath := filepath.Join(dir, "hundred.pcap")
	if err := testutil.WriteSIPPCAP(pcapPath, manyInvites(100)); err != nil {
		t.Fatal(err)
	}
	hold := make(chan struct{})
	var holdOnce sync.Once
	open := func() { holdOnce.Do(func() { close(hold) }) }
	defer open()

	src := &holdAfterSource{inner: openPCAP(t, pcapPath), at: 100, hold: hold}
	sink := &signalSink{ch: make(chan *ingestpb.Batch, 8)}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}

	done := make(chan error, 1)
	go func() { done <- Run(context.Background(), cfg, src, nil, sink) }()

	select {
	case b := <-sink.ch:
		if got := len(b.Sip); got != 100 {
			t.Fatalf("阈值批应恰含 100 条 SIP，got %d", got)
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
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8, StreamIntervalSec: 60, RingDir: dir, RingBytes: 1 << 20, PacketsEnabled: boolPtr(false)}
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
	if recs[0].CallId != "c0" || recs[1].CallId != "c1" {
		t.Fatalf("收尾批应保留读入顺序 c0/c1，got %q/%q", recs[0].CallId, recs[1].CallId)
	}
	if n := len(sink.all()); n != 1 {
		t.Fatalf("读错误收尾应只发 1 批，got %d", n)
	}
}

// boolPtr 是 config.AgentConfig.PacketsEnabled 的取址助手（测试禁用包上送）。
func boolPtr(b bool) *bool { return &b }
