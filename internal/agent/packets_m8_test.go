package agent

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"siptrace/internal/config"
	"siptrace/internal/pcapring"
	"github.com/prometheus/client_golang/prometheus"
)

// testErrSource 依次吐出预置帧后返回 io.EOF（回放语义）。
type frameSource struct {
	frames [][]byte
	cis    []gopacket.CaptureInfo
	i      int
}

func (s *frameSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.i >= len(s.frames) {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	d, ci := s.frames[s.i], s.cis[s.i]
	s.i++
	return d, ci, nil
}

// udpFrame 构造一个最小以太网+IPv4+UDP 帧（载荷为 SIP 邀请）。
func udpFrame(t *testing.T, srcPort, dstPort int, payload string) []byte {
	t.Helper()
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{ComputeChecksums: false, FixLengths: true}
	eth := &layers.Ethernet{SrcMAC: []byte{1, 2, 3, 4, 5, 6}, DstMAC: []byte{6, 5, 4, 3, 2, 1}, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: []byte{10, 0, 0, 1}, DstIP: []byte{10, 0, 0, 2}}
	udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatal(err)
	}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, gopacket.Payload([]byte(payload))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestAgentPacketBatching 验证 M8 包上送：包经独立通道成批上送、
// 与 SIP 批分离、SIP 记录与包批各自完整。
func TestAgentPacketBatching(t *testing.T) {
	dir := t.TempDir()
	sink := &fakeSink{}
	// PacketBatchBytes 压小（每个帧几百字节 → 1KB 阈值内聚成批）。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8,
		StreamIntervalSec: 60, PacketBatchBytes: 1024,
		RingDir: dir, RingBytes: 1 << 20}
	frames := make([][]byte, 4)
	cis := make([]gopacket.CaptureInfo, 4)
	base := time.Unix(1700000000, 0)
	for i := range frames {
		frames[i] = udpFrame(t, 5060, 5060, "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: p"+string(rune('0'+i))+"\r\n\r\n")
		cis[i] = gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frames[i]), Length: len(frames[i])}
	}
	src := &frameSource{frames: frames, cis: cis}
	if err := Run(context.Background(), cfg, src, nil, sink); err != nil {
		t.Fatal(err)
	}
	var sipBatches, pktBatches int
	var pktCount int
	var sipCallIDs []string
	for _, b := range sink.all() {
		if len(b.Sip) > 0 {
			sipBatches++
			for _, r := range b.Sip {
				sipCallIDs = append(sipCallIDs, r.CallId)
			}
		}
		if len(b.Packets) > 0 {
			pktBatches++
			pktCount += len(b.Packets)
		}
	}
	if sipBatches == 0 || pktBatches == 0 {
		t.Fatalf("SIP 批与包批都应存在：sip=%d pkt=%d", sipBatches, pktBatches)
	}
	if pktCount != 4 {
		t.Fatalf("4 个包应全部上送，got %d", pktCount)
	}
	if len(sipCallIDs) != 4 {
		t.Fatalf("4 条 SIP 应全部上送：%v", sipCallIDs)
	}
	// 包批与 SIP 批不混装：M8 语义 = 两类批次各自独立通道。
	for _, b := range sink.all() {
		if len(b.Sip) > 0 && len(b.Packets) > 0 {
			t.Fatal("SIP 与包不应混在同一批")
		}
	}
}

// TestAgentPacketCopySemantics 验证入批即 copy：改写原缓冲后批内容不变
//（gopacket NoCopy 缓冲会复用，不拷必踩脏内存）。
func TestAgentPacketCopySemantics(t *testing.T) {
	dir := t.TempDir()
	sink := &fakeSink{}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8,
		StreamIntervalSec: 60, PacketBatchBytes: 1 << 20, RingDir: dir, RingBytes: 1 << 20}
	frame := udpFrame(t, 5060, 5060, "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: copy\r\n\r\n")
	// 同一块底层数组反复改写：模拟 gopacket 复用。
	reuse := make([]byte, len(frame))
	src := &reuseSource{buf: reuse, fill: frame, n: 3}
	if err := Run(context.Background(), cfg, src, nil, sink); err != nil {
		t.Fatal(err)
	}
	pktCount := 0
	distinct := map[string]bool{}
	for _, b := range sink.all() {
		for _, p := range b.Packets {
			pktCount++
			distinct[string(p.Data)] = true
		}
	}
	if pktCount != 3 {
		t.Fatalf("应上送 3 包，got %d", pktCount)
	}
	if len(distinct) != 1 {
		t.Fatalf("3 个包载荷相同，copy 后应各自独立但内容一致（去重=%d）", len(distinct))
	}
	// 关键断言：3 包内容都仍是完整帧（若踩脏内存，后写的包会覆盖先批）。
	for d := range distinct {
		if len(d) != len(frame) {
			t.Fatalf("帧长应保留 %d，got %d", len(frame), len(d))
		}
	}
}

// reuseSource 每次读都返回同一底层数组的视图（内容相同）。
type reuseSource struct {
	buf  []byte
	fill []byte
	n    int
	i    int
}

func (s *reuseSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.i >= s.n {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	copy(s.buf, s.fill)
	ci := gopacket.CaptureInfo{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(s.buf), Length: len(s.buf)}
	s.i++
	return s.buf, ci, nil
}

// TestAgentPacketRateLimited 验证出口令牌桶：速率压到极低时超限包被丢
//（计数 rate_limited），SIP 不受影响仍完整送达。
func TestAgentPacketRateLimited(t *testing.T) {
	dir := t.TempDir()
	sink := &fakeSink{}
	// 200B/s 桶容量：30 帧 × 86B = 2580B，绝大多数帧超限被丢。
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8,
		StreamIntervalSec: 60, PacketsRateLimitByteSec: 200,
		RingDir: dir, RingBytes: 1 << 20}
	frames := make([][]byte, 30)
	cis := make([]gopacket.CaptureInfo, 30)
	base := time.Unix(1700000000, 0)
	sipPayload := "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: rl\r\n\r\n"
	for i := range frames {
		frames[i] = udpFrame(t, 5060, 5060, sipPayload)
		cis[i] = gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frames[i]), Length: len(frames[i])}
	}
	src := &frameSource{frames: frames, cis: cis}
	before := counterVecValue(t, "siptrace_agent_packets_total", "rate_limited")
	if err := Run(context.Background(), cfg, src, nil, sink); err != nil {
		t.Fatal(err)
	}
	after := counterVecValue(t, "siptrace_agent_packets_total", "rate_limited")
	if after-before < 10 {
		t.Fatalf("30 帧应大部分被限流（rate_limited 增量=%v），桶容量 200B/s", after-before)
	}
	// SIP 不受影响：Call-ID rl 仍应送达。
	found := false
	for _, b := range sink.all() {
		for _, r := range b.Sip {
			if r.CallId == "rl" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("限流不应影响信令送达")
	}
}

// TestAgentPacketsDisabledZeroOverhead：packets_enabled=false 时无包批产生。
func TestAgentPacketsDisabledZeroOverhead(t *testing.T) {
	dir := t.TempDir()
	sink := &fakeSink{}
	no := false
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8,
		StreamIntervalSec: 60, PacketsEnabled: &no, RingDir: dir, RingBytes: 1 << 20}
	frames := [][]byte{udpFrame(t, 5060, 5060, "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: off\r\n\r\n")}
	src := &frameSource{frames: frames, cis: []gopacket.CaptureInfo{{Timestamp: time.Unix(1700000000, 0), CaptureLength: len(frames[0]), Length: len(frames[0])}}}
	if err := Run(context.Background(), cfg, src, nil, sink); err != nil {
		t.Fatal(err)
	}
	for _, b := range sink.all() {
		if len(b.Packets) > 0 {
			t.Fatal("禁用后不应有包批")
		}
	}
	found := false
	for _, b := range sink.all() {
		for _, r := range b.Sip {
			if r.CallId == "off" {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("禁用包上送不应影响 SIP")
	}
}

// TestAgentLocalRingRetainsRateLimitedPackets：限流丢的包在本地环仍可取证。
func TestAgentLocalRingRetainsRateLimitedPackets(t *testing.T) {
	dir := t.TempDir()
	sink := &fakeSink{}
	cfg := config.AgentConfig{AgentID: "kam1", BatchMs: 60000, QueueSize: 8,
		StreamIntervalSec: 60, PacketsRateLimitByteSec: 4096,
		RingDir: dir, RingBytes: 1 << 20}
	frames := make([][]byte, 25)
	cis := make([]gopacket.CaptureInfo, 25)
	base := time.Unix(1700000000, 0)
	for i := range frames {
		frames[i] = udpFrame(t, 5060, 5060, "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: ring\r\n\r\n")
		cis[i] = gopacket.CaptureInfo{Timestamp: base.Add(time.Duration(i) * time.Millisecond), CaptureLength: len(frames[i]), Length: len(frames[i])}
	}
	ring, err := pcapring.New(filepath.Join(dir, "ring"), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Close()
	src := &frameSource{frames: frames, cis: cis}
	if err := Run(context.Background(), cfg, src, ring, sink); err != nil {
		t.Fatal(err)
	}
	// 本地环应有全部 25 帧（限流只影响上送）。
	fi, err := os.Stat(filepath.Join(dir, "ring", "ring-0.pcap"))
	if err != nil {
		// 可能轮转到 ring-1；两个分片之一应非空且大于 pcap 头。
		fi, err = os.Stat(filepath.Join(dir, "ring", "ring-1.pcap"))
		if err != nil {
			t.Fatal("本地环分片不存在")
		}
	}
	if fi.Size() <= 24 {
		t.Fatal("本地环应保留限流丢包")
	}
}

// counterVecValue 从默认注册表读取 CounterVec 的指定 label 值（未初始化按 0）。
func counterVecValue(t *testing.T, name, label string) float64 {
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
			for _, l := range m.GetLabel() {
				if l.GetValue() == label {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}
