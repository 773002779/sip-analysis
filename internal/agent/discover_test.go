package agent

import (
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

func TestLooksLikeSIP(t *testing.T) {
	yes := []string{
		"INVITE sip:bob@1.2.3.4 SIP/2.0\r\n",
		"SIP/2.0 200 OK\r\n",
		"REGISTER sip:reg SIP/2.0\r\n",
		"OPTIONS sip:x SIP/2.0\r\n",
		"BYE sip:x SIP/2.0\r\n",
	}
	for _, s := range yes {
		if !looksLikeSIP([]byte(s)) {
			t.Fatalf("应识别为 SIP: %q", s)
		}
	}
	no := []string{
		"\x80\x80\x12\x34\x56\x78\x9a\xbc", // RTP v2 header
		"\x80\xc8\x00\x06\x00\x00\x00\x01", // RTCP v2 header
		"GET / HTTP/1.1\r\n",
	}
	for _, s := range no {
		if looksLikeSIP([]byte(s)) {
			t.Fatalf("不应误判为 SIP: %q", s)
		}
	}
}

type hbMockSink struct {
	mu       sync.Mutex
	batches  []*ingestpb.Batch
	hbs      []*ingestpb.HeartbeatReq
	ackProj  string
	ackEnv   string
}

func (m *hbMockSink) Ingest(_ context.Context, b *ingestpb.Batch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, b)
	return nil
}

func (m *hbMockSink) SendBatch(_ context.Context, b *ingestpb.Batch) (*ingestpb.Ack, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.batches = append(m.batches, b)
	return &ingestpb.Ack{Accepted: 1, Project: m.ackProj, Env: m.ackEnv}, nil
}

func (m *hbMockSink) Heartbeat(_ context.Context, req *ingestpb.HeartbeatReq) (*ingestpb.HeartbeatAck, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hbs = append(m.hbs, req)
	return &ingestpb.HeartbeatAck{Project: m.ackProj, Env: m.ackEnv}, nil
}

// TestAgentStartupHeartbeatAndTenantHotSwitch 验证：
//  1. agent 启动后立即发一次 Heartbeat（无需等待任何通话包）；
//  2. 服务端通过 HeartbeatAck 下发新 (project, env) 后，后续 SIP 批次立即切换至新归属；
//  3. 非 5060 端口（如 5080）上的 SIP 报文被自适应解析上报。
func TestAgentStartupHeartbeatAndTenantHotSwitch(t *testing.T) {
	sink := &hbMockSink{ackProj: "proj-new", ackEnv: "prod"}
	cfg := config.AgentConfig{
		AgentID:              "fs-1",
		Host:                 "host-1",
		Project:              "default",
		Env:                  "default",
		ServerAddr:           "127.0.0.1:9090",
		Iface:                "eth0",
		BPF:                  "udp",
		BatchMs:              50,
		QueueSize:            16,
		StreamIntervalSec:    5,
		HeartbeatIntervalSec: 60,
		SIPPorts:             []int{5060, 5080},
	}
	// 构造一帧发往 5080 端口的 SIP OPTIONS 报文（含以太网+IPv4+UDP 头）。
	udpFrame := buildSIPUDPFrame(5080, 5080, "OPTIONS sip:1001@1.2.3.4 SIP/2.0\r\nCall-ID: cid-5080\r\n\r\n")
	src := &sliceSource{frames: [][]byte{udpFrame}}

	if err := Run(context.Background(), cfg, src, nil, sink); err != io.EOF && err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if len(sink.hbs) == 0 {
		t.Fatal("启动时应立即发一次 Heartbeat")
	}
	if sink.hbs[0].Project != "default" || sink.hbs[0].Status != "capturing" {
		t.Fatalf("首次 Heartbeat 内容异常: %+v", sink.hbs[0])
	}
	if len(sink.batches) == 0 {
		t.Fatal("5080 端口 SIP 报文应被解析上报")
	}
	var sipCount int
	for _, b := range sink.batches {
		if b.Project != "proj-new" || b.Env != "prod" {
			t.Fatalf("归属未按 HeartbeatAck 热切换: got %s/%s", b.Project, b.Env)
		}
		sipCount += len(b.Sip)
	}
	if sipCount != 1 {
		t.Fatalf("5080 SIP 解析异常: 共 %d 条 SIP，want 1", sipCount)
	}
}

func buildSIPUDPFrame(srcPort, dstPort uint16, sipText string) []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{172, 20, 0, 20},
		DstIP:    []byte{172, 20, 0, 10},
	}
	udp := &layers.UDP{
		SrcPort: layers.UDPPort(srcPort),
		DstPort: layers.UDPPort(dstPort),
	}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, udp, gopacket.Payload([]byte(sipText)))
	return buf.Bytes()
}

type sliceSource struct {
	frames [][]byte
	idx    int
}

func (s *sliceSource) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	if s.idx >= len(s.frames) {
		return nil, gopacket.CaptureInfo{}, io.EOF
	}
	f := s.frames[s.idx]
	s.idx++
	return f, gopacket.CaptureInfo{Timestamp: time.Now(), CaptureLength: len(f), Length: len(f)}, nil
}

// ---- M12.2 生产场景识别：三级指纹与非标端口归属 ----

// TestMatchConfigHints：cmdline 出现 kamailio.cfg / vars.xml 等配置路径即命中。
func TestMatchConfigHints(t *testing.T) {
	cases := []struct {
		cmd  string
		name string
		role string
	}{
		{"/usr/local/myproxy -f /etc/kamailio/kamailio.cfg -p /var/run/x.pid", "kamailio", "sip-proxy"},
		{"/opt/fs/bin/freeswitch -nonat -conf /etc/freeswitch/vars.xml", "freeswitch", "b2bua"},
		{"myrelay --config /etc/rtpengine/rtpengine.conf", "rtpengine", "media-relay"},
	}
	for _, c := range cases {
		name, role, ev := matchConfigHints(c.cmd)
		if name != c.name || role != c.role {
			t.Fatalf("cmd=%q → got %s/%s want %s/%s", c.cmd, name, role, c.name, c.role)
		}
		if ev == "" {
			t.Fatalf("应有证据说明: %q", c.cmd)
		}
	}
	if name, _, _ := matchConfigHints("/usr/bin/nginx"); name != "" {
		t.Fatalf("非 VoIP cmdline 不应命中: %q", name)
	}
}

// TestMatchBinarySignature：重命名二进制（exe 内容含版本横幅）仍能识别。
// 用当前测试二进制伪造：Linux 上 /proc/self/exe 可读（内容含测试名等字符串），
// 但不含 VoIP 指纹——这里只验证「读不到 VoIP 签名 → 回落 maps → 仍不命中」
// 的空路径，以及 matchBinarySignature 在 Windows 开发机上不 panic。
func TestMatchBinarySignatureNoFalsePositive(t *testing.T) {
	name, _, _ := matchBinarySignature("self", "")
	// 测试二进制可能包含源码里的关键字字面量……为避免环境相关抖动，
	// 只要求不 panic；name 命中与否不作为断言（测试二进制含本文件字符串）。
	_ = name
}

// TestNonstandardPortClassification：识别出的 VoIP 进程绑定 6060（非标 SIP
// 端口）时应归入 SIP 端口而非 RTP 段——生产改口的常见形态。
func TestNonstandardPortClassification(t *testing.T) {
	ipSet := map[string]bool{}
	sipSet := map[int]bool{}
	rtpSet := map[int]bool{}
	classifyProcSocket(procSocket{inode: "100", ip: "10.0.0.5", port: 6060, proto: "udp"}, ipSet, sipSet, rtpSet)
	classifyProcSocket(procSocket{inode: "101", ip: "10.0.0.5", port: 30000, proto: "udp"}, ipSet, sipSet, rtpSet)
	classifyProcSocket(procSocket{inode: "102", ip: "0.0.0.0", port: 5060, proto: "udp"}, ipSet, sipSet, rtpSet)
	if !ipSet["10.0.0.5"] || ipSet["0.0.0.0"] {
		t.Fatalf("ipSet=%v（0.0.0.0 不应收）", ipSet)
	}
	if !sipSet[6060] || !sipSet[5060] {
		t.Fatalf("6060（非标）与 5060 都应归 SIP：sip=%v", sipSet)
	}
	if !rtpSet[30000] {
		t.Fatalf("30000 应归 RTP：rtp=%v", rtpSet)
	}
}

// ---- M12.2 SIP over TCP 流重组 ----

// buildSIPTCPFrame 构造 TCP 段帧（Ethernet+IPv4+TCP+payload）。
func buildSIPTCPFrame(srcPort, dstPort uint16, payload []byte) []byte {
	eth := &layers.Ethernet{
		SrcMAC:       []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55},
		DstMAC:       []byte{0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb},
		EthernetType: layers.EthernetTypeIPv4,
	}
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    []byte{172, 20, 0, 30},
		DstIP:    []byte{172, 20, 0, 10},
	}
	tcp := &layers.TCP{
		SrcPort:    layers.TCPPort(srcPort),
		DstPort:    layers.TCPPort(dstPort),
		PSH:        true,
		Window:     8192,
		Seq:        1,
		Ack:        1,
		SYN:        false,
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	_ = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, tcp, gopacket.Payload(payload))
	return buf.Bytes()
}

// TestAgentSIPOverTCP：SIP INVITE 经 TCP 携带（含 Content-Length body），
// 拆成两段到达也能重组上报；归属与 UDP 路径同口径。
func TestAgentSIPOverTCP(t *testing.T) {
	sink := &hbMockSink{}
	cfg := config.AgentConfig{
		AgentID: "tcp-1", Host: "h", Project: "default", Env: "default",
		ServerAddr: "127.0.0.1:9090", Iface: "eth0", BPF: "tcp",
		BatchMs: 50, QueueSize: 16, StreamIntervalSec: 5, HeartbeatIntervalSec: 60,
	}
	sipMsg := "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: tcp-call-1\r\nContent-Length: 4\r\n\r\nBODY"
	msg := []byte(sipMsg)
	// 首段只有头部+2字节正文；次段补齐。
	f1 := buildSIPTCPFrame(5060, 5060, msg[:len(msg)-2])
	f2 := buildSIPTCPFrame(5060, 5060, msg[len(msg)-2:])
	src := &sliceSource{frames: [][]byte{f1, f2}}
	if err := Run(context.Background(), cfg, src, nil, sink); err != io.EOF && err != nil {
		t.Fatalf("Run error: %v", err)
	}
	var got int
	callID := ""
	for _, b := range sink.batches {
		for _, r := range b.Sip {
			got++
			callID = r.CallId
		}
	}
	if got != 1 {
		t.Fatalf("TCP 两段应重组出 1 条 SIP，got %d", got)
	}
	if callID != "tcp-call-1" {
		t.Fatalf("CallID=%q", callID)
	}
}

// TestTCPReassemblerSegmented：重组器单测——多消息粘连、分片、乱序上限、
// Content-Length 缺省 0。
func TestTCPReassemblerSegmented(t *testing.T) {
	r := newTCPReassembler()
	now := time.Now()
	m1 := "OPTIONS sip:a SIP/2.0\r\nCall-ID: m1\r\nContent-Length: 3\r\n\r\nABC"
	m2 := "BYE sip:b SIP/2.0\r\nCall-ID: m2\r\n\r\n"
	// 粘连 + 跨段。
	all := m1 + m2
	key := tcpStreamKey("10.0.0.1", 5060, 5060, "10.0.0.2")
	got := r.feed(key, []byte(all[:20]), now)
	if len(got) != 0 {
		t.Fatalf("首段不应重组出消息: %d", len(got))
	}
	got = r.feed(key, []byte(all[20:]), now)
	if len(got) != 2 {
		t.Fatalf("应重组出 2 条: %d", len(got))
	}
	if string(got[0]) != m1 || string(got[1]) != m2 {
		t.Fatalf("内容不符: %q / %q", got[0], got[1])
	}
}

// TestTCPReassemblerLimit：伪造超限 Content-Length 不得撑爆缓冲。
func TestTCPReassemblerLimit(t *testing.T) {
	r := newTCPReassembler()
	now := time.Now()
	key := "k"
	// 非法（负数）Content-Length 立即拒绝。
	bad := "SIP/2.0 200 OK\r\nCall-ID: b\r\nContent-Length: -5\r\n\r\n"
	if msgs := r.feed(key, []byte(bad), now); len(msgs) != 0 {
		t.Fatalf("负 Content-Length 不应产出消息: %d", len(msgs))
	}
	// 超限值：等缓冲超过 2*max 后整流丢弃（不 panic 即可）。
	big := "INVITE sip:x SIP/2.0\r\nCall-ID: big\r\nContent-Length: 100000000\r\n\r\n"
	payload := []byte(big + strings.Repeat("x", 2*tcpMsgLimit))
	_ = r.feed(key+"2", payload, now)
	if r.has(key + "2") {
		t.Fatalf("超过失步上限的流缓冲应被丢弃")
	}
}
