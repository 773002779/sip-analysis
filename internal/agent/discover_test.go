package agent

import (
	"context"
	"io"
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
