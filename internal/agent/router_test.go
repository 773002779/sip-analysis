package agent

import (
	"testing"
	"time"

	"github.com/google/gopacket/layers"

	"siptrace/internal/capture"
	"siptrace/internal/config"
	"siptrace/internal/ingestpb"
)

func TestComponentRouterMultiComponentSameIPAndHotUpdate(t *testing.T) {
	disc := DiscoveryResult{
		LocalIPs: []string{"10.0.0.10", "10.0.0.11"},
		SIPPorts: []int{5060, 5080},
		Components: []DiscoveredComponent{
			{Name: "kamailio", Role: config.RoleSIPProxy, IP: "10.0.0.10", IPs: []string{"10.0.0.10"}, Ports: []int{5060}},
			{Name: "freeswitch", Role: config.RoleB2BUA, IP: "10.0.0.10", IPs: []string{"10.0.0.10"}, Ports: []int{5080}},
			{Name: "rtpengine", Role: config.RoleMediaRelay, IP: "10.0.0.11", IPs: []string{"10.0.0.11"}, Ports: []int{22222}},
		},
	}
	r := NewComponentRouter(config.AgentConfig{AgentID: "host-prod-01", SIPPorts: []int{5060}}, disc)

	// 同 IP 不同端口 SIP 精准分流
	if got := r.ClassifySIP("10.0.0.99", 5060, "10.0.0.10", 5060); got != "kamailio" {
		t.Fatalf("发往 10.0.0.10:5060 应归 kamailio，got %q", got)
	}
	if got := r.ClassifySIP("10.0.0.99", 5060, "10.0.0.10", 5080); got != "freeswitch" {
		t.Fatalf("发往 10.0.0.10:5080 应归 freeswitch，got %q", got)
	}
	// 发往外网对端时按源端归属本机发出组件
	if got := r.ClassifySIP("10.0.0.10", 5080, "203.0.113.5", 5060); got != "freeswitch" {
		t.Fatalf("由 10.0.0.10:5080 外发应归 freeswitch，got %q", got)
	}
	// RTP 媒体流按 IP 归属 rtpengine
	if got := r.ClassifyRTP("10.0.0.11", 16384, "10.0.0.99", 20000); got != "rtpengine" {
		t.Fatalf("10.0.0.11 RTP 应归 rtpengine，got %q", got)
	}

	// 控制台心跳热下发新绑定规则，分流目标实时切换
	r.UpdateApplied([]*ingestpb.ComponentRule{
		{Name: "sbc-edge", Role: config.RoleB2BUA, Ips: []string{"10.0.0.10"}, SipPorts: []int32{5060}},
		{Name: "fs-core", Role: config.RoleB2BUA, Ips: []string{"10.0.0.10"}, SipPorts: []int32{5080}},
	})
	if got := r.ClassifySIP("10.0.0.99", 5060, "10.0.0.10", 5060); got != "sbc-edge" {
		t.Fatalf("热更新后 10.0.0.10:5060 应归 sbc-edge，got %q", got)
	}
	if got := r.ClassifySIP("10.0.0.99", 5060, "10.0.0.10", 5080); got != "fs-core" {
		t.Fatalf("热更新后 10.0.0.10:5080 应归 fs-core，got %q", got)
	}
}

func TestDecodeLinuxSLLPacketAndAnyDeduper(t *testing.T) {
	// 构造 16 字节 Linux SLL 帧头 + 20 字节 IPv4 + 8 字节 UDP + 4 字节 SIP 载荷
	raw := []byte{
		// Linux SLL (16 bytes): pktType=0, arphrd=1(ETHER), addrLen=6, addr=00:11:22:33:44:55, proto=0x0800
		0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x00, 0x08, 0x00,
		// IPv4 (20 bytes): v4 ihl=5, len=32, id=0x1234, ttl=64, proto=17(UDP), src=172.20.0.101, dst=172.20.0.10
		0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
		172, 20, 0, 101, 172, 20, 0, 10,
		// UDP (8 bytes): src=5060, dst=5060, len=12
		0x13, 0xc4, 0x13, 0xc4, 0x00, 0x0c, 0x00, 0x00,
		'B', 'Y', 'E', '\n',
	}
	pkt := capture.DecodePacket(raw, layers.LinkTypeLinuxSLL)
	udpLayer := pkt.Layer(layers.LayerTypeUDP)
	if udpLayer == nil {
		t.Fatalf("LinkTypeLinuxSLL 帧应解码出 UDP 层")
	}
	udp := udpLayer.(*layers.UDP)
	if udp.SrcPort != 5060 || udp.DstPort != 5060 {
		t.Fatalf("UDP 端口解析错误: %d->%d", udp.SrcPort, udp.DstPort)
	}
	nl := pkt.NetworkLayer()
	if nl == nil || nl.NetworkFlow().Src().String() != "172.20.0.101" || nl.NetworkFlow().Dst().String() != "172.20.0.10" {
		t.Fatalf("SLL IP 解析错误: %v", nl)
	}
	// 即使调用方传 Ethernet hint，InferLinkType 也应识别出 SLL
	pkt2 := capture.DecodePacket(raw, layers.LinkTypeEthernet)
	if pkt2.Layer(layers.LayerTypeUDP) == nil {
		t.Fatalf("Ethernet hint 下应自动嗅探出 Linux SLL 并解出 UDP")
	}

	// 测试 any 短窗去重：同帧重复到达返回 true，不同 IPID/不同载荷保留
	d := newAnyPacketDeduper(50*time.Millisecond, 16)
	now := time.Now()
	if d.seenRecently(pkt, udp, now) {
		t.Fatal("首包不应被去重")
	}
	if !d.seenRecently(pkt, udp, now.Add(2*time.Millisecond)) {
		t.Fatal("2ms 内同 IPID 重复帧应被去重")
	}
	// 修改 IPv4 ID（偏移 16+4=20，真实重传）
	rawRetx := append([]byte(nil), raw...)
	rawRetx[20] = 0x12
	rawRetx[21] = 0x35
	pktRetx := capture.DecodePacket(rawRetx, layers.LinkTypeLinuxSLL)
	if d.seenRecently(pktRetx, pktRetx.Layer(layers.LayerTypeUDP).(*layers.UDP), now.Add(3*time.Millisecond)) {
		t.Fatal("不同 IPID 的真实重传不应被误去重")
	}
	// 超过 50ms 窗口后应放行
	if d.seenRecently(pkt, udp, now.Add(80*time.Millisecond)) {
		t.Fatal("超过窗口后不应被去重")
	}
}
