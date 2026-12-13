package testutil

import (
	"net"
	"os"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// UDPPacket 是测试资产的最小描述。Ts 为零值时不写捕获时间戳（旧行为）。
type UDPPacket struct {
	SrcIP, DstIP   string
	SrcPort, DstPort int
	Payload        []byte
	Ts             time.Time
}

// WriteSIPPCAP 把一组 UDP 包写成合法 pcap（Ethernet/IP/UDP）。
func WriteSIPPCAP(path string, pkts []UDPPacket) error {
	return writeUDP(path, pkts)
}

// writeUDP 是 WriteSIPPCAP/WriteRTPPCAP 共用的写包主体（Ethernet/IP/UDP）。
func writeUDP(path string, pkts []UDPPacket) error {
	f, err := os.Create(path)
	if err != nil { return err }
	defer f.Close()
	w := pcapgo.NewWriter(f)
	if err := w.WriteFileHeader(65536, layers.LinkTypeEthernet); err != nil {
		return err
	}
	for _, p := range pkts {
		eth := &layers.Ethernet{
			SrcMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
			DstMAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 2},
			EthernetType: layers.EthernetTypeIPv4,
		}
		ip := &layers.IPv4{
			Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP,
			SrcIP: net.ParseIP(p.SrcIP).To4(), DstIP: net.ParseIP(p.DstIP).To4(),
		}
		udp := &layers.UDP{
			SrcPort: layers.UDPPort(p.SrcPort), DstPort: layers.UDPPort(p.DstPort),
		}
		udp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		opts := gopacket.SerializeOptions{ComputeChecksums: true, FixLengths: true}
		if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp,
			gopacket.Payload(p.Payload)); err != nil {
			return err
		}
		if err := w.WritePacket(gopacket.CaptureInfo{
			Timestamp:     p.Ts,
			CaptureLength: len(buf.Bytes()), Length: len(buf.Bytes()),
		}, buf.Bytes()); err != nil { return err }
	}
	return nil
}

// RTPPacket 是 RTP 测试资产的最小描述。
type RTPPacket struct {
	SrcIP, DstIP     string
	SrcPort, DstPort int
	Payload          []byte // 含 RTP 头
}

// WriteRTPPCAP 把一组 UDP 包写成 pcap（与 WriteSIPPCAP 同构，暴露给媒体侧测试）。
func WriteRTPPCAP(path string, pkts []RTPPacket) error {
	udp := make([]UDPPacket, 0, len(pkts))
	for _, p := range pkts {
		udp = append(udp, UDPPacket{
			SrcIP: p.SrcIP, DstIP: p.DstIP,
			SrcPort: p.SrcPort, DstPort: p.DstPort, Payload: p.Payload,
		})
	}
	return writeUDP(path, udp)
}
