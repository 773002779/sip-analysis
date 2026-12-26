package capture

import (
	"encoding/binary"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// LinkTypeSource 是可选接口：libpcap / pcapgo 数据源实现它以暴露真实帧链路类型
// （例如 Linux "any" 伪网卡返回 LinkTypeLinuxSLL，普通 eth0 返回 LinkTypeEthernet）。
type LinkTypeSource interface {
	LinkType() layers.LinkType
}

// SourceLinkType 安全获取数据源链路类型；未实现接口或未知时回落 Ethernet。
func SourceLinkType(src gopacket.PacketDataSource) layers.LinkType {
	if ls, ok := src.(LinkTypeSource); ok {
		if lt := ls.LinkType(); lt != 0 {
			return lt
		}
	}
	return layers.LinkTypeEthernet
}

// DecodePacket 按数据源链路类型（自动兼容 Ethernet 与 Linux "any" SLL/SLL2）解码单个原始帧。
func DecodePacket(data []byte, linkType layers.LinkType) gopacket.Packet {
	lt := InferLinkType(data, linkType)
	var dec gopacket.Decoder
	switch lt {
	case layers.LinkTypeLinuxSLL:
		dec = layers.LayerTypeLinuxSLL
	case layers.LinkTypeNull, layers.LinkTypeLoop:
		dec = layers.LayerTypeLoopback
	case layers.LinkTypeRaw:
		dec = layers.LayerTypeIPv4
	default:
		dec = layers.LayerTypeEthernet
	}
	return gopacket.NewPacket(data, dec, gopacket.NoCopy)
}

// InferLinkType 修正可能写死为 Ethernet 的历史 pcap / 证据文件帧类型：
// Linux "any" 伪网卡的 16 字节 SLL 帧头特征非常稳定（前 2 字节 packet_type ∈ [0..4]，
// bytes[2:4] 为 ARPHRD，bytes[14:16] 为 IPv4/ARP/IPv6/VLAN EtherType，且 bytes[12:14] 非常见 EtherType）。
func InferLinkType(data []byte, hint layers.LinkType) layers.LinkType {
	if hint != 0 && hint != layers.LinkTypeEthernet {
		return hint
	}
	if looksLikeLinuxSLL(data) {
		return layers.LinkTypeLinuxSLL
	}
	return layers.LinkTypeEthernet
}

func looksLikeLinuxSLL(data []byte) bool {
	if len(data) < 20 {
		return false
	}
	pktType := binary.BigEndian.Uint16(data[0:2])
	if pktType > 5 {
		return false
	}
	arphrd := binary.BigEndian.Uint16(data[2:4])
	switch arphrd {
	case 1 /*ETHER*/, 768 /*IPIP*/, 772 /*LOOPBACK*/, 512 /*PPP*/, 65534 /*NONE*/ :
	default:
		return false
	}
	addrLen := binary.BigEndian.Uint16(data[4:6])
	if addrLen > 8 {
		return false
	}
	// SLL 帧头固定 16 字节：bytes[6:14] 为 8 字节链路地址，6 字节 MAC 后 bytes[12:14] 为 0x0000，
	// bytes[14:16] 为 EtherType（0x0800/0x0806/0x86DD/0x8100/0x88A8）。
	if binary.BigEndian.Uint16(data[12:14]) != 0 {
		return false
	}
	sllProto := binary.BigEndian.Uint16(data[14:16])
	switch sllProto {
	case 0x0800, 0x0806, 0x86dd, 0x8100, 0x88a8:
		return true
	}
	return false
}
