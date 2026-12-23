// Package hep 实现 server 侧 HEP3（Homer Capture Protocol v3）入口：
// UDP 报文 → TLV 解析 → SIP 转成 agent 同形批次 / RTCP 转成流统计，
// 与抓包 agent 两条采集路汇到同一 Runtime.Ingest，下游分析全部无感。
//
// 协议：报文以 "HEP3" 魔数开头，其后是变长 TLV（2B 类型 + 2B 长度（含头 4 字节）
// + 载荷）。本实现消费的 TLV：时间戳（6/7）、四元组（8..15）、协议族（16）、
// 协议（17，1=SIP 5=RTCP）、capture agent id（18）、capture id（19）、payload（22）。
// 鉴权 TLV（20/21）与 VLAN（24）、MOS（29..31）、关联 ID（23）本期不消费。
package hep

import (
	"encoding/binary"
	"errors"
	"net"
	"strconv"
)

// hepMagic 是 HEP3 报文头 4 字节魔数。
var hepMagic = [4]byte{'H', 'E', 'P', '3'}

// TLV 类型常量（HEP3 规范编号）。
const (
	tlvIPFamily      = 16 // 2 = IPv4
	tlvIPProto       = 17 // 6 = TCP, 17 = UDP
	tlvSrcIPv4       = 8
	tlvDstIPv4       = 10
	tlvSrcPort       = 12
	tlvDstPort       = 14
	tlvTimestamp     = 6
	tlvTimestampUsec = 7
	tlvProtoType     = 1  // payload 协议：1=SIP, 5=RTCP
	tlvCaptureAgent  = 18 // capture agent id（字符串，仅展示）
	tlvCaptureID     = 19 // capture id（路由键：映射 agent/project/env）
	tlvPayload       = 22
)

// ProtoType 是 HEP3 payload 协议类型（TLV 1）。
const (
	ProtoTypeSIP  = 1
	ProtoTypeRTCP = 5
)

// 错误集合：hepserver 按错误类型选指标结果标签，避免字符串比较。
var (
	ErrMalformed   = errors.New("hep: 畸形报文（魔数/TLV/截断）")
	ErrTruncated   = errors.New("hep: TLV 长度越界")
	ErrNoPayload   = errors.New("hep: 无 payload")
	ErrNoCaptureID = errors.New("hep: 无 capture-id")
)

// Packet 是解析后的 HEP3 报文。
type Packet struct {
	TimestampSec  int64
	TimestampUsec int64
	SrcIP         net.IP
	DstIP         net.IP
	SrcPort       int
	DstPort       int
	ProtoType     int    // 1=SIP 5=RTCP；其余类型由调用方丢弃
	CaptureID     uint32 // capture-id（TLV 19）
	CaptureAgent  string
	Payload       []byte
}

// Parse 解析一个 HEP3 报文（含魔数）。截断/畸形/越界返回错误；
// 未消费的 TLV 类型跳过。IPv6（family=10）支持四元组 TLV 9/11/13/15。
//
// chunk 头兼容两种布局（按首块自动探测）：
//   - Homer 标准 HEP3：type(2B) + length(2B)，共 4 字节（Homer capture、
//     rtpengine --homer 出口）；
//   - kamailio sipcapture 变体：vendor(2B) + type(2B) + length(2B)，共 6 字节
//     （kamailio siptrace duplicate_with_hep 出口）。
//
// 探测规则：魔数后第 3..4 字节（按 4B 布局读出的首块 length）与第 5..6 字节
// （按 6B 布局读出的首块 length）都合法时取 6B（kamailio 常见），否则 4B。
func Parse(b []byte) (*Packet, error) {
	if len(b) < 6 || b[0] != hepMagic[0] || b[1] != hepMagic[1] || b[2] != hepMagic[2] || b[3] != hepMagic[3] {
		return nil, ErrMalformed
	}
	p := &Packet{}
	rest := b[4:]
	// chunk 头布局探测（含 kamailio 2B 总长字段识别）。
	chunkHdr, skip := detectChunkHeader(rest)
	rest = rest[skip:]
	for len(rest) > 0 {
		if len(rest) < chunkHdr {
			return nil, ErrTruncated
		}
		var typ uint16
		var l int
		if chunkHdr == 6 {
			typ = binary.BigEndian.Uint16(rest[2:4]) // vendor 在 0..2
			l = int(binary.BigEndian.Uint16(rest[4:6]))
		} else {
			typ = binary.BigEndian.Uint16(rest[0:2])
			l = int(binary.BigEndian.Uint16(rest[2:4]))
		}
		if l < chunkHdr {
			return nil, ErrMalformed // 长度必须包含 chunk 头自身
		}
		if l > len(rest) {
			return nil, ErrTruncated
		}
		val := rest[chunkHdr:l]
		// 两种布局的类型编号不同：Homer 标准（4B 头）用本文件顶部常量；
		// kamailio 变体（6B 头）用 sipcapture 的编号（见 siptrace_hep.c）。
		// 归一化后再走同一 switch。
		if chunkHdr == 6 {
			switch typ {
			case 9:
				typ = tlvTimestamp // kamailio 9 = ts sec
			case 10:
				typ = tlvTimestampUsec
			case 11:
				typ = tlvProtoType
			case 12:
				typ = tlvCaptureID
			case 15:
				typ = tlvPayload
			case 3:
				typ = tlvSrcIPv4
			case 4:
				typ = tlvDstIPv4
			case 7:
				typ = tlvSrcPort
			case 8:
				typ = tlvDstPort
			}
		}
		switch typ {
		case tlvTimestamp:
			if len(val) >= 8 {
				p.TimestampSec = int64(binary.BigEndian.Uint64(val))
			}
		case tlvTimestampUsec:
			if len(val) >= 8 {
				p.TimestampUsec = int64(binary.BigEndian.Uint64(val))
			}
		case tlvProtoType:
			if len(val) >= 1 {
				p.ProtoType = int(val[0])
			}
		case tlvCaptureAgent:
			p.CaptureAgent = string(val)
		case tlvCaptureID:
			if len(val) >= 4 {
				p.CaptureID = binary.BigEndian.Uint32(val)
			}
		case tlvSrcIPv4:
			if len(val) >= 4 {
				p.SrcIP = net.IP(append([]byte(nil), val[:4]...))
			}
		case tlvDstIPv4:
			if len(val) >= 4 {
				p.DstIP = net.IP(append([]byte(nil), val[:4]...))
			}
		case 9: // src IPv6
			if len(val) >= 16 {
				p.SrcIP = net.IP(append([]byte(nil), val[:16]...))
			}
		case 11: // dst IPv6
			if len(val) >= 16 {
				p.DstIP = net.IP(append([]byte(nil), val[:16]...))
			}
		case tlvSrcPort:
			if len(val) >= 2 {
				p.SrcPort = int(binary.BigEndian.Uint16(val))
			}
		case tlvDstPort:
			if len(val) >= 2 {
				p.DstPort = int(binary.BigEndian.Uint16(val))
			}
		case tlvPayload:
			p.Payload = val
		}
		rest = rest[l:]
	}
	if p.Payload == nil {
		return nil, ErrNoPayload
	}
	return p, nil
}

// detectChunkHeader 判定 chunk 头长度（4B Homer 标准 / 6B kamailio 变体）。
// kamailio 报文在魔数后有 2B 总长（整个报文的字节数，包含头自身），随后才是
// chunk 序列；判定时用「2B 处的值 == 全报文长」识别该字段并从偏移 2 开始验
// 证 chunk。两种布局都合法时取 6B（kamailio），都非法时按 6B 报错。
func detectChunkHeader(rest []byte) (hdr int, skip int) {
	if len(rest) < 6 {
		return 4, 0
	}
	total := int(binary.BigEndian.Uint16(rest[0:2]))
	// kamailio：rest[0:2] 是总长（= 4 魔数 + rest 全长），chunk 从 rest[2:] 开始
	if len(rest)+4 == total && len(rest) >= 8 {
		l6 := int(binary.BigEndian.Uint16(rest[6:8])) // 首块 length（vendor/type 之后）
		if l6 >= 6 {
			return 6, 2
		}
	}
	// Homer 标准：rest[0:2] 就是首块 type，rest[2:4] 是 length
	l4 := int(binary.BigEndian.Uint16(rest[2:4]))
	if l4 >= 4 && l4 <= len(rest) {
		return 4, 0
	}
	// 兜底：按 kamailio 6B（不跳总长）走，给出 ErrTruncated
	return 6, 0
}

// TS 返回报文抓包时间（unix 毫秒）；时间戳 TLV 缺失时返回 0，由调用方兜底。
func (p *Packet) TS() int64 { return p.TimestampSec*1000 + p.TimestampUsec/1000 }

// PortString 返回 "ip:port" 形式的端点（四元组缺失时为空串）。
func (p *Packet) ep(ip net.IP, port int) string {
	if ip == nil || port == 0 {
		return ""
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(port))
}

// SrcEndpoint 返回源端点 "ip:port"。
func (p *Packet) SrcEndpoint() string { return p.ep(p.SrcIP, p.SrcPort) }

// DstEndpoint 返回目的端点 "ip:port"。
func (p *Packet) DstEndpoint() string { return p.ep(p.DstIP, p.DstPort) }
