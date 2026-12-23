// rtcp.go 解析 ProtoType=5 的 payload，提取能映射进 StreamDelta 的统计：
// fraction lost、累计丢包数、抖动。XR 的 MOS 规格明确不落库（store 无列）。
//
// payload 两种来源（2026-12-24 实验室抓包实测，rtpengine 10.5.3 的 Homer
// 出口走 JSON-over-HEP 而非标准 RTCP 复合包）：
//   - rtpengine JSON：{"sender_information":{"packets":...,"octets":...},
//     "ssrc":N,"type":200,"report_blocks":[{"source_ssrc":N,"fraction_lost":N,
//     "ia_jitter":N,"packets_lost":N,"highest_seq_no":N}]}——首选；
//   - 标准 RTCP 复合包（SR/RR，Homer capture 生态）：二进制解析兜底。
package hep

import (
	"encoding/binary"
	"encoding/json"
	"errors"
)

// RTCP 包类型（RFC 3550 / 5506 / 3611）。
const (
	rtcpSR    = 200
	rtcpRR    = 201
	rtcpSDES  = 202
	rtcpBYE   = 203
	rtcpAPP   = 204
	rtcpRTPFB = 205 // RFC 4585
	rtcpPSFB  = 206 // RFC 4585
	rtcpXR    = 207 // RFC 3611
)

// ErrRTCPBad 表示复合包畸形（截断/长度不为 4 字节倍数/计数越界）。
var ErrRTCPBad = errors.New("rtcp: 畸形复合包")

// rtcpReport 是 RTCP 统计的归一形态（JSON 与二进制解析共用）。
type rtcpReport struct {
	HasSenderInfo bool
	SenderPackets uint32
	SenderBytes   uint32
	SenderSSRC    uint32
	Blocks        []rtcpBlock
}

// rtcpBlock 是一个报告块（SR/RR 同构）+ XR 扩展。
type rtcpBlock struct {
	SSRC         uint32
	FractionLost uint8
	CumLost      uint32
	MaxJitter    float64 // ms
	AvgJitterXR  float64 // ms（XR/ia_jitter）
}

// RTCPReport/RTCPBlock 是对外导出的视图（ParseRTCP 供测试与潜在调用方使用）。
type RTCPReport struct {
	SenderSSRC    uint32
	Blocks        []RTCPBlock
	HasSenderInfo bool
	SenderPackets uint32
	SenderBytes   uint32
}

type RTCPBlock struct {
	SSRC         uint32
	FractionLost uint8
	CumLost      uint32
	MaxJitter    uint32
	HasXR        bool
	AvgJitterXR  float64
	MOSLQ        float64
}

// parseRTCPPayload 分流 JSON（rtpengine）与二进制 RTCP；都失败返回 nil。
func parseRTCPPayload(payload []byte) *rtcpReport {
	if rep := parseRTCPJSON(payload); rep != nil {
		return rep
	}
	return parseRTCPBinary(payload)
}

// parseRTCPJSON 解析 rtpengine Homer JSON 统计（type=200 SR / 201 RR）。
// ia_jitter 是 rtpengine 的抖动值（单位按 RFC 是 RTP 时钟，rtpengine 报 ms）。
func parseRTCPJSON(b []byte) *rtcpReport {
	trimmed := trimLeadingWS(b)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var doc struct {
		SenderInformation struct {
			Packets uint32 `json:"packets"`
			Octets  uint32 `json:"octets"`
		} `json:"sender_information"`
		SSRC         uint32 `json:"ssrc"`
		Type         int    `json:"type"`
		ReportBlocks []struct {
			SourceSSRC   uint32 `json:"source_ssrc"`
			FractionLost uint32 `json:"fraction_lost"`
			IaJitter     uint32 `json:"ia_jitter"`
			PacketsLost  uint32 `json:"packets_lost"`
		} `json:"report_blocks"`
		SDESReportCount int `json:"sdes_report_count"`
	}
	if json.Unmarshal(trimmed, &doc) != nil {
		return nil
	}
	if len(doc.ReportBlocks) == 0 && doc.SSRC == 0 {
		return nil
	}
	rep := &rtcpReport{HasSenderInfo: doc.Type == 200, SenderSSRC: doc.SSRC}
	if rep.HasSenderInfo {
		rep.SenderPackets = doc.SenderInformation.Packets
		rep.SenderBytes = doc.SenderInformation.Octets
	}
	if doc.SSRC != 0 && len(doc.ReportBlocks) == 0 {
		// 只有 sender 无报告块：按 sender 自身 SSRC 出一条统计。
		rep.Blocks = append(rep.Blocks, rtcpBlock{SSRC: doc.SSRC})
	}
	for _, rb := range doc.ReportBlocks {
		rep.Blocks = append(rep.Blocks, rtcpBlock{
			SSRC:         rb.SourceSSRC,
			FractionLost: uint8(rb.FractionLost),
			CumLost:      rb.PacketsLost,
			MaxJitter:    float64(rb.IaJitter),
			AvgJitterXR:  float64(rb.IaJitter),
		})
	}
	if len(rep.Blocks) == 0 {
		return nil
	}
	return rep
}

func trimLeadingWS(b []byte) []byte {
	i := 0
	for i < len(b) && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	return b[i:]
}

// ParseRTCP 解析一个 RTCP 复合包（二进制路径的导出入口；JSON 优先级更高，
// 走 parseRTCPPayload）。返回 nil + ErrRTCPBad 表示畸形/无统计。
func ParseRTCP(data []byte) (*RTCPReport, error) {
	// JSON 在前：rtpengine 的 payload 是 JSON，不可能撞上二进制合法布局
	//（'{' 0x7b 的 ver=1 不是合法 RTCP），这里直接走二进制保持语义纯净。
	rep := parseRTCPBinary(data)
	if rep == nil {
		return nil, ErrRTCPBad
	}
	out := &RTCPReport{SenderSSRC: rep.SenderSSRC, HasSenderInfo: rep.HasSenderInfo,
		SenderPackets: rep.SenderPackets, SenderBytes: rep.SenderBytes}
	for _, blk := range rep.Blocks {
		out.Blocks = append(out.Blocks, RTCPBlock{
			SSRC: blk.SSRC, FractionLost: blk.FractionLost, CumLost: blk.CumLost,
			MaxJitter: uint32(blk.MaxJitter), HasXR: blk.AvgJitterXR > 0,
			AvgJitterXR: blk.AvgJitterXR,
		})
	}
	return out, nil
}

// parseRTCPBinary 解析标准 RTCP 复合包：遍历包序列，取第一个 SR 或 RR 的报告块
// （rtpengine Homer 出口每包只有一份 SR 或 RR）。SDES/BYE/APP/FB 包跳过。
// 返回 nil 表示畸形/无统计。
func parseRTCPBinary(data []byte) *rtcpReport {
	rep := &rtcpReport{}
	for len(data) > 0 {
		if len(data) < 4 {
			return nil
		}
		ver := data[0] >> 6
		if ver != 2 {
			return nil
		}
		pt := data[1]
		count := int(data[0] & 0x1f)
		length := int(binary.BigEndian.Uint16(data[2:4])) // 32-bit words minus one
		pktLen := (length + 1) * 4
		if pktLen > len(data) {
			return nil
		}
		body := data[4:pktLen]
		switch pt {
		case rtcpSR, rtcpRR:
			if len(body) < 4 {
				return nil
			}
			rep.SenderSSRC = binary.BigEndian.Uint32(body[0:4])
			rep.HasSenderInfo = pt == rtcpSR
			off := 4
			if pt == rtcpSR {
				// sender info: 4×32bit（NTP×2、RTP ts、包数、字节数）
				if len(body) < 24 {
					return nil
				}
				rep.SenderPackets = binary.BigEndian.Uint32(body[16:20])
				rep.SenderBytes = binary.BigEndian.Uint32(body[20:24])
				off = 24
			}
			for i := 0; i < count; i++ {
				if off+24 > len(body) {
					return nil
				}
				blk := rtcpBlock{
					SSRC:         binary.BigEndian.Uint32(body[off : off+4]),
					FractionLost: body[off+4],
					CumLost:      uint32(body[off+5]&0xff)<<16 | uint32(body[off+6])<<8 | uint32(body[off+7]),
					MaxJitter:    float64(binary.BigEndian.Uint32(body[off+8 : off+12])),
				}
				rep.Blocks = append(rep.Blocks, blk)
				off += 24
			}
			// SR/RR 已含全部映射所需统计：rtpengine 每包只发一份，直接返回。
			return rep
		case rtcpXR:
			// XR VoIP metrics block（block type=7）：附加到已有的报告块或单独成包。
			rep.Blocks = append(rep.Blocks, parseXR(body)...)
		}
		data = data[pktLen:]
	}
	if len(rep.Blocks) == 0 {
		return nil // 无 SR/RR/XR 的复合包（纯 SDES 等）没有可映射统计
	}
	return rep
}

// parseXR 解析 XR 报告（RFC 3611），只消费 VoIP metrics block（BT=7）。
// 其余 block type（丢包 RLE、时延统计等）按 length 字段跳过。
func parseXR(body []byte) []rtcpBlock {
	if len(body) < 8 {
		return nil
	}
	// XR 头：V/P/reserved(1B) | BT(1B) | length(2B)，随后 SenderSSRC(4B)。
	xrLen := (int(binary.BigEndian.Uint16(body[2:4])) + 1) * 4
	if xrLen > len(body) || xrLen < 8 {
		return nil
	}
	// 遍历 block：头 8 字节（含 sender SSRC），其后按 BT 分派。
	off := 8
	var out []rtcpBlock
	for off < xrLen {
		if off+4 > xrLen {
			return out
		}
		btype := body[off+1]
		blen := (int(binary.BigEndian.Uint16(body[off+2:off+4])) + 1) * 4 // 相对 block 头
		if blen < 4 || off+blen > xrLen {
			return out
		}
		if btype == 7 { // VoIP metrics block
			// 消费 jitter（16.16 定点 ms）。MOS 8.8 定点仅观测不落库。
			if off+blen >= off+8+28 {
				b := body[off : off+blen]
				blk := rtcpBlock{SSRC: binary.BigEndian.Uint32(b[8:12])}
				j := binary.BigEndian.Uint32(b[16:20])
				blk.AvgJitterXR = float64(j) / 65536.0
				mos := binary.BigEndian.Uint16(b[32:34])
				if mos > 0 {
					_ = mos // MOS 不落库（规格 §1.1 明确不做）
				}
				out = append(out, blk)
			}
		}
		off += blen
	}
	return out
}
