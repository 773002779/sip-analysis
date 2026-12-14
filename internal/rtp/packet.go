// Package rtp 提供 RTP/RTCP 包头的只读解析。
package rtp

import (
	"encoding/binary"
	"errors"
)

// Header 是排障所需的 RTP 头部子集。
type Header struct {
	Version     int
	PayloadType uint8
	Seq         uint16
	Timestamp   uint32
	SSRC        uint32
	Marker      bool
}

// ParseHeader 解析 RTP 固定头（前 12 字节）。
func ParseHeader(data []byte) (*Header, error) {
	if len(data) < 12 {
		return nil, errors.New("RTP 包过短")
	}
	b0 := data[0]
	h := &Header{
		Version:     int(b0 >> 6),
		PayloadType: data[1] & 0x7f,
		Marker:      data[1]&0x80 != 0,
		Seq:         binary.BigEndian.Uint16(data[2:4]),
		Timestamp:   binary.BigEndian.Uint32(data[4:8]),
		SSRC:        binary.BigEndian.Uint32(data[8:12]),
	}
	if h.Version != 2 {
		return nil, errors.New("非 RTP 版本 2")
	}
	return h, nil
}

// IsRTCP 按 RFC 5761 判定：载荷类型 72-78（含 200-206 标准 RTCP 集合，
// 含 205/206 反馈类型，经 0x7f 掩码后映射到 72-78）。
func IsRTCP(data []byte) bool {
	if len(data) < 2 {
		return false
	}
	pt := data[1] & 0x7f
	return pt >= 72 && pt <= 78
}
