package rtp

import "testing"

// 一个合法 RTP 包：V=2, PT=8(PCMA), Seq=0x1234, TS=0x11223344, SSRC=0xdeadbeef
var rtpPkt = []byte{
	0x88, 0x08, 0x12, 0x34,
	0x11, 0x22, 0x33, 0x44,
	0xde, 0xad, 0xbe, 0xef,
}

func TestParseHeader(t *testing.T) {
	h, err := ParseHeader(rtpPkt)
	if err != nil { t.Fatal(err) }
	if h.Version != 2 { t.Errorf("Version=%d", h.Version) }
	if h.PayloadType != 8 { t.Errorf("PT=%d", h.PayloadType) }
	if h.Seq != 0x1234 { t.Errorf("Seq=%d", h.Seq) }
	if h.Timestamp != 0x11223344 { t.Errorf("TS=%#x", h.Timestamp) }
	if h.SSRC != 0xdeadbeef { t.Errorf("SSRC=%#x", h.SSRC) }
}

func TestParseHeaderMalformed(t *testing.T) {
	if _, err := ParseHeader([]byte{0x01}); err == nil {
		t.Error("过短包应报错")
	}
}

func TestIsRTCP(t *testing.T) {
	// RTCP SR: PT=200, V=2
	if !IsRTCP([]byte{0x80, 0xc8, 0, 0, 0, 0, 0, 0}) {
		t.Error("PT=200 应识别为 RTCP")
	}
	// RTP PT=8
	if IsRTCP(rtpPkt) {
		t.Error("RTP 不应识别为 RTCP")
	}
	// RFC 5761 mux：RTCP 200-206 经 &0x7f 映射到载荷类型 72-78
	if !IsRTCP([]byte{0x80, 0x48, 0, 0}) {
		t.Error("PT=72 应按 RFC5761 判定为 RTCP")
	}
	// RTCP 反馈类型 205/206（muxed 字节 0xCD/0xCE，掩码后 77/78）
	if !IsRTCP([]byte{0x80, 0xcd, 0, 0}) {
		t.Error("PT=205（muxed 0xCD）应识别为 RTCP")
	}
	if !IsRTCP([]byte{0x80, 0xce, 0, 0}) {
		t.Error("PT=206（muxed 0xCE）应识别为 RTCP")
	}
	// 相邻非 RTCP 载荷类型 71/79 不应误判
	if IsRTCP([]byte{0x80, 0x47, 0, 0}) {
		t.Error("PT=71 不应识别为 RTCP")
	}
	if IsRTCP([]byte{0x80, 0x4f, 0, 0}) {
		t.Error("PT=79 不应识别为 RTCP")
	}
}
