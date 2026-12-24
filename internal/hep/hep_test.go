package hep

import (
	"encoding/binary"
	"errors"
	"testing"
)

// tlv 构造一个 TLV（长度含 4 字节头）。
func tlv(typ uint16, val []byte) []byte {
	b := make([]byte, 4+len(val))
	binary.BigEndian.PutUint16(b[0:2], typ)
	binary.BigEndian.PutUint16(b[2:4], uint16(4+len(val)))
	copy(b[4:], val)
	return b
}

// buildHEP 构造一个最小合法的 HEP3 报文。
func buildHEP(t *testing.T, captureID uint32, protoType byte, payload []byte) []byte {
	t.Helper()
	b := []byte("HEP3")
	u64 := func(v uint64) []byte { var x [8]byte; binary.BigEndian.PutUint64(x[:], v); return x[:] }
	u32 := func(v uint32) []byte { var x [4]byte; binary.BigEndian.PutUint32(x[:], v); return x[:] }
	u16 := func(v uint16) []byte { var x [2]byte; binary.BigEndian.PutUint16(x[:], v); return x[:] }
	ip := func(s string) []byte {
		var x [4]byte
		for i, p := range []byte{172, 20, 0, 1} {
			x[i] = p
		}
		_ = s
		return x[:]
	}
	b = append(b, tlv(tlvTimestamp, u64(1700000000))...)
	b = append(b, tlv(tlvTimestampUsec, u64(123000))...)
	b = append(b, tlv(tlvProtoType, []byte{protoType})...)
	b = append(b, tlv(tlvCaptureID, u32(captureID))...)
	b = append(b, tlv(tlvCaptureAgent, []byte("kam-test"))...)
	b = append(b, tlv(tlvSrcIPv4, ip("172.20.0.10"))...)
	b = append(b, tlv(tlvDstIPv4, ip("172.20.0.20"))...)
	b = append(b, tlv(tlvSrcPort, u16(5060))...)
	b = append(b, tlv(tlvDstPort, u16(5060))...)
	b = append(b, tlv(tlvPayload, payload)...)
	return b
}

const sampleSIP = "INVITE sip:1002@lab SIP/2.0\r\nCall-ID: hep-1\r\n\r\n"

// buildKamailioHEP 构造 kamailio siptrace 风格的 HEP3 报文：
// chunk 头 = vendor(2B) + type(2B) + length(2B)（与 sipcapture hep.h 同布局）。
func buildKamailioHEP(t *testing.T, captureID uint32, protoType byte, payload []byte) []byte {
	t.Helper()
	// kamailio 的 TLV 类型编号与 Homer 标准不同（见 siptrace_hep.c）：
	// 1=ip family, 2=proto, 3/4=IPv4, 7/8=ports, 9/10=ts, 11=proto type(SIP=1),
	// 12=capture id, 15=payload。vendor 恒 0。
	const (
		kFamily    = 1
		kProto     = 2
		kSrcIP4    = 3
		kDstIP4    = 4
		kSrcPort   = 7
		kDstPort   = 8
		kTsSec     = 9
		kTsUsec    = 10
		kProtoType = 11
		kCaptureID = 12
		kPayload   = 15
	)
	kchunk := func(typ uint16, val []byte) []byte {
		b := make([]byte, 6+len(val))
		binary.BigEndian.PutUint16(b[0:2], 0)                  // vendor
		binary.BigEndian.PutUint16(b[2:4], typ)                // type
		binary.BigEndian.PutUint16(b[4:6], uint16(6+len(val))) // length
		copy(b[6:], val)
		return b
	}
	body := []byte{}
	ip := []byte{172, 20, 0, 1}
	body = append(body, kchunk(kFamily, []byte{2})...) // AF_INET
	body = append(body, kchunk(kProto, []byte{17})...) // UDP
	body = append(body, kchunk(kSrcIP4, ip)...)
	body = append(body, kchunk(kDstIP4, ip)...)
	sp := make([]byte, 2)
	binary.BigEndian.PutUint16(sp, 5060)
	body = append(body, kchunk(kSrcPort, sp)...)
	body = append(body, kchunk(kDstPort, sp)...)
	ts := make([]byte, 8)
	binary.BigEndian.PutUint64(ts, 1700000000)
	body = append(body, kchunk(kTsSec, ts)...)
	us := make([]byte, 8)
	binary.BigEndian.PutUint64(us, 123000)
	body = append(body, kchunk(kTsUsec, us)...)
	body = append(body, kchunk(kProtoType, []byte{protoType})...)
	cid := make([]byte, 4)
	binary.BigEndian.PutUint32(cid, captureID)
	body = append(body, kchunk(kCaptureID, cid)...)
	body = append(body, kchunk(kPayload, payload)...)
	// kamailio 实测结构：HEP3 魔数 + 2B 总长（含魔数自身）+ chunk 序列
	b := append([]byte("HEP3"), make([]byte, 2)...)
	binary.BigEndian.PutUint16(b[4:6], uint16(6+len(body)))
	b = append(b, body...)
	return b
}

func TestParseKamailioVariant(t *testing.T) {
	p, err := Parse(buildKamailioHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)))
	if err != nil {
		t.Fatal(err)
	}
	if p.ProtoType != ProtoTypeSIP || p.CaptureID != 1 {
		t.Fatalf("proto/cid=%d/%d", p.ProtoType, p.CaptureID)
	}
	if p.TS() != 1700000000123 {
		t.Fatalf("TS=%d", p.TS())
	}
	if p.SrcEndpoint() != "172.20.0.1:5060" {
		t.Fatalf("src=%s", p.SrcEndpoint())
	}
	if string(p.Payload) != sampleSIP {
		t.Fatalf("payload=%q", p.Payload)
	}
	// 同一 server 入口两种布局并存：Homer 标准报文解析不受影响。
	p2, err := Parse(buildHEP(t, 2, ProtoTypeSIP, []byte(sampleSIP)))
	if err != nil {
		t.Fatal(err)
	}
	if p2.CaptureID != 2 || p2.TS() != 1700000000123 {
		t.Fatalf("homer-layout regression: cid=%d ts=%d", p2.CaptureID, p2.TS())
	}
}

func TestParseFullTLV(t *testing.T) {
	p, err := Parse(buildHEP(t, 1, ProtoTypeSIP, []byte(sampleSIP)))
	if err != nil {
		t.Fatal(err)
	}
	if p.ProtoType != ProtoTypeSIP || p.CaptureID != 1 {
		t.Fatalf("proto/cid=%d/%d", p.ProtoType, p.CaptureID)
	}
	if p.TS() != 1700000000123 {
		t.Fatalf("TS=%d", p.TS())
	}
	if p.SrcEndpoint() != "172.20.0.1:5060" || p.DstEndpoint() != "172.20.0.1:5060" {
		t.Fatalf("endpoints=%s -> %s", p.SrcEndpoint(), p.DstEndpoint())
	}
	if string(p.Payload) != sampleSIP {
		t.Fatalf("payload=%q", p.Payload)
	}
	if p.CaptureAgent != "kam-test" {
		t.Fatalf("capture agent=%q", p.CaptureAgent)
	}
}

func TestParseMalformed(t *testing.T) {
	if _, err := Parse([]byte("HEP2...")); !errors.Is(err, ErrMalformed) {
		t.Fatalf("错误魔数应 ErrMalformed：%v", err)
	}
	if _, err := Parse(nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("空报文应 ErrMalformed：%v", err)
	}
	// TLV 声称的长度越界。
	bad := append([]byte("HEP3"), tlv(tlvPayload, []byte("x"))...)
	bad[7] = 0xFF // 长度字段改大
	if _, err := Parse(bad); !errors.Is(err, ErrTruncated) {
		t.Fatalf("越界应 ErrTruncated：%v", err)
	}
	// 长度 < 4 的 TLV 头。
	if _, err := Parse([]byte{'H', 'E', 'P', '3', 0, 1, 0, 2}); !errors.Is(err, ErrMalformed) {
		t.Fatalf("长度<4 应 ErrMalformed：%v", err)
	}
	// 无 payload。
	if _, err := Parse(append([]byte("HEP3"), tlv(tlvCaptureID, []byte{0, 0, 0, 1})...)); !errors.Is(err, ErrNoPayload) {
		t.Fatalf("无 payload 应 ErrNoPayload：%v", err)
	}
}

func TestParseIPv6SkipUnknownTLV(t *testing.T) {
	b := []byte("HEP3")
	b = append(b, tlv(99, []byte("unknown"))...) // 未知类型跳过
	b = append(b, tlv(9, make([]byte, 16))...)   // src IPv6 全零
	b = append(b, tlv(tlvProtoType, []byte{ProtoTypeSIP})...)
	b = append(b, tlv(tlvPayload, []byte(sampleSIP))...)
	p, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if p.SrcIP == nil {
		t.Fatal("IPv6 TLV 应被消费")
	}
}

// ---- RTCP ----

func buildSR(t *testing.T, senderSSRC uint32, blocks [][4]uint32) []byte {
	t.Helper()
	// 头：V=2、P=0、RC=块数、PT=SR；length = 全包 32-bit 字数 - 1。
	hdr := []byte{0x80 | byte(len(blocks)), rtcpSR, 0, 0}
	totalWords := 1 + 6 + len(blocks)*6 // 头1 + senderinfo6(含 sender SSRC) + 每 block 6 字
	binary.BigEndian.PutUint16(hdr[2:4], uint16(totalWords-1))
	b := hdr
	var sinfo [20]byte                                               // RTP ts(4) + 包数(4) + 字节数(4)，NTP 8 字节在前由 SSRC 填充
	binary.BigEndian.PutUint32(sinfo[12:16], 1234)                   // packet count
	binary.BigEndian.PutUint32(sinfo[16:20], 9876)                   // byte count
	b = append(b, binary.BigEndian.AppendUint32(nil, senderSSRC)...) // NTP MSW 位（占位）
	b = append(b, sinfo[:]...)
	for _, blk := range blocks {
		w := make([]byte, 24)
		binary.BigEndian.PutUint32(w[0:4], blk[0])
		w[4] = byte(blk[1]) // fraction lost
		w[5] = byte(blk[2] >> 16)
		w[6] = byte(blk[2] >> 8)
		w[7] = byte(blk[2])
		binary.BigEndian.PutUint32(w[8:12], blk[3]) // jitter
		b = append(b, w...)
	}
	return b
}

func TestParseRTCPSR(t *testing.T) {
	sr := buildSR(t, 0xAABBCCDD, [][4]uint32{
		{0x11223344, 64, 300, 25}, // SSRC、fraction=64/256、cum=300、jitter=25
	})
	rep, err := ParseRTCP(sr)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.HasSenderInfo || rep.SenderPackets != 1234 || rep.SenderBytes != 9876 {
		t.Fatalf("sender info=%+v", rep)
	}
	if len(rep.Blocks) != 1 {
		t.Fatalf("blocks=%d", len(rep.Blocks))
	}
	blk := rep.Blocks[0]
	if blk.SSRC != 0x11223344 || blk.FractionLost != 64 || blk.CumLost != 300 || blk.MaxJitter != 25 {
		t.Fatalf("block=%+v", blk)
	}
}

func TestParseRTCPBad(t *testing.T) {
	if _, err := ParseRTCP([]byte{0x40, 200, 0, 1}); err == nil {
		t.Fatal("version≠2 应报错")
	}
	if _, err := ParseRTCP([]byte{0x80, 200, 0, 9, 1, 2, 3}); err == nil {
		t.Fatal("截断应报错")
	}
	// 纯 SDES：无统计可映射。
	sdes := []byte{0x81, 202, 0, 3, 0, 0, 0, 1, 0, 1, 0, 0}
	if _, err := ParseRTCP(sdes); err == nil {
		t.Fatal("无 SR/RR/XR 应报错")
	}
}

func TestParseRTCPRR(t *testing.T) {
	rr := []byte{0x81, 201, 0, 7}
	var body []byte
	body = binary.BigEndian.AppendUint32(body, 0xDDDD0001)
	w := make([]byte, 24)
	binary.BigEndian.PutUint32(w[0:4], 0x55556666)
	w[4] = 12
	binary.BigEndian.PutUint32(w[8:12], 9)
	body = append(body, w...)
	rr = append(rr, body...)
	rep, err := ParseRTCP(rr)
	if err != nil {
		t.Fatal(err)
	}
	if rep.HasSenderInfo {
		t.Fatal("RR 不应带 sender info")
	}
	if len(rep.Blocks) != 1 || rep.Blocks[0].SSRC != 0x55556666 || rep.Blocks[0].FractionLost != 12 {
		t.Fatalf("RR block=%+v", rep.Blocks)
	}
}

// TestParseRTCPJSON 用 rtpengine 10.5.3 实测抓包的 payload 字节（节选）验证
// JSON-over-HEP 路径（实验室 2026-12-24，capture-id=2 的 ProtoType=5 报文）。
func TestParseRTCPJSON(t *testing.T) {
	jsonPayload := []byte(`{"sender_information":{"ntp_timestamp_sec":4007032531,"ntp_timestamp_usec":142635863,"octets":30720,"rtp_timestamp":81997, "packets":192},"ssrc":2536428195,"type":200,"report_count":1,"report_blocks":[{"source_ssrc":2015314852,"highest_seq_no":29814,"fraction_lost":1,"ia_jitter":13,"packets_lost":1,"lsr":0,"dlsr":0}],"sdes_report_count":1}`)
	rep := parseRTCPPayload(jsonPayload)
	if rep == nil {
		t.Fatal("JSON payload 应解析成功")
	}
	if !rep.HasSenderInfo || rep.SenderPackets != 192 {
		t.Fatalf("sender info=%+v", rep)
	}
	if len(rep.Blocks) != 1 {
		t.Fatalf("blocks=%d", len(rep.Blocks))
	}
	blk := rep.Blocks[0]
	if blk.SSRC != 2015314852 || blk.FractionLost != 1 || blk.CumLost != 1 || blk.MaxJitter != 13 {
		t.Fatalf("block=%+v", blk)
	}
	// 标准二进制 RTCP 兜底不受影响。
	sr := buildSR(t, 0xAABBCCDD, [][4]uint32{{0x11223344, 64, 300, 25}})
	rep2 := parseRTCPPayload(sr)
	if rep2 == nil || !rep2.HasSenderInfo || rep2.SenderPackets != 1234 {
		t.Fatalf("binary path regression: %+v", rep2)
	}
}

// TestBareIP M9：端点 "ip:port" 折回裸 IP（组件清单按 IP 匹配）；
// 裸 IP 原样；IPv6 与空串。
func TestBareIP(t *testing.T) {
	for in, want := range map[string]string{
		"172.20.0.10:5060": "172.20.0.10",
		"172.20.0.10":      "172.20.0.10",
		"[fd00::1]:5060":   "fd00::1",
		"":                 "",
	} {
		if got := bareIP(in); got != want {
			t.Fatalf("bareIP(%q)=%q, want %q", in, got, want)
		}
	}
}
