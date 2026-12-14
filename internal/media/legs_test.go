package media

import (
	"strconv"
	"testing"

	"siptrace/internal/rtp"
	"siptrace/internal/sdp"
	"siptrace/internal/sip"
)

// sdpBody 构造最小 SDP 消息体（会话级 c= + 单条 audio m=）。
func sdpBody(ip string, port int) string {
	return "v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\n" +
		"c=IN IP4 " + ip + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n"
}

func mustParseMsg(t *testing.T, raw string) *sip.Message {
	t.Helper()
	m, err := sip.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("解析 SIP 失败: %v", err)
	}
	return m
}

func offerSDP(t *testing.T, addr string, port int) *sdp.Session {
	t.Helper()
	raw := "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\n" +
		"c=IN IP4 " + addr + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n"
	s, err := sdp.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sdpWithCodec(t *testing.T, addr string, port int, codec string) *sdp.Session {
	t.Helper()
	raw := "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\n" +
		"c=IN IP4 " + addr + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 " + codec + "\r\n"
	s, err := sdp.Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestLegsFromSDPPair(t *testing.T) {
	r := NewRegistry()
	// offer: caller 媒体端点 10.0.0.1:16384
	r.OnSDP("c1", offerSDP(t, "10.0.0.1", 16384), 1000)
	// answer: callee 媒体端点 10.0.0.2:20000
	r.OnSDP("c1", offerSDP(t, "10.0.0.2", 20000), 2000)
	legs := r.LegsOf("c1")
	if len(legs) != 1 {
		t.Fatalf("腿数=%d 应 1", len(legs))
	}
	l := legs[0]
	if l.CallID != "c1" {
		t.Errorf("CallID=%q", l.CallID)
	}
	if l.RemoteEP != "10.0.0.2:20000" {
		t.Errorf("RemoteEP=%q", l.RemoteEP)
	}
	if l.Codec != "PCMA/8000" {
		t.Errorf("Codec=%q", l.Codec)
	}
	if l.OfferCodec != "PCMA/8000" {
		t.Errorf("OfferCodec=%q", l.OfferCodec)
	}
	if l.AnswerCodec != "PCMA/8000" {
		t.Errorf("AnswerCodec=%q", l.AnswerCodec)
	}
}

func TestMatchStreamsToLegs(t *testing.T) {
	r := NewRegistry()
	r.OnSDP("c1", offerSDP(t, "10.0.0.1", 16384), 1000)
	r.OnSDP("c1", offerSDP(t, "10.0.0.2", 20000), 2000)
	out := r.Match([]rtp.StreamStats{
		{SrcIP: "10.0.0.1", SrcPort: 16384, DstIP: "10.0.0.2", DstPort: 20000, SSRC: 1, Packets: 100},
		// NAT 改写源地址后的正向流：接收端点是 answer 端点 → 回退归属 forward。
		{SrcIP: "10.9.9.9", SrcPort: 9, DstIP: "10.0.0.2", DstPort: 20000, SSRC: 2, Packets: 5},
		// 真正未知：接收端点不落在任何腿端点上 → CallID 为空。
		{SrcIP: "10.9.9.9", SrcPort: 9, DstIP: "10.9.9.8", DstPort: 9999, SSRC: 3, Packets: 5},
	})
	if len(out) != 3 {
		t.Fatalf("out 长度=%d 应 3", len(out))
	}
	if out[0].CallID != "c1" {
		t.Errorf("out[0].CallID=%q", out[0].CallID)
	}
	if out[0].Codec != "PCMA/8000" {
		t.Errorf("out[0].Codec=%q", out[0].Codec)
	}
	// 回退：接收端点=answer 端点，按正向归属（流端点仍为观测到的 src/dst）。
	if out[1].CallID != "c1" {
		t.Errorf("NAT 流应归属 c1，got %q", out[1].CallID)
	}
	if out[1].Direction != "forward" {
		t.Errorf("NAT 流向 answer 端点发送，应为 forward，got %q", out[1].Direction)
	}
	if out[1].LocalEP != "10.9.9.9:9" || out[1].RemoteEP != "10.0.0.2:20000" {
		t.Errorf("NAT 流端点应保持观测值，got (%q,%q)", out[1].LocalEP, out[1].RemoteEP)
	}
	if out[2].CallID != "" {
		t.Errorf("未知流应 CallID 为空，got %q", out[2].CallID)
	}
}

func TestOfferAnswerCodecs(t *testing.T) {
	r := NewRegistry()
	// offer 编码与 answer 编码不同时，三者应各自记录且 Codec 取 answer 生效编码
	r.OnSDP("c2", sdpWithCodec(t, "10.0.0.1", 16384, "PCMA/8000"), 1000)
	r.OnSDP("c2", sdpWithCodec(t, "10.0.0.2", 20000, "PCMU/8000"), 2000)
	legs := r.LegsOf("c2")
	if len(legs) != 1 {
		t.Fatalf("腿数=%d 应 1", len(legs))
	}
	l := legs[0]
	if l.OfferCodec != "PCMA/8000" {
		t.Errorf("OfferCodec=%q", l.OfferCodec)
	}
	if l.AnswerCodec != "PCMU/8000" {
		t.Errorf("AnswerCodec=%q", l.AnswerCodec)
	}
	if l.OfferCodec == l.AnswerCodec {
		t.Errorf("两次 SDP 编码不同，OfferCodec/AnswerCodec 不应相等")
	}
	if l.Codec != "PCMU/8000" {
		t.Errorf("Codec 应为 answer 生效编码，got %q", l.Codec)
	}
}

// sdpMsgRaw 构造带 SDP 的 SIP 原文（测试 RegisterSDP 的候选判定用）。
func sdpMsgRaw(firstLine, callID, cseq, ip string, port int) string {
	return firstLine + "\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060\r\n" +
		"From: <sip:100@10.0.0.1>;tag=a\r\n" +
		"To: <sip:200@10.0.0.2>\r\n" +
		"Call-ID: " + callID + "\r\n" +
		"CSeq: " + cseq + "\r\n" +
		"Content-Type: application/sdp\r\n\r\n" + sdpBody(ip, port)
}

// TestRegisterSDPRetransmittedInvite F1：首个请求侧 SDP 之后的重传 INVITE 不得
// 被注册成 answer（否则端点自指、流反向归属）；200+SDP 仍作为 answer 注册。
func TestRegisterSDPRetransmittedInvite(t *testing.T) {
	inv := mustParseMsg(t, sdpMsgRaw("INVITE sip:200@10.0.0.2 SIP/2.0", "c1", "1 INVITE", "10.0.0.1", 16384))
	ok := mustParseMsg(t, sdpMsgRaw("SIP/2.0 200 OK", "c1", "1 INVITE", "10.0.0.2", 20000))
	reg := NewRegistry()
	seen := map[string]struct{}{}
	offerAddr := map[string]string{}
	RegisterSDP(reg, "c1", inv, 100, seen, offerAddr)
	RegisterSDP(reg, "c1", inv, 150, seen, offerAddr) // 重传：必须忽略
	RegisterSDP(reg, "c1", ok, 200, seen, offerAddr)
	legs := reg.LegsOf("c1")
	if len(legs) != 1 {
		t.Fatalf("腿数=%d 应 1", len(legs))
	}
	if legs[0].LocalEP != "10.0.0.1:16384" || legs[0].RemoteEP != "10.0.0.2:20000" {
		t.Fatalf("重传不应覆盖 answer：腿=(%q,%q)", legs[0].LocalEP, legs[0].RemoteEP)
	}
	if offerAddr["c1"] != "10.0.0.1" {
		t.Fatalf("offerAddr=%q 应为首个请求 SDP 地址", offerAddr["c1"])
	}
}

// TestRegisterSDPOnlyInviteCandidates F1：183（1xx）与 CSeq=BYE 的 200 即使带 SDP
// 也不得参与注册——与 M2 管线 onSDP 的候选规则一致。
func TestRegisterSDPOnlyInviteCandidates(t *testing.T) {
	reg := NewRegistry()
	seen := map[string]struct{}{}
	offerAddr := map[string]string{}
	progress := mustParseMsg(t, sdpMsgRaw("SIP/2.0 183 Session Progress", "c2", "1 INVITE", "10.0.0.9", 9999))
	byeOK := mustParseMsg(t, sdpMsgRaw("SIP/2.0 200 OK", "c2", "2 BYE", "10.0.0.8", 8888))
	RegisterSDP(reg, "c2", progress, 100, seen, offerAddr)
	RegisterSDP(reg, "c2", byeOK, 200, seen, offerAddr)
	if legs := reg.LegsOf("c2"); len(legs) != 0 {
		t.Fatalf("非 INVITE 候选不应注册：%+v", legs)
	}
	if len(seen) != 0 || len(offerAddr) != 0 {
		t.Fatalf("非候选不应更新守卫：seen=%v offerAddr=%v", seen, offerAddr)
	}
}
