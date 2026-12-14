package media

import (
	"strconv"
	"testing"

	"siptrace/internal/rtp"
	"siptrace/internal/sdp"
)

func offerSDP(t *testing.T, addr string, port int) *sdp.Session {
	t.Helper()
	raw := "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\n" +
		"c=IN IP4 " + addr + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n"
	s, err := sdp.Parse([]byte(raw))
	if err != nil { t.Fatal(err) }
	return s
}

func sdpWithCodec(t *testing.T, addr string, port int, codec string) *sdp.Session {
	t.Helper()
	raw := "v=0\r\no=- 1 1 IN IP4 " + addr + "\r\ns=-\r\n" +
		"c=IN IP4 " + addr + "\r\nt=0 0\r\n" +
		"m=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\n" +
		"a=rtpmap:8 " + codec + "\r\n"
	s, err := sdp.Parse([]byte(raw))
	if err != nil { t.Fatal(err) }
	return s
}

func TestLegsFromSDPPair(t *testing.T) {
	r := NewRegistry()
	// offer: caller 媒体端点 10.0.0.1:16384
	r.OnSDP("c1", offerSDP(t, "10.0.0.1", 16384), 1000)
	// answer: callee 媒体端点 10.0.0.2:20000
	r.OnSDP("c1", offerSDP(t, "10.0.0.2", 20000), 2000)
	legs := r.LegsOf("c1")
	if len(legs) != 1 { t.Fatalf("腿数=%d 应 1", len(legs)) }
	l := legs[0]
	if l.CallID != "c1" { t.Errorf("CallID=%q", l.CallID) }
	if l.RemoteEP != "10.0.0.2:20000" { t.Errorf("RemoteEP=%q", l.RemoteEP) }
	if l.Codec != "PCMA/8000" { t.Errorf("Codec=%q", l.Codec) }
	if l.OfferCodec != "PCMA/8000" { t.Errorf("OfferCodec=%q", l.OfferCodec) }
	if l.AnswerCodec != "PCMA/8000" { t.Errorf("AnswerCodec=%q", l.AnswerCodec) }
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
	if len(legs) != 1 { t.Fatalf("腿数=%d 应 1", len(legs)) }
	l := legs[0]
	if l.OfferCodec != "PCMA/8000" { t.Errorf("OfferCodec=%q", l.OfferCodec) }
	if l.AnswerCodec != "PCMU/8000" { t.Errorf("AnswerCodec=%q", l.AnswerCodec) }
	if l.OfferCodec == l.AnswerCodec { t.Errorf("两次 SDP 编码不同，OfferCodec/AnswerCodec 不应相等") }
	if l.Codec != "PCMU/8000" { t.Errorf("Codec 应为 answer 生效编码，got %q", l.Codec) }
}
