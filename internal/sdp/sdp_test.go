package sdp

import "testing"

func TestParseBasic(t *testing.T) {
	raw := "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\n" +
		"c=IN IP4 10.0.0.2\r\n" +
		"t=0 0\r\n" +
		"m=audio 16384 RTP/AVP 8 0\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=sendrecv\r\n"
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if s.ConnAddr != "10.0.0.2" {
		t.Errorf("ConnAddr=%q", s.ConnAddr)
	}
	if len(s.Media) != 1 {
		t.Fatalf("Media 数=%d", len(s.Media))
	}
	m := s.Media[0]
	if m.Port != 16384 {
		t.Errorf("Port=%d", m.Port)
	}
	if m.AVP != 8 {
		t.Errorf("AVP=%d", m.AVP)
	}
	if m.Rtpmap != "PCMA/8000" {
		t.Errorf("Rtpmap=%q", m.Rtpmap)
	}
}

func TestParseEmpty(t *testing.T) {
	if _, err := Parse(nil); err == nil {
		t.Error("空 SDP 应报错")
	}
}

func TestParseMultiPayloadRtpmapPairing(t *testing.T) {
	raw := "v=0\r\no=- 1 1 IN IP4 10.0.0.2\r\ns=-\r\n" +
		"c=IN IP4 10.0.0.2\r\nt=0 0\r\n" +
		"m=audio 16384 RTP/AVP 8 0 101\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\n"
	s, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	m := s.Media[0]
	if m.AVP != 8 {
		t.Errorf("AVP=%d", m.AVP)
	}
	if m.Rtpmap != "PCMA/8000" {
		t.Errorf("Rtpmap=%q 应为 PCMA/8000（与 AVP=8 配对，不被 101 覆盖）", m.Rtpmap)
	}
}

func TestFromSIPExtractsBody(t *testing.T) {
	raw := "INVITE sip:200@10.0.0.2 SIP/2.0\r\nCall-ID: c1\r\n\r\n" +
		"v=0\r\no=- 1 1 IN IP4 10.0.0.1\r\ns=-\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\n" +
		"m=audio 16384 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
	s, err := FromSIP(raw)
	if err != nil {
		t.Fatalf("FromSIP 失败: %v", err)
	}
	if s.ConnAddr != "10.0.0.1" || len(s.Media) != 1 || s.Media[0].Port != 16384 {
		t.Fatalf("SDP=%+v", s)
	}
}

func TestFromSIPRejectsNoBodyOrNonSDP(t *testing.T) {
	for name, raw := range map[string]string{
		"无空行":     "INVITE sip:200@10.0.0.2 SIP/2.0\r\nCall-ID: c1\r\n",
		"无消息体":    "INVITE sip:200@10.0.0.2 SIP/2.0\r\nCall-ID: c1\r\n\r\n",
		"非 SDP 体": "INVITE sip:200@10.0.0.2 SIP/2.0\r\nCall-ID: c1\r\n\r\nhello",
	} {
		if _, err := FromSIP(raw); err == nil {
			t.Errorf("%s：应报错", name)
		}
	}
}
