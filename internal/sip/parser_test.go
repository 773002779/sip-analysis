package sip

import "testing"

func TestParseInvite(t *testing.T) {
	raw := "INVITE sip:100@10.0.0.2 SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n" +
		"From: <sip:100@10.0.0.1>;tag=abc\r\n" +
		"To: <sip:200@10.0.0.2>\r\n" +
		"Call-ID: cid-1\r\n" +
		"CSeq: 1 INVITE\r\n" +
		"Content-Length: 0\r\n\r\n"
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Method != "INVITE" {
		t.Errorf("Method=%q", m.Method)
	}
	if m.CallID != "cid-1" {
		t.Errorf("CallID=%q", m.CallID)
	}
	if m.FromTag != "abc" {
		t.Errorf("FromTag=%q", m.FromTag)
	}
	if m.ToTag != "" {
		t.Errorf("ToTag=%q 应为空", m.ToTag)
	}
	if !m.IsRequest {
		t.Error("应为请求")
	}
}

func TestParseResponse(t *testing.T) {
	raw := "SIP/2.0 200 OK\r\n" +
		"Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK1\r\n" +
		"From: <sip:100@10.0.0.1>;tag=abc\r\n" +
		"To: <sip:200@10.0.0.2>;tag=def\r\n" +
		"Call-ID: cid-1\r\n" +
		"CSeq: 1 INVITE\r\n\r\n"
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.Status != "200 OK" {
		t.Errorf("Status=%q", m.Status)
	}
	if m.ToTag != "def" {
		t.Errorf("ToTag=%q", m.ToTag)
	}
	if m.IsRequest {
		t.Error("应为响应")
	}
	if m.CSeqMethod != "INVITE" {
		t.Errorf("CSeqMethod=%q", m.CSeqMethod)
	}
}

func TestParseFromToURI(t *testing.T) {
	// 尖括号形态
	raw := "INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
		"From: <sip:100@10.0.0.1>;tag=abc\r\n" +
		"To: <sip:200@10.0.0.2>;tag=def\r\n" +
		"Call-ID: cid-1\r\n" +
		"CSeq: 1 INVITE\r\n\r\n"
	m, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if m.FromURI != "sip:100@10.0.0.1" {
		t.Errorf("FromURI=%q", m.FromURI)
	}
	if m.ToURI != "sip:200@10.0.0.2" {
		t.Errorf("ToURI=%q", m.ToURI)
	}
	// 无尖括号形态（URI 后跟参数）
	raw2 := "INVITE sip:200@10.0.0.2 SIP/2.0\r\n" +
		"From: sip:100@10.0.0.1;tag=abc\r\n" +
		"To: sip:200@10.0.0.2\r\n" +
		"Call-ID: cid-2\r\n" +
		"CSeq: 1 INVITE\r\n\r\n"
	m2, err := Parse([]byte(raw2))
	if err != nil {
		t.Fatal(err)
	}
	if m2.FromURI != "sip:100@10.0.0.1" {
		t.Errorf("FromURI=%q", m2.FromURI)
	}
	if m2.ToURI != "sip:200@10.0.0.2" {
		t.Errorf("ToURI=%q", m2.ToURI)
	}
}

func TestParseMalformed(t *testing.T) {
	if _, err := Parse([]byte("garbage")); err == nil {
		t.Error("垃圾输入应报错")
	}
	// HEP3 二进制封装包含 SIP 载荷与空格，但首行不是纯 ASCII SIP Method，绝不可误解析为 SIP
	hep3 := "HEP3\x03\x00\x00\x00INVITE sip:1002@172.20.0.10 SIP/2.0\r\nCall-ID: hep-bad-1\r\n\r\n"
	if _, err := Parse([]byte(hep3)); err == nil {
		t.Error("HEP3 二进制封装帧应被 sip.Parse 拒绝")
	}
}
