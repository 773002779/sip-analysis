package server

import (
	"strconv"
	"testing"
	"time"

	"siptrace/internal/store"
)

// 单 hop 全流程：INVITE(SDP)→200(SDP)→双向 RTP→BYE/200，
// 空闲收尾后：通话入库、腿/流按 hop 入库、无 R-MEDIA-04、二次收尾幂等。
func TestFinalizeSingleHop(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	msgs := []store.MsgRow{
		{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteWithSDP("c1", "10.0.0.1", 16384)},
		{CallID: "c1", Ts: 200, Status: "200 OK", Raw: okWithSDP("c1", "10.0.0.2", 20000)},
		{CallID: "c1", Ts: 300, Method: "BYE", IsRequest: true, Raw: byeMsg("c1")},
		{CallID: "c1", Ts: 350, Status: "200 OK", Raw: okMsg("c1")},
	}
	deltas := []store.HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 1, Packets: 100, FirstTs: 120, LastTs: 340},
		{SrcIP: "10.0.0.2", DstIP: "10.0.0.1", SrcPort: 20000, DstPort: 16384, SSRC: 2, Packets: 100, FirstTs: 130, LastTs: 340},
	}
	if err := rt.Ingest("kam1", msgs, deltas, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if got := rt.Dirty(); len(got) != 0 {
		t.Fatalf("收尾后脏表应清空：%v", got)
	}
	c, ml, legs, streams, findings, err := st.CallFull("c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.State != "ended" || len(ml) != 4 {
		t.Fatalf("call=%+v msgs=%d", c, len(ml))
	}
	if len(legs) == 0 || legs[0].Hop != "kam1" {
		t.Fatalf("legs=%+v", legs)
	}
	if len(streams) != 2 || streams[0].Hop != "kam1" {
		t.Fatalf("streams=%+v", streams)
	}
	for _, f := range findings {
		if f.RuleID == "R-MEDIA-04" {
			t.Fatalf("有双向流不应报无媒体：%+v", f)
		}
	}
	// 幂等：再次收尾不应重复行
	if err := rt.FinalizeNow("c1"); err != nil {
		t.Fatal(err)
	}
	_, _, _, streams2, findings2, _ := st.CallFull("c1")
	if len(streams2) != 2 || len(findings2) != len(findings) {
		t.Fatalf("二次收尾应幂等：streams=%d findings=%d", len(streams2), len(findings2))
	}
}

// B2BUA：两条 leg 的 From/To 互换且不同 hop、时间相邻 → 同一 group_id。
func TestFinalizeB2BUAGroup(t *testing.T) {
	st := openTestStore(t)
	rt := NewRuntime(st, testServerConfig())
	now := time.Unix(1000, 0)
	a := []store.MsgRow{
		{CallID: "a1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: inviteFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
		{CallID: "a1", Ts: 300, Method: "BYE", IsRequest: true, Raw: byeFrom("a1", "sip:100@10.0.0.1", "sip:200@10.0.0.2")},
	}
	b := []store.MsgRow{
		{CallID: "b1", Ts: 150, Method: "INVITE", IsRequest: true, Raw: inviteFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
		{CallID: "b1", Ts: 350, Method: "BYE", IsRequest: true, Raw: byeFrom("b1", "sip:200@10.0.0.2", "sip:100@10.0.0.1")},
	}
	if err := rt.Ingest("kam1", a, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("fs1", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ca, _, _, _, _, _ := st.CallFull("a1")
	cb, _, _, _, _, _ := st.CallFull("b1")
	if ca.GroupID == "" || ca.GroupID != cb.GroupID {
		t.Fatalf("A/B 腿应同组：a=%q b=%q", ca.GroupID, cb.GroupID)
	}
	if ca.GroupID != "a1" {
		t.Fatalf("组 ID 应取最早起始的通话，got %q", ca.GroupID)
	}
}

func inviteWithSDP(callID, ip string, port int) string {
	return "INVITE sip:200@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP " + ip + ":5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n" + sdpBody(ip, port)
}

func okWithSDP(callID, ip string, port int) string {
	return "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\r\n" + sdpBody(ip, port)
}

func sdpBody(ip string, port int) string {
	return "v=0\r\no=- 1 1 IN IP4 " + ip + "\r\ns=-\r\nc=IN IP4 " + ip + "\r\nt=0 0\r\nm=audio " + strconv.Itoa(port) + " RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n"
}

func byeMsg(callID string) string {
	return "BYE sip:200@10.0.0.2 SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID + "\r\nCSeq: 2 BYE\r\n\r\n"
}

func okMsg(callID string) string {
	return "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <sip:100@10.0.0.1>;tag=a\r\nTo: <sip:200@10.0.0.2>;tag=b\r\nCall-ID: " + callID + "\r\nCSeq: 2 BYE\r\n\r\n"
}

// inviteFrom 构造任意 From/To 的 INVITE（B2BUA 腿构造用）。
func inviteFrom(callID, from, to string) string {
	return "INVITE " + to + " SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <" + from + ">;tag=a\r\nTo: <" + to + ">\r\nCall-ID: " + callID +
		"\r\nCSeq: 1 INVITE\r\n\r\n"
}

// byeFrom 构造任意 From/To 的 BYE（B2BUA 腿构造用）。
func byeFrom(callID, from, to string) string {
	return "BYE " + to + " SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nFrom: <" + from + ">;tag=a\r\nTo: <" + to + ">;tag=b\r\nCall-ID: " + callID +
		"\r\nCSeq: 2 BYE\r\n\r\n"
}
