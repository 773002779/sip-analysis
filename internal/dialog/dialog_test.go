package dialog

import (
	"testing"
	"time"

	"siptrace/internal/sip"
)

func mkMsg(callID, method, status, fromTag, toTag string, isReq bool, fromURI, toURI string) *sip.Message {
	return &sip.Message{
		CallID: callID, Method: method, Status: status,
		FromURI: fromURI, ToURI: toURI,
		FromTag: fromTag, ToTag: toTag, IsRequest: isReq, CSeqMethod: method,
	}
}

func TestBasicCallLifecycle(t *testing.T) {
	tr := NewTracker()
	cid := "cid-1"
	// INVITE（带 From/To URI）
	c := tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true, "sip:100@10.0.0.1", "sip:200@10.0.0.2"))
	if c.State != StateTrying { t.Errorf("State=%v", c.State) }
	if c.From != "sip:100@10.0.0.1" { t.Errorf("From=%q", c.From) }
	if c.To != "sip:200@10.0.0.2" { t.Errorf("To=%q", c.To) }
	// 180 Ringing（To tag 出现）
	c = tr.Feed(mkMsg(cid, "", "180 Ringing", "a", "b", false, "", ""))
	if c.State != StateRinging { t.Errorf("State=%v", c.State) }
	// 200 OK
	c = tr.Feed(mkMsg(cid, "", "200 OK", "a", "b", false, "", ""))
	if c.State != StateAnswered { t.Errorf("State=%v", c.State) }
	// ACK
	c = tr.Feed(mkMsg(cid, "ACK", "", "a", "b", true, "", ""))
	// BYE
	c = tr.Feed(mkMsg(cid, "BYE", "", "a", "b", true, "", ""))
	if c.State != StateEnded { t.Errorf("State=%v", c.State) }
	if len(c.Msgs) != 5 { t.Errorf("Msgs=%d", len(c.Msgs)) }
}

func TestFailedCall(t *testing.T) {
	tr := NewTracker()
	cid := "cid-2"
	tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true, "", ""))
	c := tr.Feed(mkMsg(cid, "", "404 Not Found", "a", "b", false, "", ""))
	if c.State != StateEnded { t.Errorf("State=%v", c.State) }
	if !c.HasProblem { t.Error("4xx 结束应标记 HasProblem") }
}

func TestUnknownCallIDIgnored(t *testing.T) {
	tr := NewTracker()
	// 无 INVITE 前导的 200 直接忽略（防御）
	if c := tr.Feed(mkMsg("nope", "", "200 OK", "a", "b", false, "", "")); c != nil {
		t.Error("未建对话的响应应返回 nil")
	}
}

func TestAuthChallengeNotProblem(t *testing.T) {
	tr := NewTracker()
	cid := "auth-1"
	tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true, "", ""))
	c := tr.Feed(mkMsg(cid, "", "401 Unauthorized", "a", "b", false, "", ""))
	if c.HasProblem {
		t.Error("401 挑战不应标记 HasProblem")
	}
}

func TestCancel487NotProblem(t *testing.T) {
	tr := NewTracker()
	cid := "cancel-1"
	tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true, "", ""))
	tr.Feed(mkMsg(cid, "CANCEL", "", "a", "b", true, "", ""))
	c := tr.Feed(mkMsg(cid, "", "487 Request Terminated", "a", "b", false, "", ""))
	if c.HasProblem {
		t.Error("CANCEL 后 487 不应标记 HasProblem")
	}
}

func Test404StillProblem(t *testing.T) {
	tr := NewTracker()
	cid := "nf-1"
	tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true, "", ""))
	c := tr.Feed(mkMsg(cid, "", "404 Not Found", "a", "b", false, "", ""))
	if !c.HasProblem {
		t.Error("404 应标记 HasProblem")
	}
}

func TestFeedAtUsesPacketTs(t *testing.T) {
	tr := NewTracker()
	pktTs := time.UnixMilli(1000000)
	c := tr.FeedAt(mkMsg("ts-1", "INVITE", "", "a", "", true, "", ""), pktTs)
	if !c.StartedAt.Equal(pktTs) {
		t.Errorf("StartedAt=%v 应为包时间戳 %v", c.StartedAt, pktTs)
	}
}
