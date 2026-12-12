package dialog

import (
	"testing"

	"siptrace/internal/sip"
)

func mkMsg(callID string, method, status string, fromTag, toTag string, isReq bool) *sip.Message {
	return &sip.Message{
		CallID: callID, Method: method, Status: status,
		FromTag: fromTag, ToTag: toTag, IsRequest: isReq, CSeqMethod: method,
	}
}

func TestBasicCallLifecycle(t *testing.T) {
	tr := NewTracker()
	cid := "cid-1"
	// INVITE
	c := tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true))
	if c.State != StateTrying { t.Errorf("State=%v", c.State) }
	// 180 Ringing（To tag 出现）
	c = tr.Feed(mkMsg(cid, "", "180 Ringing", "a", "b", false))
	if c.State != StateRinging { t.Errorf("State=%v", c.State) }
	// 200 OK
	c = tr.Feed(mkMsg(cid, "", "200 OK", "a", "b", false))
	if c.State != StateAnswered { t.Errorf("State=%v", c.State) }
	// ACK
	c = tr.Feed(mkMsg(cid, "ACK", "", "a", "b", true))
	// BYE
	c = tr.Feed(mkMsg(cid, "BYE", "", "a", "b", true))
	if c.State != StateEnded { t.Errorf("State=%v", c.State) }
	if len(c.Msgs) != 5 { t.Errorf("Msgs=%d", len(c.Msgs)) }
}

func TestFailedCall(t *testing.T) {
	tr := NewTracker()
	cid := "cid-2"
	tr.Feed(mkMsg(cid, "INVITE", "", "a", "", true))
	c := tr.Feed(mkMsg(cid, "", "404 Not Found", "a", "b", false))
	if c.State != StateEnded { t.Errorf("State=%v", c.State) }
	if !c.HasProblem { t.Error("4xx 结束应标记 HasProblem") }
}

func TestUnknownCallIDIgnored(t *testing.T) {
	tr := NewTracker()
	// 无 INVITE 前导的 200 直接忽略（防御）
	if c := tr.Feed(mkMsg("nope", "", "200 OK", "a", "b", false)); c != nil {
		t.Error("未建对话的响应应返回 nil")
	}
}
