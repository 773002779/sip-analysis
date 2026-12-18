package server

import (
	"testing"
	"time"

	"siptrace/internal/store"
)

// TestFinalizeB2BUASameHop I4：canonical 部署中 FreeSWITCH 只有一台 agent，
// A/B 腿落在同一 hop；放宽后的启发式（互为唯一互换伙伴）必须仍然合组。
func TestFinalizeB2BUASameHop(t *testing.T) {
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
	// 两条腿都由同一台 FreeSWITCH agent（fs1）观测。
	if err := rt.Ingest("fs1", "default", "default", a, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Ingest("fs1", "default", "default", b, nil, now); err != nil {
		t.Fatal(err)
	}
	if err := rt.Sweep(now.Add(61 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ca, _, _, _, _, _ := st.CallFull("a1")
	cb, _, _, _, _, _ := st.CallFull("b1")
	if ca.GroupID == "" || ca.GroupID != cb.GroupID {
		t.Fatalf("同 hop 的 A/B 腿应同组：a=%q b=%q", ca.GroupID, cb.GroupID)
	}
	if ca.GroupID != "a1" {
		t.Fatalf("组 ID 应取组内字典序最小的通话，got %q", ca.GroupID)
	}
}
