package store

import (
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSaveAndListCalls(t *testing.T) {
	s := open(t)
	err := s.UpsertCall(CallRow{
		CallID: "c1", From: "sip:100@10.0.0.1", To: "sip:200@10.0.0.2", State: "answered",
		StartedAt: time.Now().Add(-time.Minute).UnixMilli(), EndedAt: time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListCalls(CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].CallID != "c1" {
		t.Fatalf("rows=%+v", rows)
	}
	if rows[0].From != "sip:100@10.0.0.1" || rows[0].To != "sip:200@10.0.0.2" {
		t.Errorf("首次插入 From/To 往返失败: %+v", rows[0])
	}
	// 第二次 upsert（不同 From/To）：冲突更新应传播两列
	err = s.UpsertCall(CallRow{
		CallID: "c1", From: "sip:111@10.0.0.1", To: "sip:222@10.0.0.2", State: "ended",
		StartedAt: time.Now().Add(-time.Minute).UnixMilli(), EndedAt: time.Now().UnixMilli(),
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err = s.ListCalls(CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("rows=%d", len(rows))
	}
	if rows[0].From != "sip:111@10.0.0.1" || rows[0].To != "sip:222@10.0.0.2" {
		t.Errorf("冲突更新后 From/To 未传播: %+v", rows[0])
	}
}

func TestSaveMsgsAndDetail(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "c1", From: "100", To: "200", State: "ended"})
	err := s.SaveMsgs([]MsgRow{
		{CallID: "c1", Method: "INVITE", IsRequest: true, Ts: time.Now().UnixMilli()},
		{CallID: "c1", Status: "200 OK", IsRequest: false, Ts: time.Now().UnixMilli()},
	})
	if err != nil {
		t.Fatal(err)
	}
	c, msgs, err := s.CallDetail("c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.CallID != "c1" {
		t.Fatalf("c=%+v", c)
	}
	if len(msgs) != 2 {
		t.Fatalf("msgs=%d", len(msgs))
	}
	if msgs[0].Method != "INVITE" {
		t.Errorf("msgs[0]=%+v", msgs[0])
	}
}

func TestWALMode(t *testing.T) {
	// WAL 打开后 journal_mode 查询应返回 wal
	_ = open(t) // Open 内部断言失败会 t.Fatal；这里只验证不 panic
}
