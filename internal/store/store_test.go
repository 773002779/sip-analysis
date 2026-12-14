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

func TestSaveAndReadMediaAndDiagnosis(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "mc1", From: "a", To: "b", State: "ended"})
	if err := s.SaveLegs("mc1", []LegRow{{
		CallID: "mc1", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:20000",
		Codec: "PCMA/8000", Direction: "forward",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveStreams("mc1", []StreamRow{{
		CallID: "mc1", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000,
		SSRC: 1, Packets: 100, Lost: 5, Reordered: 1, MaxJitterMs: 30, AvgJitterMs: 10,
		FirstTs: 1, LastTs: 2,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEvents([]EventRow{{
		CallID: "mc1", Kind: "rtp", Ts: 1, Detail: "first packet", RefJSON: `{"a":1}`,
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveFindings([]FindingRow{{
		CallID: "mc1", RuleID: "R-MEDIA-01", Category: "媒体质量", Severity: "重要",
		Confidence: 0.9, Text: "丢包率 5%", EvidenceJSON: `[]`, Source: "rule", Ts: 1,
	}}); err != nil {
		t.Fatal(err)
	}
	_, _, legs, streams, findings, err := s.CallFull("mc1")
	if err != nil {
		t.Fatal(err)
	}
	if len(legs) != 1 || legs[0].Codec != "PCMA/8000" {
		t.Fatalf("legs=%+v", legs)
	}
	if len(streams) != 1 || streams[0].Lost != 5 {
		t.Fatalf("streams=%+v", streams)
	}
	if len(findings) != 1 || findings[0].RuleID != "R-MEDIA-01" {
		t.Fatalf("findings=%+v", findings)
	}
}

func TestUpdateDiagSummary(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "c1", From: "a", To: "b", State: "ended"})
	// 未写摘要前应为空（NULL → 空串由读取侧 COALESCE 处理，这里直接查列）
	var before string
	if err := s.db.QueryRow("SELECT COALESCE(diag_summary,'') FROM calls WHERE call_id=?", "c1").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != "" {
		t.Fatalf("初始 diag_summary=%q 应为空", before)
	}
	want := "2 条诊断（2 严重 / 0 重要 / 0 提示）"
	if err := s.UpdateDiagSummary("c1", want); err != nil {
		t.Fatal(err)
	}
	// 直接查库验证写入（package store 内可触达私有 db）
	var got string
	if err := s.db.QueryRow("SELECT diag_summary FROM calls WHERE call_id=?", "c1").Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("diag_summary=%q 应为 %q", got, want)
	}
	// 读取 API 往返一致
	if got, err := s.DiagSummary("c1"); err != nil || got != want {
		t.Fatalf("DiagSummary=%q err=%v", got, err)
	}
	// UpsertCall 冲突更新不应清掉已写摘要（未列入 SET 列）
	s.UpsertCall(CallRow{CallID: "c1", From: "a", To: "b", State: "answered"})
	if got, err := s.DiagSummary("c1"); err != nil || got != want {
		t.Fatalf("upsert 后 diag_summary=%q err=%v 应保持 %q", got, err, want)
	}
}

func TestSchemaMigrationIdempotent(t *testing.T) {
	// 同一文件二次 Open：第一次建表+迁移，第二次须容忍 duplicate column（幂等）。
	path := filepath.Join(t.TempDir(), "m.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	s2, err := Open(path) // 同路径重开，触发 duplicate column 分支
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	// quality_summary 列存在且可写
	if _, err := s2.db.Exec("UPDATE calls SET quality_summary='?' WHERE 1=0"); err != nil {
		t.Fatalf("quality_summary 列不存在: %v", err)
	}
}
