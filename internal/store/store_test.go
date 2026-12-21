package store

import (
	"database/sql"
	"path/filepath"
	"strings"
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

// TestMsgsDstRoundTrip 验证信令目的端（时间线「源→目的」）落库与读取；
// 旧行 dst 为 NULL 时读成零值（UI 显示 —），不影响其它字段。
func TestMsgsDstRoundTrip(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "d1", From: "100", To: "200", State: "ended"})
	if err := s.SaveMsgsHop("ua-a", []MsgRow{{
		CallID: "d1", Ts: 1000, Method: "INVITE", IsRequest: true,
		SrcIP: "172.20.0.101", DstIP: "172.20.0.10", DstPort: 5060, Raw: "INVITE sip:x SIP/2.0",
	}}); err != nil {
		t.Fatal(err)
	}
	// 无目的端的行（pcap 回放等旧路径）也要能写入与读取。
	if err := s.SaveMsgsHop("ua-a", []MsgRow{{
		CallID: "d1", Ts: 2000, Method: "BYE", IsRequest: true,
	}}); err != nil {
		t.Fatal(err)
	}
	msgs, err := s.ListMsgsByCall("d1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("msgs=%d", len(msgs))
	}
	if msgs[0].DstIP != "172.20.0.10" || msgs[0].DstPort != 5060 {
		t.Errorf("dst 未落库: %+v", msgs[0])
	}
	if msgs[1].DstIP != "" || msgs[1].DstPort != 0 {
		t.Errorf("空目的端应读成零值: %+v", msgs[1])
	}
	// CallFull 与 ListMsgsByCall 的列口径必须一致。
	_, full, _, _, _, err := s.CallFull("d1")
	if err != nil {
		t.Fatal(err)
	}
	if len(full) != 2 || full[0].DstIP != "172.20.0.10" || full[0].DstPort != 5060 {
		t.Errorf("CallFull dst 不一致: %+v", full)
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

// openTestStore 建临时库（v3 测试用；与 open 同义，保留 brief 命名）。
func openTestStore(t *testing.T) *Store {
	t.Helper()
	return open(t)
}

// countRows 执行计数查询并返回第一列整数。
func countRows(t *testing.T, st *Store, query string) int {
	t.Helper()
	var n int
	if err := st.db.QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("计数查询失败 %q: %v", query, err)
	}
	return n
}

func TestSaveMsgsHopDedup(t *testing.T) {
	st := openTestStore(t)
	rows := []MsgRow{{CallID: "c1", Hop: "kam1", Ts: 100, Method: "INVITE", IsRequest: true, Raw: "INVITE sip:x SIP/2.0\r\n\r\n"}}
	if err := st.SaveMsgsHop("kam1", rows); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kam1", rows); err != nil {
		t.Fatal(err)
	} // 重试/重发
	msgs, err := st.ListMsgsByCall("c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Hop != "kam1" {
		t.Fatalf("去重失败：%+v", msgs)
	}
	// 同内容不同时间（真实重传）必须保留
	rows2 := []MsgRow{{CallID: "c1", Hop: "kam1", Ts: 150, Method: "INVITE", IsRequest: true, Raw: rows[0].Raw}}
	if err := st.SaveMsgsHop("kam1", rows2); err != nil {
		t.Fatal(err)
	}
	if msgs, _ := st.ListMsgsByCall("c1"); len(msgs) != 2 {
		t.Fatalf("重传应保留，len=%d", len(msgs))
	}
}

func TestHopStreamsAccumulate(t *testing.T) {
	st := openTestStore(t)
	d1 := []HopStreamRow{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 7,
		Packets: 50, Lost: 1, MaxJitter: 4, AvgJitter: 2, FirstTs: 1000, LastTs: 2000}}
	if err := st.UpsertHopStreams("default", "default", "kam1", d1); err != nil {
		t.Fatal(err)
	}
	d2 := []HopStreamRow{{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 7,
		Packets: 50, Lost: 2, MaxJitter: 9, AvgJitter: 4, FirstTs: 2000, LastTs: 3000}}
	if err := st.UpsertHopStreams("default", "default", "kam1", d2); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListHopStreams("default", "default", "kam1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("应 1 条，got %d", len(got))
	}
	s := got[0]
	if s.Packets != 100 || s.Lost != 3 || s.MaxJitter != 9 {
		t.Fatalf("累加错误：%+v", s)
	}
	if s.AvgJitter < 2.9 || s.AvgJitter > 3.1 {
		t.Fatalf("加权均值应约 3，got %v", s.AvgJitter)
	}
	if s.FirstTs != 1000 || s.LastTs != 3000 {
		t.Fatalf("时间窗错误：%+v", s)
	}
}

func TestReplaceIsIdempotent(t *testing.T) {
	st := openTestStore(t)
	legs := []LegRow{{CallID: "c1", Hop: "kam1", LocalEP: "10.0.0.1:16384", RemoteEP: "10.0.0.2:20000", Codec: "PCMA/8000", Direction: "forward"}}
	for i := 0; i < 2; i++ {
		if err := st.ReplaceLegs("c1", "kam1", legs); err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM media_legs WHERE call_id='c1'"); n != 1 {
		t.Fatalf("重复收尾应幂等，legs=%d", n)
	}
}

// TestUpsertCallKeepsGroupOnEmpty：空 GroupID 的更新不得抹掉已写入的分组。
func TestUpsertCallKeepsGroupOnEmpty(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertCall(CallRow{CallID: "g", GroupID: "g1"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCall(CallRow{CallID: "g", GroupID: ""}); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0].GroupID != "g1" {
		t.Fatalf("空 GroupID 更新不应抹掉分组，got %+v", calls)
	}
}

// TestSaveGroupsUpdatesCallsGroupID G1：SaveGroups 必须在同一事务内同步
// calls.group_id，组 ID 规范化（a→b）后 ListCalls/CallDetail 不得残留旧组；
// 为尚未收尾（calls 行不存在）的成员写映射不报错。
func TestSaveGroupsUpdatesCallsGroupID(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertCall(CallRow{CallID: "a", State: "ended", GroupID: "a"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCall(CallRow{CallID: "b", State: "ended", GroupID: "a"}); err != nil {
		t.Fatal(err)
	}
	// 初始映射 a 为规范组 ID。
	if err := st.SaveGroups(map[string]string{"a": "a", "b": "a"}); err != nil {
		t.Fatal(err)
	}
	// 规范组 ID 改为 b：calls.group_id 必须跟随 call_groups 一起更新。
	if err := st.SaveGroups(map[string]string{"a": "b", "b": "b"}); err != nil {
		t.Fatal(err)
	}
	calls, err := st.ListCalls(CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls=%d 应 2", len(calls))
	}
	for _, c := range calls {
		if c.GroupID != "b" {
			t.Fatalf("ListCalls 中 %s 的 GroupID=%q 应为 b（calls.group_id 未同步）", c.CallID, c.GroupID)
		}
	}
	for _, id := range []string{"a", "b"} {
		c, _, err := st.CallDetail(id)
		if err != nil {
			t.Fatal(err)
		}
		if c.GroupID != "b" {
			t.Fatalf("CallDetail(%s).GroupID=%q 应为 b", id, c.GroupID)
		}
	}
	// 未收尾成员：写映射是 no-op（不报错、不得凭空生成 calls 行）。
	if err := st.SaveGroups(map[string]string{"unfinalized": "b"}); err != nil {
		t.Fatalf("未收尾成员写映射不应报错：%v", err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='unfinalized'"); n != 0 {
		t.Fatalf("不得为未收尾成员生成 calls 行，got %d", n)
	}
}

// TestCallsFilterByTenant：通话行带租户落库，列表可按 project/env 精确过滤；
// 不传租户返回全部。
func TestCallsFilterByTenant(t *testing.T) {
	st := openTestStore(t)
	st.UpsertCall(CallRow{CallID: "c-demo", From: "100", To: "200", State: "ended", StartedAt: 100, Project: "demo", Env: "lab"})
	st.UpsertCall(CallRow{CallID: "c-test", From: "100", To: "200", State: "ended", StartedAt: 200, Project: "test", Env: "stage"})
	calls, err := st.ListCalls(CallFilter{Project: "demo", Env: "lab", Limit: 10})
	if err != nil || len(calls) != 1 || calls[0].CallID != "c-demo" {
		t.Fatalf("按租户过滤失败: %+v err=%v", calls, err)
	}
	if calls[0].Project != "demo" || calls[0].Env != "lab" {
		t.Fatalf("返回行缺少租户: %+v", calls[0])
	}
	all, _ := st.ListCalls(CallFilter{Limit: 10})
	if len(all) != 2 {
		t.Fatalf("不传租户应返回全部，got %d", len(all))
	}
}

// TestCallDetailTenant：CallDetail 的 calls 行与信令消息都必须带租户读回。
// 消息查询若不 SELECT project,env（与 ListMsgsByCall 不一致），CallFull/
// CallDetail 返回的消息租户为空，下游按租户兜底会全部回落 default。
func TestCallDetailTenant(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertCall(CallRow{CallID: "c1", From: "100", To: "200", State: "ended", Project: "demo", Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kam1", []MsgRow{{CallID: "c1", Ts: 100, Method: "INVITE", IsRequest: true,
		Raw: "INVITE sip:x SIP/2.0\r\n\r\n", Project: "demo", Env: "lab"}}); err != nil {
		t.Fatal(err)
	}
	c, msgs, err := st.CallDetail("c1")
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "demo" || c.Env != "lab" {
		t.Fatalf("CallDetail 通话行租户为空: %+v", c)
	}
	if len(msgs) != 1 || msgs[0].Project != "demo" || msgs[0].Env != "lab" {
		t.Fatalf("CallDetail 消息租户为空: %+v", msgs)
	}
}

// TestReplaceClearsLegacyNullHop：hop="" 的替换须同时清掉迁移前 hop 为 NULL 的行，
// 且重复调用保持幂等（不残留旧行、不增长）。
func TestReplaceClearsLegacyNullHop(t *testing.T) {
	st := openTestStore(t)
	// 旧 M2 行：不写 hop 列，hop 保持 NULL。
	for _, q := range []string{
		`INSERT INTO media_legs(call_id,local_ep,remote_ep,codec,direction) VALUES('c1','legacy-a','legacy-b','PCMA/8000','forward')`,
		`INSERT INTO rtp_streams(call_id,src_ip,dst_ip,src_port,dst_port,ssrc) VALUES('c1','10.0.0.9','10.0.0.10',1,2,3)`,
	} {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatalf("构造旧行失败 %q: %v", q, err)
		}
	}
	legs := []LegRow{{CallID: "c1", LocalEP: "new-a", RemoteEP: "new-b", Codec: "PCMU/8000", Direction: "reverse"}}
	streams := []StreamRow{{CallID: "c1", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 16384, DstPort: 20000, SSRC: 7}}
	for i := 0; i < 2; i++ {
		if err := st.ReplaceLegs("c1", "", legs); err != nil {
			t.Fatal(err)
		}
		if err := st.ReplaceStreams("c1", "", streams); err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM media_legs WHERE call_id='c1'"); n != 1 {
		t.Fatalf("hop='' 替换应清掉 NULL-hop 旧行并保持 1 条，legs=%d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM media_legs WHERE call_id='c1' AND local_ep='new-a'"); n != 1 {
		t.Fatalf("替换后应是新行，got %d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_streams WHERE call_id='c1'"); n != 1 {
		t.Fatalf("hop='' 替换应清掉 NULL-hop 旧行并保持 1 条，streams=%d", n)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_streams WHERE call_id='c1' AND src_ip='10.0.0.1'"); n != 1 {
		t.Fatalf("替换后应是新行，got %d", n)
	}
}

func TestGroupsAndAgents(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertAgent("default", "default", "kam1", "kam-host", 123); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchAgent("default", "default", "kam1", 456); err != nil {
		t.Fatal(err)
	}
	ags, _ := st.ListAgents()
	if len(ags) != 1 || ags[0].LastSeen != 456 || ags[0].Host != "kam-host" {
		t.Fatalf("agents=%+v（TouchAgent 不应清空 host）", ags)
	}
	if err := st.SaveGroups(map[string]string{"c1": "c1", "c2": "c1"}); err != nil {
		t.Fatal(err)
	}
	gid, members, err := st.GroupOf("c2")
	if err != nil {
		t.Fatal(err)
	}
	if gid != "c1" || len(members) != 2 {
		t.Fatalf("group=%s members=%v", gid, members)
	}
	if gid, members, _ = st.GroupOf("c9"); gid != "c9" || len(members) != 1 {
		t.Fatalf("未分组通话应自成一组：%s %v", gid, members)
	}
}

func TestPurgeBefore(t *testing.T) {
	st := openTestStore(t)
	st.UpsertCall(CallRow{CallID: "old", StartedAt: 100, EndedAt: 200})
	st.UpsertCall(CallRow{CallID: "new", StartedAt: 5000, EndedAt: 6000})
	// 时间戳缺失/为 0 的通话：时间未知，永不按保留期删除。
	st.UpsertCall(CallRow{CallID: "zero"})
	if err := st.SaveMsgsHop("", []MsgRow{{CallID: "old", Ts: 150, Method: "INVITE"}}); err != nil {
		t.Fatal(err)
	}
	// 跳级流聚合按 last_ts 独立裁剪：旧的删、新的留。
	if err := st.UpsertHopStreams("default", "default", "kam1", []HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 2, SSRC: 1, Packets: 1, LastTs: 100},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 3, DstPort: 4, SSRC: 2, Packets: 1, LastTs: 5000},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeBefore(1000); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='old'"); n != 0 {
		t.Fatal("旧通话未清理")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM signaling_msgs WHERE call_id='old'"); n != 0 {
		t.Fatal("旧信令未清理")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='new'"); n != 1 {
		t.Fatal("新通话被误删")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='zero'"); n != 1 {
		t.Fatal("时间戳为 0 的通话不得被保留期清理删除")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_hop_streams WHERE src_port=1"); n != 0 {
		t.Fatal("旧跳级流未清理")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_hop_streams WHERE src_port=3"); n != 1 {
		t.Fatal("新跳级流被误删")
	}
}

// TestPurgeBeforeUsesStartedAtWhenEndedMissing：ended_at=0（未挂断/未收尾）
// 的通话按 started_at 判断保留期；started_at 也为 0 才算时间未知、永不删除。
func TestPurgeBeforeUsesStartedAtWhenEndedMissing(t *testing.T) {
	st := openTestStore(t)
	st.UpsertCall(CallRow{CallID: "open-old", StartedAt: 100})  // EndedAt=0，按 started_at 淘汰
	st.UpsertCall(CallRow{CallID: "open-new", StartedAt: 5000}) // EndedAt=0，按 started_at 保留
	if err := st.SaveMsgsHop("", []MsgRow{{CallID: "open-old", Ts: 150, Method: "INVITE"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeBefore(1000); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='open-old'"); n != 0 {
		t.Fatal("ended_at=0 且 started_at 早于 cutoff 的通话未清理")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM signaling_msgs WHERE call_id='open-old'"); n != 0 {
		t.Fatal("被清理通话的信令未清理")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM calls WHERE call_id='open-new'"); n != 1 {
		t.Fatal("ended_at=0 但 started_at 晚于 cutoff 的通话被误删")
	}
}

// TestPurgeBeforeKeepsHopStreamWithZeroLastTs：last_ts=0 的跳级流时间未知，
// 必须保留（与通话时间戳为 0 的处理一致）；last_ts 非 0 的旧行仍按 cutoff 删除。
func TestPurgeBeforeKeepsHopStreamWithZeroLastTs(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertHopStreams("default", "default", "kam1", []HopStreamRow{
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 1, DstPort: 2, SSRC: 1, Packets: 1, LastTs: 0},
		{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 3, DstPort: 4, SSRC: 2, Packets: 1, LastTs: 100},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.PurgeBefore(1000); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_hop_streams WHERE src_port=1"); n != 1 {
		t.Fatal("last_ts=0 的跳级流不得被保留期清理删除")
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM rtp_hop_streams WHERE src_port=3"); n != 0 {
		t.Fatal("last_ts 非 0 的旧跳级流未清理")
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

func TestMigrateFromM2DB(t *testing.T) {
	// 构造一个 M2 时代的库（无 hop/src_ip/group_id 列），再以 v3 Open 打开：
	// 迁移须成功、旧数据可读且新增列取空值、去重索引不阻挡新写入。
	path := filepath.Join(t.TempDir(), "m2.db")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range []string{schemaSQL, schemaM2SQL} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	for _, m := range migrateM2 {
		if _, err := db.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem)
		VALUES('old','sip:a','sip:b','ended',100,200,0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO signaling_msgs(call_id,ts,method,status,is_request,raw)
		VALUES('old',150,'INVITE','',1,'INVITE sip:x SIP/2.0')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO media_legs(call_id,local_ep,remote_ep,codec,direction)
		VALUES('old','10.0.0.1:1','10.0.0.2:2','PCMA/8000','forward')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("旧 M2 库迁移失败: %v", err)
	}
	defer st.Close()

	c, msgs, err := st.CallDetail("old")
	if err != nil {
		t.Fatal(err)
	}
	if c.GroupID != "" || len(msgs) != 1 || msgs[0].Hop != "" || msgs[0].SrcIP != "" {
		t.Fatalf("旧数据读取不符: call=%+v msgs=%+v", c, msgs)
	}
	_, _, legs, _, _, err := st.CallFull("old")
	if err != nil {
		t.Fatal(err)
	}
	if len(legs) != 1 || legs[0].Hop != "" {
		t.Fatalf("旧媒体腿读取不符: %+v", legs)
	}

	// v3 写入与新索引在迁移后可用
	if err := st.SaveMsgsHop("kam1", []MsgRow{{CallID: "old", Ts: 300, Method: "BYE", IsRequest: true, Raw: "BYE sip:x SIP/2.0"}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("kam1", []MsgRow{{CallID: "old", Ts: 300, Method: "BYE", IsRequest: true, Raw: "BYE sip:x SIP/2.0"}}); err != nil {
		t.Fatal(err)
	}
	all, err := st.ListMsgsByCall("old")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[1].Hop != "kam1" {
		t.Fatalf("迁移后写入/去重失败: %+v", all)
	}
	if err := st.UpsertCall(CallRow{CallID: "old", GroupID: "g1", StartedAt: 100, EndedAt: 200, State: "ended"}); err != nil {
		t.Fatal(err)
	}
	if c, _, err := st.CallDetail("old"); err != nil || c.GroupID != "g1" {
		t.Fatalf("group_id 回写失败: %+v err=%v", c, err)
	}
}

func TestListCallIDsByHopsTime(t *testing.T) {
	s := open(t)
	rows := func(call, hop string, ts int64) []MsgRow {
		return []MsgRow{{CallID: call, Ts: ts, Method: "INVITE", IsRequest: true,
			Raw: "INVITE sip:x SIP/2.0\r\nCall-ID: " + call + "\r\n\r\n"}}
	}
	if err := s.SaveMsgsHop("kam1", append(rows("a1", "kam1", 100), rows("c1", "kam1", 5000)...)); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMsgsHop("fs1", rows("b1", "fs1", 1200)); err != nil {
		t.Fatal(err)
	}
	got, err := s.ListCallIDsByHopsTime("default", "default", []string{"kam1", "fs1"}, 0, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "a1" || got[1] != "b1" {
		t.Fatalf("候选=%v 应为 [a1 b1]（按时间窗与 hop 过滤、按 call_id 排序）", got)
	}
	// 只查 kam1：c1 在窗口外，a1 命中。
	if got, _ := s.ListCallIDsByHopsTime("default", "default", []string{"kam1"}, 0, 2000); len(got) != 1 || got[0] != "a1" {
		t.Fatalf("按 hop 过滤失败：%v", got)
	}
	// 空 hop 集合：无候选。
	if got, err := s.ListCallIDsByHopsTime("default", "default", nil, 0, 2000); err != nil || len(got) != 0 {
		t.Fatalf("空 hop 应返回空：%v %v", got, err)
	}
}

func TestListCallsFilters(t *testing.T) {
	s := open(t)
	base := int64(1_000_000)
	seed := func(id, from, to string, ts int64, problem bool) {
		t.Helper()
		if err := s.UpsertCall(CallRow{CallID: id, From: from, To: to, State: "ended",
			StartedAt: ts, HasProblem: problem}); err != nil {
			t.Fatal(err)
		}
	}
	seed("c1", "sip:100@10.0.0.1", "sip:300@10.0.0.3", base+100, true)
	seed("c2", "sip:200@10.0.0.2", "sip:300@10.0.0.3", base+200, false)
	seed("c3", "sip:100@10.0.0.1", "sip:400@10.0.0.4", base+300, true)

	cases := []struct {
		name   string
		filter CallFilter
		want   []string
	}{
		{"Call-ID 模糊", CallFilter{CallID: "c2", Limit: 10}, []string{"c2"}},
		{"Call-ID 模糊多命中", CallFilter{CallID: "c", Limit: 10}, []string{"c3", "c2", "c1"}},
		{"主叫模糊", CallFilter{From: "100", Limit: 10}, []string{"c3", "c1"}},
		{"被叫模糊", CallFilter{To: "400", Limit: 10}, []string{"c3"}},
		{"只看问题", CallFilter{Problem: boolPtr(true), Limit: 10}, []string{"c3", "c1"}},
		{"只看正常", CallFilter{Problem: boolPtr(false), Limit: 10}, []string{"c2"}},
		{"时间下界", CallFilter{SinceMs: base + 250, Limit: 10}, []string{"c3"}},
		{"时间上界", CallFilter{UntilMs: base + 150, Limit: 10}, []string{"c1"}},
		{"时间区间", CallFilter{SinceMs: base + 150, UntilMs: base + 250, Limit: 10}, []string{"c2"}},
		{"组合", CallFilter{From: "100", Problem: boolPtr(false), Limit: 10}, nil},
	}
	for _, tc := range cases {
		rows, err := s.ListCalls(tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := make([]string, 0, len(rows))
		for _, r := range rows {
			got = append(got, r.CallID)
		}
		if len(got) != len(tc.want) {
			t.Fatalf("%s: got=%v want=%v", tc.name, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: got=%v want=%v", tc.name, got, tc.want)
			}
		}
	}
}

func boolPtr(b bool) *bool { return &b }

// TestUpdateGroupProblemSetsRootCause 组内同步问题标记时，原本正常（根因是
// “未发现故障”）的对端腿必须补上组级说明，而检出腿自身的根因不能被覆盖。
func TestUpdateGroupProblemSetsRootCause(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "a", From: "100", To: "200", State: "ended", HasProblem: true})
	s.UpsertCall(CallRow{CallID: "b", From: "200", To: "100", State: "ended"})
	if err := s.UpdateCallAnalysis("a", "RTP 在 natsim→ua-b 丢弃", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveGroups(map[string]string{"a": "g", "b": "g"}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateGroupProblem("g", true); err != nil {
		t.Fatal(err)
	}
	calls, err := s.ListCalls(CallFilter{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	var a, b CallRow
	for _, c := range calls {
		switch c.CallID {
		case "a":
			a = c
		case "b":
			b = c
		}
	}
	if !b.HasProblem {
		t.Fatalf("对端腿应被同步标记: %+v", b)
	}
	if !strings.Contains(b.RootCause, "同组") {
		t.Fatalf("对端腿根因应为组级说明: %q", b.RootCause)
	}
	if a.RootCause != "RTP 在 natsim→ua-b 丢弃" {
		t.Fatalf("检出腿自身根因被覆盖: %q", a.RootCause)
	}
	// 幂等重放：检出腿根因不被改写。
	if err := s.UpdateGroupProblem("g", true); err != nil {
		t.Fatal(err)
	}
	calls, _ = s.ListCalls(CallFilter{Limit: 10})
	for _, c := range calls {
		if c.CallID == "a" && c.RootCause != "RTP 在 natsim→ua-b 丢弃" {
			t.Fatalf("重放后检出腿根因被覆盖: %q", c.RootCause)
		}
	}
}

// TestSetCallRootCauseIfUnresolved AI 判定为故障后的根因补写：
// 「未发现」口径（空/未发现…/已采集段…）被补写；规则真实根因不被覆盖。
func TestSetCallRootCauseIfUnresolved(t *testing.T) {
	s := open(t)
	s.UpsertCall(CallRow{CallID: "a", From: "100", To: "200", State: "ended"})
	s.UpdateCallAnalysis("a", "未发现故障（仅提示级观察）", "{}")
	if err := s.SetCallRootCauseIfUnresolved("a", "NAT 会话老化（AI 推测）"); err != nil {
		t.Fatal(err)
	}
	c, _, _ := s.CallDetail("a")
	if c.RootCause != "NAT 会话老化（AI 推测）" {
		t.Fatalf("未发现口径应被补写: %q", c.RootCause)
	}
	// 已有规则根因：不覆盖。
	if err := s.UpdateCallAnalysis("a", "媒体单向（rtpengine→ua-b）", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCallRootCauseIfUnresolved("a", "AI 覆盖"); err != nil {
		t.Fatal(err)
	}
	c, _, _ = s.CallDetail("a")
	if c.RootCause != "媒体单向（rtpengine→ua-b）" {
		t.Fatalf("规则根因不应被覆盖: %q", c.RootCause)
	}
	// 空根因（老数据）也补写。
	s.UpsertCall(CallRow{CallID: "b", From: "1", To: "2", State: "ended"})
	if err := s.SetCallRootCauseIfUnresolved("b", "x（AI 推测）"); err != nil {
		t.Fatal(err)
	}
	c, _, _ = s.CallDetail("b")
	if c.RootCause != "x（AI 推测）" {
		t.Fatalf("空根因应被补写: %q", c.RootCause)
	}
	// 「已采集段…」覆盖口径也补写。
	s.UpsertCall(CallRow{CallID: "c", From: "1", To: "2", State: "ended"})
	s.UpdateCallAnalysis("c", "已采集段（5 个组件）未发现故障；未采集段（x）不在判定范围", "{}")
	if err := s.SetCallRootCauseIfUnresolved("c", "y（AI 推测）"); err != nil {
		t.Fatal(err)
	}
	c, _, _ = s.CallDetail("c")
	if c.RootCause != "y（AI 推测）" {
		t.Fatalf("采集覆盖口径应被补写: %q", c.RootCause)
	}
}
