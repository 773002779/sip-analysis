package store

import (
	"testing"
	"time"
)

// TestAgentAndHopStreamsTenantIsolation：同名 agent/hop 在不同 (project, env)
// 下各自登记与聚合，互不覆盖；TouchAgent 只刷新本租户的 last_seen。
func TestAgentAndHopStreamsTenantIsolation(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertAgent("demo", "lab", "kamailio", "h1", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgent("test", "stage", "kamailio", "h2", 200); err != nil {
		t.Fatal(err)
	}
	ags, err := st.ListAgents()
	if err != nil || len(ags) != 2 {
		t.Fatalf("应有两个租户的同名 agent，got %d err=%v", len(ags), err)
	}

	row := HopStreamRow{SrcIP: "10.0.0.1", SrcPort: 5000, DstIP: "10.0.0.2", DstPort: 6000, SSRC: 7, Packets: 10, LastTs: 1000}
	if err := st.UpsertHopStreams("demo", "lab", "kamailio", []HopStreamRow{row}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHopStreams("test", "stage", "kamailio", []HopStreamRow{row}); err != nil {
		t.Fatal(err)
	}
	demo, err := st.ListHopStreams("demo", "lab", "kamailio")
	if err != nil || len(demo) != 1 || demo[0].Packets != 10 {
		t.Fatalf("demo 跳流错误: %+v err=%v", demo, err)
	}
	_ = st.TouchAgent("demo", "lab", "kamailio", 300)
	demoAgents, _ := st.ListAgentsByTenant("demo", "lab")
	if len(demoAgents) != 1 || demoAgents[0].LastSeen != 300 || demoAgents[0].Host != "h1" {
		t.Fatalf("TouchAgent 不应清空 host 或其他租户: %+v", demoAgents)
	}
	// 另一个租户的登记与跳流不应被本次 Touch 影响。
	stage, _ := st.ListAgentsByTenant("test", "stage")
	if len(stage) != 1 || stage[0].LastSeen != 200 || stage[0].Host != "h2" {
		t.Fatalf("其他租户 agent 被覆盖: %+v", stage)
	}
	if hs, _ := st.ListHopStreams("test", "stage", "kamailio"); len(hs) != 1 || hs[0].Packets != 10 {
		t.Fatalf("其他租户跳流被覆盖: %+v", hs)
	}
}

// TestMsgsTenantRoundTrip：信令租户列随 SaveMsgsHop 落库，ListMsgsByCall 读回；
// 空租户按 default 兜底（兼容旧调用）。
func TestMsgsTenantRoundTrip(t *testing.T) {
	st := openTestStore(t)
	rows := []MsgRow{
		{CallID: "c1", Hop: "kamailio", Ts: 1000, Method: "INVITE", IsRequest: true, Raw: "r1", Project: "demo", Env: "lab"},
		{CallID: "c1", Hop: "kamailio", Ts: 1001, Method: "INVITE", IsRequest: true, Raw: "r2", Project: "test", Env: "stage"},
	}
	if err := st.SaveMsgsHop("kamailio", rows); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListMsgsByCall("c1")
	if err != nil || len(got) != 2 {
		t.Fatalf("应读回两条租户消息，got %d err=%v", len(got), err)
	}
	seen := map[string]bool{}
	for _, m := range got {
		seen[m.Project+"/"+m.Env] = true
	}
	if !seen["demo/lab"] || !seen["test/stage"] {
		t.Fatalf("消息租户未落库: %+v", got)
	}

	// 未指定租户的旧调用应落到 default/default。
	if err := st.SaveMsgsHop("kamailio", []MsgRow{{CallID: "c2", Ts: 1, Method: "OPTIONS", IsRequest: true, Raw: "r3"}}); err != nil {
		t.Fatal(err)
	}
	legacy, err := st.ListMsgsByCall("c2")
	if err != nil || len(legacy) != 1 || legacy[0].Project != "default" || legacy[0].Env != "default" {
		t.Fatalf("空租户应回落 default/default: %+v err=%v", legacy, err)
	}
}

// TestCallIDsByHopsTimeTenant：候选查询按租户隔离，不把其他租户的 hop 命中带入。
func TestCallIDsByHopsTimeTenant(t *testing.T) {
	st := openTestStore(t)
	save := func(call, hop, project, env string, ts int64) {
		t.Helper()
		if err := st.SaveMsgsHop(hop, []MsgRow{{CallID: call, Ts: ts, Method: "INVITE", IsRequest: true,
			Raw: "INVITE sip:x SIP/2.0\r\n\r\n", Project: project, Env: env}}); err != nil {
			t.Fatal(err)
		}
	}
	save("a1", "kam1", "demo", "lab", 100)
	save("b1", "kam1", "test", "stage", 100)
	got, err := st.ListCallIDsByHopsTime("demo", "lab", []string{"kam1"}, 0, 2000)
	if err != nil || len(got) != 1 || got[0] != "a1" {
		t.Fatalf("按租户隔离候选失败: %v err=%v", got, err)
	}
	if got, _ := st.ListCallIDsByHopsTime("test", "stage", []string{"kam1"}, 0, 2000); len(got) != 1 || got[0] != "b1" {
		t.Fatalf("另一租户候选错误: %v", got)
	}
}

// TestCallDetailFiltersTenant：同一 Call-ID 在多个租户出现（违约回放/配置
// 错误）时，详情只返回 calls 行归属租户的消息，不跨租户合并。
func TestCallDetailFiltersTenant(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertCall(CallRow{CallID: "c1", From: "100", To: "200",
		Project: "demo", Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	rows := []MsgRow{
		{CallID: "c1", Hop: "kam-a", Ts: 1, Method: "INVITE", IsRequest: true, Raw: "r1",
			Project: "demo", Env: "lab"},
		{CallID: "c1", Hop: "kam-b", Ts: 2, Method: "INVITE", IsRequest: true, Raw: "r2",
			Project: "test", Env: "stage"},
	}
	if err := st.SaveMsgsHop("kam-a", rows); err != nil {
		t.Fatal(err)
	}
	_, msgs, err := st.CallDetail("c1")
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || msgs[0].Project != "demo" || msgs[0].Env != "lab" {
		t.Fatalf("详情应只含 demo/lab 消息: %+v", msgs)
	}
}

// TestListProjectEnvsTenantAggregation：项目→环境聚合按租户分别统计，同名
// agent 不互相覆盖，24h 通话/问题计数互不串。
func TestListProjectEnvsTenantAggregation(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	for _, tn := range [][2]string{{"demo", "lab"}, {"test", "stage"}} {
		if err := st.UpsertAgent(tn[0], tn[1], "kamailio", "h", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertCall(CallRow{CallID: "c1", Project: "demo", Env: "lab",
		StartedAt: now, HasProblem: true}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCall(CallRow{CallID: "c2", Project: "test", Env: "stage",
		StartedAt: now}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListProjectEnvs()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("应有 2 个租户，got %+v", rows)
	}
	got := map[string]ProjectEnv{}
	for _, r := range rows {
		got[r.Project+"/"+r.Env] = r
	}
	if d := got["demo/lab"]; d.AgentsOnline != 1 || d.Calls24h != 1 || d.Problems24h != 1 {
		t.Fatalf("demo/lab 聚合错误: %+v", d)
	}
	if s := got["test/stage"]; s.AgentsOnline != 1 || s.Calls24h != 1 || s.Problems24h != 0 {
		t.Fatalf("test/stage 聚合错误: %+v", s)
	}
}

// TestPurgeBeforeProject：按项目保留清理只删指定项目的到期数据（规格 §6.4）。
// 时间口径与 PurgeBefore 一致：COALESCE(NULLIF(ended_at,0), started_at)，
// 其他项目的同期通话不受影响。
func TestPurgeBeforeProject(t *testing.T) {
	st := openTestStore(t)
	old := time.Now().Add(-48 * time.Hour).UnixMilli()
	recent := time.Now().Add(-time.Hour).UnixMilli()
	for _, c := range []CallRow{
		{CallID: "old-demo", Project: "demo", Env: "lab", StartedAt: old, EndedAt: old},
		// started_at 很旧但 ended_at 新（长通话）：按 ended_at 口径不应被删。
		{CallID: "long-demo", Project: "demo", Env: "lab", StartedAt: old, EndedAt: recent},
		{CallID: "old-test", Project: "test", Env: "stage", StartedAt: old, EndedAt: old},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveMsgs([]MsgRow{{CallID: "old-demo", Ts: old, Raw: "x", Project: "demo", Env: "lab"}}); err != nil {
		t.Fatal(err)
	}
	// 仅出现在 agents 的项目：ListProjectNames 也必须返回它。
	if err := st.UpsertAgent("agentonly", "lab", "kam1", "h1", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	if err := st.PurgeBeforeProject("demo", cutoff); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CallDetail("old-demo"); err == nil {
		t.Fatal("demo 到期通话应被删除")
	}
	if _, _, err := st.CallDetail("long-demo"); err != nil {
		t.Fatalf("ended_at 未到期的长通话不应被删除: %v", err)
	}
	if _, _, err := st.CallDetail("old-test"); err != nil {
		t.Fatalf("test 通话不应被删除: %v", err)
	}
	names, err := st.ListProjectNames()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	if !seen["test"] {
		t.Fatalf("清理后项目列表应包含 test: %v", names)
	}
	if !seen["agentonly"] {
		t.Fatalf("ListProjectNames 应包含仅登记于 agents 的项目: %v", names)
	}
}

// TestUpsertAIJobTenant：AI 任务从 calls 行带入租户，供按项目清理；通话不存在
// 时回落 default/default 而不是 NULL。
func TestUpsertAIJobTenant(t *testing.T) {
	st := openTestStore(t)
	if err := st.UpsertCall(CallRow{CallID: "c1", Project: "demo", Env: "lab"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAIJob("c1", "h1", "", 100); err != nil {
		t.Fatal(err)
	}
	var project, env string
	if err := st.db.QueryRow("SELECT project,env FROM ai_jobs WHERE call_id='c1'").
		Scan(&project, &env); err != nil {
		t.Fatal(err)
	}
	if project != "demo" || env != "lab" {
		t.Fatalf("ai_jobs 租户错误: %s/%s", project, env)
	}
	// 通话不存在：回落 default/default。
	if err := st.UpsertAIJob("no-such", "h2", "", 200); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow("SELECT project,env FROM ai_jobs WHERE call_id='no-such'").
		Scan(&project, &env); err != nil {
		t.Fatal(err)
	}
	if project != "default" || env != "default" {
		t.Fatalf("未知通话应回落 default/default: %s/%s", project, env)
	}
}
