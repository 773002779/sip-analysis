package store

import "testing"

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
