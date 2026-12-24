package store

import (
	"testing"
	"time"
)

// TestAgentSourceRegistration M9：agents.source 标记采集来源。
// gRPC 路径 UpsertAgent/TouchAgent 登记为 agent；HEP 路径 UpsertAgentHEP/
// TouchAgentSrc(hep) 登记为 hep；已有行来源不降级。
func TestAgentSourceRegistration(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	// gRPC 首报 → agent。
	if err := st.UpsertAgent("demo", "lab", "ua-a", "host-a", now); err != nil {
		t.Fatal(err)
	}
	as, _ := st.ListAgentsByTenant("demo", "lab")
	if len(as) != 1 || as[0].Source != AgentSrcGRPC {
		t.Fatalf("gRPC 登记应为 agent: %+v", as)
	}
	// HEP 首报 → hep（无 host）。
	if err := st.UpsertAgentHEP("demo", "lab", "kamailio", now); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchAgentSrc("demo", "lab", "rtpengine", AgentSrcHEP, now); err != nil {
		t.Fatal(err)
	}
	as, _ = st.ListAgentsByTenant("demo", "lab")
	if len(as) != 3 {
		t.Fatalf("应有 3 个采集点: %+v", as)
	}
	byID := map[string]AgentRow{}
	for _, a := range as {
		byID[a.AgentID] = a
	}
	if byID["kamailio"].Source != AgentSrcHEP || byID["kamailio"].Host != "" {
		t.Fatalf("HEP 登记错误: %+v", byID["kamailio"])
	}
	if byID["rtpengine"].Source != AgentSrcHEP {
		t.Fatalf("TouchAgentSrc(hep) 错误: %+v", byID["rtpengine"])
	}
	// agent 上报刷新不降级 hep 来源；hep 刷新不升 agent。
	if err := st.TouchAgent("demo", "lab", "kamailio", now+1); err != nil {
		t.Fatal(err)
	}
	as, _ = st.ListAgentsByTenant("demo", "lab")
	for _, a := range as {
		if a.AgentID == "kamailio" && a.Source != AgentSrcHEP {
			t.Fatalf("agent 刷新不应改 hep 来源: %+v", a)
		}
	}
	// 手工修正来源。
	if err := st.SetAgentSource("demo", "lab", "kamailio", AgentSrcGRPC); err != nil {
		t.Fatal(err)
	}
	as, _ = st.ListAgentsByTenant("demo", "lab")
	for _, a := range as {
		if a.AgentID == "kamailio" && a.Source != AgentSrcGRPC {
			t.Fatalf("SetAgentSource 未生效: %+v", a)
		}
	}
	if err := st.SetAgentSource("demo", "lab", "kamailio", "bogus"); err == nil {
		t.Fatal("非法来源应报错")
	}
}

// TestComponentCandidates M9 候选组件：登记/刷新/确认/忽略全流程。
func TestComponentCandidates(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	if err := st.UpsertComponentCandidate("demo", "lab", "10.0.0.9", "ua-a", "agent", now); err != nil {
		t.Fatal(err)
	}
	// 幂等刷新：last_seen 前移，agent_id/source 保留首次非空值。
	if err := st.UpsertComponentCandidate("demo", "lab", "10.0.0.9", "", "hep", now+100); err != nil {
		t.Fatal(err)
	}
	cs, err := st.ListComponentCandidates("demo", "lab", "")
	if err != nil || len(cs) != 1 {
		t.Fatalf("应 1 条候选: %v %v", cs, err)
	}
	c := cs[0]
	if c.Status != CandidatePending || c.AgentID != "ua-a" || c.Source != "agent" {
		t.Fatalf("候选字段错误: %+v", c)
	}
	if c.FirstSeen != now || c.LastSeen != now+100 {
		t.Fatalf("first/last seen 错误: %d %d", c.FirstSeen, c.LastSeen)
	}
	// pending 过滤。
	cs, _ = st.ListComponentCandidates("demo", "lab", CandidatePending)
	if len(cs) != 1 {
		t.Fatalf("pending 过滤错误: %v", cs)
	}
	// 忽略后：不再出现在 pending，上报不复活。
	if ok, err := st.IgnoreComponentCandidate("demo", "lab", "10.0.0.9"); err != nil || !ok {
		t.Fatalf("忽略失败: %v %v", ok, err)
	}
	if err := st.UpsertComponentCandidate("demo", "lab", "10.0.0.9", "ua-a", "agent", now+200); err != nil {
		t.Fatal(err)
	}
	cs, _ = st.ListComponentCandidates("demo", "lab", CandidatePending)
	if len(cs) != 0 {
		t.Fatalf("忽略后不应出现在 pending: %v", cs)
	}
	// 忽略的行确认失败（不是 pending）。
	if ok, _ := st.ConfirmComponentCandidate("demo", "lab", "10.0.0.9"); ok {
		t.Fatal("ignored 行不应可确认")
	}
	// 新候选确认即删。
	if err := st.UpsertComponentCandidate("demo", "lab", "10.0.0.8", "ua-b", "hep", now); err != nil {
		t.Fatal(err)
	}
	if ok, err := st.ConfirmComponentCandidate("demo", "lab", "10.0.0.8"); err != nil || !ok {
		t.Fatalf("确认失败: %v %v", ok, err)
	}
	cs, _ = st.ListComponentCandidates("demo", "lab", "")
	if len(cs) != 1 { // 只剩 ignored 的 10.0.0.9
		t.Fatalf("确认后候选应删除: %v", cs)
	}
	// 租户隔离：其它环境看不到。
	cs, _ = st.ListComponentCandidates("demo", "prod", "")
	if len(cs) != 0 {
		t.Fatalf("跨环境隔离失败: %v", cs)
	}
}
