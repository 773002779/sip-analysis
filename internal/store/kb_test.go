package store

import (
	"testing"
	"time"

	"siptrace/internal/rules"
)

func TestFingerprint(t *testing.T) {
	rows := []FindingRow{
		{RuleID: "R-HOP-02", Segment: "natsim→ua-b", Problem: true},
		{RuleID: "R-MEDIA-03", Segment: "natsim→ua-b", Problem: true},
		{RuleID: "R-MEDIA-03", Segment: "natsim→ua-b", Problem: true}, // 重复项去重
		{RuleID: "R-SIG-04", Segment: "", Problem: false},             // 非问题不参与
	}
	want := "R-HOP-02@natsim→ua-b|R-MEDIA-03@natsim→ua-b"
	if got := Fingerprint(rows); got != want {
		t.Fatalf("指纹应为 %q, 实际 %q", want, got)
	}
	if Fingerprint(nil) != "" {
		t.Fatal("无问题结论时指纹应为空串")
	}
}

func TestKBCRUDAndMatch(t *testing.T) {
	st := openTestStore(t)
	fp := "R-HOP-02@natsim→ua-b|R-MEDIA-03@natsim→ua-b"
	id, err := st.InsertKB(KBEntry{Fingerprint: fp, RuleIDs: []string{"R-HOP-02"},
		Segment: "natsim→ua-b", RootCause: "NAT 会话过期", SourceCall: "c1", CreatedAt: 1})
	if err != nil {
		t.Fatalf("写入知识库失败: %v", err)
	}
	if id == 0 {
		t.Fatal("应返回自增 ID")
	}

	hits, err := st.KBByFingerprint("default", fp)
	if err != nil || len(hits) != 1 {
		t.Fatalf("指纹应命中 1 条: %v %v", err, hits)
	}
	if hits[0].RootCause != "NAT 会话过期" || hits[0].HitCount != 0 {
		t.Fatalf("命中案例字段异常: %+v", hits[0])
	}
	if hits, _ := st.KBByFingerprint("default", "other"); len(hits) != 0 {
		t.Fatal("未登记指纹不应命中")
	}
	if hits, _ := st.KBByFingerprint("default", ""); hits != nil {
		t.Fatal("空指纹不应查询")
	}

	if err := st.BumpKBHits("default", fp); err != nil {
		t.Fatalf("累加命中失败: %v", err)
	}
	hits, _ = st.KBByFingerprint("default", fp)
	if hits[0].HitCount != 1 {
		t.Fatalf("命中计数应为 1: %+v", hits[0])
	}

	list, err := st.ListKB("")
	if err != nil || len(list) != 1 {
		t.Fatalf("知识库列表应有 1 条: %v %v", err, list)
	}
	if err := st.DeleteKB("default", id); err != nil {
		t.Fatalf("删除知识库失败: %v", err)
	}
	if list, _ = st.ListKB(""); len(list) != 0 {
		t.Fatal("删除后应为空")
	}
}

// TestKBFingerprintIsolatedByProject 知识库按项目隔离：同一指纹在不同项目
// 各自命中各自案例，命中计数也不跨项目累加。
func TestKBFingerprintIsolatedByProject(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-X@seg", RootCause: "demo 根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertKB(KBEntry{Project: "test", Fingerprint: "R-X@seg", RootCause: "test 根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	hits, err := st.KBByFingerprint("demo", "R-X@seg")
	if err != nil || len(hits) != 1 || hits[0].RootCause != "demo 根因" {
		t.Fatalf("知识库跨项目命中: %+v err=%v", hits, err)
	}
	if err := st.BumpKBHits("demo", "R-X@seg"); err != nil {
		t.Fatal(err)
	}
	testHits, _ := st.KBByFingerprint("test", "R-X@seg")
	if testHits[0].HitCount != 0 {
		t.Fatalf("命中计数不应跨项目累加: %+v", testHits[0])
	}
}

// TestCustomRulesIsolatedByProject 自定义规则按项目隔离：不同项目各自
// 从 C-0001 起（复合主键 (project,id)），列表/启用/删除均按项目过滤。
func TestCustomRulesIsolatedByProject(t *testing.T) {
	st := openTestStore(t)
	mk := func(project string) rules.CustomRule {
		return rules.CustomRule{Project: project, ID: "C-0001", Title: "知识库反馈", Severity: rules.SeverityImportant,
			Confidence: 0.9, Problem: true, RuleIDs: []string{"R-X"}, Text: "已知案例",
			Cause: "根因", Enabled: true, CreatedAt: 9}
	}
	if err := st.SaveCustomRule(mk("demo")); err != nil {
		t.Fatal(err)
	}
	// 同 ID 在另一项目可共存（各自从 C-0001 起）。
	if err := st.SaveCustomRule(mk("test")); err != nil {
		t.Fatalf("不同项目同名规则应共存: %v", err)
	}
	demo, _ := st.ListCustomRules("demo")
	test, _ := st.ListCustomRules("test")
	if len(demo) != 1 || len(test) != 1 {
		t.Fatalf("规则应按项目隔离: demo=%v test=%v", demo, test)
	}
	act, _ := st.ActiveCustomRules("demo")
	if len(act) != 1 || act[0].Project != "demo" {
		t.Fatalf("启用规则应按项目过滤: %+v", act)
	}
	// 删除带项目条件：删 demo 的不影响 test 的。
	if err := st.DeleteCustomRule("demo", "C-0001"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.ListCustomRules("test"); len(got) != 1 {
		t.Fatalf("删 demo 不应影响 test: %+v", got)
	}
	if got, _ := st.ListCustomRules("demo"); len(got) != 0 {
		t.Fatalf("删除后应为空: %+v", got)
	}
}

func TestInsertKBRejectsEmptyFingerprint(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.InsertKB(KBEntry{RootCause: "x"}); err == nil {
		t.Fatal("空指纹应报错")
	}
}

func TestCustomRulesPersistence(t *testing.T) {
	st := openTestStore(t)
	r := rules.CustomRule{ID: "C-0001", Title: "知识库反馈", Severity: rules.SeverityImportant,
		Confidence: 0.9, Problem: true, RuleIDs: []string{"R-HOP-02", "R-MEDIA-03"},
		Segment: "natsim→ua-b", Text: "已知案例", Cause: "NAT 会话过期", Enabled: true, CreatedAt: 9}
	if err := st.SaveCustomRule(r); err != nil {
		t.Fatalf("写入自定义规则失败: %v", err)
	}
	// 覆盖更新（enabled=false）后 Active 不含、List 含。
	r.Enabled = false
	if err := st.SaveCustomRule(r); err != nil {
		t.Fatalf("更新自定义规则失败: %v", err)
	}
	if act, _ := st.ActiveCustomRules("default"); len(act) != 0 {
		t.Fatalf("停用规则不应出现在 Active: %+v", act)
	}
	all, err := st.ListCustomRules("default")
	if err != nil || len(all) != 1 {
		t.Fatalf("列表应含 1 条: %v %v", err, all)
	}
	got := all[0]
	if got.ID != "C-0001" || !got.Problem || got.Cause != "NAT 会话过期" ||
		len(got.RuleIDs) != 2 || got.RuleIDs[1] != "R-MEDIA-03" {
		t.Fatalf("回读字段异常: %+v", got)
	}
	if err := st.DeleteCustomRule("default", "C-0001"); err != nil {
		t.Fatalf("删除自定义规则失败: %v", err)
	}
	if all, _ = st.ListCustomRules("default"); len(all) != 0 {
		t.Fatal("删除后应为空")
	}
}

func TestTakeAIJobQueuesAndClaims(t *testing.T) {
	st := openTestStore(t)
	now := time.Now().UnixMilli()
	if _, _, ok, err := st.TakeAIJob(now); err != nil || ok {
		t.Fatalf("空队列应返回 false: %v %v", err, ok)
	}
	if err := st.UpsertAIJob("c1", "h1", "", now); err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	if err := st.UpsertAIJob("c2", "h2", "", now); err != nil {
		t.Fatalf("入队失败: %v", err)
	}
	got, _, ok, err := st.TakeAIJob(now)
	if err != nil || !ok || got != "c1" {
		t.Fatalf("应取出最早任务 c1: %v %v %q", err, ok, got)
	}
	if _, status, _ := st.AIJobStatus("c1"); status != "running" {
		t.Fatalf("取出的任务应标记 running, 实际 %q", status)
	}
	if _, _, ok, _ := st.TakeAIJob(now); !ok {
		t.Fatal("c2 应可取出")
	}
	if _, _, ok, _ := st.TakeAIJob(now); ok {
		t.Fatal("队列取空后应返回 false")
	}
}

func TestLoadGroupFallbackAndDedup(t *testing.T) {
	st := openTestStore(t)
	// 无组数据：退回单条通话（不存在也不报错，只是空观测）。
	g, msgs, legs, streams, err := st.LoadGroup("nosuch")
	if err != nil {
		t.Fatalf("未知通话不应报错: %v", err)
	}
		if g.GroupID != "nosuch" || len(g.Members) != 1 || msgs != nil || legs != nil || streams != nil {
			t.Fatalf("退回单条通话的空观测: %+v", g)
		}
	}

func TestLoadGroupOrdersCallsAndMsgs(t *testing.T) {
	st := open(t)
	// B 腿 CallID 字典序（"7098..."）小于 A 腿（"e75c..."），但 A 腿 StartedAt 更早。
	if err := st.UpsertCall(CallRow{
		CallID: "e75c-a", From: "sip:1001@ua-a", To: "sip:1002@ka",
		State: "ended", StartedAt: 1000, EndedAt: 2000, GroupID: "7098-b",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCall(CallRow{
		CallID: "7098-b", From: "sip:1001@fs", To: "sip:1002@ka",
		State: "ended", StartedAt: 1011, EndedAt: 2010, GroupID: "7098-b",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("ua-a", []MsgRow{
		{CallID: "e75c-a", Ts: 1000, SrcIP: "172.20.0.101", DstIP: "172.20.0.10", Method: "INVITE", IsRequest: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMsgsHop("freeswitch", []MsgRow{
		{CallID: "7098-b", Ts: 1011, SrcIP: "172.20.0.20", DstIP: "172.20.0.10", Method: "INVITE", IsRequest: true},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveGroups(map[string]string{"e75c-a": "7098-b", "7098-b": "7098-b"}); err != nil {
		t.Fatal(err)
	}
	g, msgs, _, _, err := st.LoadGroup("7098-b")
	if err != nil {
		t.Fatal(err)
	}
	if len(g.Members) != 2 || g.Members[0] != "e75c-a" || g.Members[1] != "7098-b" {
		t.Fatalf("members 应按 StartedAt 升序（A 腿在前），got %v", g.Members)
	}
	if len(msgs) != 2 || msgs[0].CallID != "e75c-a" || msgs[1].CallID != "7098-b" {
		t.Fatalf("合并 msgs 应按 Ts 升序（A 腿 INVITE 在前），got %+v", msgs)
	}
}

func TestFingerprintExcludesDerivedFindings(t *testing.T) {
	rows := []FindingRow{
		{RuleID: "R-MEDIA-03", Category: "媒体质量", Segment: "a→b", Problem: true},
		{RuleID: "AI-01", Source: "ai", Segment: "", Problem: true},        // AI 结论：派生
		{RuleID: "C-0001", Category: "custom", Segment: "a→b", Problem: true}, // 自定义规则：派生
	}
	if got := Fingerprint(rows); got != "R-MEDIA-03@a→b" {
		t.Fatalf("派生结论不应进指纹: %q", got)
	}
}

// TestAIJobSymptomRoundTrip 症状驱动再诊断：现象随任务入库、出队时取回；
// 参与内容哈希的差异化由 server 层测试覆盖，这里钉住存储往返。
func TestAIJobSymptomRoundTrip(t *testing.T) {
	s := open(t)
	if err := s.UpsertAIJob("c1", "h1", "通话单通，对方听不到我", time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	id, symptom, ok, err := s.TakeAIJob(time.Now().UnixMilli())
	if err != nil || !ok || id != "c1" || symptom != "通话单通，对方听不到我" {
		t.Fatalf("出队异常: id=%q symptom=%q ok=%v err=%v", id, symptom, ok, err)
	}
}

// TestKBGlobalFallback M9 全局两层：项目命中优先，未命中回落 __global__；
// 全局条目只读语义由 Web 层保证，这里钉住存储回落。
func TestKBGlobalFallback(t *testing.T) {
	st := openTestStore(t)
	fp := "R-MEDIA-03@natsim→ua-b"
	gl := KBEntry{Project: GlobalProject, Fingerprint: fp, RootCause: "全局已知根因", CreatedAt: 1}
	if _, err := st.InsertKB(gl); err != nil {
		t.Fatal(err)
	}
	// 项目未命中 → 回落全局。
	hits, err := st.KBByFingerprintEffective("demo", fp)
	if err != nil || len(hits) != 1 || hits[0].Project != GlobalProject {
		t.Fatalf("应回落全局条目: %v %v", hits, err)
	}
	// 项目命中 → 不再回落（也看不到全局条目）。
	if _, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: fp, RootCause: "项目根因", CreatedAt: 2}); err != nil {
		t.Fatal(err)
	}
	hits, err = st.KBByFingerprintEffective("demo", fp)
	if err != nil || len(hits) != 1 || hits[0].Project != "demo" {
		t.Fatalf("项目命中应优先且独占: %v %v", hits, err)
	}
	// 其它项目仍回落全局。
	hits, _ = st.KBByFingerprintEffective("other", fp)
	if len(hits) != 1 || hits[0].Project != GlobalProject {
		t.Fatalf("其它项目应回落全局: %v", hits)
	}
}

// TestCustomRulesGlobalShadowing M9 规则两层：全局启用规则并入项目评估集，
// 同触发键（rule_ids|segment|sip_code）项目规则遮蔽全局规则。
func TestCustomRulesGlobalShadowing(t *testing.T) {
	st := openTestStore(t)
	mk := func(project, id string, ruleIDs []string, segment string) rules.CustomRule {
		return rules.CustomRule{Project: project, ID: id, Title: "T-" + id, Severity: rules.SeverityImportant,
			Confidence: 0.9, Problem: true, RuleIDs: ruleIDs, Segment: segment,
			Text: "t", Cause: "c", Enabled: true, CreatedAt: 9}
	}
	// 全局两条：G1 与项目同键、G2 独有。
	if err := st.SaveCustomRule(mk(GlobalProject, "C-0001", []string{"R-X"}, "a→b")); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCustomRule(mk(GlobalProject, "C-0002", []string{"R-Y"}, "")); err != nil {
		t.Fatal(err)
	}
	// 项目一条：与 G1 同键（覆盖）。
	if err := st.SaveCustomRule(mk("demo", "C-0001", []string{"R-X"}, "a→b")); err != nil {
		t.Fatal(err)
	}
	eff, err := st.ActiveCustomRulesEffective("demo")
	if err != nil {
		t.Fatal(err)
	}
	if len(eff) != 2 {
		t.Fatalf("应 2 条（项目 C-0001 + 全局 C-0002），得 %d: %+v", len(eff), eff)
	}
	if eff[0].Project != "demo" || eff[0].ID != "C-0001" {
		t.Fatalf("项目规则应在前: %+v", eff[0])
	}
	if eff[1].Project != GlobalProject || eff[1].ID != "C-0002" {
		t.Fatalf("全局独有规则应并入: %+v", eff[1])
	}
	// 空项目（default）也回落全局。
	eff, err = st.ActiveCustomRulesEffective("default")
	if err != nil || len(eff) != 2 {
		t.Fatalf("default 项目应吃全局 2 条: %d %v", len(eff), err)
	}
	// RuleIDsKey：触发键稳定（乱序 rule_ids 归一）。
	a := mk("p1", "C-0001", []string{"R-B", "R-A"}, "s1")
	b := mk("p2", "C-0001", []string{"R-A", "R-B"}, "s1")
	if a.RuleIDsKey() != b.RuleIDsKey() {
		t.Fatalf("同键规则应相等: %q vs %q", a.RuleIDsKey(), b.RuleIDsKey())
	}
}

// TestFindCustomRuleByID 跨作用域按 ID 查规则：全局优先。
func TestFindCustomRuleByID(t *testing.T) {
	st := openTestStore(t)
	mk := func(project, id string) rules.CustomRule {
		return rules.CustomRule{Project: project, ID: id, Title: "T", Severity: rules.SeverityImportant,
			Confidence: 0.9, Problem: true, RuleIDs: []string{"R-X"}, Text: "t", Enabled: true, CreatedAt: 9}
	}
	if err := st.SaveCustomRule(mk("zeta", "C-0001")); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCustomRule(mk(GlobalProject, "C-0001")); err != nil {
		t.Fatal(err)
	}
	r, ok, err := st.FindCustomRuleByID("C-0001")
	if err != nil || !ok {
		t.Fatalf("应找到: %v %v", ok, err)
	}
	if r.Project != GlobalProject {
		t.Fatalf("全局应优先: %+v", r)
	}
	if _, ok, _ := st.FindCustomRuleByID("C-9999"); ok {
		t.Fatal("不存在的 ID 不应找到")
	}
}

// TestGetKBAny 跨作用域读案例（发布用）。
func TestGetKBAny(t *testing.T) {
	st := openTestStore(t)
	id, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "fp1", RootCause: "r", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	e, ok, err := st.GetKBAny(id)
	if err != nil || !ok || e.Project != "demo" {
		t.Fatalf("跨作用域读取失败: %v %v %v", e, ok, err)
	}
	if _, ok, _ := st.GetKBAny(9999); ok {
		t.Fatal("不存在的案例不应找到")
	}
}
