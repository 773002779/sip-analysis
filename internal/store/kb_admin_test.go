package store

import (
	"testing"
	"time"

	"siptrace/internal/rules"
)

func TestKBGetUpdateSearch(t *testing.T) {
	st := openTestStore(t)
	id, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-MEDIA-03@natsim→ua-b",
		Segment: "natsim→ua-b", RootCause: "旧根因", RuleIDs: []string{"R-MEDIA-03"}, CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetKB("demo", id)
	if err != nil || !ok || got.RootCause != "旧根因" || len(got.RuleIDs) != 1 {
		t.Fatalf("读取知识库案例错误: ok=%v %+v err=%v", ok, got, err)
	}
	if _, ok, _ := st.GetKB("other", id); ok {
		t.Fatal("其它项目不应读到本项目的案例")
	}
	// 编辑人工字段：指纹、来源通话与命中数保持不变。
	if err := st.BumpKBHits("demo", "R-MEDIA-03@natsim→ua-b"); err != nil {
		t.Fatal(err)
	}
	ok, err = st.UpdateKB(KBEntry{Project: "demo", ID: id, Fingerprint: "changed", Segment: "fs→rtpengine",
		RootCause: "新根因", Component: "natsim", Notes: "已处置", RuleIDs: []string{"R-MEDIA-03", "R-SIG-01"}})
	if err != nil || !ok {
		t.Fatalf("更新知识库案例错误: ok=%v err=%v", ok, err)
	}
	got, _, _ = st.GetKB("demo", id)
	if got.RootCause != "新根因" || got.Component != "natsim" || got.Notes != "已处置" ||
		got.Segment != "fs→rtpengine" || len(got.RuleIDs) != 2 ||
		got.Fingerprint != "R-MEDIA-03@natsim→ua-b" || got.HitCount != 1 {
		t.Fatalf("更新后的案例错误: %+v", got)
	}
	// 跨项目更新不命中。
	if ok, _ := st.UpdateKB(KBEntry{Project: "other", ID: id, RootCause: "越权"}); ok {
		t.Fatal("不应能更新其它项目的案例")
	}
	// 关键字检索：指纹/根因/责任组件/备注的子串；空关键字即全部。
	if _, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-SIG-01@x", RootCause: "另一条"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertKB(KBEntry{Project: "other", Fingerprint: "R-SIG-01@x", RootCause: "新根因别处"}); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"新根因": 1, "natsim": 1, "已处置": 1, "R-SIG-01": 1, "": 2, "不存在": 0} {
		hits, err := st.SearchKB("demo", q)
		if err != nil || len(hits) != want {
			t.Fatalf("检索 %q 应命中 %d 条: %d %v", q, want, len(hits), err)
		}
	}
}

func TestCustomRuleCreateToggle(t *testing.T) {
	st := openTestStore(t)
	mk := func(project, title string) rules.CustomRule {
		return rules.CustomRule{Project: project, Title: title, Severity: rules.SeverityImportant,
			Confidence: 0.9, Problem: true, RuleIDs: []string{"R-MEDIA-03"}, Segment: "natsim→ua-b",
			Text: "结论", Cause: "根因", Enabled: true, CreatedAt: 1}
	}
	id, err := st.CreateCustomRule(mk("demo", "标题"))
	if err != nil || id != "C-0001" {
		t.Fatalf("首条规则 ID 应为 C-0001: %q %v", id, err)
	}
	// 非法 ID（手工导入的历史数据）不参与取号。
	if err := st.SaveCustomRule(rules.CustomRule{Project: "demo", ID: "legacy", Title: "t",
		Severity: rules.SeverityInfo, Text: "x", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if id, err := st.CreateCustomRule(mk("demo", "标题")); err != nil || id != "C-0002" {
		t.Fatalf("第二条规则 ID 应为 C-0002: %q %v", id, err)
	}
	// 编号在各项目内独立；同号规则按项目区分。
	if id, err := st.CreateCustomRule(mk("other", "标题-其它")); err != nil || id != "C-0001" {
		t.Fatalf("其它项目应从 C-0001 起: %q %v", id, err)
	}
	got, ok, err := st.GetCustomRule("demo", "C-0001")
	if err != nil || !ok || got.Project != "demo" || got.Title != "标题" ||
		len(got.RuleIDs) != 1 || !got.Enabled || got.Cause != "根因" {
		t.Fatalf("读取规则错误: ok=%v %+v err=%v", ok, got, err)
	}
	if o, ok, _ := st.GetCustomRule("other", "C-0001"); !ok || o.Project != "other" || o.Title != "标题-其它" {
		t.Fatalf("其它项目的 C-0001 是另一条规则: ok=%v %+v", ok, o)
	}
	if _, ok, _ := st.GetCustomRule("third", "C-0001"); ok {
		t.Fatal("没有规则的项目不应读到别项目的同号规则")
	}
	if _, ok, _ := st.GetCustomRule("demo", "C-9999"); ok {
		t.Fatal("不存在的规则不应读到")
	}
	// 启停只影响本项目的那一条。
	if ok, err := st.SetCustomRuleEnabled("demo", "C-0001", false); err != nil || !ok {
		t.Fatalf("停用规则错误: ok=%v err=%v", ok, err)
	}
	active, _ := st.ActiveCustomRules("demo")
	if len(active) != 1 || active[0].ID != "C-0002" {
		t.Fatalf("停用后只剩 C-0002 启用: %+v", active)
	}
	if rs, _ := st.ActiveCustomRules("other"); len(rs) != 1 {
		t.Fatalf("其它项目的规则不应被影响: %+v", rs)
	}
	if ok, _ := st.SetCustomRuleEnabled("demo", "C-9999", true); ok {
		t.Fatal("不存在的规则不应被启停")
	}
	if ok, err := st.SetCustomRuleEnabled("demo", "C-0001", true); err != nil || !ok {
		t.Fatalf("重新启用规则错误: ok=%v err=%v", ok, err)
	}
	if active, _ = st.ActiveCustomRules("demo"); len(active) != 2 {
		t.Fatalf("重新启用后应有 2 条: %+v", active)
	}
}

func TestListCallsKeyword(t *testing.T) {
	st := openTestStore(t)
	for _, c := range []CallRow{
		{CallID: "call-abc", From: "sip:100@x", To: "sip:200@x", State: "ended", Project: "demo"},
		{CallID: "call-xyz", From: "sip:100@x", To: "sip:300@x", State: "ended", Project: "demo"},
		{CallID: "call-q", From: "sip:155@x", To: "sip:200@x", State: "ended", Project: "demo"},
		{CallID: "call-abc-other", From: "sip:100@x", To: "sip:200@x", State: "ended", Project: "other"},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	n := func(f CallFilter) int {
		f.Limit = 100
		rows, err := st.ListCalls(f)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	// 关键字对 Call-ID/主叫/被叫任一命中即可，可与项目筛选叠加。
	for f, want := range map[CallFilter]int{
		{Q: "xyz"}: 1, {Q: "155"}: 1, {Q: "200"}: 3, {Q: "200", Project: "demo"}: 2, {}: 4,
	} {
		if got := n(f); got != want {
			t.Fatalf("筛选 %+v 应命中 %d 条，实际 %d", f, want, got)
		}
	}
}

func TestProjectLookupAndDisabledHidden(t *testing.T) {
	st := openTestStore(t)
	for _, name := range []string{"demo", "old"} {
		if err := st.EnsureProject(name, 5); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetProjectMeta("demo", "演示项目", true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProjectMeta("old", "旧项目", false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for _, p := range []string{"demo", "old"} {
		if err := st.UpsertAgent(p, "lab", "kamailio", "h", now); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := st.GetProject("demo")
	if err != nil || !ok || got.DisplayName != "演示项目" || !got.Enabled {
		t.Fatalf("读取项目错误: ok=%v %+v err=%v", ok, got, err)
	}
	if old, _, _ := st.GetProject("old"); old.Enabled {
		t.Fatal("old 应为停用")
	}
	if _, ok, _ := st.GetProject("nope"); ok {
		t.Fatal("未登记的项目不应读到")
	}
	rows, err := st.ListProjects()
	if err != nil || len(rows) != 2 {
		t.Fatalf("项目列表错误: %v %+v", err, rows)
	}
	for _, r := range rows {
		if (r.Name == "old" && r.Enabled) || (r.Name == "demo" && (!r.Enabled || r.DisplayName != "演示项目")) {
			t.Fatalf("项目列表的启用状态/显示名错误: %+v", r)
		}
	}
	// 停用的项目不出现在公开筛选元数据里；管理台概览仍能看到。
	pub, err := st.ListProjectEnvs()
	if err != nil || len(pub) != 1 || pub[0].Project != "demo" {
		t.Fatalf("公开元数据不应包含已停用项目: %v %+v", err, pub)
	}
	all, err := st.ListAllProjectEnvs()
	if err != nil || len(all) != 2 {
		t.Fatalf("管理台概览应包含已停用项目: %v %+v", err, all)
	}
}
