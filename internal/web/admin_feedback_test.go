package web

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

// seedProblemCall 写入一条带问题结论的通话（反馈需要症状指纹）。
func seedProblemCall(t *testing.T, st *store.Store, callID, project string) {
	t.Helper()
	if err := st.UpsertCall(store.CallRow{CallID: callID, From: "100", To: "200", State: "ended", Project: project}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceFindings(callID, []store.FindingRow{{
		CallID: callID, RuleID: "R-MEDIA-03", Severity: "严重", Confidence: 0.9,
		Text: "媒体单向", Source: "rule", Problem: true, Segment: "natsim→ua-b", Hop: "ua-b",
	}}); err != nil {
		t.Fatal(err)
	}
}

// TestPublicFeedbackAndKBRetired 公开的反馈与知识库路由已下线（规格 §8）：
// 匿名访问不再可用（知识库 404；反馈路径只剩 SPA 的 GET 兜底，POST 得到 405），
// 反馈只能从管理台提交。
func TestPublicFeedbackAndKBRetired(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/calls/w1/feedback", "application/json",
		strings.NewReader(`{"rootCause":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	// 下线后该路径落到 SPA 的 "GET /" 兜底模式：POST 得到 405（路径无可用的 POST 处理器）。
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("公开反馈接口应已下线（405），实际 %d", resp.StatusCode)
	}
	resp, err = http.Get(srv.URL + "/api/kb")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("公开知识库接口应已下线（404），实际 %d", resp.StatusCode)
	}
}

func TestAdminFeedbackWritesKBAndRule(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	seedProblemCall(t, st, "w1", "demo")
	super := superLogin(t, srv, pw)
	body := map[string]any{"rootCause": "人工确认：NAT 会话过期导致入向媒体丢弃",
		"component": "natsim", "notes": "案例一号", "writeRule": true}
	resp, out := doJSON(t, srv, "POST", "/api/admin/calls/w1/feedback", super, body, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("反馈应 201: %d %v", resp.StatusCode, out)
	}
	if out["kbId"].(float64) == 0 || out["ruleId"] != "C-0001" {
		t.Fatalf("返回异常: %v", out)
	}
	kb, err := st.ListKB("demo")
	if err != nil || len(kb) != 1 || kb[0].Project != "demo" || kb[0].SourceCall != "w1" ||
		kb[0].Segment != "natsim→ua-b" || len(kb[0].RuleIDs) != 1 || kb[0].Component != "natsim" {
		t.Fatalf("知识库应 1 条且带通话项目: %v %+v", err, kb)
	}
	rs, err := st.ListCustomRules("demo")
	if err != nil || len(rs) != 1 || rs[0].ID != "C-0001" || rs[0].Cause != kb[0].RootCause || !rs[0].Enabled {
		t.Fatalf("自定义规则应 1 条: %v %+v", err, rs)
	}
	// 不勾选 writeRule 不生成规则；再勾选时规则号在项目内顺延。
	body["writeRule"] = false
	if resp, out = doJSON(t, srv, "POST", "/api/admin/calls/w1/feedback", super, body, true); resp.StatusCode != http.StatusCreated || out["ruleId"] != "" {
		t.Fatalf("不勾选 writeRule 不应生成规则: %d %v", resp.StatusCode, out)
	}
	body["writeRule"] = true
	if resp, out = doJSON(t, srv, "POST", "/api/admin/calls/w1/feedback", super, body, true); resp.StatusCode != http.StatusCreated || out["ruleId"] != "C-0002" {
		t.Fatalf("规则号应顺延到 C-0002: %d %v", resp.StatusCode, out)
	}
	// 审计记录反馈提交；detail 只记 ID 摘要，不含根因正文。
	audit, err := st.ListAudit("demo", 10)
	if err != nil || len(audit) == 0 || audit[0].Action != "feedback.submit" || audit[0].Target != "w1" ||
		strings.Contains(audit[0].Detail, "NAT 会话过期") {
		t.Fatalf("反馈应写审计且 detail 不含根因正文: %v %+v", err, audit)
	}
}

func TestAdminFeedbackScopeAndErrors(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	seedProblemCall(t, st, "prob-demo", "demo")
	seedProblemCall(t, st, "prob-other", "other")
	if err := st.UpsertCall(store.CallRow{CallID: "clean", From: "1", To: "2", State: "ended", Project: "demo"}); err != nil {
		t.Fatal(err)
	}
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	body := map[string]any{"rootCause": "根因"}
	// 匿名 401；缺 CSRF 头 403；请求体不是 JSON 对象 400。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-demo/feedback", "", body, true); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("匿名应 401，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-demo/feedback", super, body, false); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("缺 CSRF 头应 403，实际 %d", resp.StatusCode)
	}
	if code, _ := doRaw(t, srv, "POST", "/api/admin/calls/prob-demo/feedback", super, "not-an-object", true); code != http.StatusBadRequest {
		t.Fatalf("非法请求体应 400，实际 %d", code)
	}
	// 项目管理员：本项目通话 201；其它项目通话 404（不泄露是否存在），且不写入任何数据。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-demo/feedback", pm, body, true); resp.StatusCode != http.StatusCreated {
		t.Fatalf("本项目反馈应 201，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-other/feedback", pm, body, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("其它项目通话应 404，实际 %d", resp.StatusCode)
	}
	if kb, _ := st.ListKB("other"); len(kb) != 0 {
		t.Fatalf("项目管理员不应能写入其它项目的知识库: %+v", kb)
	}
	// 超级管理员可以给任意项目的通话反馈。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-other/feedback", super, body, true); resp.StatusCode != http.StatusCreated {
		t.Fatalf("超管反馈应 201，实际 %d", resp.StatusCode)
	}
	// 通话不存在 404；没有问题结论 400；根因为空 400。
	for path, want := range map[string]int{
		"/api/admin/calls/nope/feedback":  http.StatusNotFound,
		"/api/admin/calls/clean/feedback": http.StatusBadRequest,
	} {
		if resp, out := doJSON(t, srv, "POST", path, super, body, true); resp.StatusCode != want {
			t.Fatalf("%s 应 %d，实际 %d %v", path, want, resp.StatusCode, out)
		}
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/calls/prob-demo/feedback", super,
		map[string]any{"rootCause": "  "}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("根因为空应 400，实际 %d", resp.StatusCode)
	}
}

func TestAdminListCallsScope(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	for _, c := range []store.CallRow{
		{CallID: "demo-abc", From: "100", To: "200", State: "ended", Project: "demo", Env: "lab", StartedAt: 1},
		{CallID: "other-xyz", From: "100", To: "300", State: "ended", Project: "other", Env: "stage", StartedAt: 2},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	ids := func(token, path string) ([]string, int) {
		resp, out := doJSON(t, srv, "GET", path, token, nil, false)
		if resp.StatusCode != http.StatusOK {
			return nil, resp.StatusCode
		}
		var got []string
		for _, c := range out["calls"].([]any) {
			got = append(got, c.(map[string]any)["CallID"].(string))
		}
		return got, resp.StatusCode
	}
	if _, code := ids("", "/api/admin/calls"); code != http.StatusUnauthorized {
		t.Fatalf("匿名应 401，实际 %d", code)
	}
	// 超级管理员：不带 project 跨项目检索；关键字与项目筛选可叠加。
	if got, code := ids(super, "/api/admin/calls"); code != 200 || len(got) != 2 {
		t.Fatalf("超管应看到全部项目: %d %v", code, got)
	}
	if got, _ := ids(super, "/api/admin/calls?q=xyz"); !slices.Equal(got, []string{"other-xyz"}) {
		t.Fatalf("按 Call-ID 检索错误: %v", got)
	}
	if got, _ := ids(super, "/api/admin/calls?project=demo&q=100"); !slices.Equal(got, []string{"demo-abc"}) {
		t.Fatalf("关键字与项目叠加错误: %v", got)
	}
	// 项目管理员：恒为本项目；显式带其它项目 → 404；关键字只命中其它项目时返回空集 []。
	if got, _ := ids(pm, "/api/admin/calls"); !slices.Equal(got, []string{"demo-abc"}) {
		t.Fatalf("项目管理员应只看到本项目: %v", got)
	}
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/calls?project=other", pm, nil, false); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员检索其它项目应 404，实际 %d", resp.StatusCode)
	}
	resp, out := doJSON(t, srv, "GET", "/api/admin/calls?q=xyz", pm, nil, false)
	if calls, ok := out["calls"].([]any); resp.StatusCode != 200 || !ok || len(calls) != 0 {
		t.Fatalf("无命中应返回空数组 []: %d %v", resp.StatusCode, out)
	}
}
