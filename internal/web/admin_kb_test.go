package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/rules"
	"siptrace/internal/store"
)

func TestAdminKBCRUDAndScope(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	entry := map[string]any{"fingerprint": "R-MEDIA-03@natsim→ua-b", "ruleIds": []string{"R-MEDIA-03"},
		"segment": "natsim→ua-b", "rootCause": "NAT 会话过期", "component": "natsim", "notes": "重启即可"}
	// 新增：超级管理员必须显式带 project；项目管理员落本项目，不能指定别的项目。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/kb", super, entry, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("超管缺 project 应 400，实际 %d", resp.StatusCode)
	}
	resp, out := doJSON(t, srv, "POST", "/api/admin/kb?project=demo", super, entry, true)
	if resp.StatusCode != http.StatusCreated || out["id"].(float64) == 0 {
		t.Fatalf("新增知识库应 201: %d %v", resp.StatusCode, out)
	}
	demoID := int64(out["id"].(float64))
	resp, out = doJSON(t, srv, "POST", "/api/admin/kb?project=other", super, entry, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("新增知识库应 201: %d %v", resp.StatusCode, out)
	}
	otherID := int64(out["id"].(float64))
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/kb?project=other", pm, entry, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员写其它项目应 404，实际 %d", resp.StatusCode)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/kb", pm,
		map[string]any{"fingerprint": "R-SIG-02@x", "rootCause": "注册缺失"}, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("项目管理员新增本项目案例应 201: %d %v", resp.StatusCode, out)
	}
	// 校验：根因为空、指纹为空 → 400。
	for name, bad := range map[string]map[string]any{
		"根因为空": {"fingerprint": "fp", "rootCause": " "},
		"指纹为空": {"rootCause": "r"},
	} {
		if resp, out := doJSON(t, srv, "POST", "/api/admin/kb?project=demo", super, bad, true); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s 应 400: %d %v", name, resp.StatusCode, out)
		}
	}
	list := func(token, path string) ([]any, int) {
		resp, out := doJSON(t, srv, "GET", path, token, nil, false)
		if resp.StatusCode != http.StatusOK {
			return nil, resp.StatusCode
		}
		return out["kb"].([]any), resp.StatusCode
	}
	// 列表与检索：按项目隔离；空集返回 []；超管缺 project → 400；项目管理员恒为本项目。
	if got, _ := list(super, "/api/admin/kb?project=demo"); len(got) != 2 {
		t.Fatalf("demo 应有 2 条案例: %v", got)
	}
	if got, _ := list(super, "/api/admin/kb?project=other"); len(got) != 1 {
		t.Fatalf("other 应有 1 条案例: %v", got)
	}
	if got, _ := list(super, "/api/admin/kb?project=demo&q="+url.QueryEscape("注册缺失")); len(got) != 1 ||
		got[0].(map[string]any)["rootCause"] != "注册缺失" {
		t.Fatalf("按根因检索错误: %v", got)
	}
	if got, _ := list(super, "/api/admin/kb?project=demo&q=no-such-text"); got == nil || len(got) != 0 {
		t.Fatalf("无命中应返回空数组: %#v", got)
	}
	if _, code := list(super, "/api/admin/kb"); code != http.StatusBadRequest {
		t.Fatalf("超管缺 project 应 400，实际 %d", code)
	}
	if got, _ := list(pm, "/api/admin/kb"); len(got) != 2 {
		t.Fatalf("项目管理员应只看到本项目案例: %v", got)
	}
	if _, code := list(pm, "/api/admin/kb?project=other"); code != http.StatusNotFound {
		t.Fatalf("项目管理员检索其它项目应 404，实际 %d", code)
	}
	if _, code := list("", "/api/admin/kb?project=demo"); code != http.StatusUnauthorized {
		t.Fatalf("匿名应 401，实际 %d", code)
	}
	// 编辑：只能改本项目的案例；人工字段整份覆盖，指纹不变。
	demoIDStr, otherIDStr := strconv.FormatInt(demoID, 10), strconv.FormatInt(otherID, 10)
	edit := map[string]any{"ruleIds": []string{"R-MEDIA-03", "R-SIG-01"}, "segment": "fs→rtpengine",
		"rootCause": "新根因", "component": "fs", "notes": "已处置"}
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/kb/"+demoIDStr+"?project=demo", pm, edit, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("编辑应 200: %d %v", resp.StatusCode, out)
	}
	got, ok, err := st.GetKB("demo", demoID)
	if err != nil || !ok || got.RootCause != "新根因" || got.Component != "fs" || got.Notes != "已处置" ||
		len(got.RuleIDs) != 2 || got.Segment != "fs→rtpengine" || got.Fingerprint != "R-MEDIA-03@natsim→ua-b" {
		t.Fatalf("编辑后的案例错误: ok=%v %+v err=%v", ok, got, err)
	}
	for _, tc := range []struct{ path, token string }{
		{"/api/admin/kb/" + otherIDStr + "?project=other", pm},   // 别的项目的案例
		{"/api/admin/kb/" + otherIDStr + "?project=demo", super}, // 案例不属于 query 里的项目
		{"/api/admin/kb/999999?project=demo", super},             // 不存在
	} {
		if resp, _ := doJSON(t, srv, "PUT", tc.path, tc.token, edit, true); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("编辑 %s 应 404，实际 %d", tc.path, resp.StatusCode)
		}
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/kb/"+demoIDStr+"?project=demo", super,
		map[string]any{"rootCause": ""}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("编辑时根因为空应 400，实际 %d", resp.StatusCode)
	}
	// 删除：跨项目 404；删除后不存在，重复删除 404。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/kb/"+otherIDStr+"?project=other", pm, nil, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员删除其它项目案例应 404，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/kb/"+otherIDStr+"?project=other", super, nil, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("删除应 200，实际 %d", resp.StatusCode)
	}
	if _, ok, _ := st.GetKB("other", otherID); ok {
		t.Fatal("删除后案例不应存在")
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/kb/"+otherIDStr+"?project=other", super, nil, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("重复删除应 404，实际 %d", resp.StatusCode)
	}
	// 审计：新增与编辑都有记录，落在案例所属项目。
	audit, err := st.ListAudit("demo", 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	for _, action := range []string{"kb.create", "kb.update"} {
		if !seen[action] {
			t.Fatalf("审计缺少 %s: %+v", action, audit)
		}
	}
}

// TestPublicKBRetired 公开的知识库路由已下线（规格 §8）：知识库只通过详情接口的
// knowledge 字段（本项目命中）与管理台展示。
func TestPublicKBRetired(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/kb")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("公开知识库接口应已下线（404），实际 %d", resp.StatusCode)
	}
}

// TestAdminKBGlobalScope M11 全局两层（管理台）：超管可直接 CRUD 全局默认规则知识库，
// 项目管理员访问全局仍严格 404 隔离；publish 复制到目标项目。
func TestAdminKBGlobalScope(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	entry := map[string]any{"fingerprint": "R-MEDIA-03@natsim→ua-b", "rootCause": "NAT 会话过期"}
	// M11：超管可直接创建/更新/删除全局默认条目；项目管理员一律 404。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/kb?project=__global__", pm, entry, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员全局创建应 404: %d", resp.StatusCode)
	}
	resp, createdOut := doJSON(t, srv, "POST", "/api/admin/kb?project=__global__", super, entry, true)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("超管全局创建应 201: %d", resp.StatusCode)
	}
	id := int64(createdOut["id"].(float64))
	// 全局读：超管 200，项目管理员 404。
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/kb?project=__global__", super, nil, false); resp.StatusCode != 200 {
		t.Fatalf("超管读全局应 200: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/kb?project=__global__", pm, nil, false); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员读全局应 404: %d", resp.StatusCode)
	}
	updatedEntry := map[string]any{"fingerprint": "R-MEDIA-03@natsim→ua-b", "rootCause": "全局根因"}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/kb/"+fmtInt(id)+"?project=__global__", super, updatedEntry, true); resp.StatusCode != 200 {
		t.Fatalf("超管全局更新应 200: %d", resp.StatusCode)
	}
	// 发布到项目 demo：目标没有同指纹 → 新建。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/kb/"+fmtInt(id)+"/publish", super,
		map[string]string{"project": "demo"}, true); resp.StatusCode != 200 {
		t.Fatalf("发布应 200")
	}
	kb, _ := st.KBByFingerprint("demo", entry["fingerprint"].(string))
	if len(kb) != 1 || kb[0].RootCause != "全局根因" {
		t.Fatalf("发布应复制到 demo: %+v", kb)
	}
	// 项目管理员不能发布（requireSuper：越权 404）。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/kb/"+fmtInt(id)+"/publish", pm,
		map[string]string{"project": "demo"}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员发布应 404: %d", resp.StatusCode)
	}
	// 超管删除全局条目应 200。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/kb/"+fmtInt(id)+"?project=__global__", super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("超管全局删除应 200: %d", resp.StatusCode)
	}
}

// TestAdminRulesGlobalScopeAndPublish M9 规则两层（管理台）：全局只读 400、
// publish 重新取号、同触发键冲突 409。
func TestAdminRulesGlobalScopeAndPublish(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	super := superLogin(t, srv, pw)
	rule := map[string]any{"title": "全局规则", "severity": "important", "confidence": 0.9,
		"problem": true, "ruleIds": []string{"R-X"}, "segment": "", "sipCode": "",
		"text": "t", "cause": "c", "enabled": true}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules?project=__global__", super, rule, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("全局建规则应 400: %d", resp.StatusCode)
	}
	// store 直写全局 + demo 各一条同触发键规则。
	gl := rules.CustomRule{Project: store.GlobalProject, ID: "C-0001", Title: "全局规则",
		Severity: rules.SeverityImportant, Confidence: 0.9, Problem: true,
		RuleIDs: []string{"R-X"}, Text: "t", Cause: "c", Enabled: true, CreatedAt: 1}
	if err := st.SaveCustomRule(gl); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCustomRule(rules.CustomRule{Project: "demo", ID: "C-0001", Title: "项目规则",
		Severity: rules.SeverityImportant, Confidence: 0.9, Problem: true,
		RuleIDs: []string{"R-X"}, Text: "t2", Cause: "c", Enabled: true, CreatedAt: 2}); err != nil {
		t.Fatal(err)
	}
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/rules?project=__global__", super, nil, false); resp.StatusCode != 200 {
		t.Fatalf("超管读全局规则应 200: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/rules/C-0001?project=__global__", super, rule, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("全局改规则应 400: %d", resp.StatusCode)
	}
	// 发布同触发键 → 409。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules/C-0001/publish", super,
		map[string]string{"project": "demo"}, true); resp.StatusCode != http.StatusConflict {
		t.Fatalf("同触发键发布应 409: %d", resp.StatusCode)
	}
	// 发布独有键 → 200 且目标重新取号。
	gl2 := gl
	gl2.ID = "C-0002"
	gl2.RuleIDs = []string{"R-Y"}
	if err := st.SaveCustomRule(gl2); err != nil {
		t.Fatal(err)
	}
	resp, out := doJSON(t, srv, "POST", "/api/admin/rules/C-0002/publish", super,
		map[string]string{"project": "demo"}, true)
	if resp.StatusCode != 200 || out["id"] != "C-0002" {
		t.Fatalf("发布应 200 且取号 C-0002: %d %v", resp.StatusCode, out)
	}
}

func fmtInt(n int64) string { return strconv.FormatInt(n, 10) }
