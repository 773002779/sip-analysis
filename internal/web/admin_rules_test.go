package web

import (
	"net/http"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/rules"
)

func TestAdminRulesCRUD(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	rule := map[string]any{"title": "NAT 老化", "severity": "重要", "confidence": 0.9, "problem": true,
		"ruleIds": []string{"R-MEDIA-07"}, "segment": "natsim→ua-b", "sipCode": "",
		"text": "UDP NAT 会话老化", "cause": "防火墙会话超时"}
	// 新增：ID 在项目内自增；只给必填项时其余取默认值。
	resp, out := doJSON(t, srv, "POST", "/api/admin/rules?project=demo", pm, rule, true)
	if resp.StatusCode != http.StatusCreated || out["id"] != "C-0001" {
		t.Fatalf("新增规则应 201/C-0001: %d %v", resp.StatusCode, out)
	}
	if resp, out = doJSON(t, srv, "POST", "/api/admin/rules?project=demo", super, rule, true); resp.StatusCode != http.StatusCreated || out["id"] != "C-0002" {
		t.Fatalf("第二规则应 C-0002: %d %v", resp.StatusCode, out)
	}
	if resp, out = doJSON(t, srv, "POST", "/api/admin/rules?project=other", super, rule, true); resp.StatusCode != http.StatusCreated || out["id"] != "C-0001" {
		t.Fatalf("其它项目应从 C-0001 起: %d %v", resp.StatusCode, out)
	}
	minimal := map[string]any{"title": "只给必填项", "text": "结论", "ruleIds": []string{"R-SIG-01"}}
	if resp, out = doJSON(t, srv, "POST", "/api/admin/rules?project=other", super, minimal, true); resp.StatusCode != http.StatusCreated {
		t.Fatalf("只给必填项应 201: %d %v", resp.StatusCode, out)
	}
	if rs, _ := st.ActiveCustomRules("other"); len(rs) != 2 {
		t.Fatalf("新增规则默认启用: %+v", rs)
	} else if r := rs[1]; r.Severity != rules.SeverityImportant || r.Confidence != 0.8 || !r.Problem {
		t.Fatalf("默认值应为 重要/0.8/问题结论: %+v", r)
	}
	// 越权：项目管理员写其它项目 404；超管缺 project 400。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules?project=other", pm, rule, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员写其它项目应 404，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules", super, rule, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("超管缺 project 应 400，实际 %d", resp.StatusCode)
	}
	// 校验：无条件规则会对所有带结论的通话生效，必须拒绝；级别/置信度/标题同样校验。
	for name, bad := range map[string]map[string]any{
		"没有任何条件": {"title": "t", "severity": "重要", "confidence": 0.9, "text": "x"},
		"级别非法":   {"title": "t", "severity": "致命", "confidence": 0.9, "text": "x", "ruleIds": []string{"R-1"}},
		"置信度越界":  {"title": "t", "severity": "重要", "confidence": 1.5, "text": "x", "ruleIds": []string{"R-1"}},
		"标题为空":   {"title": " ", "severity": "重要", "confidence": 0.9, "text": "x", "ruleIds": []string{"R-1"}},
		"结论文本为空": {"title": "t", "severity": "重要", "confidence": 0.9, "text": "", "ruleIds": []string{"R-1"}},
	} {
		if resp, out := doJSON(t, srv, "POST", "/api/admin/rules?project=demo", super, bad, true); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s 应 400: %d %v", name, resp.StatusCode, out)
		}
	}
	// 列表：按项目隔离；空集 []；项目管理员恒为本项目。
	if resp, out := doJSON(t, srv, "GET", "/api/admin/rules?project=demo", super, nil, false); resp.StatusCode != 200 || len(out["rules"].([]any)) != 2 {
		t.Fatalf("demo 应有 2 条规则: %d %v", resp.StatusCode, out)
	}
	if resp, out := doJSON(t, srv, "GET", "/api/admin/rules", pm, nil, false); resp.StatusCode != 200 || len(out["rules"].([]any)) != 2 {
		t.Fatalf("项目管理员应看到本项目 2 条规则: %d %v", resp.StatusCode, out)
	}
	if resp, out := doJSON(t, srv, "GET", "/api/admin/rules?project=empty", super, nil, false); resp.StatusCode != 200 || out["rules"] == nil {
		t.Fatalf("空集应返回 []: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/rules?project=other", pm, nil, false); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员检索其它项目应 404，实际 %d", resp.StatusCode)
	}
	// 编辑：整份覆盖，创建时间保留；跨项目/不存在 404。
	edit := map[string]any{"title": "NAT 老化（已修订）", "severity": "严重", "confidence": 0.95, "problem": true,
		"ruleIds": []string{"R-MEDIA-07"}, "segment": "natsim→ua-b", "text": "UDP NAT 会话老化", "cause": "NAT 会话超时（30s）"}
	// 创建时间保留（不随编辑变化）：先记下编辑前的值。
	before, _ := st.ListCustomRules("demo")
	createdAt := before[0].CreatedAt
	if createdAt == 0 {
		t.Fatalf("前置：新规则应有创建时间: %+v", before[0])
	}
	time.Sleep(2 * time.Millisecond) // 与创建错开毫秒，排除同毫秒断言无差别
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/rules/C-0001?project=demo", pm, edit, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("编辑应 200: %d %v", resp.StatusCode, out)
	}
	rs, _ := st.ListCustomRules("demo")
	if len(rs) != 2 || rs[0].Title != "NAT 老化（已修订）" || rs[0].Severity != rules.SeverityCritical ||
		rs[0].Confidence != 0.95 || rs[0].Cause != "NAT 会话超时（30s）" || rs[0].CreatedAt != createdAt {
		t.Fatalf("编辑后的规则错误（创建时间应保留 %d）: %+v", createdAt, rs)
	}
	// 库层的 UPSERT 本就不更新 created_at，所以「传错时间」的变异只有当 handler
	// 把新值真的交给 UPSERT 时才能被看到——查 API 返回体不可行，改为直接探针：
	// 用超过 5ms 的间隔重放编辑，并断言仍然保留最初的 createdAt。
	time.Sleep(5 * time.Millisecond)
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/rules/C-0001?project=demo", pm, edit, true); resp.StatusCode != http.StatusOK {
		t.Fatal("第二次编辑应 200")
	}
	if p, _, _ := st.GetCustomRule("demo", "C-0001"); p.CreatedAt != createdAt {
		t.Fatalf("第二次编辑后创建时间仍应保留 %d，got %d", createdAt, p.CreatedAt)
	}
	for _, tc := range []struct{ path, token string }{
		{"/api/admin/rules/C-0001?project=other", pm}, // 别的项目的同号规则
		{"/api/admin/rules/C-9999?project=demo", super},
	} {
		if resp, _ := doJSON(t, srv, "PUT", tc.path, tc.token, edit, true); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("编辑 %s 应 404，实际 %d", tc.path, resp.StatusCode)
		}
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/rules/C-0001?project=demo", super,
		map[string]any{"title": "t", "text": "x"}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("编辑成无条件规则应 400，实际 %d", resp.StatusCode)
	}
	// 启停：只影响本项目的那一条；不存在的规则 404。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules/C-0001/disable?project=demo", pm, nil, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("停用应 200，实际 %d", resp.StatusCode)
	}
	if active, _ := st.ActiveCustomRules("demo"); len(active) != 1 || active[0].ID != "C-0002" {
		t.Fatalf("停用后只剩 C-0002 启用: %+v", active)
	}
	if active, _ := st.ActiveCustomRules("other"); len(active) != 2 {
		t.Fatalf("其它项目的同号规则不应被影响: %+v", active)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules/C-9999/disable?project=demo", super, nil, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("停用不存在的规则应 404，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/rules/C-0001/enable?project=demo", super, nil, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("启用应 200，实际 %d", resp.StatusCode)
	}
	if active, _ := st.ActiveCustomRules("demo"); len(active) != 2 {
		t.Fatalf("重新启用后应有 2 条: %+v", active)
	}
	// 删除：跨项目 404；删除后列表少一条，重复删除 404。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/rules/C-0001?project=other", pm, nil, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员删除其它项目规则应 404，实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/rules/C-0002?project=demo", super, nil, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("删除应 200，实际 %d", resp.StatusCode)
	}
	if rs, _ := st.ListCustomRules("demo"); len(rs) != 1 || rs[0].ID != "C-0001" {
		t.Fatalf("删除后应剩 C-0001: %+v", rs)
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/rules/C-0002?project=demo", super, nil, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("重复删除应 404，实际 %d", resp.StatusCode)
	}
	// 审计
	audit, err := st.ListAudit("demo", 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	for _, action := range []string{"rule.create", "rule.update", "rule.disable", "rule.enable", "rule.delete"} {
		if !seen[action] {
			t.Fatalf("审计缺少 %s: %+v", action, audit)
		}
	}
}
