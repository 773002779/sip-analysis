package web

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"siptrace/internal/ai"
	"siptrace/internal/store"
)

func TestAnalyzeErrorMappingsAndCallDetailAIView(t *testing.T) {
	st, err := store.Open(t.TempDir() + "/m10.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.UpsertCall(store.CallRow{CallID: "c-m10", Project: "demo", Env: "prod", StartedAt: 1000}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAIJob("c-m10", "h1", "杂音", 2000); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAIUsage("demo", "c-m10", "gpt-4o", 500, 200, 700, 2500); err != nil {
		t.Fatal(err)
	}

	var analyzeErr error
	ts := httptest.NewServer(New(st, Options{
		AIEnabled:       true,
		AIEnabledFor:    func(string) bool { return false }, // 模拟超限后 EnabledFor=false
		AIConfiguredFor: func(string) bool { return true },
		AIQuotaFor: func(string) (AIQuota, error) {
			return AIQuota{
				Exceeded: true, ExceededPeriod: "day", Message: "已达日上限",
				Day: store.AIUsageSummary{TotalTokens: 700, Calls: 1}, LimitDay: 500,
			}, nil
		},
		Analyze: func(callID, symptom string) error { return analyzeErr },
	}))
	t.Cleanup(ts.Close)

	// 1. GET /api/calls/{id} 透出活跃态 queued、lastSymptom、usage 与 quota
	resp, out := doJSON(t, ts, "GET", "/api/calls/c-m10", "", nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	aiObj := out["ai"].(map[string]any)
	if aiObj["status"] != "queued" || aiObj["lastSymptom"] != "杂音" || aiObj["model"] != "gpt-4o" {
		t.Fatalf("aiObj=%+v", aiObj)
	}
	usage := aiObj["usage"].(map[string]any)
	if usage["totalTokens"].(float64) != 700 {
		t.Fatalf("usage=%+v", usage)
	}
	quota := aiObj["quota"].(map[string]any)
	if quota["exceeded"] != true || quota["exceededPeriod"] != "day" {
		t.Fatalf("quota=%+v", quota)
	}

	// 2. 429 Token 超限 / 409 进行中 / 409 已诊断未提供新信息
	cases := []struct {
		err  error
		want int
	}{
		{ai.ErrTokenLimitExceeded, http.StatusTooManyRequests},
		{ai.ErrInProgress, http.StatusConflict},
		{ai.ErrAlreadyDiagnosed, http.StatusConflict},
	}
	for _, tc := range cases {
		analyzeErr = tc.err
		r, _ := doJSON(t, ts, "POST", "/api/calls/c-m10/analyze", "", map[string]any{}, true)
		if r.StatusCode != tc.want {
			t.Fatalf("err=%v: status=%d want=%d", tc.err, r.StatusCode, tc.want)
		}
	}
}

func TestAdminAgentsReassignRulesCatalogAndUsageReset(t *testing.T) {
	ts, st, _, pw := newAdminTestEnv(t, settingsConfig())
	super := superLogin(t, ts, pw)
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/projects", super, map[string]any{"name": "demo", "displayName": "演示"}, true); resp.StatusCode != 201 {
		t.Fatalf("create demo status=%d", resp.StatusCode)
	}
	pm := newProjectAdmin(t, ts, super, "pm1", "demo")
	// 创建第二个项目 proj2
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/projects", super, map[string]any{"name": "proj2", "displayName": "项目二"}, true); resp.StatusCode != 201 {
		t.Fatalf("create proj2 status=%d", resp.StatusCode)
	}
	// 写入一条心跳 agent 在 default/default
	if err := st.UpsertAgentHeartbeat(store.AgentHeartbeatRow{
		Project: "default", Env: "default", AgentID: "edge-1", Host: "h1",
		Iface: "eth0", Status: "capturing", LocalIPs: `["10.0.0.2"]`,
		DetectedJSON: `[{"ip":"10.0.0.2","name":"freeswitch","role":"b2bua","ports":[5060]}]`,
		LastSeen:     time.Now().UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}

	// 超管可见全平台 agents，项目管理员只看本项目
	resp, out := doJSON(t, ts, "GET", "/api/admin/agents", super, nil, false)
	if resp.StatusCode != 200 || len(out["agents"].([]any)) != 1 {
		t.Fatalf("GET /api/admin/agents: %d %+v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, ts, "GET", "/api/admin/agents", pm, nil, false)
	if resp.StatusCode != 200 || len(out["agents"].([]any)) != 0 {
		t.Fatalf("项目管理员不应看到 default 的 agent: %d %+v", resp.StatusCode, out)
	}
	// 项目管理员禁止改归属
	if resp, _ := doJSON(t, ts, "PUT", "/api/admin/agents/edge-1/tenant", pm, map[string]any{"project": "proj2", "env": "prod"}, true); resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("项目管理员改归属应被拒，got %d", resp.StatusCode)
	}
	// 超管改归属到不存在的项目应 400
	if resp, _ := doJSON(t, ts, "PUT", "/api/admin/agents/edge-1/tenant", super, map[string]any{"project": "no-such", "env": "prod"}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("不存在项目应 400，got %d", resp.StatusCode)
	}
	// 超管改归属到 proj2/prod 成功
	if resp, out := doJSON(t, ts, "PUT", "/api/admin/agents/edge-1/tenant", super, map[string]any{"project": "proj2", "env": "prod"}, true); resp.StatusCode != 200 || out["project"] != "proj2" {
		t.Fatalf("超管改归属失败: %d %+v", resp.StatusCode, out)
	}

	// 规则接口返回 21 条自然语言内置规则 + 自定义规则自然语言描述
	resp, out = doJSON(t, ts, "GET", "/api/admin/rules?project=proj2", super, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /api/admin/rules status=%d", resp.StatusCode)
	}
	builtin := out["builtinRules"].([]any)
	if len(builtin) != 21 {
		t.Fatalf("builtinRules 应为 21 条，got %d", len(builtin))
	}

	// Token 用量清零接口
	if err := st.RecordAIUsage("proj2", "c1", "m", 100, 50, 150, time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if resp, _ := doJSON(t, ts, "POST", "/api/admin/settings/ai-usage/reset", super, map[string]any{"project": "proj2"}, true); resp.StatusCode != 200 {
		t.Fatalf("reset usage status=%d", resp.StatusCode)
	}
	got := getSettings(t, ts, super, "/api/admin/settings?project=proj2")
	tu := got["tokenUsage"].(map[string]any)["day"].(map[string]any)
	if tu["totalTokens"].(float64) != 0 {
		t.Fatalf("清零后今日用量应为 0: %+v", tu)
	}
}
