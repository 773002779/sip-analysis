package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"siptrace/internal/buildinfo"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/store"
)

func findProjectCard(t *testing.T, out map[string]any, name string) map[string]any {
	t.Helper()
	for _, p := range out["projects"].([]any) {
		if c := p.(map[string]any); c["name"] == name {
			return c
		}
	}
	t.Fatalf("概览缺少项目 %s: %v", name, out)
	return nil
}

func TestAdminOverview(t *testing.T) {
	cfg := settingsConfig()
	cfg.RetentionDays = 30
	srv, st, svc, pw := newAdminTestEnv(t, cfg)
	now := time.Now().UnixMilli()
	for _, name := range []string{"demo", "old"} {
		if err := st.EnsureProject(name, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetProjectMeta("old", "旧项目", false); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"demo", "old"} {
		if err := st.UpsertAgent(p, "lab", "kamailio", "h", now); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertCall(store.CallRow{CallID: "d1", From: "1", To: "2", State: "ended",
		StartedAt: now, Project: "demo", Env: "lab", HasProblem: true}); err != nil {
		t.Fatal(err)
	}
	// demo 的项目级参数：保留 3 天、项目模型、项目密钥。
	if err := st.PutSetting(settings.ScopeProject("demo"), "retention_days", "3", "admin", now); err != nil {
		t.Fatal(err)
	}
	model := "proj-model"
	if err := settings.SaveAIOverride(st, settings.ScopeProject("demo"),
		settings.AIOverride{Enabled: boolPtr(true), Model: &model}, "admin", now); err != nil {
		t.Fatal(err)
	}
	enc, err := svc.EncryptKey("sk-demo-1234")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting(settings.ScopeProject("demo"), "ai_key", enc, "admin", now); err != nil {
		t.Fatal(err)
	}

	if code, _ := doRaw(t, srv, "GET", "/api/admin/overview", "", nil, false); code != http.StatusUnauthorized {
		t.Fatalf("匿名应 401，实际 %d", code)
	}
	// 超管看到全部项目（含已停用）；响应里不出现密钥明文与密文。
	super := superLogin(t, srv, pw)
	code, body := doRaw(t, srv, "GET", "/api/admin/overview", super, nil, false)
	if code != http.StatusOK || strings.Contains(body, "sk-demo-1234") || strings.Contains(body, "enc:v1:") {
		t.Fatalf("概览不应包含密钥明文/密文: %d %s", code, body)
	}
	resp, out := doJSON(t, srv, "GET", "/api/admin/overview", super, nil, false)
	if resp.StatusCode != http.StatusOK || out["version"] != buildinfo.Version {
		t.Fatalf("概览应 200 且带版本: %d %v", resp.StatusCode, out)
	}
	// 首启登记的 default、demo、已停用的 old 都在列。
	if got := out["projects"].([]any); len(got) != 3 {
		t.Fatalf("超管应看到全部 3 个项目: %v", got)
	}
	demo := findProjectCard(t, out, "demo")
	envs := demo["envs"].([]any)
	if len(envs) != 1 {
		t.Fatalf("demo 应有 1 个环境: %v", envs)
	}
	if e := envs[0].(map[string]any); e["env"] != "lab" || e["agentsOnline"] != float64(1) ||
		e["calls24h"] != float64(1) || e["problems24h"] != float64(1) {
		t.Fatalf("demo 环境卡片错误: %v", e)
	}
	ai := demo["ai"].(map[string]any)
	if demo["retentionDays"] != float64(3) || demo["apiKeySet"] != true || demo["enabled"] != true ||
		ai["enabled"] != true || ai["model"] != "proj-model" {
		t.Fatalf("demo 的有效参数错误: %v", demo)
	}
	if src := ai["source"].(map[string]any); src["model"] != settings.SourceProject || src["baseUrl"] != settings.SourceYAML {
		t.Fatalf("AI 字段来源错误: %v", src)
	}
	old := findProjectCard(t, out, "old")
	if old["enabled"] != false || old["displayName"] != "旧项目" || old["retentionDays"] != float64(30) || old["apiKeySet"] != false {
		t.Fatalf("未配置项目应回落 YAML 默认值: %v", old)
	}
	if len(old["envs"].([]any)) != 1 {
		t.Fatalf("已停用项目的环境卡片仍应显示: %v", old["envs"])
	}
	// 没有 agent 上报过的项目（首启登记的 default）环境卡片为空数组而不是 null。
	if d := findProjectCard(t, out, "default"); len(d["envs"].([]any)) != 0 {
		t.Fatalf("无 agent 的项目环境卡片应为空数组: %v", d["envs"])
	}
	// 项目管理员只见自己项目。
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	resp, out = doJSON(t, srv, "GET", "/api/admin/overview", pm, nil, false)
	if resp.StatusCode != http.StatusOK || len(out["projects"].([]any)) != 1 {
		t.Fatalf("项目管理员应只看到本项目: %d %v", resp.StatusCode, out)
	}
	findProjectCard(t, out, "demo")
}

func TestAdminProjectsCreateUpdate(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, config.ServerConfig{})
	super := superLogin(t, srv, pw)
	pm := newProjectAdmin(t, srv, super, "pm", "default")
	// 新增（仅超管）：显示名缺省为项目名；重名 409；非法项目名/超长显示名 400。
	resp, out := doJSON(t, srv, "POST", "/api/admin/projects", super,
		map[string]any{"name": "newproj", "displayName": "新项目"}, true)
	if resp.StatusCode != http.StatusCreated || out["name"] != "newproj" || out["displayName"] != "新项目" {
		t.Fatalf("新增项目应 201: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/projects", super,
		map[string]any{"name": "newproj"}, true); resp.StatusCode != http.StatusConflict {
		t.Fatalf("重名应 409，实际 %d", resp.StatusCode)
	}
	if resp, out := doJSON(t, srv, "POST", "/api/admin/projects", super,
		map[string]any{"name": "plain"}, true); resp.StatusCode != http.StatusCreated || out["displayName"] != "plain" {
		t.Fatalf("显示名缺省应为项目名: %d %v", resp.StatusCode, out)
	}
	for name, bad := range map[string]map[string]any{
		"项目名为空": {"name": "  "},
		"项目名非法": {"name": "has space"},
		"显示名过长": {"name": "ok-name", "displayName": strings.Repeat("长", 65)},
	} {
		if resp, out := doJSON(t, srv, "POST", "/api/admin/projects", super, bad, true); resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("%s 应 400: %d %v", name, resp.StatusCode, out)
		}
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/projects", pm, map[string]any{"name": "pm-proj"}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员不能新增项目（404），实际 %d", resp.StatusCode)
	}
	// 修改：只改给出的字段；停用状态落库；项目管理员 404；不存在 404。
	resp, out = doJSON(t, srv, "PUT", "/api/admin/projects/newproj", super,
		map[string]any{"displayName": "改名了", "enabled": false}, true)
	if resp.StatusCode != http.StatusOK || out["displayName"] != "改名了" || out["enabled"] != false {
		t.Fatalf("修改项目应 200: %d %v", resp.StatusCode, out)
	}
	if p, ok, err := st.GetProject("newproj"); err != nil || !ok || p.DisplayName != "改名了" || p.Enabled {
		t.Fatalf("修改未生效: ok=%v %+v err=%v", ok, p, err)
	}
	// 重新启用：停用状态同样要落库；显示名不动。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/projects/newproj", super, map[string]any{"enabled": true}, true); resp.StatusCode != http.StatusOK || out["displayName"] != "改名了" {
		t.Fatalf("只改启停不应动显示名: %d %v", resp.StatusCode, out)
	}
	if p, _, _ := st.GetProject("newproj"); !p.Enabled {
		t.Fatalf("重新启用应落库: %+v", p)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/projects/newproj", pm, map[string]any{"enabled": false}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("项目管理员不能修改项目（404），实际 %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/projects/nope", super, map[string]any{"enabled": false}, true); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("修改不存在的项目应 404，实际 %d", resp.StatusCode)
	}
	audit, err := st.ListAudit("", 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, a := range audit {
		seen[a.Action] = true
	}
	for _, action := range []string{"project.create", "project.update"} {
		if !seen[action] {
			t.Fatalf("审计缺少 %s: %+v", action, audit)
		}
	}
}
