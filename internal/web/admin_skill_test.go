package web

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/skill"
	"siptrace/internal/store"
)

// skillServer 起一个带 Skill 服务的管理接口：内置手册已写入 global v1。
func skillServer(t *testing.T) (*httptest.Server, *store.Store, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "skill.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := auth.NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	skills := skill.NewService(st)
	if err := skills.Bootstrap(time.Now().UnixMilli(), "system"); err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, Options{Admin: svc, Skills: skills}))
	t.Cleanup(srv.Close)
	return srv, st, pw
}

// superAndProjectAdmin 登录超管并改密；创建并登录 demo 项目的项目管理员。
func superAndProjectAdmin(t *testing.T, srv *httptest.Server, pw string) (super, pm string) {
	t.Helper()
	super = loginAdmin(t, srv, "admin", pw)
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d %v", resp.StatusCode, out)
	}
	if resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1"}, true); resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	pm = loginAdmin(t, srv, "pm", "project-pass-1")
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", pm,
		map[string]string{"oldPassword": "project-pass-1", "newPassword": "project-pass-2"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员改密失败: %d %v", resp.StatusCode, out)
	}
	return super, pm
}

func TestSkillRequiresLoginAndCSRF(t *testing.T) {
	srv, _, pw := skillServer(t)
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/skill?scope=global", "", nil, false); resp.StatusCode != 401 {
		t.Fatalf("未登录应 401: %d", resp.StatusCode)
	}
	super, _ := superAndProjectAdmin(t, srv, pw)
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/skill/enabled", super,
		map[string]any{"scope": "global", "enabled": false}, false); resp.StatusCode != 403 {
		t.Fatalf("非 GET 缺 CSRF 头应 403: %d", resp.StatusCode)
	}
}

func TestSkillSuperLifecycle(t *testing.T) {
	srv, st, pw := skillServer(t)
	super, _ := superAndProjectAdmin(t, srv, pw)
	get := func(scope string) map[string]any {
		resp, out := doJSON(t, srv, "GET", "/api/admin/skill?scope="+scope, super, nil, false)
		if resp.StatusCode != 200 {
			t.Fatalf("GET skill %s: %d %v", scope, resp.StatusCode, out)
		}
		return out
	}
	out := get("global")
	eff, _ := out["effective"].(map[string]any)
	if out["source"] != "global" || eff["version"] != float64(1) || eff["content"] != skill.BuiltinDefault {
		t.Fatalf("初始有效 Skill 应为内置 v1: %v", out)
	}
	resp, out := doJSON(t, srv, "PUT", "/api/admin/skill", super,
		map[string]string{"scope": "global", "content": "改过的手册"}, true)
	if resp.StatusCode != 200 || out["version"] != float64(2) {
		t.Fatalf("保存应为 v2: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/skill/versions/1/restore", super,
		map[string]string{"scope": "global"}, true)
	if resp.StatusCode != 200 || out["version"] != float64(3) {
		t.Fatalf("回滚应为 v3: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/skill/builtin", super,
		map[string]string{"scope": "global"}, true)
	if resp.StatusCode != 200 || out["version"] != float64(4) {
		t.Fatalf("恢复内置应为 v4: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/skill/versions?scope=global", super, nil, false)
	if resp.StatusCode != 200 || len(out["versions"].([]any)) != 4 {
		t.Fatalf("版本历史应有 4 个: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/skill/enabled", super,
		map[string]any{"scope": "global", "enabled": false}, true); resp.StatusCode != 200 {
		t.Fatalf("停用失败: %d", resp.StatusCode)
	}
	if out := get("global"); out["source"] != "none" || out["effective"] != nil {
		t.Fatalf("全局停用后应无 Skill: %v", out)
	}
	// 审计记录每个写操作，且不含 Skill 内容。
	rows, err := st.ListAudit("", 100)
	if err != nil {
		t.Fatal(err)
	}
	actions := map[string]bool{}
	for _, r := range rows {
		actions[r.Action] = true
		if strings.Contains(r.Detail, "改过的手册") {
			t.Fatalf("审计不得包含 Skill 内容: %+v", r)
		}
	}
	for _, a := range []string{"skill.save", "skill.restore", "skill.builtin", "skill.disable"} {
		if !actions[a] {
			t.Fatalf("缺少审计 %s: %v", a, actions)
		}
	}
}

func TestSkillProjectAdminScope(t *testing.T) {
	srv, st, pw := skillServer(t)
	_, pm := superAndProjectAdmin(t, srv, pw)
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/admin/skill?scope=global"},
		{"GET", "/api/admin/skill?scope=project:other"},
		{"GET", "/api/admin/skill/versions?scope=global"},
	} {
		if resp, _ := doJSON(t, srv, tc.method, tc.path, pm, nil, false); resp.StatusCode != 404 {
			t.Fatalf("%s %s 越权应 404: %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/admin/skill", map[string]string{"scope": "global", "content": "x"}},
		{"POST", "/api/admin/skill/builtin", map[string]string{"scope": "global"}},
		{"POST", "/api/admin/skill/versions/1/restore", map[string]string{"scope": "global"}},
		{"PUT", "/api/admin/skill/enabled", map[string]any{"scope": "project:other", "enabled": false}},
	} {
		if resp, _ := doJSON(t, srv, tc.method, tc.path, pm, tc.body, true); resp.StatusCode != 404 {
			t.Fatalf("%s %s 越权应 404: %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	// 自己的项目：保存 → 项目版本生效；停用 → 恢复继承全局。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/skill", pm,
		map[string]string{"scope": "project:demo", "content": "项目手册", "note": "首次"}, true); resp.StatusCode != 200 || out["version"] != float64(1) {
		t.Fatalf("项目保存应为 v1: %d %v", resp.StatusCode, out)
	}
	_, out := doJSON(t, srv, "GET", "/api/admin/skill?scope=project:demo", pm, nil, false)
	if eff, _ := out["effective"].(map[string]any); out["source"] != "project" || eff["content"] != "项目手册" {
		t.Fatalf("项目版本应生效: %v", out)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/skill/enabled", pm,
		map[string]any{"scope": "project:demo", "enabled": false}, true); resp.StatusCode != 200 {
		t.Fatalf("停用项目记录失败: %d", resp.StatusCode)
	}
	if _, out := doJSON(t, srv, "GET", "/api/admin/skill?scope=project:demo", pm, nil, false); out["source"] != "global" {
		t.Fatalf("停用后应继承全局: %v", out)
	}
	if sk, ok, err := skill.Effective(st, "demo"); err != nil || !ok || sk.Scope != "global" {
		t.Fatalf("有效 Skill 应回到全局: %+v ok=%v err=%v", sk, ok, err)
	}
}

func TestSkillBadRequests(t *testing.T) {
	srv, _, pw := skillServer(t)
	super, _ := superAndProjectAdmin(t, srv, pw)
	for _, tc := range []struct {
		name, method, path string
		body               any
	}{
		{"非法作用域", "PUT", "/api/admin/skill", map[string]string{"scope": "tenant:x", "content": "x"}},
		{"空内容", "PUT", "/api/admin/skill", map[string]string{"scope": "global", "content": "  "}},
		{"版本不存在", "POST", "/api/admin/skill/versions/99/restore", map[string]string{"scope": "global"}},
		{"停用无记录作用域", "PUT", "/api/admin/skill/enabled", map[string]any{"scope": "project:nope", "enabled": true}},
		{"缺 scope", "GET", "/api/admin/skill", nil},
	} {
		if resp, _ := doJSON(t, srv, tc.method, tc.path, super, tc.body, true); resp.StatusCode != 400 {
			t.Fatalf("%s 应 400: %d", tc.name, resp.StatusCode)
		}
	}
}
