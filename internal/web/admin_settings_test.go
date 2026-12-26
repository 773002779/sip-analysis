package web

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/store"
)

// testMasterKey 是 64 位十六进制的 AES-256 主密钥。
const testMasterKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// settingsConfig 返回带 AI 默认值、保留 7 天、已配置主密钥的服务端配置。
func settingsConfig() config.ServerConfig {
	return config.ServerConfig{RetentionDays: 7,
		AI: config.AIConfig{Enabled: boolPtr(false), BaseURL: "http://yaml/v1", Model: "yaml-model",
			TimeoutMs: 20000, MaxTokens: 1200, Trigger: "uncovered"},
		Admin: config.AdminConfig{SessionHours: 12, MasterKey: testMasterKey}}
}

// newAdminTestEnv 建临时库、按 cfg 构造认证服务（主密钥等）并首启建号；cfg 同时
// 作为 ServerConfig 传给 Web 层；tweak 用于补充 Web 选项（如 RetentionChanged）。
func newAdminTestEnv(t *testing.T, cfg config.ServerConfig, tweak ...func(*Options)) (*httptest.Server, *store.Store, *auth.Service, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := auth.NewService(st, cfg.Admin)
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Admin: svc, ServerConfig: cfg}
	for _, f := range tweak {
		f(&o)
	}
	srv := httptest.NewServer(New(st, o))
	t.Cleanup(srv.Close)
	return srv, st, svc, pw
}

// adminServerWithConfig 与 adminServer 相同，但按 cfg 构造认证服务与 Web 层的 ServerConfig。
func adminServerWithConfig(t *testing.T, cfg config.ServerConfig, tweak ...func(*Options)) (*httptest.Server, *auth.Service, string) {
	t.Helper()
	srv, _, svc, pw := newAdminTestEnv(t, cfg, tweak...)
	return srv, svc, pw
}

// doRaw 发请求并返回状态码与原始响应体（用于断言响应体不含明文 Key / 密文）。
func doRaw(t *testing.T, srv *httptest.Server, method, path, token string, body any, csrf bool) (int, string) {
	t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, err := http.NewRequest(method, srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: token})
	}
	if csrf {
		req.Header.Set("X-Requested-With", "siptrace-admin")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(raw)
}

// superLogin 以首启账号登录并改密（解除 must_change），返回会话 token。
func superLogin(t *testing.T, srv *httptest.Server, pw string) string {
	t.Helper()
	tok := loginAdmin(t, srv, "admin", pw)
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", tok,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d %v", resp.StatusCode, out)
	}
	return tok
}

// newProjectAdmin 由超管创建项目管理员并完成首次改密，返回其会话 token。
func newProjectAdmin(t *testing.T, srv *httptest.Server, super, username, project string) string {
	t.Helper()
	if resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": username, "project": project, "password": "project-pass-1"}, true); resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	tok := loginAdmin(t, srv, username, "project-pass-1")
	if resp, out := doJSON(t, srv, "POST", "/api/admin/password", tok,
		map[string]string{"oldPassword": "project-pass-1", "newPassword": "project-pass-21"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员改密失败: %d %v", resp.StatusCode, out)
	}
	return tok
}

// getSettings 读项目设置并返回响应对象。
func getSettings(t *testing.T, srv *httptest.Server, token, path string) map[string]any {
	t.Helper()
	resp, out := doJSON(t, srv, "GET", path, token, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("读取设置失败 %s: %d %v", path, resp.StatusCode, out)
	}
	return out
}

func boolPtr(b bool) *bool { return &b }

// TestAdminSettingsAndSecret 超管保存项目保留天数与加密模型 Key 后读回：响应只含
// apiKeySet 与末 4 位掩码，整个响应体不含明文也不含密文；库里只有密文；审计只记
// api_key_set；删除后 apiKeySet=false；未配置主密钥时保存 Key 返回 400。
func TestAdminSettingsAndSecret(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, settingsConfig())
	super := superLogin(t, srv, pw)
	resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/retention", super,
		map[string]any{"project": "demo", "days": 30}, true)
	if resp.StatusCode != 200 || out["retentionDays"].(float64) != 30 {
		t.Fatalf("保存保留天数失败: %d %v", resp.StatusCode, out)
	}
	const plain = "sk-test-1234abcd"
	resp, out = doJSON(t, srv, "PUT", "/api/admin/settings/ai-key", super,
		map[string]string{"project": "demo", "apiKey": plain}, true)
	if resp.StatusCode != 200 || out["apiKeySet"] != true {
		t.Fatalf("保存密钥失败: %d %v", resp.StatusCode, out)
	}
	// 保存 AI 覆盖：base_url 可能夹带凭据，审计只记改了哪些字段、不记值。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/ai", super,
		map[string]any{"project": "demo", "ai": map[string]any{"model": "proj-model",
			"base_url": "http://user:cred-1234@10.0.0.9/v1"}}, true); resp.StatusCode != 200 {
		t.Fatalf("保存 AI 配置失败: %d %v", resp.StatusCode, out)
	}
	code, raw := doRaw(t, srv, "GET", "/api/admin/settings?project=demo", super, nil, false)
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("设置响应不是 JSON: %v %q", err, raw)
	}
	if code != 200 || got["apiKeySet"] != true || got["retentionDays"].(float64) != 30 || got["project"] != "demo" {
		t.Fatalf("设置读取错误: %d %v", code, got)
	}
	if got["apiKeyMasked"] != "****abcd" || got["masterKeyConfigured"] != true {
		t.Fatalf("密钥掩码/主密钥标记错误: %v", got)
	}
	if strings.Contains(raw, plain) || strings.Contains(raw, "enc:v1:") {
		t.Fatalf("响应泄露明文或密文: %q", raw)
	}
	// 库里只有密文。
	enc, ok, err := st.GetSetting("project:demo", "ai_key")
	if err != nil || !ok || !strings.HasPrefix(enc, "enc:v1:") || strings.Contains(enc, plain) {
		t.Fatalf("库中应只存密文: ok=%v enc=%q err=%v", ok, enc, err)
	}
	// 审计记录了密钥录入，但 detail 只有 api_key_set，不含明文。
	_, raw = doRaw(t, srv, "GET", "/api/admin/audit?project=demo", super, nil, false)
	var audit struct {
		Audit []map[string]any `json:"audit"`
	}
	if err := json.Unmarshal([]byte(raw), &audit); err != nil {
		t.Fatalf("审计响应不是 JSON: %v %q", err, raw)
	}
	var sawKey, sawRetention, sawAI bool
	for _, row := range audit.Audit {
		switch row["action"] {
		case "settings.ai_key":
			sawKey = row["detail"] == `{"api_key_set":true}`
		case "settings.retention":
			sawRetention = row["detail"] == `{"days":30}`
		case "settings.ai":
			sawAI = row["detail"] == `{"fields":["base_url","model"]}`
		}
	}
	if !sawKey || !sawRetention || !sawAI {
		t.Fatalf("审计应记录密钥录入、保留天数修改与 AI 配置保存: %s", raw)
	}
	if strings.Contains(raw, plain) || strings.Contains(raw, "enc:v1:") ||
		strings.Contains(raw, "cred-1234") || strings.Contains(raw, "proj-model") {
		t.Fatalf("审计泄露明文、密文或 AI 配置取值: %q", raw)
	}
	// 清除后 apiKeySet=false、掩码为空，审计记 api_key_set=false。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/settings/ai-key?project=demo", super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("删除密钥失败: %d", resp.StatusCode)
	}
	if _, ok, _ := st.GetSetting("project:demo", "ai_key"); ok {
		t.Fatal("删除后库里不应再有密钥")
	}
	code, raw = doRaw(t, srv, "GET", "/api/admin/settings?project=demo", super, nil, false)
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("设置响应不是 JSON: %v %q", err, raw)
	}
	if code != 200 || got["apiKeySet"] != false || got["apiKeyMasked"] != "" {
		t.Fatalf("清除后应无密钥: %d %v", code, got)
	}
	_, raw = doRaw(t, srv, "GET", "/api/admin/audit?project=demo", super, nil, false)
	if !strings.Contains(raw, `"action":"settings.ai_key.clear"`) || !strings.Contains(raw, `\"api_key_set\":false`) {
		t.Fatalf("审计应记录密钥清除: %s", raw)
	}

	// 未配置主密钥：保存 Key 400；仍可读写非密钥参数。
	srv2, _, _, pw2 := newAdminTestEnv(t, config.ServerConfig{Admin: config.AdminConfig{SessionHours: 12}})
	super2 := superLogin(t, srv2, pw2)
	resp, out = doJSON(t, srv2, "PUT", "/api/admin/settings/ai-key", super2,
		map[string]string{"apiKey": "sk-x"}, true)
	if resp.StatusCode != 400 || !strings.Contains(out["error"].(string), "master_key") {
		t.Fatalf("未配置主密钥应 400: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv2, "PUT", "/api/admin/settings/retention", super2,
		map[string]any{"project": "demo", "days": 3}, true); resp.StatusCode != 200 {
		t.Fatalf("未配置主密钥不应影响保留天数: %d", resp.StatusCode)
	}
	if got := getSettings(t, srv2, super2, "/api/admin/settings?project=demo"); got["masterKeyConfigured"] != false ||
		got["apiKeySet"] != false || got["retentionDays"].(float64) != 3 {
		t.Fatalf("未配置主密钥时的设置读取错误: %v", got)
	}
}

// TestAdminSettingsKeyUndecryptable 主密钥更换后库中旧密文解密失败：GET 仍 200，
// apiKeySet=true 但掩码为空（该密钥视为未配置），响应体不含密文；重新录入后恢复。
func TestAdminSettingsKeyUndecryptable(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, settingsConfig())
	other, err := config.ParseMasterKey("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := auth.EncryptSecret(other, "sk-old-key-9999")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting("project:demo", "ai_key", enc, "x", 1); err != nil {
		t.Fatal(err)
	}
	super := superLogin(t, srv, pw)
	code, raw := doRaw(t, srv, "GET", "/api/admin/settings?project=demo", super, nil, false)
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("设置响应不是 JSON: %v %q", err, raw)
	}
	if code != 200 || got["apiKeySet"] != true || got["apiKeyMasked"] != "" {
		t.Fatalf("解密失败的密钥应视为未配置: %d %v", code, got)
	}
	if strings.Contains(raw, "enc:v1:") || strings.Contains(raw, "sk-old-key-9999") {
		t.Fatalf("响应泄露明文或密文: %q", raw)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/ai-key", super,
		map[string]string{"project": "demo", "apiKey": "sk-new-key-8888"}, true); resp.StatusCode != 200 {
		t.Fatalf("重新录入密钥失败: %d", resp.StatusCode)
	}
	if got := getSettings(t, srv, super, "/api/admin/settings?project=demo"); got["apiKeyMasked"] != "****8888" {
		t.Fatalf("重新录入后掩码错误: %v", got)
	}
}

// TestAdminSettingsPermissions 权限矩阵：每条路由匿名 401、缺 CSRF 头 403；项目管理员
// 越权 404，缺省 project 落到自己项目而不是全局；超管对单项目接口必须显式带 project
// （400）；非法参数 400。
func TestAdminSettingsPermissions(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, settingsConfig())
	routes := []struct{ method, path string }{
		{"GET", "/api/admin/settings?project=demo"},
		{"PUT", "/api/admin/settings/retention"},
		{"PUT", "/api/admin/settings/ai"},
		{"PUT", "/api/admin/settings/ai-key"},
		{"DELETE", "/api/admin/settings/ai-key?project=demo"},
	}
	for _, rt := range routes {
		var body any
		if rt.method != "GET" {
			body = map[string]any{}
		}
		if resp, _ := doJSON(t, srv, rt.method, rt.path, "", body, rt.method != "GET"); resp.StatusCode != 401 {
			t.Fatalf("匿名 %s %s 应 401: %d", rt.method, rt.path, resp.StatusCode)
		}
	}
	super := superLogin(t, srv, pw)
	for _, rt := range routes {
		if rt.method == "GET" {
			continue
		}
		if resp, _ := doJSON(t, srv, rt.method, rt.path, super, map[string]any{}, false); resp.StatusCode != 403 {
			t.Fatalf("缺 CSRF 头 %s %s 应 403: %d", rt.method, rt.path, resp.StatusCode)
		}
	}
	pm := newProjectAdmin(t, srv, super, "pm", "demo")
	// 项目管理员越权：显式带其它项目 → 404。
	other := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/admin/settings?project=other", nil},
		{"PUT", "/api/admin/settings/retention", map[string]any{"project": "other", "days": 3}},
		{"PUT", "/api/admin/settings/ai", map[string]any{"project": "other", "ai": map[string]any{"model": "x"}}},
		{"PUT", "/api/admin/settings/ai-key", map[string]any{"project": "other", "apiKey": "sk-other"}},
		{"DELETE", "/api/admin/settings/ai-key?project=other", nil},
	}
	for _, rt := range other {
		if resp, out := doJSON(t, srv, rt.method, rt.path, pm, rt.body, rt.method != "GET"); resp.StatusCode != 404 {
			t.Fatalf("项目管理员 %s %s 应 404: %d %v", rt.method, rt.path, resp.StatusCode, out)
		}
	}
	if v, ok, _ := st.GetSetting("project:other", "ai_key"); ok || v != "" {
		t.Fatal("越权请求不得写入其它项目")
	}
	// 项目管理员缺省 project：落到自己项目，绝不触碰全局。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/ai", pm,
		map[string]any{"ai": map[string]any{"model": "pm-model"}}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员保存 AI 配置失败: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/retention", pm,
		map[string]any{"days": 9}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员保存保留天数失败: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/ai-key", pm,
		map[string]string{"apiKey": "sk-pm-key-2222"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员保存密钥失败: %d", resp.StatusCode)
	}
	if got := getSettings(t, srv, pm, "/api/admin/settings"); got["project"] != "demo" ||
		got["retentionDays"].(float64) != 9 || got["apiKeyMasked"] != "****2222" {
		t.Fatalf("项目管理员缺省 project 应读到本项目设置: %v", got)
	}
	for _, key := range []string{"ai", "ai_key"} {
		if _, ok, _ := st.GetSetting("global", key); ok {
			t.Fatalf("项目管理员不得写入全局 %s", key)
		}
	}
	if v, ok, _ := st.GetSetting("project:demo", "retention_days"); !ok || v != "9" {
		t.Fatalf("项目保留天数未落库: ok=%v v=%q", ok, v)
	}
	// 项目管理员清除缺省 project 的密钥：只清自己的，全局密钥仍在并继续生效。
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/ai-key", super,
		map[string]string{"apiKey": "sk-global-1111"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管保存全局密钥失败: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/settings/ai-key", pm, nil, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员清除密钥失败: %d", resp.StatusCode)
	}
	if _, ok, _ := st.GetSetting("project:demo", "ai_key"); ok {
		t.Fatal("清除后项目密钥应已删除")
	}
	if _, ok, _ := st.GetSetting("global", "ai_key"); !ok {
		t.Fatal("项目管理员清除密钥不得影响全局密钥")
	}
	if got := getSettings(t, srv, pm, "/api/admin/settings?project=demo"); got["apiKeySet"] != true ||
		got["apiKeyMasked"] != "****1111" {
		t.Fatalf("项目密钥清除后应回落全局密钥: %v", got)
	}
	// 超管清除全局密钥后，项目不再有可用密钥。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/settings/ai-key", super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("超管清除全局密钥失败: %d", resp.StatusCode)
	}
	if _, ok, _ := st.GetSetting("global", "ai_key"); ok {
		t.Fatal("清除后全局密钥应已删除")
	}
	if got := getSettings(t, srv, super, "/api/admin/settings?project=demo"); got["apiKeySet"] != false {
		t.Fatalf("清除全局密钥后项目应无密钥: %v", got)
	}

	// 超管对单项目接口必须显式带 project。
	for _, rt := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/admin/settings", nil},
		{"PUT", "/api/admin/settings/retention", map[string]any{"days": 3}},
	} {
		if resp, out := doJSON(t, srv, rt.method, rt.path, super, rt.body, rt.method != "GET"); resp.StatusCode != 400 {
			t.Fatalf("超管 %s %s 缺 project 应 400: %d %v", rt.method, rt.path, resp.StatusCode, out)
		}
	}
	// 非法参数。
	bad := []struct {
		name, method, path string
		body               any
		want               string
	}{
		{"保留天数为 0", "PUT", "/api/admin/settings/retention", map[string]any{"project": "demo", "days": 0}, "days"},
		{"保留天数为负", "PUT", "/api/admin/settings/retention", map[string]any{"project": "demo", "days": -1}, "days"},
		{"保留天数过大", "PUT", "/api/admin/settings/retention", map[string]any{"project": "demo", "days": settings.MaxRetentionDays + 1}, "days"},
		{"保留天数不是整数", "PUT", "/api/admin/settings/retention", map[string]any{"project": "demo", "days": "7"}, ""},
		{"请求体不是 JSON", "PUT", "/api/admin/settings/retention", nil, ""},
		{"缺少 ai 对象", "PUT", "/api/admin/settings/ai", map[string]any{"project": "demo", "model": "x"}, "ai"},
		{"trigger 非法", "PUT", "/api/admin/settings/ai", map[string]any{"project": "demo", "ai": map[string]any{"trigger": "sometimes"}}, "trigger"},
		{"base_url 非 http", "PUT", "/api/admin/settings/ai", map[string]any{"project": "demo", "ai": map[string]any{"base_url": "ftp://x/v1"}}, "base_url"},
		{"timeout 越界", "PUT", "/api/admin/settings/ai", map[string]any{"project": "demo", "ai": map[string]any{"timeout_ms": 300001}}, "timeout_ms"},
		{"apiKey 为空", "PUT", "/api/admin/settings/ai-key", map[string]any{"project": "demo", "apiKey": "  "}, "apiKey"},
		{"项目名非法", "GET", "/api/admin/settings?project=bad%2Fname", nil, "project"},
	}
	for _, tc := range bad {
		if tc.name == "请求体不是 JSON" {
			req, err := http.NewRequest("PUT", srv.URL+tc.path, strings.NewReader("not-json"))
			if err != nil {
				t.Fatal(err)
			}
			req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: super})
			req.Header.Set("X-Requested-With", "siptrace-admin")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatalf("%s 应 400: %d", tc.name, resp.StatusCode)
			}
			continue
		}
		resp, out := doJSON(t, srv, tc.method, tc.path, super, tc.body, tc.method != "GET")
		if resp.StatusCode != 400 {
			t.Fatalf("%s 应 400: %d %v", tc.name, resp.StatusCode, out)
		}
		if tc.want != "" && !strings.Contains(out["error"].(string), tc.want) {
			t.Fatalf("%s 的错误说明应提到 %s: %v", tc.name, tc.want, out)
		}
	}
	if v, ok, _ := st.GetSetting("project:demo", "retention_days"); !ok || v != "9" {
		t.Fatalf("非法请求不得改动已保存的保留天数: ok=%v v=%q", ok, v)
	}
	// 字段写在了顶层（缺少 ai 对象）不得被当成「空覆盖」而清掉项目已有的 AI 覆盖。
	if v, ok, _ := st.GetSetting("project:demo", "ai"); !ok || !strings.Contains(v, "pm-model") {
		t.Fatalf("非法请求不得改动已保存的 AI 覆盖: ok=%v v=%q", ok, v)
	}
}

// TestAdminSettingsAIGlobalAndProject 超管可改全局 AI（project 为空）；项目只覆盖
// 显式设置的字段，其余继承全局；aiSource 标明每个字段来自哪一层；其它项目不受影响。
func TestAdminSettingsAIGlobalAndProject(t *testing.T) {
	srv, _, _, pw := newAdminTestEnv(t, settingsConfig())
	super := superLogin(t, srv, pw)
	allYAML := map[string]string{"enabled": "yaml", "baseUrl": "yaml", "apiFormat": "yaml", "model": "yaml", "timeoutMs": "yaml",
		"maxTokens": "yaml", "temperature": "yaml", "trigger": "yaml",
		"tokenLimitDay": "yaml", "tokenLimitWeek": "yaml", "tokenLimitMonth": "yaml"}
	check := func(project string, wantAI map[string]any, wantSrc map[string]string) {
		t.Helper()
		got := getSettings(t, srv, super, "/api/admin/settings?project="+project)
		if got["project"] != project || got["retentionDays"].(float64) != 7 {
			t.Fatalf("project/retentionDays 错误: %v", got)
		}
		ai, _ := got["ai"].(map[string]any)
		for k, v := range wantAI {
			if ai[k] != v {
				t.Fatalf("project=%s ai.%s 应为 %v，got %v（全部: %v）", project, k, v, ai[k], got)
			}
		}
		if len(ai) != len(wantAI) {
			t.Fatalf("ai 对象字段数不符（不得夹带 apiKey 等）: %v", got)
		}
		src, _ := got["aiSource"].(map[string]any)
		if len(src) != len(wantSrc) {
			t.Fatalf("aiSource 字段数不符: %v", got)
		}
		for k, v := range wantSrc {
			if src[k] != v {
				t.Fatalf("project=%s aiSource.%s 应为 %s，got %v", project, k, v, src[k])
			}
		}
	}
	// 初始：全部取 YAML 默认值。
	check("demo", map[string]any{"enabled": false, "baseUrl": "http://yaml/v1", "apiFormat": "openai", "model": "yaml-model",
		"timeoutMs": float64(20000), "maxTokens": float64(1200), "temperature": float64(0), "trigger": "uncovered",
		"tokenLimitDay": float64(0), "tokenLimitWeek": float64(0), "tokenLimitMonth": float64(0)}, allYAML)
	// 全局覆盖：只改显式给出的字段。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/ai", super,
		map[string]any{"ai": map[string]any{"enabled": true, "base_url": "http://global/v1"}}, true); resp.StatusCode != 200 {
		t.Fatalf("保存全局 AI 配置失败: %d %v", resp.StatusCode, out)
	}
	src := map[string]string{}
	for k, v := range allYAML {
		src[k] = v
	}
	src["enabled"], src["baseUrl"] = "global", "global"
	check("demo", map[string]any{"enabled": true, "baseUrl": "http://global/v1", "apiFormat": "openai", "model": "yaml-model",
		"timeoutMs": float64(20000), "maxTokens": float64(1200), "temperature": float64(0), "trigger": "uncovered",
		"tokenLimitDay": float64(0), "tokenLimitWeek": float64(0), "tokenLimitMonth": float64(0)}, src)
	// 项目覆盖：显式字段取项目值（含显式零值），其余继承全局。
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/ai", super,
		map[string]any{"project": "demo", "ai": map[string]any{"model": "proj-model", "timeout_ms": 30000,
			"max_tokens": 800, "temperature": 0, "trigger": "manual", "token_limit_day": 5000}}, true); resp.StatusCode != 200 {
		t.Fatalf("保存项目 AI 配置失败: %d %v", resp.StatusCode, out)
	}
	want := map[string]any{"enabled": true, "baseUrl": "http://global/v1", "apiFormat": "openai", "model": "proj-model",
		"timeoutMs": float64(30000), "maxTokens": float64(800), "temperature": float64(0), "trigger": "manual",
		"tokenLimitDay": float64(5000), "tokenLimitWeek": float64(0), "tokenLimitMonth": float64(0)}
	src["model"], src["timeoutMs"], src["maxTokens"], src["temperature"], src["trigger"], src["tokenLimitDay"] =
		"project", "project", "project", "project", "project", "project"
	check("demo", want, src)
	// 其它项目只继承全局。
	otherAI := map[string]any{"enabled": true, "baseUrl": "http://global/v1", "apiFormat": "openai", "model": "yaml-model",
		"timeoutMs": float64(20000), "maxTokens": float64(1200), "temperature": float64(0), "trigger": "uncovered",
		"tokenLimitDay": float64(0), "tokenLimitWeek": float64(0), "tokenLimitMonth": float64(0)}
	otherSrc := map[string]string{}
	for k, v := range allYAML {
		otherSrc[k] = v
	}
	otherSrc["enabled"], otherSrc["baseUrl"] = "global", "global"
	check("other", otherAI, otherSrc)
}

// TestAdminSettingsRetentionCallback 保存保留天数成功后触发一次 RetentionChanged；
// 保存失败不触发；未配置回调时正常工作。
func TestAdminSettingsRetentionCallback(t *testing.T) {
	called := 0
	srv, _, _, pw := newAdminTestEnv(t, settingsConfig(), func(o *Options) {
		o.RetentionChanged = func() { called++ }
	})
	super := superLogin(t, srv, pw)
	if resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/retention", super,
		map[string]any{"project": "demo", "days": 30}, true); resp.StatusCode != 200 {
		t.Fatalf("保存保留天数失败: %d %v", resp.StatusCode, out)
	}
	if called != 1 {
		t.Fatalf("保存成功后应触发一次清理回调，got %d", called)
	}
	for _, days := range []int{0, settings.MaxRetentionDays + 1} {
		if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/retention", super,
			map[string]any{"project": "demo", "days": days}, true); resp.StatusCode != 400 {
			t.Fatalf("days=%d 应 400: %d", days, resp.StatusCode)
		}
	}
	if resp, _ := doJSON(t, srv, "PUT", "/api/admin/settings/retention", super,
		map[string]any{"project": "", "days": 3}, true); resp.StatusCode != 400 {
		t.Fatalf("缺 project 应 400: %d", resp.StatusCode)
	}
	if called != 1 {
		t.Fatalf("保存失败不应触发清理回调，got %d", called)
	}
	// 未配置回调（默认）不 panic。
	srv2, _, _, pw2 := newAdminTestEnv(t, settingsConfig())
	super2 := superLogin(t, srv2, pw2)
	if resp, _ := doJSON(t, srv2, "PUT", "/api/admin/settings/retention", super2,
		map[string]any{"project": "demo", "days": 3}, true); resp.StatusCode != 200 {
		t.Fatalf("未配置回调时保存应成功: %d", resp.StatusCode)
	}
}

// TestAdminSettingsBodyLimit 设置接口的请求体上限 1MB：请求体本身合法、只是多了
// 一个超长字段（没有上限时会 200），超限一律 400 且不落库。
func TestAdminSettingsBodyLimit(t *testing.T) {
	srv, st, _, pw := newAdminTestEnv(t, settingsConfig())
	super := superLogin(t, srv, pw)
	pad := strings.Repeat("a", (1<<20)+16)
	for path, body := range map[string]map[string]any{
		"/api/admin/settings/retention": {"project": "demo", "days": 3, "pad": pad},
		"/api/admin/settings/ai":        {"project": "demo", "ai": map[string]any{"model": "m"}, "pad": pad},
		"/api/admin/settings/ai-key":    {"project": "demo", "apiKey": "sk-pad", "pad": pad},
	} {
		code, raw := doRaw(t, srv, "PUT", path, super, body, true)
		if code != 400 {
			t.Fatalf("%s 超过 1MB 的请求体应 400，got %d %s", path, code, raw)
		}
	}
	for _, key := range []string{"retention_days", "ai", "ai_key"} {
		if _, ok, _ := st.GetSetting("project:demo", key); ok {
			t.Fatalf("超限请求不得写入 %s", key)
		}
	}
}

// TestAdminTestAI 可用性测试：表单当前值（未保存）直接测试；ok=false 时返回
// 具体报错；成功响应带模型名与样例回复；密钥不出现在任何响应里。
func TestAdminTestAI(t *testing.T) {
	var hits int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte(`{"choices":[{"message":{"content":"OK"}}]}`))
	}))
	defer mock.Close()
	srv, _, _, pw := newAdminTestEnv(t, settingsConfig())
	super := superLogin(t, srv, pw)

	// 表单值直传（不必先保存配置）：应按请求里的 base_url/model 测试。
	resp, out := doJSON(t, srv, "POST", "/api/admin/settings/ai-test", super,
		map[string]any{"project": "demo", "baseUrl": mock.URL, "apiFormat": "openai",
			"model": "probe-model", "apiKey": "sk-live-key", "maxTokens": 32}, true)
	if resp.StatusCode != 200 || out["ok"] != true {
		t.Fatalf("测试应成功: %d %v", resp.StatusCode, out)
	}
	if out["model"] != "probe-model" || out["sample"] != "OK" {
		t.Fatalf("应回显模型与样例回复: %v", out)
	}
	if out["latencyMs"] == nil {
		t.Fatalf("应带延迟: %v", out)
	}

	// 失败端点：具体报错透传（ok=false + error）。
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":{"message":"invalid api key"}}`, http.StatusUnauthorized)
	}))
	defer bad.Close()
	resp, out = doJSON(t, srv, "POST", "/api/admin/settings/ai-test", super,
		map[string]any{"project": "demo", "baseUrl": bad.URL, "model": "m", "apiKey": "wrong"}, true)
	if resp.StatusCode != 200 || out["ok"] != false {
		t.Fatalf("失败测试也应 200+ok=false: %d %v", resp.StatusCode, out)
	}
	if s, _ := out["error"].(string); !strings.Contains(s, "invalid api key") && !strings.Contains(s, "401") {
		t.Fatalf("应透传具体报错: %v", out)
	}

	// 400 分支用 YAML 无地址的配置验证：地址/模型全空 → 引导填写（不发外呼）。
	emptyCfg := settingsConfig()
	emptyCfg.AI.BaseURL = ""
	emptyCfg.AI.Model = ""
	emptySrv, _, _, emptyPw := newAdminTestEnv(t, emptyCfg)
	emptySuper := superLogin(t, emptySrv, emptyPw)
	resp, out = doJSON(t, emptySrv, "POST", "/api/admin/settings/ai-test", emptySuper,
		map[string]any{"project": "demo"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("缺地址/模型应 400: %d %v", resp.StatusCode, out)
	}

	// 审计只有 ok 布尔，不含 Key 明文。
	_, raw := doRaw(t, srv, "GET", "/api/admin/audit?project=demo", super, nil, false)
	if strings.Contains(raw, "sk-live-key") || strings.Contains(raw, "wrong") {
		t.Fatalf("审计不得包含 Key: %q", raw)
	}
	if !strings.Contains(raw, "settings.ai_test") {
		t.Fatalf("审计应记录 settings.ai_test: %q", raw)
	}
	if hits != 1 { // 失败端点的调用不计数（bad 是另一个 server）
		t.Fatalf("mock 应被调用一次: %d", hits)
	}
}
