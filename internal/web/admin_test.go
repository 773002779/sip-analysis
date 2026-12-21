package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
)

// adminServer 建默认配置（会话 12 小时、未配置主密钥）的管理台测试服务。
func adminServer(t *testing.T) (*httptest.Server, *auth.Service, string) {
	t.Helper()
	return adminServerWithConfig(t, config.ServerConfig{Admin: config.AdminConfig{SessionHours: 12}})
}

func doJSON(t *testing.T, srv *httptest.Server, method, path, token string, body any, csrf bool) (*http.Response, map[string]any) {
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
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	return resp, out
}

func loginAdmin(t *testing.T, srv *httptest.Server, user, pw string) string {
	t.Helper()
	_, out := doJSON(t, srv, "POST", "/api/admin/login", "", map[string]string{"username": user, "password": pw}, false)
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("登录 %s 失败: %v", user, out)
	}
	return tok
}

func TestAdminLoginFlow(t *testing.T) {
	srv, _, pw := adminServer(t)
	// 无 CSRF 头的登录允许（登录接口豁免）。
	resp, out := doJSON(t, srv, "POST", "/api/admin/login", "", map[string]string{"username": "admin", "password": pw}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("登录失败: %d %v", resp.StatusCode, out)
	}
	token, _ := out["token"].(string)
	if token == "" {
		t.Fatalf("登录响应缺少 token: %v", out)
	}
	if out["mustChange"] != true {
		t.Fatalf("首启账号应要求改密: %v", out)
	}
	// 检查登录 Set-Cookie 属性。
	cookies := resp.Cookies()
	var foundCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "siptrace_admin" {
			foundCookie = c
			break
		}
	}
	if foundCookie == nil || !foundCookie.HttpOnly || foundCookie.SameSite != http.SameSiteLaxMode || foundCookie.Path != "/" {
		t.Fatalf("会话 cookie 属性不符合预期: %+v", foundCookie)
	}
	// 改密。
	resp, out = doJSON(t, srv, "POST", "/api/admin/password", token,
		map[string]string{"oldPassword": pw, "newPassword": "new-password-1"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d %v", resp.StatusCode, out)
	}
	// 改密后可用；非 GET 缺 CSRF 头 403。
	resp, out = doJSON(t, srv, "GET", "/api/admin/me", token, nil, false)
	if resp.StatusCode != 200 || out["username"] != "admin" || out["mustChange"] != false {
		t.Fatalf("me 失败: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/logout", token, nil, false)
	if resp.StatusCode != 403 {
		t.Fatalf("缺 CSRF 头应 403: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, srv, "POST", "/api/admin/logout", token, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("登出失败: %d", resp.StatusCode)
	}
}

func TestAdminRequiresLogin(t *testing.T) {
	srv, _, _ := adminServer(t)
	resp, _ := doJSON(t, srv, "GET", "/api/admin/me", "", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("未登录应 401，got %d", resp.StatusCode)
	}
}

func TestAdminLoginErrors(t *testing.T) {
	srv, _, pw := adminServer(t)
	// 请求体不是合法 JSON -> 400。
	req, err := http.NewRequest("POST", srv.URL+"/api/admin/login", strings.NewReader("not-json"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var badOut map[string]any
	json.NewDecoder(resp.Body).Decode(&badOut)
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("非 JSON 请求体应 400，got %d %v", resp.StatusCode, badOut)
	}

	// 密码错误 -> 401 且文案为「用户名或密码错误」。
	resp, out := doJSON(t, srv, "POST", "/api/admin/login", "",
		map[string]string{"username": "admin", "password": "wrong-password"}, false)
	if resp.StatusCode != 401 || out["error"] != "用户名或密码错误" {
		t.Fatalf("密码错误应 401 且文案正确，got %d %v", resp.StatusCode, out)
	}

	// 用户不存在 -> 401 且文案一致（不泄露账号状态）。
	resp, out = doJSON(t, srv, "POST", "/api/admin/login", "",
		map[string]string{"username": "no-such-user", "password": "wrong-password"}, false)
	if resp.StatusCode != 401 || out["error"] != "用户名或密码错误" {
		t.Fatalf("用户不存在应 401 且文案一致，got %d %v", resp.StatusCode, out)
	}

	// 超过 1MB 的请求体 -> 400。
	hugeBody := `{"username":"admin","password":"` + strings.Repeat("a", (1<<20)+16) + `"}`
	req, err = http.NewRequest("POST", srv.URL+"/api/admin/login", strings.NewReader(hugeBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("超过 1MB 的登录请求体应 400，got %d", resp.StatusCode)
	}

	// 改密接口：非 JSON 与原密码错误 -> 400。
	tok := loginAdmin(t, srv, "admin", pw)
	req, err = http.NewRequest("POST", srv.URL+"/api/admin/password", strings.NewReader("not-json"))
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: tok})
	req.Header.Set("X-Requested-With", "siptrace-admin")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("改密非 JSON 请求体应 400，got %d", resp.StatusCode)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/password", tok,
		map[string]string{"oldPassword": "wrong-old-password", "newPassword": "new-password-1"}, true)
	if resp.StatusCode != 400 || out["error"] != "原密码错误" {
		t.Fatalf("原密码错误应 400 且文案正确，got %d %v", resp.StatusCode, out)
	}
}

// TestAdminAuthGate 直接验证 adminAuth 中间件：未登录 401、非 GET 缺 CSRF 头 403、
// must_change 时除 me/password/logout 外一律 403、改密后放行并注入管理员。
func TestAdminAuthGate(t *testing.T) {
	srv, svc, pw := adminServer(t)
	tok := loginAdmin(t, srv, "admin", pw)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /probe", adminAuth(svc, func(w http.ResponseWriter, r *http.Request) {
		a, _ := adminFrom(r)
		adminJSON(w, http.StatusOK, map[string]any{"user": a.Username})
	}))
	mux.HandleFunc("POST /probe", adminAuth(svc, func(w http.ResponseWriter, r *http.Request) {
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	psrv := httptest.NewServer(mux)
	defer psrv.Close()
	do := func(method string, cookie bool, csrf bool) int {
		req, _ := http.NewRequest(method, psrv.URL+"/probe", nil)
		if cookie {
			req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: tok})
		}
		if csrf {
			req.Header.Set("X-Requested-With", "siptrace-admin")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := do("GET", false, false); code != 401 {
		t.Fatalf("未登录应 401，got %d", code)
	}
	if code := do("POST", true, false); code != 403 {
		t.Fatalf("非 GET 缺 CSRF 头应 403，got %d", code)
	}
	if code := do("GET", true, false); code != 403 {
		t.Fatalf("must_change 时受保护接口应 403，got %d", code)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", tok,
		map[string]string{"oldPassword": pw, "newPassword": "new-password-1"}, true); resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d", resp.StatusCode)
	}
	if code := do("GET", true, false); code != 200 {
		t.Fatalf("改密后应放行，got %d", code)
	}
	if code := do("POST", true, true); code != 200 {
		t.Fatalf("带 CSRF 头的写请求应放行，got %d", code)
	}
	// 登出后同一 token 失效。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/logout", tok, nil, true); resp.StatusCode != 200 {
		t.Fatalf("登出失败: %d", resp.StatusCode)
	}
	if code := do("GET", true, false); code != 401 {
		t.Fatalf("登出后应 401，got %d", code)
	}
}

// TestAdminLoginCookieAttributes 登录下发的 cookie 必须带 HttpOnly / SameSite=Lax /
// Path=/ 与会话时长的 Max-Age；明文 HTTP 不加 Secure，反代声明 https 时加。
func TestAdminLoginCookieAttributes(t *testing.T) {
	srv, _, pw := adminServer(t)
	body := strings.NewReader(`{"username":"admin","password":"` + pw + `"}`)
	resp, err := http.Post(srv.URL+"/api/admin/login", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cs := resp.Cookies()
	if len(cs) != 1 || cs[0].Name != "siptrace_admin" || cs[0].Value == "" {
		t.Fatalf("登录应下发 siptrace_admin cookie: %+v", cs)
	}
	ck := cs[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.MaxAge != 12*3600 || ck.Secure {
		t.Fatalf("cookie 属性错误: HttpOnly=%v SameSite=%v Path=%q MaxAge=%d Secure=%v",
			ck.HttpOnly, ck.SameSite, ck.Path, ck.MaxAge, ck.Secure)
	}
	req, _ := http.NewRequest("POST", srv.URL+"/api/admin/login",
		strings.NewReader(`{"username":"admin","password":"`+pw+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Proto", "https")
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if cs := r2.Cookies(); len(cs) != 1 || !cs[0].Secure {
		t.Fatalf("反代声明 https 时 cookie 应带 Secure: %+v", cs)
	}
}

// TestAdminLoginRateLimitedAndBadPassword 5 次密码错误后第 6 次 429；改密时原密码错误 400。
func TestAdminLoginRateLimitedAndBadPassword(t *testing.T) {
	srv, _, _ := adminServer(t)
	for i := 0; i < 6; i++ {
		resp, out := doJSON(t, srv, "POST", "/api/admin/login", "",
			map[string]string{"username": "admin", "password": "wrong-password"}, false)
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("第 %d 次登录: %d want %d (%v)", i+1, resp.StatusCode, want, out)
		}
	}
	srv2, _, pw := adminServer(t)
	tok := loginAdmin(t, srv2, "admin", pw)
	if resp, out := doJSON(t, srv2, "POST", "/api/admin/password", tok,
		map[string]string{"oldPassword": "not-the-password", "newPassword": "new-password-1"}, true); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("原密码错误应 400: %d %v", resp.StatusCode, out)
	}
}

func TestAdminAccountsAPI(t *testing.T) {
	srv, svc, pw := adminServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	// 改密解除 must_change。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d", resp.StatusCode)
	}
	resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	pmTok := loginAdmin(t, srv, "pm", "project-pass-1")
	// 新建账号 must_change=1：改密前中间件一律 403（见 TestAdminAuthGate），先改密再验权限。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", pmTok,
		map[string]string{"oldPassword": "project-pass-1", "newPassword": "project-pass-21"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员改密失败: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, srv, "GET", "/api/admin/admins", pmTok, nil, false)
	if resp.StatusCode != 404 {
		t.Fatalf("项目管理员不应访问账号列表: %d", resp.StatusCode)
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/projects", super, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("项目列表失败: %d %v", resp.StatusCode, out)
	}
	id := int64(outAdmins(t, srv, super)[1]["id"].(float64))
	resp, _ = doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(id)+"/disable", super, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("停用失败: %d", resp.StatusCode)
	}
	if _, ok, _ := svc.Session(pmTok, time.Now()); ok {
		t.Fatal("停用后会话应失效")
	}
}

func outAdmins(t *testing.T, srv *httptest.Server, token string) []map[string]any {
	t.Helper()
	resp, err := http.NewRequest("GET", srv.URL+"/api/admin/admins", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: token})
	r, err := http.DefaultClient.Do(resp)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out struct {
		Admins []map[string]any `json:"admins"`
	}
	json.NewDecoder(r.Body).Decode(&out)
	return out.Admins
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// TestAdminAccountsPermissionMatrix 匿名 401；项目管理员访问超管接口 404；
// 超管不能删除超管（400，带中文说明）；停用不存在的账号 404。
func TestAdminAccountsPermissionMatrix(t *testing.T) {
	srv, _, pw := adminServer(t)
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/projects", "", nil, false); resp.StatusCode != 401 {
		t.Fatalf("未登录应 401: %d", resp.StatusCode)
	}
	super := loginAdmin(t, srv, "admin", pw)
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d", resp.StatusCode)
	}
	if resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1"}, true); resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	pmTok := loginAdmin(t, srv, "pm", "project-pass-1")
	// 新建账号 must_change=1：改密前中间件一律 403（见 TestAdminAuthGate），先改密再验权限。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", pmTok,
		map[string]string{"oldPassword": "project-pass-1", "newPassword": "project-pass-21"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员改密失败: %d", resp.StatusCode)
	}
	// 审计接口对项目管理员开放（仅限自己项目），在用例末尾单独验证，不在此 404 矩阵内。
	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/admin/admins"},
		{"GET", "/api/admin/projects"},
		{"DELETE", "/api/admin/admins/1"},
	} {
		if resp, _ := doJSON(t, srv, tc.method, tc.path, pmTok, nil, true); resp.StatusCode != 404 {
			t.Fatalf("项目管理员 %s %s 应 404: %d", tc.method, tc.path, resp.StatusCode)
		}
	}
	superID := int64(outAdmins(t, srv, super)[0]["id"].(float64))
	resp, out := doJSON(t, srv, "DELETE", "/api/admin/admins/"+itoa(superID), super, nil, true)
	if resp.StatusCode != 400 || !strings.Contains(out["error"].(string), "超级管理员") {
		t.Fatalf("不能删除超级管理员: %d %v", resp.StatusCode, out)
	}
	resp, _ = doJSON(t, srv, "POST", "/api/admin/admins/9999/disable", super, nil, true)
	if resp.StatusCode != 404 {
		t.Fatalf("停用不存在的账号应 404: %d", resp.StatusCode)
	}
	// 审计：项目管理员只看到自己项目的记录。
	if resp, out := doJSON(t, srv, "GET", "/api/admin/audit?project=other", pmTok, nil, false); resp.StatusCode != 200 {
		t.Fatalf("审计查询失败: %d %v", resp.StatusCode, out)
	} else {
		for _, a := range out["audit"].([]any) {
			if p := a.(map[string]any)["project"]; p != "" && p != "demo" {
				t.Fatalf("项目管理员不应看到其它项目审计: %v", a)
			}
		}
	}
}

// TestAdminAccountsLifecycle 覆盖上面两个用例未触达的分支：重置密码（返回新密码、旧会话失效、
// 重新 must_change、目标不存在 404、路径 id 非法 404）、停用最后一个超级管理员 400、
// 启停对会话与登录的影响、删除项目管理员。
func TestAdminAccountsLifecycle(t *testing.T) {
	srv, svc, pw := adminServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d", resp.StatusCode)
	}
	if resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1"}, true); resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	pmID := int64(outAdmins(t, srv, super)[1]["id"].(float64))
	pmTok := loginAdmin(t, srv, "pm", "project-pass-1")

	// 重置密码：返回新密码，旧会话失效，新密码可登录且重新要求改密。
	resp, out := doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(pmID)+"/reset-password", super, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("重置密码失败: %d %v", resp.StatusCode, out)
	}
	newPw, _ := out["password"].(string)
	if len(newPw) < 10 {
		t.Fatalf("重置密码应返回新密码: %v", out)
	}
	if _, ok, _ := svc.Session(pmTok, time.Now()); ok {
		t.Fatal("重置密码后旧会话应失效")
	}
	pmTok = loginAdmin(t, srv, "pm", newPw)
	if resp, out := doJSON(t, srv, "GET", "/api/admin/me", pmTok, nil, false); resp.StatusCode != 200 || out["mustChange"] != true {
		t.Fatalf("重置密码后应重新要求改密: %d %v", resp.StatusCode, out)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/admins/9999/reset-password", super, nil, true); resp.StatusCode != 404 {
		t.Fatalf("重置不存在的账号应 404: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/admins/abc/disable", super, nil, true); resp.StatusCode != 404 {
		t.Fatalf("路径 id 非法应 404: %d", resp.StatusCode)
	}

	// 最后一个超级管理员不能停用：400 + 中文说明。
	superID := int64(outAdmins(t, srv, super)[0]["id"].(float64))
	if resp, out := doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(superID)+"/disable", super, nil, true); resp.StatusCode != 400 ||
		!strings.Contains(out["error"].(string), "最后一个超级管理员") {
		t.Fatalf("不能停用最后一个超级管理员: %d %v", resp.StatusCode, out)
	}

	// 停用：会话失效、登录被拒；启用后恢复。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(pmID)+"/disable", super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("停用失败: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "GET", "/api/admin/me", pmTok, nil, false); resp.StatusCode != 401 {
		t.Fatalf("停用后会话应失效: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/login", "",
		map[string]string{"username": "pm", "password": newPw}, false); resp.StatusCode != 401 {
		t.Fatalf("停用账号不应登录: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(pmID)+"/enable", super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("启用失败: %d", resp.StatusCode)
	}
	if outAdmins(t, srv, super)[1]["disabled"] != false {
		t.Fatal("启用后 disabled 应为 false")
	}
	pmTok = loginAdmin(t, srv, "pm", newPw)

	// 删除：会话失效、账号消失、不能再登录；重复删除 404。
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/admins/"+itoa(pmID), super, nil, true); resp.StatusCode != 200 {
		t.Fatalf("删除失败: %d", resp.StatusCode)
	}
	if _, ok, _ := svc.Session(pmTok, time.Now()); ok {
		t.Fatal("删除后会话应失效")
	}
	if n := len(outAdmins(t, srv, super)); n != 1 {
		t.Fatalf("删除后应只剩 1 个账号，got %d", n)
	}
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/login", "",
		map[string]string{"username": "pm", "password": newPw}, false); resp.StatusCode != 401 {
		t.Fatalf("已删除账号不应登录: %d", resp.StatusCode)
	}
	if resp, _ := doJSON(t, srv, "DELETE", "/api/admin/admins/"+itoa(pmID), super, nil, true); resp.StatusCode != 404 {
		t.Fatalf("删除不存在的账号应 404: %d", resp.StatusCode)
	}
}

// TestAdminAuditProjectScope 项目管理员的审计查询被强制限定在自己项目：库里
// 有其它项目的记录、且请求显式传 project=other，也看不到其它项目；超管可按项目过滤。
func TestAdminAuditProjectScope(t *testing.T) {
	srv, _, pw := adminServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d", resp.StatusCode)
	}
	for _, p := range []string{"demo", "other"} { // 两个项目各留一条 admin.create 审计
		if resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
			map[string]string{"username": "pm-" + p, "project": p, "password": "project-pass-1"}, true); resp.StatusCode != 200 {
			t.Fatalf("创建 %s 管理员失败: %d %v", p, resp.StatusCode, out)
		}
	}
	pmTok := loginAdmin(t, srv, "pm-demo", "project-pass-1")
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", pmTok,
		map[string]string{"oldPassword": "project-pass-1", "newPassword": "project-pass-2"}, true); resp.StatusCode != 200 {
		t.Fatalf("项目管理员改密失败: %d", resp.StatusCode)
	}
	resp, out := doJSON(t, srv, "GET", "/api/admin/audit?project=other", pmTok, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("审计查询失败: %d %v", resp.StatusCode, out)
	}
	rows := out["audit"].([]any)
	if len(rows) == 0 {
		t.Fatal("项目管理员应至少看到本项目的审计记录")
	}
	for _, a := range rows {
		if p := a.(map[string]any)["project"]; p != "demo" {
			t.Fatalf("项目管理员只应看到本项目审计，发现 project=%v: %v", p, a)
		}
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/audit?project=other", super, nil, false)
	rows = out["audit"].([]any)
	if resp.StatusCode != 200 || len(rows) == 0 {
		t.Fatalf("超管按项目过滤应能看到 other 的审计: %d %v", resp.StatusCode, out)
	}
	for _, a := range rows {
		if p := a.(map[string]any)["project"]; p != "other" {
			t.Fatalf("超管按项目过滤后不应出现其它项目: %v", a)
		}
	}
}

// TestAdminCreateAdminBodyLimit 创建账号的请求体上限 1MB：请求体本身合法、只是多了一个
// 超长字段（没有上限时会 200），超限 400 且不建号。
func TestAdminCreateAdminBodyLimit(t *testing.T) {
	srv, _, pw := adminServer(t)
	super := superLogin(t, srv, pw)
	code, _ := doRaw(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1",
			"pad": strings.Repeat("a", (1<<20)+16)}, true)
	if code != 400 {
		t.Fatalf("超过 1MB 的建号请求体应 400，got %d", code)
	}
	for _, a := range outAdmins(t, srv, super) {
		if a["username"] == "pm" {
			t.Fatal("超限请求不得建号")
		}
	}
}
