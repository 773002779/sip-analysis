package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/store"
)

func adminServer(t *testing.T) (*httptest.Server, *auth.Service, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := auth.NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, Options{Admin: svc}))
	t.Cleanup(srv.Close)
	return srv, svc, pw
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
