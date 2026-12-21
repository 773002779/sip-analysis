package auth

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func newServiceWith(t *testing.T, cfg config.AdminConfig) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := NewService(st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

func newService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	return newServiceWith(t, config.AdminConfig{SessionHours: 12})
}

func TestBootstrapCreatesSuperAdminOnce(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, created, err := svc.Bootstrap(now)
	if err != nil || !created || len(pw) != 16 {
		t.Fatalf("首次引导错误: %q created=%v err=%v", pw, created, err)
	}
	a, ok, _ := st.AdminByUsername("admin")
	if !ok || a.Role != "super" || !a.MustChange || !VerifyPassword(a.PasswordHash, pw) {
		t.Fatalf("超级管理员创建错误: %+v", a)
	}
	if _, created, err := svc.Bootstrap(now); err != nil || created {
		t.Fatalf("二次引导不应重复创建: created=%v err=%v", created, err)
	}
}

func TestLoginSessionLogoutAndRateLimit(t *testing.T) {
	svc, _ := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	tok, admin, err := svc.Login("admin", pw, "1.1.1.1", "ua", now)
	if err != nil || tok == "" || admin.Username != "admin" {
		t.Fatalf("登录失败: %q %+v err=%v", tok, admin, err)
	}
	got, ok, err := svc.Session(tok, now.Add(time.Hour))
	if err != nil || !ok || got.ID != admin.ID {
		t.Fatalf("会话读取失败: %+v ok=%v err=%v", got, ok, err)
	}
	// 固定过期：恰好到期那一刻即失效（过期会话会被顺手删除）。
	if _, ok, _ := svc.Session(tok, now.Add(12*time.Hour)); ok {
		t.Fatal("到期时刻会话应失效")
	}
	if _, ok, _ := svc.Session(tok, now.Add(13*time.Hour)); ok {
		t.Fatal("过期会话不应有效")
	}
	// 重新登录后验证登出。
	tok, _, err = svc.Login("admin", pw, "1.1.1.1", "ua", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Logout(tok, "1.1.1.1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(2*time.Minute)); ok {
		t.Fatal("登出后会话应失效")
	}
	// 5 次失败后第 6 次限流。
	for i := 0; i < 5; i++ {
		if _, _, err := svc.Login("admin", "wrong-password", "2.2.2.2", "ua", now); err != ErrInvalidCredentials {
			t.Fatalf("第 %d 次失败应返回 ErrInvalidCredentials，got %v", i+1, err)
		}
	}
	if _, _, err := svc.Login("admin", pw, "2.2.2.2", "ua", now); err != ErrRateLimited {
		t.Fatalf("应被限流，got %v", err)
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	t1, admin, _ := svc.Login("admin", pw, "ip", "ua", now)
	t2, _, _ := svc.Login("admin", pw, "ip", "ua", now.Add(time.Minute))
	if err := svc.ChangePassword(admin, pw, "new-password-1", t1, "ip", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(t2, now.Add(3*time.Minute)); ok {
		t.Fatal("改密后其它会话应失效")
	}
	if _, ok, _ := svc.Session(t1, now.Add(3*time.Minute)); !ok {
		t.Fatal("当前会话应保留")
	}
	a, _, _ := st.AdminByUsername("admin")
	if a.MustChange {
		t.Fatal("改密后 must_change 应清除")
	}
	if _, _, err := svc.Login("admin", pw, "ip", "ua", now.Add(4*time.Minute)); err != ErrInvalidCredentials {
		t.Fatal("旧密码应失效")
	}
}

func TestCreateProjectAdminScopeAndDelete(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	_, super, _ := svc.Login("admin", pw, "ip", "ua", now)
	pa, err := svc.CreateAdmin(super, "pm-demo", "demo", "project-pass-1", "ip", now)
	if err != nil || pa.Role != "project" || pa.Project != "demo" || !pa.MustChange {
		t.Fatalf("创建项目管理员错误: %+v err=%v", pa, err)
	}
	// 创建项目管理员时项目自动登记（Bootstrap 已登记 default）。
	rows, _ := st.ListProjects()
	found := false
	for _, p := range rows {
		if p.Name == "demo" {
			found = true
		}
	}
	if !found {
		t.Fatalf("项目应自动登记: %+v", rows)
	}
	if _, err := svc.CreateAdmin(pa, "x", "demo", "project-pass-2", "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能创建账号，got %v", err)
	}
	if err := svc.SetDisabled(super, super.ID, true, "ip", now); err != ErrLastSuper {
		t.Fatalf("不能停用最后一个超级管理员，got %v", err)
	}
	if err := svc.DeleteAdmin(super, pa.ID, "ip", now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.AdminByUsername("pm-demo"); ok {
		t.Fatal("删除后账号仍存在")
	}
}

func TestServiceGuards(t *testing.T) {
	svc, _ := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	_, super, _ := svc.Login("admin", pw, "ip", "ua", now)

	// 不提供删除超级管理员；操作不存在的账号返回 ErrNotFound。
	if err := svc.DeleteAdmin(super, super.ID, "ip", now); !errors.Is(err, ErrForbidden) {
		t.Fatalf("不应允许删除超级管理员，got %v", err)
	}
	if err := svc.DeleteAdmin(super, 999, "ip", now); err != ErrNotFound {
		t.Fatalf("删除不存在的账号应 ErrNotFound，got %v", err)
	}
	if err := svc.SetDisabled(super, 999, true, "ip", now); err != ErrNotFound {
		t.Fatalf("停用不存在的账号应 ErrNotFound，got %v", err)
	}
	if _, err := svc.ResetPassword(super, 999, "ip", now); err != ErrNotFound {
		t.Fatalf("重置不存在的账号应 ErrNotFound，got %v", err)
	}

	// 用户名格式：2–32 个字符，字符集 [A-Za-z0-9._-]。
	for _, bad := range []string{"", "a", "has space", "名字", strings.Repeat("x", 33), "a/b"} {
		if _, err := svc.CreateAdmin(super, bad, "demo", "project-pass-1", "ip", now); err == nil {
			t.Fatalf("非法用户名 %q 应被拒绝", bad)
		}
	}
	pa, err := svc.CreateAdmin(super, "pm", "demo", "project-pass-1", "ip", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAdmin(super, "pm", "demo", "project-pass-1", "ip", now); err == nil {
		t.Fatal("重复用户名应被拒绝")
	}

	// 项目管理员不能做超管操作：创建/停用/重置/删除账号一律 ErrForbidden。
	if _, err := svc.CreateAdmin(pa, "x2", "demo", "project-pass-2", "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能创建账号，got %v", err)
	}
	if err := svc.SetDisabled(pa, super.ID, true, "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能停用账号，got %v", err)
	}
	if _, err := svc.ResetPassword(pa, super.ID, "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能重置密码，got %v", err)
	}
	if err := svc.DeleteAdmin(pa, super.ID, "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能删除账号，got %v", err)
	}

	// 停用后不能登录，且与密码错误同样处理（不泄露账号状态）。
	if err := svc.SetDisabled(super, pa.ID, true, "ip", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Login("pm", "project-pass-1", "ip", "ua", now); err != ErrInvalidCredentials {
		t.Fatalf("停用账号登录应 ErrInvalidCredentials，got %v", err)
	}
}

func TestLoginSuccessResetsFailureCount(t *testing.T) {
	svc, _ := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	for i := 0; i < 4; i++ {
		svc.Login("admin", "wrong-password", "3.3.3.3", "ua", now)
	}
	if _, _, err := svc.Login("admin", pw, "3.3.3.3", "ua", now); err != nil {
		t.Fatalf("成功登录不应被限流: %v", err)
	}
	// 成功后计数清零：再失败 4 次仍只是凭据错误，满 5 次后才进入限流。
	for i := 0; i < 5; i++ {
		if _, _, err := svc.Login("admin", "wrong-password", "3.3.3.3", "ua", now); err != ErrInvalidCredentials {
			t.Fatalf("成功登录后失败计数应清零，第 %d 次 got %v", i+1, err)
		}
	}
	if _, _, err := svc.Login("admin", pw, "3.3.3.3", "ua", now); err != ErrRateLimited {
		t.Fatalf("第 6 次应被限流，got %v", err)
	}
}

func TestLoginLimiterSweep(t *testing.T) {
	l := NewLoginLimiter()
	t0 := time.Unix(1000, 0)
	for i := 0; i < maxKeys; i++ {
		l.Fail(fmt.Sprintf("u%d|ip", i), t0)
	}
	if len(l.fails) != maxKeys {
		t.Fatalf("前置：%d 个 key", len(l.fails))
	}
	// 表满后再来一个失败：顺手清掉全部已过窗口的条目。
	l.Fail("late|ip", t0.Add(l.window+time.Second))
	if n := len(l.fails); n != 1 {
		t.Fatalf("表满时应清理过期条目，got %d", n)
	}
	if l.Blocked("u0|ip", t0.Add(l.window+time.Second)) {
		t.Fatal("窗口过后应自动解除")
	}
	for i := 0; i < 5; i++ {
		l.Fail("k|ip", t0)
	}
	if !l.Blocked("k|ip", t0) {
		t.Fatal("5 次失败后应限流")
	}
	l.Reset("k|ip")
	if l.Blocked("k|ip", t0) {
		t.Fatal("Reset 后不应限流")
	}
}

func TestServiceConfigAndKey(t *testing.T) {
	svc, _ := newService(t)
	if svc.MasterKeyConfigured() {
		t.Fatal("未配置主密钥时不应报告已配置")
	}
	if _, err := svc.EncryptKey("sk-1"); !errors.Is(err, ErrMasterKeyMissing) {
		t.Fatalf("未配置主密钥时保存 Key 应 ErrMasterKeyMissing，got %v", err)
	}
	if got, err := svc.DecryptKey(""); err != nil || got != "" {
		t.Fatalf("空密文应返回空串: %q %v", got, err)
	}
	// session_hours 非正数回落 12。
	svc, _ = newServiceWith(t, config.AdminConfig{})
	if svc.SessionHours() != 12 {
		t.Fatalf("默认会话时长应为 12 小时，got %d", svc.SessionHours())
	}
	// 合法主密钥：加密回环。
	svc, _ = newServiceWith(t, config.AdminConfig{SessionHours: 720, MasterKey: strings.Repeat("ab", 32)})
	if !svc.MasterKeyConfigured() || svc.SessionHours() != 720 {
		t.Fatalf("主密钥/会话时长解析错误: configured=%v hours=%d", svc.MasterKeyConfigured(), svc.SessionHours())
	}
	enc, err := svc.EncryptKey("sk-1")
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := svc.DecryptKey(enc); err != nil || plain != "sk-1" {
		t.Fatalf("密钥回环错误: %q %v", plain, err)
	}
	// 非法主密钥：构造失败（启动即报错，不静默忽略）。
	if _, err := NewService(nil, config.AdminConfig{MasterKey: "zz"}); err == nil {
		t.Fatal("非法主密钥应报错")
	}
}

func TestDisableInvalidatesSessionAndResetPassword(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	_, super, _ := svc.Login("admin", pw, "ip", "ua", now)
	pa, err := svc.CreateAdmin(super, "pm", "demo", "project-pass-1", "ip", now)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := svc.Login("pm", "project-pass-1", "ip", "ua", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(time.Minute)); !ok {
		t.Fatal("停用前会话应有效")
	}
	if err := svc.SetDisabled(super, pa.ID, true, "ip", now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(time.Minute)); ok {
		t.Fatal("停用后会话应失效")
	}
	if err := svc.SetDisabled(super, pa.ID, false, "ip", now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(time.Minute)); ok {
		t.Fatal("重新启用不应恢复旧会话")
	}
	// 重置密码：返回 16 位新密码、必须改密、旧密码失效、新密码可登录。
	// 重置密码前重新登录（持有一个有效会话）：重置后该会话失效。
	tok2, _, err := svc.Login("pm", "project-pass-1", "ip", "ua", now)
	if err != nil {
		t.Fatal(err)
	}
	np, err := svc.ResetPassword(super, pa.ID, "ip", now)
	if err != nil || len(np) != 16 {
		t.Fatalf("重置密码错误: %q err=%v", np, err)
	}
	if _, ok, _ := svc.Session(tok2, now.Add(time.Minute)); ok {
		t.Fatal("重置密码后会话应失效")
	}
	a, _, _ := st.AdminByUsername("pm")
	if !a.MustChange || !VerifyPassword(a.PasswordHash, np) {
		t.Fatalf("重置后应 must_change 且新密码生效: %+v", a)
	}
	if _, _, err := svc.Login("pm", "project-pass-1", "ip", "ua", now); err != ErrInvalidCredentials {
		t.Fatalf("旧密码应失效，got %v", err)
	}
	if _, _, err := svc.Login("pm", np, "ip", "ua", now); err != nil {
		t.Fatalf("新密码应可登录: %v", err)
	}
}

func TestLoginWritesAudit(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	if _, _, err := svc.Login("nobody", "secret-pw", "9.9.9.9", "ua", now); err != ErrInvalidCredentials {
		t.Fatalf("不存在的用户应 ErrInvalidCredentials，got %v", err)
	}
	if _, _, err := svc.Login("admin", pw, "9.9.9.9", "ua", now); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListAudit("", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[1].Action != "login.fail" || rows[1].Username != "nobody" ||
		rows[0].Action != "login.ok" || rows[0].Username != "admin" {
		t.Fatalf("登录成功/失败都应写审计: %+v", rows)
	}
	for _, r := range rows {
		if r.IP != "9.9.9.9" || r.Detail != "" {
			t.Fatalf("审计应记录来源 IP 且不含密码/详情: %+v", r)
		}
	}
}
