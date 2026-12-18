package store

import "testing"

func TestAdminCRUDAndSessions(t *testing.T) {
	st := openTestStore(t)
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", MustChange: true, CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	a, ok, err := st.AdminByUsername("admin")
	if err != nil || !ok || a.ID != id || a.Role != "super" || !a.MustChange {
		t.Fatalf("读取管理员错误: %+v ok=%v err=%v", a, ok, err)
	}
	if n, err := st.CountEnabledSupers(); err != nil || n != 1 {
		t.Fatalf("超级管理员计数错误: %d err=%v", n, err)
	}
	if err := st.CreateSession(SessionRow{TokenHash: "th", AdminID: id, ExpiresAt: 100}); err != nil {
		t.Fatal(err)
	}
	s, adm, ok, err := st.SessionByHash("th")
	if err != nil || !ok || s.AdminID != id || adm.Username != "admin" {
		t.Fatalf("会话读取错误: %+v %+v ok=%v err=%v", s, adm, ok, err)
	}
	if err := st.DeleteExpiredSessions(200); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.SessionByHash("th"); ok {
		t.Fatal("过期会话应被清理")
	}
	if err := st.DeleteAdmin(id); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.AdminByUsername("admin"); ok {
		t.Fatal("删除后不应再读到管理员")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	st := openTestStore(t)
	if _, ok, err := st.GetSetting("global", "ai"); err != nil || ok {
		t.Fatalf("空设置应 ok=false: ok=%v err=%v", ok, err)
	}
	if err := st.PutSetting("project:demo", "retention_days", "30", "admin", 1); err != nil {
		t.Fatal(err)
	}
	v, ok, err := st.GetSetting("project:demo", "retention_days")
	if err != nil || !ok || v != "30" {
		t.Fatalf("设置读取错误: %q ok=%v err=%v", v, ok, err)
	}
	if err := st.DeleteSetting("project:demo", "retention_days"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetSetting("project:demo", "retention_days"); ok {
		t.Fatal("删除后不应再读到设置")
	}
}

func TestAuditWriteAndList(t *testing.T) {
	st := openTestStore(t)
	for _, row := range []AuditRow{
		{AdminID: 1, Username: "a", Project: "demo", Action: "login", CreatedAt: 1},
		{AdminID: 2, Username: "b", Project: "test", Action: "settings.save", CreatedAt: 2},
	} {
		if err := st.WriteAudit(row); err != nil {
			t.Fatal(err)
		}
	}
	all, err := st.ListAudit("", 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("审计列表错误: %+v err=%v", all, err)
	}
	demo, err := st.ListAudit("demo", 10)
	if err != nil || len(demo) != 1 || demo[0].Action != "login" {
		t.Fatalf("按项目过滤错误: %+v err=%v", demo, err)
	}
}
