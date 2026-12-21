package store

import (
	"path/filepath"
	"testing"
)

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

// TestAdminDisabledInvalidatesSessions 锁定 SessionByHash 的“禁用即无效”语义：
// 只校验会话存在不够，停用账号后必须 ok=false。
func TestAdminDisabledInvalidatesSessions(t *testing.T) {
	st := openTestStore(t)
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(SessionRow{TokenHash: "th", AdminID: id, ExpiresAt: 1 << 40}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := st.SessionByHash("th"); err != nil || !ok {
		t.Fatalf("停用前会话应有效: ok=%v err=%v", ok, err)
	}
	if err := st.SetAdminDisabled(id, true); err != nil {
		t.Fatal(err)
	}
	if n, err := st.CountEnabledSupers(); err != nil || n != 0 {
		t.Fatalf("停用后可用超管计数应为 0: %d err=%v", n, err)
	}
	if _, _, ok, err := st.SessionByHash("th"); err != nil || ok {
		t.Fatalf("停用后会话应无效: ok=%v err=%v", ok, err)
	}
}

// TestDeleteAdminCascadesSessions 锁定 DeleteAdmin 连带删除该管理员的会话，
// 且会话必须尚未过期（否则 DeleteExpiredSessions 会先清掉，测不到级联）。
func TestDeleteAdminCascadesSessions(t *testing.T) {
	st := openTestStore(t)
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := st.CreateAdmin(AdminRow{Username: "ops", PasswordHash: "h", Role: "project", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []SessionRow{
		{TokenHash: "s1", AdminID: id, ExpiresAt: 1 << 40},
		{TokenHash: "s2", AdminID: id, ExpiresAt: 1 << 40},
		{TokenHash: "keep", AdminID: otherID, ExpiresAt: 1 << 40},
	} {
		if err := st.CreateSession(r); err != nil {
			t.Fatal(err)
		}
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM admin_sessions"); n != 3 {
		t.Fatalf("前置会话数应为 3: %d", n)
	}
	if err := st.DeleteAdmin(id); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.SessionByHash("s1"); ok {
		t.Fatal("删除账号后其会话不应仍有效")
	}
	if _, _, ok, _ := st.SessionByHash("s2"); ok {
		t.Fatal("删除账号后其会话不应仍有效")
	}
	// 只允许留下另一个管理员的 keep 会话。
	if n := countRows(t, st, "SELECT COUNT(*) FROM admin_sessions"); n != 1 {
		t.Fatalf("级联删除后应只剩 1 条会话: %d", n)
	}
	if _, _, ok, err := st.SessionByHash("keep"); err != nil || !ok {
		t.Fatalf("其它管理员会话不应被删: ok=%v err=%v", ok, err)
	}
}

// TestDeleteExpiredSessionsBoundary 锁定 expires_at<=now 的边界：
// 恰好等于 now 应删除，now+1 应保留。
func TestDeleteExpiredSessionsBoundary(t *testing.T) {
	st := openTestStore(t)
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range []SessionRow{
		{TokenHash: "at-now", AdminID: id, ExpiresAt: 100},
		{TokenHash: "just-after", AdminID: id, ExpiresAt: 101},
	} {
		if err := st.CreateSession(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.DeleteExpiredSessions(100); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.SessionByHash("at-now"); ok {
		t.Fatal("expires_at==now 的会话应被删除")
	}
	if _, _, ok, err := st.SessionByHash("just-after"); err != nil || !ok {
		t.Fatalf("expires_at==now+1 的会话应保留: ok=%v err=%v", ok, err)
	}
}

// TestPutSettingOverwrite 锁定 UPSERT 覆盖：同 scope/key 二次写入读到新值，
// 且 updated_at/updated_by 一并更新、不新增行。
func TestPutSettingOverwrite(t *testing.T) {
	st := openTestStore(t)
	if err := st.PutSetting("global", "retention_days", "30", "admin", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSetting("global", "retention_days", "7", "ops", 200); err != nil {
		t.Fatal(err)
	}
	v, ok, err := st.GetSetting("global", "retention_days")
	if err != nil || !ok || v != "7" {
		t.Fatalf("覆盖后应读到新值: %q ok=%v err=%v", v, ok, err)
	}
	var gotV, by string
	var at int64
	if err := st.db.QueryRow("SELECT value,updated_at,updated_by FROM settings WHERE scope=? AND key=?",
		"global", "retention_days").Scan(&gotV, &at, &by); err != nil {
		t.Fatal(err)
	}
	if at != 200 || by != "ops" {
		t.Fatalf("覆盖后 updated_at/updated_by 应更新: at=%d by=%q", at, by)
	}
	if n := countRows(t, st, "SELECT COUNT(*) FROM settings"); n != 1 {
		t.Fatalf("覆盖不应新增行: %d", n)
	}
}

// TestListAuditLimitsAndInjection 锁定 limit 回落（<=0 与 >1000 → 200）、
// id DESC 顺序，以及 project 过滤参数化（注入串按字面匹配）。
func TestListAuditLimitsAndInjection(t *testing.T) {
	t.Run("顺序与非法 limit 回落", func(t *testing.T) {
		st := openTestStore(t)
		for i, action := range []string{"first", "second"} {
			if err := st.WriteAudit(AuditRow{AdminID: int64(i + 1), Project: "demo", Action: action, CreatedAt: int64(i + 1)}); err != nil {
				t.Fatal(err)
			}
		}
		for _, limit := range []int{0, -5} {
			rows, err := st.ListAudit("", limit)
			if err != nil || len(rows) != 2 {
				t.Fatalf("limit=%d 应回落且返回 2 条: %+v err=%v", limit, rows, err)
			}
			if rows[0].Action != "second" || rows[1].Action != "first" {
				t.Fatalf("limit=%d 应按 id DESC 排序: %+v", limit, rows)
			}
		}
		rows, err := st.ListAudit("", 1)
		if err != nil || len(rows) != 1 || rows[0].Action != "second" {
			t.Fatalf("limit=1 应只返回最新一条: %+v err=%v", rows, err)
		}
	})

	t.Run("超上限回落 200", func(t *testing.T) {
		st := openTestStore(t)
		for i := 1; i <= 205; i++ {
			if err := st.WriteAudit(AuditRow{Project: "demo", Action: "act", CreatedAt: int64(i)}); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := st.ListAudit("", 5000)
		if err != nil || len(rows) != 200 {
			t.Fatalf("limit>1000 应回落 200: len=%d err=%v", len(rows), err)
		}
		all, err := st.ListAudit("", 1000)
		if err != nil || len(all) != 205 {
			t.Fatalf("limit=1000 应返回全部 205 条: len=%d err=%v", len(all), err)
		}
	})

	t.Run("project 过滤参数化", func(t *testing.T) {
		st := openTestStore(t)
		if err := st.WriteAudit(AuditRow{Project: "demo", Action: "login", CreatedAt: 1}); err != nil {
			t.Fatal(err)
		}
		rows, err := st.ListAudit("x' OR '1'='1", 10)
		if err != nil {
			t.Fatalf("注入串不应报错: %v", err)
		}
		if len(rows) != 0 {
			t.Fatalf("注入串应按字面匹配返回空: %+v", rows)
		}
	})
}

// TestListProjectsFallback 锁定 display_name 为空串时回落到 name。
func TestListProjectsFallback(t *testing.T) {
	st := openTestStore(t)
	if err := st.EnsureProject("demo", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProjectMeta("demo", "", true); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListProjects()
	if err != nil || len(rows) != 1 {
		t.Fatalf("项目列表错误: %+v err=%v", rows, err)
	}
	if rows[0].DisplayName != "demo" || rows[0].Name != "demo" {
		t.Fatalf("display_name 空串应回落 name: %+v", rows[0])
	}
	if rows[0].CreatedAt != 100 || !rows[0].Enabled {
		t.Fatalf("项目元数据错误: %+v", rows[0])
	}
}

// TestListProjectsNullCreatedAt 覆盖 projects.created_at 为 NULL 的脏行：
// 一条 NULL 行不应让整个项目列表扫描失败（M3）。
func TestListProjectsNullCreatedAt(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.db.Exec("INSERT INTO projects(name,display_name,enabled,created_at) VALUES('legacy',NULL,1,NULL)"); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListProjects()
	if err != nil {
		t.Fatalf("created_at 为 NULL 不应导致整表报错: %v", err)
	}
	if len(rows) != 1 || rows[0].Name != "legacy" || rows[0].DisplayName != "legacy" || rows[0].CreatedAt != 0 {
		t.Fatalf("NULL created_at 行应按 0 列出: %+v", rows)
	}
}

// TestOpenTwiceIdempotent 锁定同一库文件二次 Open 不报错且数据保留。
func TestOpenTwiceIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "twice.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("二次 Open 不应报错: %v", err)
	}
	t.Cleanup(func() { st2.Close() })
	if a, ok, err := st2.AdminByID(id); err != nil || !ok || a.Username != "admin" {
		t.Fatalf("二次 Open 后数据应保留: %+v ok=%v err=%v", a, ok, err)
	}
}
