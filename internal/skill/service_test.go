package skill

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"siptrace/internal/store"
)

func newService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "skill.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return NewService(st), st
}

func TestBootstrapOnceAndDefaultEffective(t *testing.T) {
	svc, st := newService(t)
	if err := svc.Bootstrap(100, "system"); err != nil {
		t.Fatal(err)
	}
	if err := svc.Bootstrap(200, "system"); err != nil { // 幂等：不重复建版本
		t.Fatal(err)
	}
	row, ok, err := st.GetSkill(ScopeGlobal)
	if err != nil || !ok || row.CurrentVersion != 1 || !row.Enabled {
		t.Fatalf("全局记录应为内置 v1 且启用: %+v ok=%v err=%v", row, ok, err)
	}
	if rows, _ := svc.Versions(ScopeGlobal); len(rows) != 1 {
		t.Fatalf("二次 Bootstrap 不应新增版本: %+v", rows)
	}
	sk, ok, err := Effective(st, "demo") // 项目未覆盖 → 全局
	if err != nil || !ok || sk.Scope != ScopeGlobal || sk.Version != 1 || sk.Content != BuiltinDefault {
		t.Fatalf("有效 Skill 应为全局内置 v1: %+v ok=%v err=%v", sk, ok, err)
	}
}

func TestProjectOverrideAndInheritance(t *testing.T) {
	svc, st := newService(t)
	svc.Bootstrap(100, "system")
	v, err := svc.Save("project:demo", "项目手册 v1", "首次", "admin", 200)
	if err != nil || v != 1 {
		t.Fatalf("项目首个版本应为 1: v=%d err=%v", v, err)
	}
	sk, ok, _ := Effective(st, "demo")
	if !ok || sk.Scope != "project:demo" || sk.Version != 1 || sk.Content != "项目手册 v1" {
		t.Fatalf("项目覆盖应优先: %+v ok=%v", sk, ok)
	}
	if sk, _, _ := Effective(st, "other"); sk.Scope != ScopeGlobal {
		t.Fatalf("其它项目不应受影响: %+v", sk)
	}
	// 停用项目记录 = 恢复继承全局。
	if err := svc.SetEnabled("project:demo", false, "admin", 300); err != nil {
		t.Fatal(err)
	}
	if sk, _, _ := Effective(st, "demo"); sk.Scope != ScopeGlobal {
		t.Fatalf("停用项目记录后应继承全局: %+v", sk)
	}
	// 再次保存：重新启用，版本递增到 2。
	if v, err := svc.Save("project:demo", "项目手册 v2", "", "admin", 400); err != nil || v != 2 {
		t.Fatalf("再次保存应为 v2: v=%d err=%v", v, err)
	}
	if sk, _, _ := Effective(st, "demo"); sk.Scope != "project:demo" || sk.Version != 2 {
		t.Fatalf("再次保存后项目版本应生效: %+v", sk)
	}
	// 全局停用：未覆盖的项目无 Skill；已覆盖的项目不受影响。
	if err := svc.SetEnabled(ScopeGlobal, false, "admin", 500); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := Effective(st, "other"); err != nil || ok {
		t.Fatalf("全局停用且项目未覆盖应无 Skill: ok=%v err=%v", ok, err)
	}
	if _, ok, _ := Effective(st, "demo"); !ok {
		t.Fatal("项目已覆盖时全局停用不应影响项目")
	}
}

func TestRestoreAndResetBuiltin(t *testing.T) {
	svc, st := newService(t)
	svc.Bootstrap(100, "system")
	if _, err := svc.Save(ScopeGlobal, "改过的手册", "编辑", "admin", 200); err != nil {
		t.Fatal(err)
	}
	n, err := svc.Restore(ScopeGlobal, 1, "admin", 300) // 回滚到内置 v1
	if err != nil || n != 3 {
		t.Fatalf("回滚应生成 v3: n=%d err=%v", n, err)
	}
	sk, _, _ := Effective(st, "")
	if sk.Version != 3 || sk.Content != BuiltinDefault {
		t.Fatalf("回滚后有效版本应为 v3 且内容为内置: %+v", sk)
	}
	rows, _ := svc.Versions(ScopeGlobal)
	if len(rows) != 3 || rows[0].Version != 3 || rows[0].Note != "回滚自 v1" {
		t.Fatalf("版本历史应记录回滚备注: %+v", rows)
	}
	if _, err := svc.Restore(ScopeGlobal, 99, "admin", 300); !errors.Is(err, ErrVersionNotFound) {
		t.Fatalf("不存在的版本应 ErrVersionNotFound，got %v", err)
	}
	m, err := svc.ResetBuiltin(ScopeGlobal, "admin", 400)
	if err != nil || m != 4 {
		t.Fatalf("恢复内置默认应为 v4: m=%d err=%v", m, err)
	}
	sk, _, _ = Effective(st, "")
	if sk.Version != 4 || sk.Content != BuiltinDefault {
		t.Fatalf("恢复内置默认后有效版本错误: %+v", sk)
	}
}

func TestSaveValidationAndScope(t *testing.T) {
	svc, _ := newService(t)
	if _, err := svc.Save(ScopeGlobal, "  \n\t ", "", "admin", 1); !errors.Is(err, ErrEmptyContent) {
		t.Fatalf("空内容应拒绝，got %v", err)
	}
	if _, err := svc.Save(ScopeGlobal, strings.Repeat("a", MaxContentBytes+1), "", "admin", 1); !errors.Is(err, ErrContentTooLarge) {
		t.Fatalf("超限内容应拒绝，got %v", err)
	}
	for _, bad := range []string{"", "project:", "project:bad name!", "tenant:x"} {
		if _, err := svc.Save(bad, "x", "", "admin", 1); !errors.Is(err, ErrInvalidScope) {
			t.Fatalf("作用域 %q 应非法，got %v", bad, err)
		}
	}
	// CRLF 归一为 LF：不同平台的管理页保存同一份内容得到同一版本内容。
	if _, err := svc.Save(ScopeGlobal, "a\r\nb\r\n", "", "admin", 1); err != nil {
		t.Fatal(err)
	}
	v, ok, err := svc.Version(ScopeGlobal, 1)
	if err != nil || !ok || v.Content != "a\nb\n" {
		t.Fatalf("内容应归一为 LF: %q ok=%v err=%v", v.Content, ok, err)
	}
	// 停用不存在的作用域：明确报错。
	if err := svc.SetEnabled("project:nope", false, "admin", 1); !errors.Is(err, ErrScopeNotFound) {
		t.Fatalf("无记录的作用域应 ErrScopeNotFound，got %v", err)
	}
}

func TestParseScope(t *testing.T) {
	if p, err := ParseScope("global"); err != nil || p != "" {
		t.Fatalf("global 应解析为空项目: %q %v", p, err)
	}
	if p, err := ParseScope("project:demo"); err != nil || p != "demo" {
		t.Fatalf("project:demo 应解析出 demo: %q %v", p, err)
	}
	if _, err := ParseScope("Project:demo"); !errors.Is(err, ErrInvalidScope) {
		t.Fatalf("作用域大小写敏感，got %v", err)
	}
	if ScopeOf("") != ScopeGlobal || ScopeOf("demo") != "project:demo" {
		t.Fatalf("ScopeOf 结果错误: %q %q", ScopeOf(""), ScopeOf("demo"))
	}
}

// TestBootstrapUpgradesBuiltin 存量部署升级（M13）：global 当前版本内容与旧版
// 快照链（builtinV0=M7.3 初版 / builtinV1=M12.3 版）一致且从未人工修改 → 自动
// 写入新版本（note=内置默认升级）；已是新版或人工定制过 → 不动。
// 快照必须 LF 行尾：Save 写库路径统一 CRLF→LF，快照带 CRLF 会使比对永远失败
// （M14 实验室部署踩过——builtin.go 经 Windows 检出变 CRLF，raw string 随之带）。
func TestBootstrapUpgradesBuiltin(t *testing.T) {
	if strings.Contains(builtinV0, "\r\n") || strings.Contains(builtinV1, "\r\n") {
		t.Fatal("内置快照必须 LF 行尾（检出 CRLF 时 Bootstrap 字节比对会失败）")
	}
	// 新部署：无记录 → 直接写当前内置默认（内容即 BuiltinDefault）。
	svc, st := newService(t)
	if err := svc.Bootstrap(100, "system"); err != nil {
		t.Fatal(err)
	}
	sk, ok, _ := Effective(st, "")
	if !ok || sk.Version != 1 || sk.Content != BuiltinDefault {
		t.Fatalf("新部署应为 v1 内置默认: %+v ok=%v", sk, ok)
	}
	// 二次 Bootstrap：已是新版 → 不新增版本。
	if err := svc.Bootstrap(150, "system"); err != nil {
		t.Fatal(err)
	}
	if rows, _ := svc.Versions(ScopeGlobal); len(rows) != 1 {
		t.Fatalf("已升级后 Bootstrap 不应新增版本: %+v", rows)
	}

	// 存量部署两档快照都走一遍升级：
	for name, legacy := range map[string]string{"M7.3初版": builtinV0, "M12.3版": builtinV1} {
		svc2, st2 := newService(t)
		if _, err := svc2.Save(ScopeGlobal, legacy, "内置默认", "system", 100); err != nil {
			t.Fatal(err)
		}
		if err := svc2.Bootstrap(200, "system"); err != nil {
			t.Fatal(err)
		}
		sk2, ok, _ := Effective(st2, "")
		if !ok || sk2.Version != 2 || sk2.Content != BuiltinDefault {
			t.Fatalf("%s 旧版内置应升级到 v2: %+v ok=%v", name, sk2, ok)
		}
		rows, _ := svc2.Versions(ScopeGlobal)
		if len(rows) != 2 || rows[0].Note != "内置默认升级（M13）" {
			t.Fatalf("%s 升级应生成新版本并记 note: %+v", name, rows)
		}
		// 升级后再 Bootstrap：不动。
		if err := svc2.Bootstrap(250, "system"); err != nil {
			t.Fatal(err)
		}
		if rows, _ := svc2.Versions(ScopeGlobal); len(rows) != 2 {
			t.Fatalf("%s 升级后 Bootstrap 不应再新增版本: %+v", name, rows)
		}
	}

	// 人工定制过（内容不在快照链）→ Bootstrap 不动。
	svc3, st3 := newService(t)
	if _, err := svc3.Save(ScopeGlobal, "运营方自定义手册", "编辑", "admin", 100); err != nil {
		t.Fatal(err)
	}
	if err := svc3.Bootstrap(200, "system"); err != nil {
		t.Fatal(err)
	}
	sk3, _, _ := Effective(st3, "")
	if sk3.Content != "运营方自定义手册" {
		t.Fatalf("人工定制不应被 Bootstrap 覆盖: %+v", sk3)
	}
}
