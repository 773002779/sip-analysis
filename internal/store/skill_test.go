package store

import (
	"database/sql"
	"errors"
	"testing"
)

func TestSkillVersionIncrementAndReenable(t *testing.T) {
	st := openTestStore(t)
	if v, err := st.SaveSkillVersion(SkillVersionRow{Scope: "global", Name: "global", Content: "v1", CreatedBy: "a", CreatedAt: 1}); err != nil || v != 1 {
		t.Fatalf("首个版本应为 1: v=%d err=%v", v, err)
	}
	if v, err := st.SaveSkillVersion(SkillVersionRow{Scope: "global", Content: "v2", CreatedBy: "a", CreatedAt: 2}); err != nil || v != 2 {
		t.Fatalf("第二个版本应为 2: v=%d err=%v", v, err)
	}
	row, ok, err := st.GetSkill("global")
	if err != nil || !ok || row.CurrentVersion != 2 || !row.Enabled || row.UpdatedBy != "a" || row.Name != "global" {
		t.Fatalf("作用域记录错误: %+v ok=%v err=%v", row, ok, err)
	}
	if err := st.SetSkillEnabled("global", false, 3, "b"); err != nil {
		t.Fatal(err)
	}
	if row, _, _ := st.GetSkill("global"); row.Enabled {
		t.Fatal("停用后不应再是启用状态")
	}
	// 停用后再次保存：重新启用，版本继续递增。
	if v, err := st.SaveSkillVersion(SkillVersionRow{Scope: "global", Content: "v3", CreatedBy: "c", CreatedAt: 4}); err != nil || v != 3 {
		t.Fatalf("停用后保存应为 v3: v=%d err=%v", v, err)
	}
	row, _, _ = st.GetSkill("global")
	if !row.Enabled || row.CurrentVersion != 3 || row.UpdatedBy != "c" || row.UpdatedAt != 4 {
		t.Fatalf("再次保存后记录错误: %+v", row)
	}
	// 旧版本内容不被覆盖。
	for version, want := range map[int]string{1: "v1", 2: "v2", 3: "v3"} {
		v, ok, err := st.SkillVersion("global", version)
		if err != nil || !ok || v.Content != want {
			t.Fatalf("v%d 内容应为 %q: %+v ok=%v err=%v", version, want, v, ok, err)
		}
	}
}

func TestSkillVersionUniqueAndScopeIndependent(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.SaveSkillVersion(SkillVersionRow{Scope: "global", Content: "v1", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO skill_versions(scope,version,content,created_at) VALUES('global',1,'dup',2)`); err == nil {
		t.Fatal("同作用域同版本号应被 UNIQUE(scope,version) 拒绝")
	}
	if _, err := st.SaveSkillVersion(SkillVersionRow{Scope: "global", Content: "v2", Note: "n2", CreatedBy: "a", CreatedAt: 2}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.ListSkillVersions("global")
	if err != nil || len(rows) != 2 {
		t.Fatalf("应列出 2 个版本: %+v err=%v", rows, err)
	}
	if rows[0].Version != 2 || rows[0].Note != "n2" || rows[0].CreatedBy != "a" || rows[0].Content != "" {
		t.Fatalf("版本列表应倒序且不含内容: %+v", rows[0])
	}
	if rows[1].Version != 1 {
		t.Fatalf("版本列表应倒序: %+v", rows)
	}
	// 项目作用域的版本号独立计数。
	if v, err := st.SaveSkillVersion(SkillVersionRow{Scope: "project:demo", Name: "demo", Content: "p1", CreatedAt: 3}); err != nil || v != 1 {
		t.Fatalf("项目作用域首个版本应为 1: v=%d err=%v", v, err)
	}
	if rows, _ := st.ListSkillVersions("project:demo"); len(rows) != 1 {
		t.Fatalf("项目作用域应有 1 个版本: %+v", rows)
	}
}

func TestSkillMissingScopeAndVersion(t *testing.T) {
	st := openTestStore(t)
	if err := st.SetSkillEnabled("global", false, 1, "a"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("无记录的作用域启停应返回 sql.ErrNoRows，got %v", err)
	}
	if _, ok, err := st.GetSkill("global"); err != nil || ok {
		t.Fatalf("不存在的作用域应 ok=false: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.SkillVersion("global", 1); err != nil || ok {
		t.Fatalf("不存在的版本应 ok=false: ok=%v err=%v", ok, err)
	}
}
