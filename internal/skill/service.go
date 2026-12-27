package skill

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strings"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

// MaxContentBytes 是 Skill 内容上限（64KB，按字节）。
const MaxContentBytes = 64 << 10

// ScopeGlobal 是全局作用域标识；项目作用域为 "project:<项目名>"。
const ScopeGlobal = "global"

var (
	ErrInvalidScope    = errors.New("Skill 作用域非法：须为 global 或 project:<项目名>")
	ErrEmptyContent    = errors.New("Skill 内容不能为空")
	ErrContentTooLarge = fmt.Errorf("Skill 内容不能超过 %d 字节", MaxContentBytes)
	ErrVersionNotFound = errors.New("Skill 版本不存在")
	ErrScopeNotFound   = errors.New("Skill 作用域尚无记录：请先保存内容")
)

// Skill 是一次诊断实际使用的 Skill（已解析作用域与版本）。
type Skill struct {
	Scope   string // global | project:<name>
	Version int
	Content string
}

// ScopeOf 返回项目对应的作用域；空项目即全局。
func ScopeOf(project string) string {
	if project == "" {
		return ScopeGlobal
	}
	return "project:" + project
}

// ParseScope 解析作用域，返回其中的项目名（global 返回空串）。
func ParseScope(scope string) (string, error) {
	if scope == ScopeGlobal {
		return "", nil
	}
	p, ok := strings.CutPrefix(scope, "project:")
	if !ok || config.ValidateTenantName("project", p) != nil {
		return "", ErrInvalidScope
	}
	return p, nil
}

// Effective 返回项目的有效 Skill：项目记录存在且启用 → 项目版本；否则全局
// 记录存在且启用 → 全局版本；否则 ok=false（只用基座规则 + 输出格式）。
func Effective(st *store.Store, project string) (Skill, bool, error) {
	scopes := []string{ScopeOf(project)}
	if project != "" {
		scopes = append(scopes, ScopeGlobal)
	}
	for _, scope := range scopes {
		row, ok, err := st.GetSkill(scope)
		if err != nil {
			return Skill{}, false, err
		}
		if !ok || !row.Enabled {
			continue
		}
		v, ok, err := st.SkillVersion(scope, row.CurrentVersion)
		if err != nil {
			return Skill{}, false, err
		}
		if !ok {
			continue // 当前版本内容缺失（数据损坏）：退到下一层
		}
		return Skill{Scope: scope, Version: row.CurrentVersion, Content: v.Content}, true, nil
	}
	return Skill{}, false, nil
}

// Service 提供 Skill 的版本化操作；谁能改哪个作用域由 Web 层判断。
type Service struct {
	st *store.Store
}

func NewService(st *store.Store) *Service { return &Service{st: st} }

// Bootstrap 引导/升级内置默认手册（幂等，M13 起承担存量升级）：
//   - global 无记录 → 写入 BuiltinDefault v1（新部署）；
//   - global 当前版本内容与任一旧版快照（builtinV0/builtinV1，builtin.go 快照链）
//     字节一致（即从未人工修改）→ 以 BuiltinDefault 内容存新版本
//     （note=内置默认升级），旧版本保留可回滚；
//   - 当前内容已是 BuiltinDefault（v2）→ 不动；
//   - 人工定制过（内容不在快照链）→ 不动。
func (s *Service) Bootstrap(now int64, by string) error {
	row, ok, err := s.st.GetSkill(ScopeGlobal)
	if err != nil {
		return err
	}
	if !ok {
		_, err = s.st.SaveSkillVersion(store.SkillVersionRow{Scope: ScopeGlobal, Name: ScopeGlobal,
			Content: BuiltinDefault, Note: "内置默认", CreatedBy: by, CreatedAt: now})
		return err
	}
	v, ok, err := s.st.SkillVersion(ScopeGlobal, row.CurrentVersion)
	if err != nil {
		return err
	}
	if !ok {
		// 当前版本内容行缺失属数据损坏：显式日志，避免「重启了但没升级」无从排查。
		log.Printf("skill Bootstrap 跳过升级：global 当前版本 v%d 内容缺失（数据损坏），请检查 skill_versions 表", row.CurrentVersion)
		return nil
	}
	if v.Content != builtinV0 && v.Content != builtinV1 {
		// 已是新版或人工定制过：不动属正常语义，打一行便于确认走了哪个分支。
		log.Printf("skill Bootstrap 跳过升级：global v%d 为人工定制或已是新版（内容与内置快照不符），保持不动", row.CurrentVersion)
		return nil
	}
	_, err = s.st.SaveSkillVersion(store.SkillVersionRow{Scope: ScopeGlobal, Name: ScopeGlobal,
		Content: BuiltinDefault, Note: "内置默认升级（M13）", CreatedBy: by, CreatedAt: now})
	return err
}

// Save 保存内容为新版本（current_version+1）并启用该作用域；空内容与超限拒绝。
func (s *Service) Save(scope, content, note, by string, now int64) (int, error) {
	project, err := ParseScope(scope)
	if err != nil {
		return 0, err
	}
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if strings.TrimSpace(content) == "" {
		return 0, ErrEmptyContent
	}
	if len(content) > MaxContentBytes {
		return 0, ErrContentTooLarge
	}
	name := project
	if name == "" {
		name = ScopeGlobal
	}
	return s.st.SaveSkillVersion(store.SkillVersionRow{Scope: scope, Name: name,
		Content: content, Note: note, CreatedBy: by, CreatedAt: now})
}

// Restore 用历史版本的内容创建新版本（note 记录来源），当前版本指向新版本。
func (s *Service) Restore(scope string, version int, by string, now int64) (int, error) {
	if _, err := ParseScope(scope); err != nil {
		return 0, err
	}
	if version < 1 {
		return 0, ErrVersionNotFound
	}
	v, ok, err := s.st.SkillVersion(scope, version)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, ErrVersionNotFound
	}
	return s.Save(scope, v.Content, fmt.Sprintf("回滚自 v%d", version), by, now)
}

// ResetBuiltin 恢复内置默认：以内置手册内容创建新版本。
func (s *Service) ResetBuiltin(scope, by string, now int64) (int, error) {
	return s.Save(scope, BuiltinDefault, "恢复内置默认", by, now)
}

// SetEnabled 启停作用域记录；项目作用域停用即恢复继承全局（历史与版本保留）。
func (s *Service) SetEnabled(scope string, enabled bool, by string, now int64) error {
	if _, err := ParseScope(scope); err != nil {
		return err
	}
	if err := s.st.SetSkillEnabled(scope, enabled, now, by); errors.Is(err, sql.ErrNoRows) {
		return ErrScopeNotFound
	} else if err != nil {
		return err
	}
	return nil
}

// Versions 列出作用域的版本历史（版本号倒序，不含内容）。
func (s *Service) Versions(scope string) ([]store.SkillVersionRow, error) {
	return s.st.ListSkillVersions(scope)
}

// Version 读取某个版本的完整内容。
func (s *Service) Version(scope string, version int) (store.SkillVersionRow, bool, error) {
	return s.st.SkillVersion(scope, version)
}
