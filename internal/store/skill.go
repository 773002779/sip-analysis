package store

import (
	"database/sql"
	"errors"
)

// SkillRow 是某个作用域的 Skill 当前记录（global | project:<name>）。
type SkillRow struct {
	Scope          string
	Name           string
	Enabled        bool
	CurrentVersion int
	UpdatedAt      int64
	UpdatedBy      string
}

// SkillVersionRow 是一次保存产生的版本（内容不可变；回滚以旧内容生成新版本）。
// Name 只在作用域记录首次创建时写入（global 或项目名），读回的版本行里为空。
type SkillVersionRow struct {
	ID        int64
	Scope     string
	Version   int
	Content   string
	Note      string
	CreatedBy string
	CreatedAt int64
	Name      string
}

// migrateM73 建 Skill 两表；IF NOT EXISTS 保证重复 Open 幂等。
func migrateM73(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(schemaM73SQL); err != nil {
		return err
	}
	return tx.Commit()
}

// GetSkill 读取作用域记录；不存在时 ok=false。
func (s *Store) GetSkill(scope string) (SkillRow, bool, error) {
	var r SkillRow
	var en int
	err := s.db.QueryRow(`SELECT scope,name,enabled,current_version,COALESCE(updated_at,0),COALESCE(updated_by,'')
		FROM skills WHERE scope=?`, scope).
		Scan(&r.Scope, &r.Name, &en, &r.CurrentVersion, &r.UpdatedAt, &r.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return SkillRow{}, false, nil
	}
	if err != nil {
		return SkillRow{}, false, err
	}
	r.Enabled = en == 1
	return r, true, nil
}

// SaveSkillVersion 在一个事务里写入新版本并把作用域记录指向它：记录不存在则
// 创建；已存在（含被停用的）则重新启用。版本号取 current_version+1，返回新版本号。
func (s *Store) SaveSkillVersion(v SkillVersionRow) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var cur int
	err = tx.QueryRow("SELECT current_version FROM skills WHERE scope=?", v.Scope).Scan(&cur)
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	next := cur + 1
	if _, err := tx.Exec(`INSERT INTO skill_versions(scope,version,content,note,created_by,created_at)
		VALUES(?,?,?,?,?,?)`, v.Scope, next, v.Content, v.Note, v.CreatedBy, v.CreatedAt); err != nil {
		return 0, err
	}
	if exists {
		_, err = tx.Exec(`UPDATE skills SET enabled=1,current_version=?,updated_at=?,updated_by=? WHERE scope=?`,
			next, v.CreatedAt, v.CreatedBy, v.Scope)
	} else {
		_, err = tx.Exec(`INSERT INTO skills(scope,name,enabled,current_version,updated_at,updated_by)
			VALUES(?,?,1,?,?,?)`, v.Scope, v.Name, next, v.CreatedAt, v.CreatedBy)
	}
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return next, nil
}

// SetSkillEnabled 启停作用域记录（项目作用域停用 = 恢复继承全局，历史保留）。
// 作用域尚无记录时返回 sql.ErrNoRows。
func (s *Store) SetSkillEnabled(scope string, enabled bool, now int64, by string) error {
	res, err := s.db.Exec("UPDATE skills SET enabled=?,updated_at=?,updated_by=? WHERE scope=?",
		boolInt(enabled), now, by, scope)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// SkillVersion 读取某作用域指定版本；不存在时 ok=false。
func (s *Store) SkillVersion(scope string, version int) (SkillVersionRow, bool, error) {
	var v SkillVersionRow
	err := s.db.QueryRow(`SELECT id,scope,version,content,COALESCE(note,''),COALESCE(created_by,''),COALESCE(created_at,0)
		FROM skill_versions WHERE scope=? AND version=?`, scope, version).
		Scan(&v.ID, &v.Scope, &v.Version, &v.Content, &v.Note, &v.CreatedBy, &v.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return SkillVersionRow{}, false, nil
	}
	if err != nil {
		return SkillVersionRow{}, false, err
	}
	return v, true, nil
}

// ListSkillVersions 按版本号倒序列出作用域的版本（不含内容，供版本历史页）。
func (s *Store) ListSkillVersions(scope string) ([]SkillVersionRow, error) {
	rows, err := s.db.Query(`SELECT id,scope,version,COALESCE(note,''),COALESCE(created_by,''),COALESCE(created_at,0)
		FROM skill_versions WHERE scope=? ORDER BY version DESC`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SkillVersionRow
	for rows.Next() {
		var v SkillVersionRow
		if err := rows.Scan(&v.ID, &v.Scope, &v.Version, &v.Note, &v.CreatedBy, &v.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
