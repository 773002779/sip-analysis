package store

import (
	"database/sql"
	"errors"
)

func (s *Store) GetSetting(scope, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE scope=? AND key=?", scope, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) PutSetting(scope, key, value, updatedBy string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO settings(scope,key,value,updated_at,updated_by) VALUES(?,?,?,?,?)
		ON CONFLICT(scope,key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,
		updated_by=excluded.updated_by`, scope, key, value, now, updatedBy)
	return err
}

func (s *Store) DeleteSetting(scope, key string) error {
	_, err := s.db.Exec("DELETE FROM settings WHERE scope=? AND key=?", scope, key)
	return err
}

// ProjectRow 是管理台的项目视图。
type ProjectRow struct {
	Name        string
	DisplayName string
	Enabled     bool
	CreatedAt   int64
}

func (s *Store) ListProjects() ([]ProjectRow, error) {
	rows, err := s.db.Query(`SELECT p.name,COALESCE(NULLIF(p.display_name,''),p.name),p.enabled,COALESCE(p.created_at,0)
		FROM projects p ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProjectRow
	for rows.Next() {
		var r ProjectRow
		var en int
		if err := rows.Scan(&r.Name, &r.DisplayName, &en, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetProjectMeta(name, displayName string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE projects SET display_name=?,enabled=? WHERE name=?`,
		displayName, boolInt(enabled), name)
	return err
}

// GetProject 读取项目登记行；未登记时 ok=false。
func (s *Store) GetProject(name string) (ProjectRow, bool, error) {
	var r ProjectRow
	var en int
	err := s.db.QueryRow(`SELECT name,COALESCE(NULLIF(display_name,''),name),enabled,COALESCE(created_at,0)
		FROM projects WHERE name=?`, name).Scan(&r.Name, &r.DisplayName, &en, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectRow{}, false, nil
	}
	if err != nil {
		return ProjectRow{}, false, err
	}
	r.Enabled = en == 1
	return r, true, nil
}
