package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"siptrace/internal/config"
)

// EnvConfig 是一个环境的组件清单覆盖；无记录表示继承 server.yaml 全局清单。
type EnvConfig struct {
	Project    string             `json:"project"`
	Env        string             `json:"env"`
	Components []config.Component `json:"components"`
	UpdatedAt  int64              `json:"updatedAt"`
	UpdatedBy  string             `json:"updatedBy"`
}

// GetEnvConfig 读取某环境的组件清单覆盖；ok=false 表示未配置（应回落
// server.yaml 的全局清单），读库失败返回错误。
func (s *Store) GetEnvConfig(project, env string) (EnvConfig, bool, error) {
	var raw string
	var updatedAt int64
	var by sql.NullString
	err := s.db.QueryRow(`SELECT components_json,COALESCE(updated_at,0),updated_by
		FROM env_configs WHERE project=? AND env=?`, project, env).Scan(&raw, &updatedAt, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return EnvConfig{}, false, nil
	}
	if err != nil {
		return EnvConfig{}, false, err
	}
	var comps []config.Component
	if err := json.Unmarshal([]byte(raw), &comps); err != nil {
		return EnvConfig{}, false, err
	}
	return EnvConfig{Project: project, Env: env, Components: comps, UpdatedAt: updatedAt, UpdatedBy: by.String}, true, nil
}

// PutEnvConfig 写入某环境的组件清单覆盖（UPSERT，整份覆盖）。
func (s *Store) PutEnvConfig(project, env string, comps []config.Component, by string, now int64) error {
	raw, err := json.Marshal(comps)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO env_configs(project,env,components_json,updated_at,updated_by)
		VALUES(?,?,?,?,?)
		ON CONFLICT(project,env) DO UPDATE SET components_json=excluded.components_json,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		project, env, string(raw), now, by)
	return err
}

// DeleteEnvConfig 删除某环境的清单覆盖，此后该环境继承全局清单。
func (s *Store) DeleteEnvConfig(project, env string) error {
	_, err := s.db.Exec(`DELETE FROM env_configs WHERE project=? AND env=?`, project, env)
	return err
}
