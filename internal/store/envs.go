package store

import "errors"

// ErrTenantNotRegistered 是采集准入的哨兵错误（M12）：上报的 (project, env)
// 未在 envs 表登记。gRPC/HEP/WebRTC 三个入口统一返回它，调用方（agent、hep、
// web 层）据此区分「永久性未登记」与瞬时错误——前者不重试，先去管理台建租户。
var ErrTenantNotRegistered = errors.New("该项目/环境未在服务端登记，请先在管理台创建后再配置采集上报")

// 环境登记（M12）：采集侧「先建项目/环境再上报」的数据面。
// 此前 (project, env) 随 agent 首次上报自动成租户；现在所有采集入口
// （gRPC / HEP / WebRTC）必须命中本表已启用的 (project, env) 才落库，
// 未登记的租户直接拒绝，杜绝无主数据。

// EnvRow 是一条环境登记。
type EnvRow struct {
	Project     string `json:"project"`
	Env         string `json:"env"`
	DisplayName string `json:"displayName"`
	Enabled     bool   `json:"enabled"`
	CreatedAt   int64  `json:"createdAt"`
}

const envSelectCols = `project,env,COALESCE(display_name,''),enabled,COALESCE(created_at,0)`

// EnsureProjectEnv 幂等登记一个环境（登记项目环境时同步登记项目，幂等不覆盖）。
func (s *Store) EnsureProjectEnv(project, env string, now int64) error {
	return s.EnsureProjectEnvDisplay(project, env, "", now)
}

// EnsureProjectEnvDisplay 幂等登记一个环境并可指定显示名（空则用 env 名）。
func (s *Store) EnsureProjectEnvDisplay(project, env, display string, now int64) error {
	project, env = defaultTenant(project), defaultTenant(env)
	if display == "" {
		display = env
	}
	if _, err := s.db.Exec(`INSERT INTO envs(project,env,display_name,enabled,created_at)
		VALUES(?,?,?,1,?)
		ON CONFLICT(project,env) DO NOTHING`, project, env, display, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`INSERT OR IGNORE INTO projects(name,display_name,enabled,created_at)
		VALUES(?,?,1,?)`, project, project, now)
	return err
}

// ProjectEnvExists 返回 (project, env) 是否已登记（不论启停）。采集入口的
// 准入判断用它：未登记拒绝；已登记但停用也放行（数据归属不变，只是不在
// 管理台可见列表里），避免停用环境瞬间切断在途采集。
func (s *Store) ProjectEnvExists(project, env string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM envs WHERE project=? AND env=?`,
		defaultTenant(project), defaultTenant(env)).Scan(&n)
	return n > 0, err
}

// ListEnvs 返回某项目（或全部项目，project 为空时）的环境登记，按项目与环境名排序。
func (s *Store) ListEnvs(project string) ([]EnvRow, error) {
	q := "SELECT " + envSelectCols + " FROM envs"
	var args []any
	if project != "" {
		q += " WHERE project=?"
		args = append(args, project)
	}
	q += " ORDER BY project, env"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EnvRow
	for rows.Next() {
		var e EnvRow
		if err := rows.Scan(&e.Project, &e.Env, &e.DisplayName, &e.Enabled, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetEnvEnabled 启停一个环境；未登记返回 false。
func (s *Store) SetEnvEnabled(project, env string, enabled bool) (bool, error) {
	res, err := s.db.Exec(`UPDATE envs SET enabled=? WHERE project=? AND env=?`,
		boolInt(enabled), defaultTenant(project), defaultTenant(env))
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
