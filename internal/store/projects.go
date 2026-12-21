package store

import "time"

// ProjectEnv 是项目→环境的聚合行（公开元数据与筛选下拉使用）。
type ProjectEnv struct {
	Project      string `json:"project"`
	Env          string `json:"env"`
	AgentsOnline int    `json:"agentsOnline"`
	Calls24h     int    `json:"calls24h"`
	Problems24h  int    `json:"problems24h"`
}

// EnsureProject 幂等登记一个项目：已存在时不动（display_name 等管理台
// 改过的字段不被覆盖），不存在时以 name 兼作 display_name 落一行。
func (s *Store) EnsureProject(name string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO projects(name,display_name,enabled,created_at) VALUES(?,?,1,?)
		ON CONFLICT(name) DO NOTHING`, name, name, now)
	return err
}

// listProjectEnvs 以已登记 agent 为准聚合 项目→环境：在线数（2 分钟内上报）
// 与 24h 通话/问题计数。尚无 agent 的项目不在列表中（避免空环境干扰筛选）；
// includeDisabled=false 时排除超级管理员已停用的项目。
func (s *Store) listProjectEnvs(includeDisabled bool) ([]ProjectEnv, error) {
	now := time.Now().UnixMilli()
	q := `
SELECT a.project, a.env,
       SUM(CASE WHEN a.last_seen >= ? THEN 1 ELSE 0 END) AS online,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=?),0) AS calls24h,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=? AND c.has_problem=1),0) AS problems24h
FROM agents a`
	if !includeDisabled {
		q += ` WHERE NOT EXISTS (SELECT 1 FROM projects p WHERE p.name=a.project AND p.enabled=0)`
	}
	q += ` GROUP BY a.project, a.env ORDER BY a.project, a.env`
	rows, err := s.db.Query(q, now-2*60*1000, now-24*3600*1000, now-24*3600*1000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProjectEnv
	for rows.Next() {
		var p ProjectEnv
		if err := rows.Scan(&p.Project, &p.Env, &p.AgentsOnline, &p.Calls24h, &p.Problems24h); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListProjectEnvs 以已登记 agent 为准列出 项目→环境（公开筛选下拉用）：附
// 在线数（2 分钟）与 24h 通话/问题计数。尚无 agent 的项目不在列表中（避免空
// 环境干扰筛选），超级管理员已停用的项目也不列出。
func (s *Store) ListProjectEnvs() ([]ProjectEnv, error) { return s.listProjectEnvs(false) }

// ListAllProjectEnvs 同 ListProjectEnvs，但包含已停用的项目（管理台概览用）。
func (s *Store) ListAllProjectEnvs() ([]ProjectEnv, error) { return s.listProjectEnvs(true) }
