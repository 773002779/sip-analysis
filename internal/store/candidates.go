package store

import "errors"

// ComponentCandidate 是自动登记的候选组件（M9）：上报数据里出现、但当前
// 组件清单（env_configs 覆盖或全局清单）未命中的 IP。上报路径持续刷新
// 观测采集点与来源；管理台确认后把它并入该 (project, env) 的组件清单并
// 删除候选行，或标记 ignored 永久忽略。
type ComponentCandidate struct {
	Project   string `json:"project"`
	Env       string `json:"env"`
	IP        string `json:"ip"`
	AgentID   string `json:"agentId"`   // 首次观测到该 IP 的采集点（agent_id/hop）
	Source    string `json:"source"`    // agent | hep（采集来源）
	FirstSeen int64  `json:"firstSeen"` // unix 毫秒
	LastSeen  int64  `json:"lastSeen"`
	Status    string `json:"status"` // pending | ignored
}

// 候选状态。
const (
	CandidatePending = "pending"
	CandidateIgnored = "ignored"
)

// UpsertComponentCandidate 登记一个候选观测（上报路径调用，尽力而为）。
// 已存在的行只刷新 last_seen/agent_id/source；ignored 状态不被上报复活
// （管理员明确忽略过的 IP 不再打扰），first_seen 保持首次观测。
func (s *Store) UpsertComponentCandidate(project, env, ip, agentID, source string, now int64) error {
	if ip == "" {
		return errors.New("候选组件 IP 为空")
	}
	_, err := s.db.Exec(`INSERT INTO component_candidates(project,env,ip,agent_id,source,first_seen,last_seen,status)
		VALUES(?,?,?,?,?,?,?,?) 
		ON CONFLICT(project,env,ip) DO UPDATE SET
			last_seen=excluded.last_seen,
			agent_id=CASE WHEN component_candidates.agent_id='' THEN excluded.agent_id ELSE component_candidates.agent_id END,
			source=CASE WHEN component_candidates.source='' THEN excluded.source ELSE component_candidates.source END
		WHERE component_candidates.status='pending'`,
		defaultTenant(project), defaultTenant(env), ip, agentID, source, now, now, CandidatePending)
	return err
}

// ListComponentCandidates 返回某租户的候选组件（pending 在前按 last_seen 倒序，
// ignored 在后）。status 过滤可选（空=全部）。
func (s *Store) ListComponentCandidates(project, env, status string) ([]ComponentCandidate, error) {
	q := `SELECT project,env,ip,COALESCE(agent_id,''),COALESCE(source,'agent'),COALESCE(first_seen,0),COALESCE(last_seen,0),status
		FROM component_candidates WHERE project=? AND env=?`
	args := []any{defaultTenant(project), defaultTenant(env)}
	if status != "" {
		q += " AND status=?"
		args = append(args, status)
	}
	q += " ORDER BY CASE WHEN status='pending' THEN 0 ELSE 1 END, last_seen DESC"
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ComponentCandidate
	for rows.Next() {
		var c ComponentCandidate
		if err := rows.Scan(&c.Project, &c.Env, &c.IP, &c.AgentID, &c.Source, &c.FirstSeen, &c.LastSeen, &c.Status); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ConfirmComponentCandidate 确认候选：从候选表删除该行（调用方负责把 IP
// 并入组件清单）。返回是否真的删除了 pending 行（已忽略/不存在 → false）。
func (s *Store) ConfirmComponentCandidate(project, env, ip string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM component_candidates
		WHERE project=? AND env=? AND ip=? AND status='pending'`,
		defaultTenant(project), defaultTenant(env), ip)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// IgnoreComponentCandidate 标记忽略：不再出现在候选列表，上报也不会复活。
func (s *Store) IgnoreComponentCandidate(project, env, ip string) (bool, error) {
	res, err := s.db.Exec(`UPDATE component_candidates SET status='ignored'
		WHERE project=? AND env=? AND ip=? AND status='pending'`,
		defaultTenant(project), defaultTenant(env), ip)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
