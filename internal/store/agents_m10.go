package store

import (
	"database/sql"
	"errors"
)

// AgentDetectedComponent 是 agent 在本机自动识别到并经心跳上报的组件信息（落库 detected_json）。
type AgentDetectedComponent struct {
	ID       string   `json:"id,omitempty"`
	IP       string   `json:"ip"`
	IPs      []string `json:"ips,omitempty"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	Ports    []int    `json:"ports,omitempty"`
	Evidence string   `json:"evidence,omitempty"`
}

// AgentHeartbeatRow 是 agent 启动即报与周期心跳写入 agents 表的运行态记录。
type AgentHeartbeatRow struct {
	Project      string
	Env          string
	AgentID      string
	Host         string
	Iface        string
	BPF          string
	Status       string
	StatusDetail string
	LocalIPs     string // JSON []
	DetectedJSON string // JSON []
	StartedAt    int64
	Version      string
	CaptureIP    string // 采集端 IP：gRPC 链路对端地址（部署 Agent 的主机/容器出口 IP）
	LastSeen     int64
}

// UpsertAgentHeartbeat 写入或刷新 agent 的运行态与最近心跳时间，不降级首次登记的 source。
func (s *Store) UpsertAgentHeartbeat(r AgentHeartbeatRow) error {
	if r.LocalIPs == "" {
		r.LocalIPs = "[]"
	}
	if r.DetectedJSON == "" {
		r.DetectedJSON = "[]"
	}
	_, err := s.db.Exec(`INSERT INTO agents(
			project,env,agent_id,host,last_seen,source,
			iface,bpf,status,status_detail,local_ips,detected_json,started_at,version,capture_ip)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project,env,agent_id) DO UPDATE SET
			host=CASE WHEN excluded.host<>'' THEN excluded.host ELSE agents.host END,
			last_seen=excluded.last_seen,
			iface=excluded.iface,
			bpf=excluded.bpf,
			status=excluded.status,
			status_detail=excluded.status_detail,
			local_ips=excluded.local_ips,
			detected_json=excluded.detected_json,
			started_at=CASE WHEN excluded.started_at>0 THEN excluded.started_at ELSE agents.started_at END,
			version=CASE WHEN excluded.version<>'' THEN excluded.version ELSE agents.version END,
			capture_ip=CASE WHEN excluded.capture_ip<>'' THEN excluded.capture_ip ELSE agents.capture_ip END`,
		defaultTenant(r.Project), defaultTenant(r.Env), r.AgentID, r.Host, r.LastSeen, AgentSrcGRPC,
		r.Iface, r.BPF, r.Status, r.StatusDetail, r.LocalIPs, r.DetectedJSON, r.StartedAt, r.Version, r.CaptureIP)
	return err
}

// GetAgentOverride 查询控制台是否给某 agent_id 配置了项目/环境归属覆盖。
func (s *Store) GetAgentOverride(agentID string) (project, env string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT project, env FROM agent_overrides WHERE agent_id=?`, agentID).Scan(&project, &env)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return project, env, true, nil
}

// SetAgentOverride 持久化控制台对某 agent_id 的归属项目/环境覆盖。
func (s *Store) SetAgentOverride(agentID, project, env, updatedBy string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agent_overrides(agent_id,project,env,updated_at,updated_by)
		VALUES(?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET
			project=excluded.project, env=excluded.env,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		agentID, defaultTenant(project), defaultTenant(env), now, updatedBy)
	return err
}

// ReassignAgent 在控制台把某 agent 迁移到新的 (project, env)：
//  1. 持久化 agent_overrides，确保后续心跳与重启后服务端仍返回新归属；
//  2. 若 agents 表中已有该 agent_id 的行，把其主键迁移至 (newProject, newEnv, agent_id)
//     （若目标键已存在则合并保留最新运行态，删除旧行）。
//
// 返回迁移前的旧 (project, env)（若原本尚无 agents 行则返回空串）。
func (s *Store) ReassignAgent(agentID, newProject, newEnv, updatedBy string, now int64) (oldProject, oldEnv string, err error) {
	newProject = defaultTenant(newProject)
	newEnv = defaultTenant(newEnv)
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()

	if _, err := tx.Exec(`INSERT INTO agent_overrides(agent_id,project,env,updated_at,updated_by)
		VALUES(?,?,?,?,?)
		ON CONFLICT(agent_id) DO UPDATE SET
			project=excluded.project, env=excluded.env,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		agentID, newProject, newEnv, now, updatedBy); err != nil {
		return "", "", err
	}

	// 查找现有 agents 行（通常按 agent_id 唯一；若历史上多行，取最近活跃的一行）。
	row := tx.QueryRow(`SELECT project, env FROM agents WHERE agent_id=? ORDER BY last_seen DESC LIMIT 1`, agentID)
	scanErr := row.Scan(&oldProject, &oldEnv)
	if scanErr != nil && !errors.Is(scanErr, sql.ErrNoRows) {
		return "", "", scanErr
	}
	if scanErr == nil && (oldProject != newProject || oldEnv != newEnv) {
		if _, err := tx.Exec(`INSERT INTO agents(
				project,env,agent_id,host,last_seen,source,
				iface,bpf,status,status_detail,local_ips,detected_json,started_at,version)
			SELECT ?,?,agent_id,host,last_seen,source,
				iface,bpf,status,status_detail,local_ips,detected_json,started_at,version
			FROM agents WHERE project=? AND env=? AND agent_id=?
			ON CONFLICT(project,env,agent_id) DO UPDATE SET
				host=CASE WHEN excluded.host<>'' THEN excluded.host ELSE agents.host END,
				last_seen=MAX(agents.last_seen, excluded.last_seen),
				iface=CASE WHEN excluded.iface<>'' THEN excluded.iface ELSE agents.iface END,
				bpf=CASE WHEN excluded.bpf<>'' THEN excluded.bpf ELSE agents.bpf END,
				status=CASE WHEN excluded.status<>'' THEN excluded.status ELSE agents.status END,
				status_detail=CASE WHEN excluded.status_detail<>'' THEN excluded.status_detail ELSE agents.status_detail END,
				local_ips=CASE WHEN excluded.local_ips<>'[]' THEN excluded.local_ips ELSE agents.local_ips END,
				detected_json=CASE WHEN excluded.detected_json<>'[]' THEN excluded.detected_json ELSE agents.detected_json END,
				started_at=CASE WHEN excluded.started_at>0 THEN excluded.started_at ELSE agents.started_at END,
				version=CASE WHEN excluded.version<>'' THEN excluded.version ELSE agents.version END`,
			newProject, newEnv, oldProject, oldEnv, agentID); err != nil {
			return "", "", err
		}
		if _, err := tx.Exec(`DELETE FROM agents WHERE project=? AND env=? AND agent_id=?`,
			oldProject, oldEnv, agentID); err != nil {
			return "", "", err
		}
		// 同步将该 agent 已绑定的组件关系迁移至新租户。
		if _, err := tx.Exec(`INSERT OR IGNORE INTO agent_components(
				project,env,agent_id,component_name,role,ips,sip_ports,rtp_ports,source,updated_at)
			SELECT ?,?,agent_id,component_name,role,ips,sip_ports,rtp_ports,source,updated_at
			FROM agent_components WHERE project=? AND env=? AND agent_id=?`,
			newProject, newEnv, oldProject, oldEnv, agentID); err != nil {
			return "", "", err
		}
		if _, err := tx.Exec(`DELETE FROM agent_components WHERE project=? AND env=? AND agent_id=?`,
			oldProject, oldEnv, agentID); err != nil {
			return "", "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return oldProject, oldEnv, nil
}

// AgentCaptureDisabled 返回某 (project, env) 的 agent 是否被控制台停止采集。
func (s *Store) AgentCaptureDisabled(project, env, agentID string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COALESCE(capture_disabled,0) FROM agents
		WHERE project=? AND env=? AND agent_id=?`,
		defaultTenant(project), defaultTenant(env), agentID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// SetAgentCaptureDisabled 停止/恢复某 (project, env) 的 agent 采集；行不存在返回 false。
func (s *Store) SetAgentCaptureDisabled(project, env, agentID string, disabled bool) (bool, error) {
	res, err := s.db.Exec(`UPDATE agents SET capture_disabled=? WHERE project=? AND env=? AND agent_id=?`,
		boolInt(disabled), defaultTenant(project), defaultTenant(env), agentID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
