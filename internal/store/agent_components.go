package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"siptrace/internal/config"
)

// AgentComponentBinding 记录物理采集 Agent 与其负责采集的逻辑组件之间的绑定关系（M11）。
// 支持一台主机只部署一个 Agent，同时采集多个组件并按组件分别上报。
type AgentComponentBinding struct {
	Project       string   `json:"project"`
	Env           string   `json:"env"`
	AgentID       string   `json:"agentId"`
	ComponentName string   `json:"componentName"`
	Role          string   `json:"role,omitempty"`
	IPs           []string `json:"ips,omitempty"`
	SIPPorts      []int    `json:"sipPorts,omitempty"`
	RTPPorts      []int    `json:"rtpPorts,omitempty"`
	Source        string   `json:"source,omitempty"` // console | auto | inventory
	UpdatedAt     int64    `json:"updatedAt,omitempty"`
}

// UpsertAgentComponent 写入或更新一条 Agent ↔ 组件采集绑定记录。
func (s *Store) UpsertAgentComponent(b AgentComponentBinding) error {
	if strings.TrimSpace(b.AgentID) == "" || strings.TrimSpace(b.ComponentName) == "" {
		return errors.New("agent_id 与 component_name 不能为空")
	}
	if b.Source == "" {
		b.Source = "console"
	}
	ipsJSON, _ := json.Marshal(nonNilStrings(b.IPs))
	sipJSON, _ := json.Marshal(nonNilInts(b.SIPPorts))
	rtpJSON, _ := json.Marshal(nonNilInts(b.RTPPorts))
	_, err := s.db.Exec(`INSERT INTO agent_components(
			project,env,agent_id,component_name,role,ips,sip_ports,rtp_ports,source,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project,env,agent_id,component_name) DO UPDATE SET
			role=CASE WHEN excluded.role<>'' THEN excluded.role ELSE agent_components.role END,
			ips=CASE WHEN excluded.ips<>'[]' THEN excluded.ips ELSE agent_components.ips END,
			sip_ports=CASE WHEN excluded.sip_ports<>'[]' THEN excluded.sip_ports ELSE agent_components.sip_ports END,
			rtp_ports=CASE WHEN excluded.rtp_ports<>'[]' THEN excluded.rtp_ports ELSE agent_components.rtp_ports END,
			source=excluded.source,
			updated_at=excluded.updated_at`,
		defaultTenant(b.Project), defaultTenant(b.Env), b.AgentID, b.ComponentName,
		b.Role, string(ipsJSON), string(sipJSON), string(rtpJSON), b.Source, b.UpdatedAt)
	return err
}

// ReplaceAgentComponents 在事务内原子替换某 Agent 在指定 (project, env) 下的绑定组件列表。
func (s *Store) ReplaceAgentComponents(project, env, agentID string, bindings []AgentComponentBinding) error {
	project, env = defaultTenant(project), defaultTenant(env)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM agent_components WHERE project=? AND env=? AND agent_id=?`,
		project, env, agentID); err != nil {
		return err
	}
	for _, b := range bindings {
		if strings.TrimSpace(b.ComponentName) == "" {
			continue
		}
		src := b.Source
		if src == "" {
			src = "console"
		}
		ipsJSON, _ := json.Marshal(nonNilStrings(b.IPs))
		sipJSON, _ := json.Marshal(nonNilInts(b.SIPPorts))
		rtpJSON, _ := json.Marshal(nonNilInts(b.RTPPorts))
		if _, err := tx.Exec(`INSERT INTO agent_components(
				project,env,agent_id,component_name,role,ips,sip_ports,rtp_ports,source,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			project, env, agentID, b.ComponentName, b.Role,
			string(ipsJSON), string(sipJSON), string(rtpJSON), src, b.UpdatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteAgentComponent 解除某 Agent 对某组件的采集绑定。
func (s *Store) DeleteAgentComponent(project, env, agentID, componentName string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM agent_components WHERE project=? AND env=? AND agent_id=? AND component_name=?`,
		defaultTenant(project), defaultTenant(env), agentID, componentName)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListAgentComponents 返回某 Agent 在指定 (project, env) 下绑定的全部组件。
func (s *Store) ListAgentComponents(project, env, agentID string) ([]AgentComponentBinding, error) {
	return s.scanAgentComponents(`SELECT project,env,agent_id,component_name,COALESCE(role,''),
		COALESCE(ips,'[]'),COALESCE(sip_ports,'[]'),COALESCE(rtp_ports,'[]'),
		COALESCE(source,'console'),COALESCE(updated_at,0)
		FROM agent_components WHERE project=? AND env=? AND agent_id=? ORDER BY component_name`,
		defaultTenant(project), defaultTenant(env), agentID)
}

// ListEnvAgentComponents 返回某 (project, env) 下全部 Agent ↔ 组件绑定记录。
func (s *Store) ListEnvAgentComponents(project, env string) ([]AgentComponentBinding, error) {
	return s.scanAgentComponents(`SELECT project,env,agent_id,component_name,COALESCE(role,''),
		COALESCE(ips,'[]'),COALESCE(sip_ports,'[]'),COALESCE(rtp_ports,'[]'),
		COALESCE(source,'console'),COALESCE(updated_at,0)
		FROM agent_components WHERE project=? AND env=? ORDER BY agent_id, component_name`,
		defaultTenant(project), defaultTenant(env))
}

func (s *Store) scanAgentComponents(q string, args ...any) ([]AgentComponentBinding, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentComponentBinding
	for rows.Next() {
		var b AgentComponentBinding
		var ipsJ, sipJ, rtpJ string
		if err := rows.Scan(&b.Project, &b.Env, &b.AgentID, &b.ComponentName, &b.Role,
			&ipsJ, &sipJ, &rtpJ, &b.Source, &b.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ipsJ), &b.IPs)
		_ = json.Unmarshal([]byte(sipJ), &b.SIPPorts)
		_ = json.Unmarshal([]byte(rtpJ), &b.RTPPorts)
		out = append(out, b)
	}
	return out, rows.Err()
}

// SyncAgentComponentsFromInventory 根据组件清单中的 AgentID 字段同步 agent_components，
// 使「组件清单」与「Agent ↔ 组件绑定」始终保持一致。
func (s *Store) SyncAgentComponentsFromInventory(project, env string, comps []config.Component, now int64) error {
	project, env = defaultTenant(project), defaultTenant(env)
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// 仅清理来源为 inventory/console 的绑定再按清单重写；若清单未填 AgentID 则保留既有绑定不破坏已有关系。
	hasExplicit := false
	for _, c := range comps {
		if strings.TrimSpace(c.AgentID) != "" {
			hasExplicit = true
			break
		}
	}
	if !hasExplicit {
		return tx.Commit()
	}
	if _, err := tx.Exec(`DELETE FROM agent_components WHERE project=? AND env=? AND source IN ('inventory','console')`,
		project, env); err != nil {
		return err
	}
	for _, c := range comps {
		aid := strings.TrimSpace(c.AgentID)
		if aid == "" {
			continue
		}
		ipsJSON, _ := json.Marshal(nonNilStrings(c.IPs))
		sipJSON, _ := json.Marshal(nonNilInts(c.SIPPorts))
		if _, err := tx.Exec(`INSERT INTO agent_components(
				project,env,agent_id,component_name,role,ips,sip_ports,rtp_ports,source,updated_at)
			VALUES(?,?,?,?,?,?,?,'[]','inventory',?)
			ON CONFLICT(project,env,agent_id,component_name) DO UPDATE SET
				role=excluded.role, ips=excluded.ips, sip_ports=excluded.sip_ports,
				source='inventory', updated_at=excluded.updated_at`,
			project, env, aid, c.Name, c.Role, string(ipsJSON), string(sipJSON), now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CollectingComponentNames 返回某 (project, env) 下当前处于在线采集状态的全部逻辑组件名（M11）：
//   - 在线 Agent（2 分钟内有心跳或上报）在 agent_components 中绑定的全部组件；
//   - 在线 Agent 的 local_ips / 组件清单中声明了 agent_id 匹配该在线 Agent 的组件；
//   - 向后兼容：与组件清单同名的在线 HEP/旧单组件 Agent。
func (s *Store) CollectingComponentNames(project, env string, comps []config.Component, now int64) ([]string, error) {
	project, env = defaultTenant(project), defaultTenant(env)
	agents, err := s.ListAgentsByTenant(project, env)
	if err != nil {
		return nil, err
	}
	onlineAgents := map[string]AgentRow{}
	onlineIPs := map[string]bool{}
	for _, a := range agents {
		if now-a.LastSeen < 2*60*1000 {
			onlineAgents[a.AgentID] = a
			var ips []string
			if a.LocalIPs != "" && a.LocalIPs != "[]" {
				_ = json.Unmarshal([]byte(a.LocalIPs), &ips)
			}
			for _, ip := range ips {
				onlineIPs[ip] = true
			}
		}
	}
	bindings, err := s.ListEnvAgentComponents(project, env)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	// 1. 在线 Agent 显式绑定的组件
	for _, b := range bindings {
		if _, ok := onlineAgents[b.AgentID]; ok {
			add(b.ComponentName)
		}
	}
	// 2. 组件清单中显式指定了在线 AgentID，或组件 IP 命中在线 Agent 本机 IP（仅单组件或同名），或同名在线 Agent
	for _, c := range comps {
		if c.AgentID != "" {
			if _, ok := onlineAgents[c.AgentID]; ok {
				add(c.Name)
				continue
			}
		}
		if _, ok := onlineAgents[c.Name]; ok {
			add(c.Name)
		}
	}
	return out, nil
}

func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

func nonNilInts(in []int) []int {
	if in == nil {
		return []int{}
	}
	return in
}
