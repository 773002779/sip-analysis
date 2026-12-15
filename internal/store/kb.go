package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"

	"siptrace/internal/rules"
)

// KBEntry 是知识库案例：人工反馈确认的根因。新通话症状指纹命中时
// 直接展示已知根因（并计为已覆盖，不再送 AI）。
type KBEntry struct {
	ID          int64    `json:"id"`
	Fingerprint string   `json:"fingerprint"`
	RuleIDs     []string `json:"ruleIds"`
	Segment     string   `json:"segment,omitempty"`
	RootCause   string   `json:"rootCause"`
	Component   string   `json:"component,omitempty"`
	Notes       string   `json:"notes,omitempty"`
	SourceCall  string   `json:"sourceCall,omitempty"`
	HitCount    int      `json:"hitCount"`
	CreatedAt   int64    `json:"createdAt"`
}

// InsertKB 写入一条人工确认的根因案例。
func (s *Store) InsertKB(e KBEntry) (int64, error) {
	if e.Fingerprint == "" {
		return 0, errors.New("知识库案例需要非空症状指纹")
	}
	ids, _ := json.Marshal(e.RuleIDs)
	res, err := s.db.Exec(`INSERT INTO kb_entries(fingerprint,rule_ids,segment,root_cause,component,notes,source_call,created_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		e.Fingerprint, string(ids), e.Segment, e.RootCause, e.Component, e.Notes, e.SourceCall, e.CreatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListKB 返回全部知识库案例（时间倒序）。
func (s *Store) ListKB() ([]KBEntry, error) {
	rows, err := s.db.Query(`SELECT id,fingerprint,rule_ids,COALESCE(segment,''),root_cause,
		COALESCE(component,''),COALESCE(notes,''),COALESCE(source_call,''),hit_count,created_at
		FROM kb_entries ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KBEntry
	for rows.Next() {
		var e KBEntry
		var ids string
		if err := rows.Scan(&e.ID, &e.Fingerprint, &ids, &e.Segment, &e.RootCause,
			&e.Component, &e.Notes, &e.SourceCall, &e.HitCount, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ids), &e.RuleIDs)
		out = append(out, e)
	}
	return out, rows.Err()
}

// KBByFingerprint 按症状指纹查命中的案例（只读，页面展示用）。
// 指纹为空不查询：无问题结论的通话不参与知识库匹配。
func (s *Store) KBByFingerprint(fp string) ([]KBEntry, error) {
	if fp == "" {
		return nil, nil
	}
	return s.kbByFingerprint(fp)
}

func (s *Store) kbByFingerprint(fp string) ([]KBEntry, error) {
	rows, err := s.db.Query(`SELECT id,fingerprint,rule_ids,COALESCE(segment,''),root_cause,
		COALESCE(component,''),COALESCE(notes,''),COALESCE(source_call,''),hit_count,created_at
		FROM kb_entries WHERE fingerprint=? ORDER BY id`, fp)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KBEntry
	for rows.Next() {
		var e KBEntry
		var ids string
		if err := rows.Scan(&e.ID, &e.Fingerprint, &ids, &e.Segment, &e.RootCause,
			&e.Component, &e.Notes, &e.SourceCall, &e.HitCount, &e.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(ids), &e.RuleIDs)
		out = append(out, e)
	}
	return out, rows.Err()
}

// BumpKBHits 给指纹命中的全部案例累加命中计数（收尾覆盖度判定真正
// “用上”知识库时才计，页面浏览不计数）。
func (s *Store) BumpKBHits(fp string) error {
	if fp == "" {
		return nil
	}
	_, err := s.db.Exec("UPDATE kb_entries SET hit_count=hit_count+1 WHERE fingerprint=?", fp)
	return err
}

// DeleteKB 删除一条知识库案例。
func (s *Store) DeleteKB(id int64) error {
	_, err := s.db.Exec("DELETE FROM kb_entries WHERE id=?", id)
	return err
}

// SaveCustomRule 写入/更新一条自定义规则（知识库反馈「写入规则」生成）。
func (s *Store) SaveCustomRule(r rules.CustomRule) error {
	ids, _ := json.Marshal(r.RuleIDs)
	_, err := s.db.Exec(`INSERT INTO custom_rules(id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET title=excluded.title,severity=excluded.severity,
		confidence=excluded.confidence,problem=excluded.problem,rule_ids=excluded.rule_ids,
		segment=excluded.segment,sip_code=excluded.sip_code,text=excluded.text,cause=excluded.cause,
		enabled=excluded.enabled`,
		r.ID, r.Title, r.Severity, r.Confidence, boolInt(r.Problem), string(ids),
		r.Segment, r.SIPCode, r.Text, r.Cause, boolInt(r.Enabled), r.CreatedAt)
	return err
}

// ListCustomRules 返回全部自定义规则。
func (s *Store) ListCustomRules() ([]rules.CustomRule, error) {
	return s.listCustomRules("SELECT id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at FROM custom_rules ORDER BY id")
}

// ActiveCustomRules 返回启用的自定义规则（收尾引擎评估用）。
func (s *Store) ActiveCustomRules() ([]rules.CustomRule, error) {
	return s.listCustomRules("SELECT id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at FROM custom_rules WHERE enabled=1 ORDER BY id")
}

func (s *Store) listCustomRules(q string) ([]rules.CustomRule, error) {
	rows, err := s.db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rules.CustomRule
	for rows.Next() {
		var r rules.CustomRule
		var ids string
		var prob, en int
		if err := rows.Scan(&r.ID, &r.Title, &r.Severity, &r.Confidence, &prob, &ids,
			&r.Segment, &r.SIPCode, &r.Text, &r.Cause, &en, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Problem, r.Enabled = prob == 1, en == 1
		_ = json.Unmarshal([]byte(ids), &r.RuleIDs)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteCustomRule 删除一条自定义规则。
func (s *Store) DeleteCustomRule(id string) error {
	_, err := s.db.Exec("DELETE FROM custom_rules WHERE id=?", id)
	return err
}

// TakeAIJob 取出最早的 queued 任务并标记 running（单 worker 消费），返回
// call_id 与用户报告的故障现象（历史任务为空串）。无任务返回 false。
func (s *Store) TakeAIJob(now int64) (string, string, bool, error) {
	var callID, symptom string
	err := s.db.QueryRow("SELECT call_id,COALESCE(symptom,'') FROM ai_jobs WHERE status='queued' ORDER BY created_at LIMIT 1").Scan(&callID, &symptom)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	res, err := s.db.Exec("UPDATE ai_jobs SET status='running', updated_at=? WHERE call_id=? AND status='queued'", now, callID)
	if err != nil {
		return "", "", false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 { // 被并发抢走：放弃本轮
		return "", "", false, nil
	}
	return callID, symptom, true, nil
}

// GroupData 是同一 B2BUA 组（或单条通话）的合并观测（web 详情与 AI prompt 共用）。
type GroupData struct {
	GroupID  string
	Members  []string
	Calls    []CallRow
	Findings []FindingRow
}

// LoadGroup 读取通话所在组的全部成员观测（结论跨腿去重）；组不存在时
// 退回单条通话。
func (s *Store) LoadGroup(callID string) (GroupData, []MsgRow, []LegRow, []StreamRow, error) {
	gid, members, err := s.GroupOf(callID)
	if err != nil {
		return GroupData{}, nil, nil, nil, err
	}
	if gid == "" {
		gid, members = callID, []string{callID}
	}
	g := GroupData{GroupID: gid, Members: members, Calls: []CallRow{}, Findings: []FindingRow{}}
	var msgs []MsgRow
	var legs []LegRow
	var streams []StreamRow
	seenFinding := map[string]bool{}
	for _, m := range members {
		c, ms, ls, ss, fs, err := s.CallFull(m)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return GroupData{}, nil, nil, nil, err
		}
		g.Calls = append(g.Calls, c)
		msgs = append(msgs, ms...)
		legs = append(legs, ls...)
		streams = append(streams, ss...)
		for _, f := range fs {
			k := f.RuleID + "|" + f.Hop + "|" + f.Text + "|" + f.EvidenceJSON + "|" + strconv.FormatBool(f.Problem)
			if seenFinding[k] {
				continue
			}
			seenFinding[k] = true
			g.Findings = append(g.Findings, f)
		}
	}
	return g, msgs, legs, streams, nil
}

// Fingerprint 计算症状指纹：问题结论的 "ruleID@segment" 升序去重拼接。
// 派生结论不算症状——AI 结论（source=ai）与自定义规则结论（category=custom）
// 是对本通话的分析产物：计入指纹会导致 AI 落库/规则创建后指纹漂移，
// 知识库匹配错位、幂等失效。无问题结论返回空串（不参与知识库匹配）。
func Fingerprint(rows []FindingRow) string {
	seen := map[string]bool{}
	var items []string
	for _, f := range rows {
		if !f.Problem || f.RuleID == "" || f.Source == "ai" || f.Category == "custom" {
			continue
		}
		k := f.RuleID + "@" + f.Segment
		if !seen[k] {
			seen[k] = true
			items = append(items, k)
		}
	}
	sort.Strings(items)
	return strings.Join(items, "|")
}
