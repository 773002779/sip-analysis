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

// KBEntry 是诊断规则知识库条目（含经验案例与内置规则覆盖记录）。
// 新通话症状指纹命中时直接展示已知根因（并计为已覆盖，不再送 AI）。
// 按项目隔离：写入空 project 落 default，全局默认落 __global__。
type KBEntry struct {
	ID            int64    `json:"id"`
	Project       string   `json:"project"`
	BuiltinID     string   `json:"builtinId,omitempty"`
	Title         string   `json:"title,omitempty"`
	Category      string   `json:"category,omitempty"`
	Severity      string   `json:"severity,omitempty"`
	Problem       bool     `json:"problem,omitempty"`
	Enabled       bool     `json:"enabled"`
	Fingerprint   string   `json:"fingerprint"`
	RuleIDs       []string `json:"ruleIds"`
	Segment       string   `json:"segment,omitempty"`
	ConditionText string   `json:"conditionText,omitempty"`
	Explanation   string   `json:"explanation,omitempty"`
	RootCause     string   `json:"rootCause"`
	Component     string   `json:"component,omitempty"`
	Advice        string   `json:"advice,omitempty"`
	Notes         string   `json:"notes,omitempty"`
	SourceCall    string   `json:"sourceCall,omitempty"`
	HitCount      int      `json:"hitCount"`
	CreatedAt     int64    `json:"createdAt"`
	UpdatedAt     int64    `json:"updatedAt,omitempty"`
}

// InsertKB 写入一条人工确认的根因案例（空 project 落 default，默认启用）。
func (s *Store) InsertKB(e KBEntry) (int64, error) {
	if e.Fingerprint == "" {
		return 0, errors.New("知识库案例需要非空症状指纹")
	}
	ids, _ := json.Marshal(e.RuleIDs)
	res, err := s.db.Exec(`INSERT INTO kb_entries(project,fingerprint,rule_ids,segment,root_cause,component,notes,source_call,created_at,
		builtin_id,title,category,severity,problem,enabled,condition_text,explanation,advice,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		defaultTenant(e.Project), e.Fingerprint, string(ids), e.Segment, e.RootCause, e.Component, e.Notes, e.SourceCall, e.CreatedAt,
		e.BuiltinID, e.Title, e.Category, e.Severity, boolInt(e.Problem), 1,
		e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// ListKB 返回某项目的知识库案例（时间倒序）。project 为空表示不过滤。
func (s *Store) ListKB(project string) ([]KBEntry, error) {
	q := `SELECT ` + kbSelectCols + ` FROM kb_entries`
	args := []any{}
	if project != "" {
		q += " WHERE project=?"
		args = append(args, project)
	}
	q += " ORDER BY id DESC"
	return scanKBWithEnabled(s.db.Query(q, args...))
}

// KBByFingerprint 按项目查症状指纹命中的非内置案例（包含 enabled 标记，用于支持项目停用遮蔽全局）。
func (s *Store) KBByFingerprint(project, fp string) ([]KBEntry, error) {
	if fp == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? AND builtin_id='' AND fingerprint=? ORDER BY id`,
		defaultTenant(project), fp)
	if err != nil {
		return nil, err
	}
	return scanKBWithEnabled(rows, err)
}

// KBByFingerprintEffective 诊断/展示用的有效规则知识库案例匹配（全量两层继承）：
//   - 若本项目存在同指纹案例：以本项目为准（若本项目条目全部被停用 enabled=0，则主动屏蔽，不再回落全局）；
//   - 若本项目无同指纹案例：回落 __global__ 中 enabled=1 的全局默认案例。
func (s *Store) KBByFingerprintEffective(project, fp string) ([]KBEntry, error) {
	if fp == "" {
		return nil, nil
	}
	local, err := s.KBByFingerprint(project, fp)
	if err != nil {
		return nil, err
	}
	if len(local) > 0 {
		var active []KBEntry
		for _, e := range local {
			if e.Enabled {
				active = append(active, e)
			}
		}
		return active, nil
	}
	globalHits, err := s.KBByFingerprint(GlobalProject, fp)
	if err != nil {
		return nil, err
	}
	var active []KBEntry
	for _, e := range globalHits {
		if e.Enabled {
			active = append(active, e)
		}
	}
	return active, nil
}

// BumpKBHits 给有效命中的知识库案例累加命中计数（收尾覆盖度判定
// 真正“用上”知识库时才计，页面浏览不计数）。与 KBByFingerprintEffective 口径一致：
// 优先累加项目层命中的条目；项目未命中回落到全局 __global__ 时，累加命中的全局条目
// （全局条目内容仍保持只读，仅统计命中次数）。
func (s *Store) BumpKBHits(project, fp string) error {
	if fp == "" {
		return nil
	}
	hits, err := s.KBByFingerprintEffective(project, fp)
	if err != nil || len(hits) == 0 {
		return err
	}
	for _, h := range hits {
		if _, err := s.db.Exec("UPDATE kb_entries SET hit_count=hit_count+1 WHERE project=? AND id=?",
			defaultTenant(h.Project), h.ID); err != nil {
			return err
		}
	}
	return nil
}

// DeleteKB 删除某项目一条知识库案例（带项目条件，避免跨项目越权删除）。
func (s *Store) DeleteKB(project string, id int64) error {
	_, err := s.db.Exec("DELETE FROM kb_entries WHERE project=? AND id=?", defaultTenant(project), id)
	return err
}

// SaveCustomRule 写入/更新一条自定义规则（知识库反馈「写入规则」生成）。
// 主键是 (project,id)：不同项目各自从 C-0001 起，空 project 落 default。
func (s *Store) SaveCustomRule(r rules.CustomRule) error {
	ids, _ := json.Marshal(r.RuleIDs)
	_, err := s.db.Exec(`INSERT INTO custom_rules(project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project,id) DO UPDATE SET title=excluded.title,severity=excluded.severity,
		confidence=excluded.confidence,problem=excluded.problem,rule_ids=excluded.rule_ids,
		segment=excluded.segment,sip_code=excluded.sip_code,text=excluded.text,cause=excluded.cause,
		enabled=excluded.enabled`,
		defaultTenant(r.Project), r.ID, r.Title, r.Severity, r.Confidence, boolInt(r.Problem), string(ids),
		r.Segment, r.SIPCode, r.Text, r.Cause, boolInt(r.Enabled), r.CreatedAt)
	return err
}

// ListCustomRules 返回某项目的全部自定义规则（空 project 视为 default）。
func (s *Store) ListCustomRules(project string) ([]rules.CustomRule, error) {
	return s.listCustomRules(`SELECT project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at
		FROM custom_rules WHERE project=? ORDER BY id`, defaultTenant(project))
}

// ActiveCustomRules 返回某项目启用中的自定义规则（收尾引擎评估用；
// 空.project 视为 default）。
func (s *Store) ActiveCustomRules(project string) ([]rules.CustomRule, error) {
	return s.listCustomRules(`SELECT project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at
		FROM custom_rules WHERE project=? AND enabled=1 ORDER BY id`, defaultTenant(project))
}

// ActiveCustomRulesEffective 返回项目的有效自定义规则集（M9 全局两层）：
// 项目启用规则在前，全局（__global__）启用规则在后；同一触发键
// (rule_ids|segment|sip_code) 项目规则遮蔽全局规则——项目自定义覆盖全局默认。
func (s *Store) ActiveCustomRulesEffective(project string) ([]rules.CustomRule, error) {
	local, err := s.ActiveCustomRules(project)
	if err != nil {
		return nil, err
	}
	global, err := s.ActiveCustomRules(GlobalProject)
	if err != nil {
		return nil, err
	}
	if len(global) == 0 {
		return local, nil
	}
	shadow := make(map[string]bool, len(local))
	for _, r := range local {
		shadow[r.RuleIDsKey()] = true
	}
	out := local
	for _, r := range global {
		if shadow[r.RuleIDsKey()] {
			continue // 项目已定义同触发键规则：覆盖全局，不重复评估
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Store) listCustomRules(q string, args ...any) ([]rules.CustomRule, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rules.CustomRule
	for rows.Next() {
		var r rules.CustomRule
		var ids string
		var prob, en int
		if err := rows.Scan(&r.Project, &r.ID, &r.Title, &r.Severity, &r.Confidence, &prob, &ids,
			&r.Segment, &r.SIPCode, &r.Text, &r.Cause, &en, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Problem, r.Enabled = prob == 1, en == 1
		_ = json.Unmarshal([]byte(ids), &r.RuleIDs)
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteCustomRule 删除某项目一条自定义规则（带项目条件，避免跨项目
// 越权删除同名 ID）。
func (s *Store) DeleteCustomRule(project, id string) error {
	_, err := s.db.Exec("DELETE FROM custom_rules WHERE project=? AND id=?", defaultTenant(project), id)
	return err
}

// GetKB 读取本项目一条知识库案例；id 不存在或属于其它项目时 ok=false。
func (s *Store) GetKB(project string, id int64) (KBEntry, bool, error) {
	out, err := scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? AND id=?`, defaultTenant(project), id))
	if err != nil || len(out) == 0 {
		return KBEntry{}, false, err
	}
	return out[0], true, nil
}

// GetKBAny 跨作用域读取一条知识库案例（发布/复制用，仅管理台超管路径）；
// id 不存在时 ok=false。
func (s *Store) GetKBAny(id int64) (KBEntry, bool, error) {
	out, err := scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE id=?`, id))
	if err != nil || len(out) == 0 {
		return KBEntry{}, false, err
	}
	return out[0], true, nil
}

// UpdateKB 编辑知识库案例的人工字段：命中的规则集合、组件段、根因、责任
// 组件、备注（及扩展自然语言/启停字段）。指纹与来源通话不可改。
func (s *Store) UpdateKB(e KBEntry) (bool, error) {
	ids, _ := json.Marshal(e.RuleIDs)
	res, err := s.db.Exec(`UPDATE kb_entries SET rule_ids=?,segment=?,root_cause=?,component=?,notes=?,
		title=?,category=?,severity=?,problem=?,enabled=?,condition_text=?,explanation=?,advice=?,updated_at=?
		WHERE project=? AND id=?`, string(ids), e.Segment, e.RootCause, e.Component, e.Notes,
		e.Title, e.Category, e.Severity, boolInt(e.Problem), boolInt(e.Enabled),
		e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt,
		defaultTenant(e.Project), e.ID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SearchKB 按关键字检索本项目知识库案例（指纹/标题/根因/责任组件/备注的子串，
// 时间倒序）；q 为空时即全部案例。
func (s *Store) SearchKB(project, q string) ([]KBEntry, error) {
	query := `SELECT ` + kbSelectCols + ` FROM kb_entries WHERE project=?`
	args := []any{defaultTenant(project)}
	if q = strings.TrimSpace(q); q != "" {
		pat := "%" + q + "%"
		query += ` AND (fingerprint LIKE ? OR title LIKE ? OR builtin_id LIKE ? OR root_cause LIKE ? OR component LIKE ? OR notes LIKE ? OR advice LIKE ?)`
		args = append(args, pat, pat, pat, pat, pat, pat, pat)
	}
	return scanKBWithEnabled(s.db.Query(query+" ORDER BY id DESC", args...))
}

// GetCustomRule 读取本项目一条自定义规则；不存在或属于其它项目时 ok=false。
func (s *Store) GetCustomRule(project, id string) (rules.CustomRule, bool, error) {
	out, err := s.listCustomRules(`SELECT project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at
		FROM custom_rules WHERE project=? AND id=?`, defaultTenant(project), id)
	if err != nil || len(out) == 0 {
		return rules.CustomRule{}, false, err
	}
	return out[0], true, nil
}

// FindCustomRuleByID 跨作用域按 ID 查找规则（发布/复制用，仅管理台超管路径）：
// 同 ID 可能在多个项目共存，按 (全局优先, 项目名字典序) 取第一个。
func (s *Store) FindCustomRuleByID(id string) (rules.CustomRule, bool, error) {
	out, err := s.listCustomRules(`SELECT project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at
		FROM custom_rules WHERE id=? ORDER BY CASE WHEN project='`+GlobalProject+`' THEN 0 ELSE 1 END, project LIMIT 1`, id)
	if err != nil || len(out) == 0 {
		return rules.CustomRule{}, false, err
	}
	return out[0], true, nil
}

// CreateCustomRule 新建自定义规则，ID 在项目内自增（C-0001 起）：取号与写入
// 在同一条 INSERT…SELECT 里完成，并发创建不会撞号。
func (s *Store) CreateCustomRule(r rules.CustomRule) (string, error) {
	ids, _ := json.Marshal(r.RuleIDs)
	var id string
	err := s.db.QueryRow(`INSERT INTO custom_rules(project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at)
		SELECT ?,'C-'||printf('%04d',COALESCE(MAX(CAST(substr(id,3) AS INTEGER)),0)+1),?,?,?,?,?,?,?,?,?,?,?
		FROM custom_rules WHERE project=? RETURNING id`,
		defaultTenant(r.Project), r.Title, r.Severity, r.Confidence, boolInt(r.Problem), string(ids),
		r.Segment, r.SIPCode, r.Text, r.Cause, boolInt(r.Enabled), r.CreatedAt, defaultTenant(r.Project)).Scan(&id)
	return id, err
}

// SetCustomRuleEnabled 启停本项目一条自定义规则；规则不存在或不属于本项目时
// ok=false。
func (s *Store) SetCustomRuleEnabled(project, id string, enabled bool) (bool, error) {
	res, err := s.db.Exec(`UPDATE custom_rules SET enabled=? WHERE project=? AND id=?`,
		boolInt(enabled), defaultTenant(project), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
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
	res, err := s.db.Exec("UPDATE ai_jobs SET status='running', attempts=attempts+1, updated_at=? WHERE call_id=? AND status='queued'", now, callID)
	if err != nil {
		return "", "", false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 { // 被并发抢走：放弃本轮
		return "", "", false, nil
	}
	_, _ = s.db.Exec("UPDATE calls SET ai_status='running' WHERE call_id=?", callID)
	return callID, symptom, true, nil
}

// AIJobError 返回任务最近一次失败的具体报错（ai_jobs.error）；无任务/无报错
// 返回空串。详情页在 ai_status=error 时把该文案透给用户（此前只显示
// 「error」一个词，排障全靠翻服务端日志）。
func (s *Store) AIJobError(callID string) string {
	var e sql.NullString
	err := s.db.QueryRow("SELECT COALESCE(error,'') FROM ai_jobs WHERE call_id=?", callID).Scan(&e)
	if err != nil {
		return ""
	}
	return e.String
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
	// g.Calls 为空时保持原 g.Members（单条未入库通话退回自身）。
	if len(g.Calls) > 0 {
		sort.SliceStable(g.Calls, func(i, j int) bool {
			if g.Calls[i].StartedAt != g.Calls[j].StartedAt {
				return g.Calls[i].StartedAt < g.Calls[j].StartedAt
			}
			return g.Calls[i].CallID < g.Calls[j].CallID
		})
		g.Members = make([]string, len(g.Calls))
		for i, c := range g.Calls {
			g.Members[i] = c.CallID
		}
	}
	sort.SliceStable(msgs, func(i, j int) bool {
		return msgs[i].Ts < msgs[j].Ts
	})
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
