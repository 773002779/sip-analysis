package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"siptrace/internal/rules"
)

// RuleKBItem 是「诊断规则知识库」合并视图的一条记录（包含 21 条内置规则、全局/项目覆盖与经验案例）。
type RuleKBItem struct {
	Key           string   `json:"key"`
	ID            int64    `json:"id,omitempty"`       // 本作用域 kb_entries.id（继承未覆盖时为 0）
	GlobalID      int64    `json:"globalId,omitempty"` // 继承自全局案例时的源 id
	BuiltinID     string   `json:"builtinId,omitempty"`
	Project       string   `json:"project"`
	Origin        string   `json:"origin"` // builtin | global_override | global_case | global_inherited | project_override | project_local
	Inherited     bool     `json:"inherited"`
	Overridden    bool     `json:"overridden"`
	CanRevert     bool     `json:"canRevert"`
	Enabled       bool     `json:"enabled"`
	Title         string   `json:"title"`
	Category      string   `json:"category"`
	Severity      string   `json:"severity"`
	Confidence    float64  `json:"confidence"`
	Problem       bool     `json:"problem"`
	Fingerprint   string   `json:"fingerprint,omitempty"`
	RuleIDs       []string `json:"ruleIds,omitempty"`
	Segment       string   `json:"segment,omitempty"`
	ConditionText string   `json:"conditionText,omitempty"`
	Explanation   string   `json:"explanation,omitempty"`
	RootCause     string   `json:"rootCause,omitempty"`
	Component     string   `json:"component,omitempty"`
	Advice        string   `json:"advice,omitempty"`
	Notes         string   `json:"notes,omitempty"`
	SourceCall    string   `json:"sourceCall,omitempty"`
	HitCount      int      `json:"hitCount"`
	CreatedAt     int64    `json:"createdAt,omitempty"`
	UpdatedAt     int64    `json:"updatedAt,omitempty"`
}

const kbSelectCols = `project,id,fingerprint,rule_ids,COALESCE(segment,''),root_cause,
	COALESCE(component,''),COALESCE(notes,''),COALESCE(source_call,''),hit_count,created_at,
	COALESCE(builtin_id,''),COALESCE(title,''),COALESCE(category,''),COALESCE(severity,''),
	COALESCE(problem,1),COALESCE(enabled,1),COALESCE(condition_text,''),COALESCE(explanation,''),
	COALESCE(advice,''),COALESCE(updated_at,0)`

func scanKBWithEnabled(rows *sql.Rows, err error) ([]KBEntry, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KBEntry
	for rows.Next() {
		var e KBEntry
		var ids string
		var prob, en int
		if err := rows.Scan(&e.Project, &e.ID, &e.Fingerprint, &ids, &e.Segment, &e.RootCause,
			&e.Component, &e.Notes, &e.SourceCall, &e.HitCount, &e.CreatedAt,
			&e.BuiltinID, &e.Title, &e.Category, &e.Severity,
			&prob, &en, &e.ConditionText, &e.Explanation, &e.Advice, &e.UpdatedAt); err != nil {
			return nil, err
		}
		e.Problem = prob == 1
		e.Enabled = en == 1
		_ = json.Unmarshal([]byte(ids), &e.RuleIDs)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListRuleKnowledge 返回指定作用域（__global__ 或具体项目）的统一「诊断规则知识库」合并视图：
//   - 全局层（__global__）：21 条内置规则基线（叠加全局覆盖） + 全局新增症状案例；
//   - 项目层：默认继承全局有效集，项目层按 builtin_id / fingerprint 叠加覆盖（含停用遮蔽），
//     再附加本项目单独新增的症状案例；
//   - 内置规则命中次数从 diagnoses 表实时聚合。
func (s *Store) ListRuleKnowledge(project, category, q string) ([]RuleKBItem, error) {
	project = defaultTenant(project)
	isGlobal := project == GlobalProject
	catalog := rules.Catalog()
	catByID := make(map[string]rules.RuleMeta, len(catalog))
	for _, m := range catalog {
		catByID[m.ID] = m
	}
	hitsByRule := s.builtinHitCounts(project)

	globalRows, err := s.listKBAll(GlobalProject)
	if err != nil {
		return nil, err
	}
	globalBuiltin := map[string]KBEntry{}
	var globalCases []KBEntry
	for _, r := range globalRows {
		if r.BuiltinID != "" {
			globalBuiltin[r.BuiltinID] = r
		} else {
			globalCases = append(globalCases, r)
		}
	}

	var projBuiltin map[string]KBEntry
	var projCases []KBEntry
	projByFP := map[string]KBEntry{}
	if !isGlobal {
		projRows, err := s.listKBAll(project)
		if err != nil {
			return nil, err
		}
		projBuiltin = map[string]KBEntry{}
		for _, r := range projRows {
			if r.BuiltinID != "" {
				projBuiltin[r.BuiltinID] = r
			} else {
				projCases = append(projCases, r)
				if r.Fingerprint != "" {
					projByFP[r.Fingerprint] = r
				}
			}
		}
	}

	var items []RuleKBItem

	// 1. 21 条内置规则（全局基线 → 全局覆盖 → 项目覆盖）
	for _, m := range catalog {
		gOv, hasGOv := globalBuiltin[m.ID]
		if isGlobal {
			it := builtinBaseItem(m, project, hitsByRule[m.ID])
			if hasGOv {
				applyKBOverride(&it, gOv, "global_override", false, true, true)
			}
			items = append(items, it)
			continue
		}
		// 项目视图：若项目有覆盖（含停用），直接以项目覆盖生效；否则继承全局有效值。
		if pOv, hasPOv := projBuiltin[m.ID]; hasPOv {
			it := builtinBaseItem(m, project, hitsByRule[m.ID])
			if hasGOv {
				applyKBOverride(&it, gOv, "global_inherited", true, true, false)
			}
			applyKBOverride(&it, pOv, "project_override", false, true, true)
			items = append(items, it)
		} else if hasGOv {
			it := builtinBaseItem(m, project, hitsByRule[m.ID])
			applyKBOverride(&it, gOv, "global_inherited", true, true, false)
			items = append(items, it)
		} else {
			it := builtinBaseItem(m, project, hitsByRule[m.ID])
			items = append(items, it)
		}
	}

	// 2. 全局症状案例（项目可继承或同指纹覆盖）
	for _, gc := range globalCases {
		if isGlobal {
			items = append(items, caseItemFromKB(gc, "global_case", false, false, false, gc.HitCount))
			continue
		}
		if pc, ok := projByFP[gc.Fingerprint]; ok {
			items = append(items, caseItemFromKB(pc, "project_override", false, true, true, pc.HitCount))
			continue
		}
		items = append(items, caseItemFromKB(gc, "global_inherited", true, false, false, gc.HitCount))
	}

	// 3. 项目单独新增的症状案例（指纹不与全局案例冲突的纯本地条目）
	if !isGlobal {
		globalFPs := map[string]bool{}
		for _, gc := range globalCases {
			if gc.Fingerprint != "" {
				globalFPs[gc.Fingerprint] = true
			}
		}
		for _, pc := range projCases {
			if pc.Fingerprint != "" && globalFPs[pc.Fingerprint] {
				continue // 已在上方作为 project_override 输出
			}
			items = append(items, caseItemFromKB(pc, "project_local", false, false, false, pc.HitCount))
		}
	}

	// 按分类与关键字过滤
	catFilter := strings.TrimSpace(category)
	kw := strings.ToLower(strings.TrimSpace(q))
	out := make([]RuleKBItem, 0, len(items))
	for _, it := range items {
		if catFilter != "" && catFilter != "全部" && it.Category != catFilter {
			continue
		}
		if kw != "" {
			hay := strings.ToLower(strings.Join([]string{
				it.BuiltinID, it.Title, it.Category, it.Fingerprint,
				it.ConditionText, it.Explanation, it.RootCause, it.Component, it.Advice, it.Notes,
			}, " "))
			if !strings.Contains(hay, kw) {
				continue
			}
		}
		out = append(out, it)
	}
	return out, nil
}

func builtinBaseItem(m rules.RuleMeta, project string, hits int) RuleKBItem {
	return RuleKBItem{
		Key:           "builtin:" + m.ID,
		BuiltinID:     m.ID,
		Project:       project,
		Origin:        "builtin",
		Inherited:     true,
		Overridden:    false,
		CanRevert:     false,
		Enabled:       true,
		Title:         m.Name,
		Category:      m.Category,
		Severity:      m.Severity,
		Confidence:    m.Confidence,
		Problem:       m.Problem,
		RuleIDs:       []string{m.ID},
		ConditionText: m.Condition,
		Explanation:   m.Explanation,
		Advice:        m.Advice,
		HitCount:      hits,
	}
}

func applyKBOverride(it *RuleKBItem, e KBEntry, origin string, inherited, overridden, canRevert bool) {
	it.ID = e.ID
	it.Origin = origin
	it.Inherited = inherited
	it.Overridden = overridden
	it.CanRevert = canRevert
	it.Enabled = e.Enabled
	if e.Title != "" {
		it.Title = e.Title
	}
	if e.Category != "" {
		it.Category = e.Category
	}
	if e.Severity != "" {
		it.Severity = e.Severity
	}
	it.Problem = e.Problem
	if e.ConditionText != "" {
		it.ConditionText = e.ConditionText
	}
	if e.Explanation != "" {
		it.Explanation = e.Explanation
	}
	if e.RootCause != "" {
		it.RootCause = e.RootCause
	}
	if e.Component != "" {
		it.Component = e.Component
	}
	if e.Advice != "" {
		it.Advice = e.Advice
	}
	if e.Notes != "" {
		it.Notes = e.Notes
	}
	if e.UpdatedAt > 0 {
		it.UpdatedAt = e.UpdatedAt
	}
	if e.CreatedAt > 0 {
		it.CreatedAt = e.CreatedAt
	}
}

func caseItemFromKB(e KBEntry, origin string, inherited, overridden, canRevert bool, hits int) RuleKBItem {
	title := e.Title
	if title == "" {
		title = e.Fingerprint
	}
	cat := e.Category
	if cat == "" {
		cat = "经验案例"
	}
	sev := e.Severity
	if sev == "" {
		sev = rules.SeverityImportant
	}
	return RuleKBItem{
		Key:           "kb:" + e.Fingerprint,
		ID:            e.ID,
		Project:       e.Project,
		Origin:        origin,
		Inherited:     inherited,
		Overridden:    overridden,
		CanRevert:     canRevert,
		Enabled:       e.Enabled,
		Title:         title,
		Category:      cat,
		Severity:      sev,
		Confidence:    0.9,
		Problem:       e.Problem,
		Fingerprint:   e.Fingerprint,
		RuleIDs:       e.RuleIDs,
		Segment:       e.Segment,
		ConditionText: e.ConditionText,
		Explanation:   e.Explanation,
		RootCause:     e.RootCause,
		Component:     e.Component,
		Advice:        e.Advice,
		Notes:         e.Notes,
		SourceCall:    e.SourceCall,
		HitCount:      hits,
		CreatedAt:     e.CreatedAt,
		UpdatedAt:     e.UpdatedAt,
	}
}

func (s *Store) listKBAll(project string) ([]KBEntry, error) {
	return scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? ORDER BY id DESC`, defaultTenant(project)))
}

func (s *Store) builtinHitCounts(project string) map[string]int {
	out := map[string]int{}
	var rows *sql.Rows
	var err error
	if project == GlobalProject {
		rows, err = s.db.Query(`SELECT rule_id, COUNT(*) FROM diagnoses WHERE rule_id LIKE 'R-%' AND source='rule' GROUP BY rule_id`)
	} else {
		rows, err = s.db.Query(`SELECT rule_id, COUNT(*) FROM diagnoses WHERE project=? AND rule_id LIKE 'R-%' AND source='rule' GROUP BY rule_id`, defaultTenant(project))
	}
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var rid string
		var cnt int
		if rows.Scan(&rid, &cnt) == nil {
			out[rid] = cnt
		}
	}
	return out
}

// EffectiveBuiltinOverrides 返回某项目生效的内置 21 条规则覆盖（全局覆盖叠加项目覆盖，项目优先）。
func (s *Store) EffectiveBuiltinOverrides(project string) (map[string]rules.BuiltinOverride, error) {
	out := map[string]rules.BuiltinOverride{}
	load := func(scope string) error {
		rows, err := s.db.Query(`SELECT builtin_id, COALESCE(enabled,1), COALESCE(severity,''), COALESCE(problem,1), COALESCE(root_cause,'')
			FROM kb_entries WHERE project=? AND builtin_id<>''`, scope)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var bid, sev, cause string
			var en, prob int
			if err := rows.Scan(&bid, &en, &sev, &prob, &cause); err != nil {
				return err
			}
			p := prob == 1
			out[bid] = rules.BuiltinOverride{
				Enabled:  en == 1,
				Severity: sev,
				Problem:  &p,
				Cause:    cause,
			}
		}
		return rows.Err()
	}
	if err := load(GlobalProject); err != nil {
		return nil, err
	}
	proj := defaultTenant(project)
	if proj != GlobalProject {
		if err := load(proj); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// UpsertRuleKB 写入或更新统一规则知识库条目（支持全局与项目作用域；支持内置规则覆盖与案例新增/编辑）。
//   - e.BuiltinID != ""：按 (project, builtin_id) upsert（覆盖该内置规则）；
//   - e.BuiltinID == "" && e.ID > 0：按 (project, id) 更新；
//   - e.BuiltinID == "" && e.ID == 0：新增症状案例（要求 Fingerprint 非空）。
func (s *Store) UpsertRuleKB(e KBEntry) (int64, error) {
	project := defaultTenant(e.Project)
	now := time.Now().UnixMilli()
	if e.UpdatedAt == 0 {
		e.UpdatedAt = now
	}
	if e.CreatedAt == 0 {
		e.CreatedAt = now
	}
	ids, _ := json.Marshal(e.RuleIDs)

	if e.BuiltinID != "" {
		if _, ok := rules.MetaByID(e.BuiltinID); !ok {
			return 0, errors.New("未知的内置规则编号: " + e.BuiltinID)
		}
		var existingID int64
		err := s.db.QueryRow(`SELECT id FROM kb_entries WHERE project=? AND builtin_id=?`, project, e.BuiltinID).Scan(&existingID)
		if err == nil && existingID > 0 {
			fp := e.Fingerprint
			if fp == "" {
				fp = "builtin:" + e.BuiltinID
			}
			_, err = s.db.Exec(`UPDATE kb_entries SET fingerprint=?,rule_ids=?,segment=?,root_cause=?,component=?,notes=?,
				title=?,category=?,severity=?,problem=?,enabled=?,condition_text=?,explanation=?,advice=?,updated_at=?
				WHERE project=? AND id=?`,
				fp, string(ids), e.Segment, e.RootCause, e.Component, e.Notes,
				e.Title, e.Category, e.Severity, boolInt(e.Problem), boolInt(e.Enabled),
				e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt, project, existingID)
			return existingID, err
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
		fp := e.Fingerprint
		if fp == "" {
			fp = "builtin:" + e.BuiltinID
		}
		res, err := s.db.Exec(`INSERT INTO kb_entries(
			project,fingerprint,rule_ids,segment,root_cause,component,notes,source_call,created_at,
			builtin_id,title,category,severity,problem,enabled,condition_text,explanation,advice,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			project, fp, string(ids), e.Segment, e.RootCause, e.Component, e.Notes, e.SourceCall, e.CreatedAt,
			e.BuiltinID, e.Title, e.Category, e.Severity, boolInt(e.Problem), boolInt(e.Enabled),
			e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt)
		if err != nil {
			return 0, err
		}
		return res.LastInsertId()
	}

	if e.ID > 0 {
		res, err := s.db.Exec(`UPDATE kb_entries SET rule_ids=?,segment=?,root_cause=?,component=?,notes=?,
			title=?,category=?,severity=?,problem=?,enabled=?,condition_text=?,explanation=?,advice=?,updated_at=?
			WHERE project=? AND id=? AND builtin_id=''`,
			string(ids), e.Segment, e.RootCause, e.Component, e.Notes,
			e.Title, e.Category, e.Severity, boolInt(e.Problem), boolInt(e.Enabled),
			e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt, project, e.ID)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			return 0, sql.ErrNoRows
		}
		return e.ID, nil
	}

	if strings.TrimSpace(e.Fingerprint) == "" {
		return 0, errors.New("症状案例需要非空症状指纹")
	}
	res, err := s.db.Exec(`INSERT INTO kb_entries(
		project,fingerprint,rule_ids,segment,root_cause,component,notes,source_call,created_at,
		builtin_id,title,category,severity,problem,enabled,condition_text,explanation,advice,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,'',?,?,?,?,?,?,?,?,?)`,
		project, strings.TrimSpace(e.Fingerprint), string(ids), e.Segment, e.RootCause, e.Component, e.Notes, e.SourceCall, e.CreatedAt,
		e.Title, e.Category, e.Severity, boolInt(e.Problem), boolInt(e.Enabled),
		e.ConditionText, e.Explanation, e.Advice, e.UpdatedAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// GetRuleKB 读取某作用域一条 kb_entries 记录（含 builtin_id 与 enabled 等完整字段）。
func (s *Store) GetRuleKB(project string, id int64) (KBEntry, bool, error) {
	rows, err := scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? AND id=?`, defaultTenant(project), id))
	if err != nil || len(rows) == 0 {
		return KBEntry{}, false, err
	}
	return rows[0], true, nil
}

// GetRuleKBByBuiltin 读取某作用域对指定内置规则的覆盖记录。
func (s *Store) GetRuleKBByBuiltin(project, builtinID string) (KBEntry, bool, error) {
	rows, err := scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? AND builtin_id=?`, defaultTenant(project), builtinID))
	if err != nil || len(rows) == 0 {
		return KBEntry{}, false, err
	}
	return rows[0], true, nil
}

// GetRuleKBByFingerprint 读取某作用域指定指纹的案例记录（非内置规则）。
func (s *Store) GetRuleKBByFingerprint(project, fp string) (KBEntry, bool, error) {
	rows, err := scanKBWithEnabled(s.db.Query(`SELECT `+kbSelectCols+` FROM kb_entries WHERE project=? AND builtin_id='' AND fingerprint=? ORDER BY id DESC LIMIT 1`, defaultTenant(project), fp))
	if err != nil || len(rows) == 0 {
		return KBEntry{}, false, err
	}
	return rows[0], true, nil
}

// DeleteRuleKB 删除某作用域内一条规则知识库覆盖或案例记录（删除项目覆盖行即自动恢复继承全局）。
func (s *Store) DeleteRuleKB(project string, id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM kb_entries WHERE project=? AND id=?`, defaultTenant(project), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
