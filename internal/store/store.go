package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

// MsgRow 是信令消息的入库行。
type MsgRow struct {
	Project   string // 租户：项目；旧数据/兼容调用为 default
	Env       string // 租户：环境；同上
	CallID    string
	Hop       string // agent_id；M2 旧路径为空串
	SrcIP     string
	DstIP     string // 目的 IP：时间线展示「源 → 目的」；M5 之前入库的行为空
	DstPort   int    // 目的端口（信令通常 5060）；同上
	Ts        int64  // unix 毫秒
	Method    string
	Status    string
	IsRequest bool
	Raw       string
}

// CallRow 是通话聚合的入库行。
type CallRow struct {
	Project       string // 租户：项目；空值入库时回落 default
	Env           string // 租户：环境；同上
	CallID        string
	From, To      string
	State         string
	StartedAt     int64 // unix 毫秒
	EndedAt       int64
	HasProblem    bool
	GroupID       string // 跨机关联组 ID；M2 旧行为空
	DiagSummary   string // 规则结论分级计数摘要
	RootCause     string // 确定性根因摘要（列表展示）
	RootCauseJSON string // 完整根因假设（详情 API）
	AIStatus      string // AI 任务状态：空/queued/running/done/error/skipped
	AIJSON        string // AI 根因结果（source=ai 的结构化 JSON）
}

// CallFilter 是列表过滤条件：模糊匹配（Call-ID/主叫/被叫）、开始时间区间、
// 问题标记三态（nil=全部）与 limit。
type CallFilter struct {
	Limit   int
	Problem *bool  // nil=不过滤；true=只看问题通话；false=只看正常通话
	CallID  string // Call-ID 模糊匹配
	From    string // 主叫地址模糊匹配
	To      string // 被叫地址模糊匹配
	SinceMs int64  // 开始时间下界（unix 毫秒）
	UntilMs int64  // 开始时间上界
	Project string // 项目精确匹配（空=全部）
	Env     string // 环境精确匹配（空=全部）
	Q       string // 关键字：Call-ID/主叫/被叫任一模糊匹配（管理台检索）
}

type Store struct{ db *sql.DB }

// connPragmas 是每条 SQLite 连接都必须具备的 PRAGMA。
// journal_mode=WAL 是数据库文件的持久属性，但仍写进连接参数：新连接首次
// 打开时确认/切换一次，避免旧库（DELETE 模式）在首次连接之外的路径上不一致。
const connPragmas = "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"

// dsnWithPragmas 把连接级 PRAGMA 追加到 SQLite DSN。
//
// modernc.org/sqlite 对不以 "file:" 开头的 DSN 只把 '?' 之后当查询参数，
// 前半段原样作为文件路径交给 sqlite3_open_v2，因此 Windows 绝对路径
// （如 C:/data/sip.db）和 ":memory:" 都能直接拼接。_pragma 由驱动在每条新
// 物理连接建立时执行（连接池扩容时同样生效），解决了此前用 db.Exec 只作用
// 于第一条连接、并发写者拿到的额外连接没有 busy_timeout 的问题。
//
// 调用方若已自带查询串（本项目不这样用），用 '&' 续接以避免 DSN 语法错误。
func dsnWithPragmas(path string) string {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	return path + sep + connPragmas
}

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", dsnWithPragmas(path))
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		return nil, fmt.Errorf("建表: %w", err)
	}
	if _, err := db.Exec(schemaM2SQL); err != nil {
		return nil, fmt.Errorf("建表M2: %w", err)
	}
	for _, m := range migrateM2 {
		if _, err := db.Exec(m); err != nil {
			// 幂等：列已存在时报 duplicate column，忽略后继续。
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移: %w", err)
		}
	}
	// M3 迁移先于 schemaM3SQL：schemaM3SQL 里的 idx_msgs_hop_ts 引用
	// migrateM3 加出的 hop 列（SQLite 要求索引列已存在）。
	for _, m := range migrateM3 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M3: %w", err)
		}
	}
	if _, err := db.Exec(schemaM3SQL); err != nil {
		return nil, fmt.Errorf("建表M3: %w", err)
	}
	// 去重索引不再按 M3 的 (call_id,hop,...) 建：M7 迁移会改成带租户键的
	// idx_msgs_dedup_m7（见 migrateM7），旧索引留给迁移负责删除。
	for _, m := range migrateM4 {
		if _, err := db.Exec(m); err != nil {
			// 幂等：列已存在时报 duplicate column，忽略后继续。
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M4: %w", err)
		}
	}
	if _, err := db.Exec(schemaM4SQL); err != nil {
		return nil, fmt.Errorf("建表M4: %w", err)
	}
	for _, m := range migrateM5 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M5: %w", err)
		}
	}
	for _, m := range migrateM6 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M6: %w", err)
		}
	}
	if _, err := db.Exec(schemaKBSQL); err != nil {
		return nil, fmt.Errorf("建表KB: %w", err)
	}
	// M7 租户迁移必须在 schemaKBSQL 之后：kb_entries/custom_rules 已存在，
	// 才能给它们加 project 列并建租户维度索引。
	if err := migrateM7(db); err != nil {
		return nil, fmt.Errorf("迁移M7: %w", err)
	}
	if _, err := db.Exec(schemaM72SQL); err != nil {
		return nil, fmt.Errorf("建表M7.2: %w", err)
	}
	if _, err := db.Exec(indexM72SQL); err != nil {
		return nil, fmt.Errorf("索引M7.2: %w", err)
	}
	if err := migrateM73(db); err != nil {
		return nil, fmt.Errorf("建表M7.3: %w", err)
	}
	// M8：rtp_hop_streams 加 src 来源标记列（last-writer-wins 防双计）。
	for _, m := range migrateM8 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M8: %w", err)
		}
	}
	// M9：agents 采集来源列 + 组件候选表（自动登记）。
	for _, m := range migrateM9 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M9: %w", err)
		}
	}
	if _, err := db.Exec(schemaM9SQL); err != nil {
		return nil, fmt.Errorf("建表M9: %w", err)
	}
	// M10：AI token 用量与流水、agents 心跳运行态、候选建议字段与归属覆盖表。
	for _, m := range migrateM10 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M10: %w", err)
		}
	}
	if _, err := db.Exec(schemaM10SQL); err != nil {
		return nil, fmt.Errorf("建表M10: %w", err)
	}
	// M11：统一诊断规则知识库、同 IP 多组件候选与 Agent↔组件绑定关系。
	if err := migrateM11(db); err != nil {
		return nil, fmt.Errorf("迁移M11: %w", err)
	}
	// M12：环境登记表（采集侧先建项目/环境再上报的准入数据面）+ 停采标记列。
	for _, m := range migrateM12 {
		if _, err := db.Exec(m); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return nil, fmt.Errorf("迁移M12: %w", err)
		}
	}
	if _, err := db.Exec(schemaM12SQL); err != nil {
		return nil, fmt.Errorf("建表M12: %w", err)
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// SaveMsgs 是 M2 兼容入口：以 hop=""、src_ip=NULL 写入（行为与 M2 一致，
// 仅对完全相同行做静默去重，防止重放导致重复行）。
func (s *Store) SaveMsgs(rows []MsgRow) error {
	if len(rows) == 0 {
		return nil
	}
	legacy := make([]MsgRow, len(rows))
	copy(legacy, rows)
	for i := range legacy {
		legacy[i].Hop = ""
		legacy[i].SrcIP = "" // 空 SrcIP 在 SaveMsgsHop 内落 NULL
	}
	return s.SaveMsgsHop("", legacy)
}

// SaveMsgsHop 按 hop 写入信令；重试/重发产生的完全重复行被部分唯一索引
// 静默忽略（真实 SIP 重传的 ts 不同，不会被误去重）。
func (s *Store) SaveMsgsHop(hop string, rows []MsgRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO signaling_msgs
		(project,env,call_id,hop,ts,method,status,is_request,raw,src_ip,dst_ip,dst_port)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		project, env := defaultTenant(r.Project), defaultTenant(r.Env)
		ir := 0
		if r.IsRequest {
			ir = 1
		}
		srcIP := any(nil)
		if r.SrcIP != "" {
			srcIP = r.SrcIP
		}
		dstIP := any(nil)
		if r.DstIP != "" {
			dstIP = r.DstIP
		}
		dstPort := any(nil)
		if r.DstPort > 0 {
			dstPort = r.DstPort
		}
		if _, err := stmt.Exec(project, env, r.CallID, hop, r.Ts, r.Method, r.Status, ir, r.Raw,
			srcIP, dstIP, dstPort); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListMsgsByCall 返回通话的全部信令（含 hop/src_ip/dst_ip），按时间与插入顺序排序。
func (s *Store) ListMsgsByCall(callID string) ([]MsgRow, error) {
	rows, err := s.db.Query(
		"SELECT project,env,call_id,hop,src_ip,dst_ip,dst_port,ts,method,status,is_request,raw FROM signaling_msgs WHERE call_id=? ORDER BY ts,id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MsgRow
	for rows.Next() {
		var m MsgRow
		var ir int
		var hop, srcIP, dstIP sql.NullString
		var dstPort sql.NullInt64
		if err := rows.Scan(&m.Project, &m.Env, &m.CallID, &hop, &srcIP, &dstIP, &dstPort,
			&m.Ts, &m.Method, &m.Status, &ir, &m.Raw); err != nil {
			return nil, err
		}
		m.Hop = hop.String
		m.SrcIP = srcIP.String
		m.DstIP = dstIP.String
		m.DstPort = int(dstPort.Int64)
		m.IsRequest = ir == 1
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) UpsertCall(c CallRow) error {
	hp := 0
	if c.HasProblem {
		hp = 1
	}
	_, err := s.db.Exec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id,project,env)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(call_id) DO UPDATE SET state=excluded.state,
			from_uri=excluded.from_uri, to_uri=excluded.to_uri,
			ended_at=excluded.ended_at, has_problem=excluded.has_problem,
			group_id=COALESCE(NULLIF(excluded.group_id,''),group_id),
			project=COALESCE(NULLIF(excluded.project,''),project),
			env=COALESCE(NULLIF(excluded.env,''),env)`,
		c.CallID, c.From, c.To, c.State, c.StartedAt, c.EndedAt, hp, c.GroupID,
		defaultTenant(c.Project), defaultTenant(c.Env))
	return err
}

func (s *Store) ListCalls(f CallFilter) ([]CallRow, error) {
	q := "SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id,project,env," +
		"COALESCE(diag_summary,''),COALESCE(root_cause,''),COALESCE(ai_status,'') FROM calls"
	var conds []string
	args := []any{}
	if f.Problem != nil {
		conds = append(conds, "has_problem=?")
		args = append(args, boolInt(*f.Problem))
	}
	if f.CallID != "" {
		conds = append(conds, "call_id LIKE ?")
		args = append(args, "%"+f.CallID+"%")
	}
	if f.From != "" {
		conds = append(conds, "from_uri LIKE ?")
		args = append(args, "%"+f.From+"%")
	}
	if f.To != "" {
		conds = append(conds, "to_uri LIKE ?")
		args = append(args, "%"+f.To+"%")
	}
	if f.SinceMs > 0 {
		conds = append(conds, "started_at >= ?")
		args = append(args, f.SinceMs)
	}
	if f.UntilMs > 0 {
		conds = append(conds, "started_at <= ?")
		args = append(args, f.UntilMs)
	}
	if f.Project != "" {
		conds = append(conds, "project=?")
		args = append(args, f.Project)
	}
	if f.Env != "" {
		conds = append(conds, "env=?")
		args = append(args, f.Env)
	}
	if f.Q != "" {
		conds = append(conds, "(call_id LIKE ? OR from_uri LIKE ? OR to_uri LIKE ?)")
		pat := "%" + f.Q + "%"
		args = append(args, pat, pat, pat)
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY started_at DESC LIMIT ?"
	args = append(args, f.Limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CallRow
	for rows.Next() {
		var c CallRow
		var hp int
		var gid sql.NullString
		if err := rows.Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp, &gid,
			&c.Project, &c.Env, &c.DiagSummary, &c.RootCause, &c.AIStatus); err != nil {
			return nil, err
		}
		c.HasProblem = hp == 1
		c.GroupID = gid.String
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CallDetail(callID string) (CallRow, []MsgRow, error) {
	var c CallRow
	var hp int
	var gid, diag, root, ai, rootJSON, aiJSON sql.NullString
	err := s.db.QueryRow(
		"SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id,project,env,"+
			"COALESCE(diag_summary,''),COALESCE(root_cause,''),COALESCE(root_cause_json,''),"+
			"COALESCE(ai_status,''),COALESCE(ai_json,'') FROM calls WHERE call_id=?",
		callID).Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp, &gid,
		&c.Project, &c.Env, &diag, &root, &rootJSON, &ai, &aiJSON)
	if err != nil {
		return c, nil, err
	}
	c.HasProblem = hp == 1
	c.GroupID = gid.String
	c.DiagSummary = diag.String
	c.RootCause = root.String
	c.RootCauseJSON = rootJSON.String
	c.AIStatus = ai.String
	c.AIJSON = aiJSON.String
	// 消息按通话归属租户过滤（规格 §4.4「不跨租户合并」）：同一 Call-ID 若在
	// 多个租户出现（违约回放/配置错误），详情只展示 calls 行归属租户的消息，
	// 避免 hop 链与诊断证据混入其它环境。
	rows, err := s.db.Query(
		"SELECT project,env,hop,src_ip,dst_ip,dst_port,ts,method,status,is_request,raw FROM signaling_msgs "+
			"WHERE call_id=? AND project=? AND env=? ORDER BY ts,id",
		callID, c.Project, c.Env)
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	var msgs []MsgRow
	for rows.Next() {
		var m MsgRow
		var ir int
		var hop, srcIP, dstIP sql.NullString
		var dstPort sql.NullInt64
		if err := rows.Scan(&m.Project, &m.Env, &hop, &srcIP, &dstIP, &dstPort,
			&m.Ts, &m.Method, &m.Status, &ir, &m.Raw); err != nil {
			return c, nil, err
		}
		m.CallID = callID
		m.Hop = hop.String
		m.SrcIP = srcIP.String
		m.DstIP = dstIP.String
		m.DstPort = int(dstPort.Int64)
		m.IsRequest = ir == 1
		msgs = append(msgs, m)
	}
	return c, msgs, rows.Err()
}

// LegRow 是媒体腿的入库行（展示用编解码，offer/answer 拆分在管道层转换）。
type LegRow struct {
	CallID    string
	Hop       string // agent_id；M2 旧路径为空串
	LocalEP   string
	RemoteEP  string
	Codec     string
	Direction string
}

// StreamRow 是 RTP 流统计的入库行。
type StreamRow struct {
	CallID       string
	Hop          string // agent_id；M2 旧路径为空串
	SrcIP, DstIP string
	SrcPort      int
	DstPort      int
	SSRC         int
	Packets      int
	Lost         int
	Reordered    int
	MaxJitterMs  float64
	AvgJitterMs  float64
	FirstTs      int64 // unix 毫秒
	LastTs       int64
}

// EventRow 是时间线事件的入库行。
type EventRow struct {
	CallID  string
	Kind    string
	Ts      int64 // unix 毫秒
	Detail  string
	RefJSON string
}

// FindingRow 是规则诊断结论的入库行。
type FindingRow struct {
	CallID       string
	RuleID       string
	Category     string
	Severity     string
	Confidence   float64
	Text         string
	EvidenceJSON string
	Source       string // "rule"|"ai"
	Ts           int64  // unix 毫秒
	Hop          string // 观测/责任 hop
	SrcComponent string
	DstComponent string
	Segment      string // "A→B" 或单组件
	Cause        string // 根因摘要（规则/确定性分析）
	Problem      bool   // 是否构成通话故障（calls.has_problem 依据）
}

func (s *Store) ReplaceLegs(callID, hop string, rows []LegRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM media_legs WHERE call_id=? AND COALESCE(hop,'')=?", callID, hop); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT INTO media_legs(call_id,hop,local_ep,remote_ep,codec,direction) VALUES(?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(callID, hop, r.LocalEP, r.RemoteEP, r.Codec, r.Direction); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveLegs 是 M2 兼容入口：以 hop="" 追加写入。
func (s *Store) SaveLegs(callID string, legs []LegRow) error {
	if len(legs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		"INSERT INTO media_legs(call_id,hop,local_ep,remote_ep,codec,direction) VALUES(?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range legs {
		if _, err := stmt.Exec(callID, "", r.LocalEP, r.RemoteEP, r.Codec, r.Direction); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReplaceStreams 删除该通话该 hop 的流统计后重插（单事务，幂等收尾）。
func (s *Store) ReplaceStreams(callID, hop string, rows []StreamRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM rtp_streams WHERE call_id=? AND COALESCE(hop,'')=?", callID, hop); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT INTO rtp_streams(call_id,hop,src_ip,dst_ip,src_port,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(callID, hop, r.SrcIP, r.DstIP, r.SrcPort, r.DstPort, r.SSRC,
			r.Packets, r.Lost, r.Reordered, r.MaxJitterMs, r.AvgJitterMs, r.FirstTs, r.LastTs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveStreams 是 M2 兼容入口：以 hop="" 追加写入。
func (s *Store) SaveStreams(callID string, rows []StreamRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		"INSERT INTO rtp_streams(call_id,hop,src_ip,dst_ip,src_port,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(callID, "", r.SrcIP, r.DstIP, r.SrcPort, r.DstPort, r.SSRC,
			r.Packets, r.Lost, r.Reordered, r.MaxJitterMs, r.AvgJitterMs, r.FirstTs, r.LastTs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ReplaceFindings 删除该通话的规则诊断后重插（单事务，幂等）。
// AI 结论（source=ai）独立保存，不随规则重算被清掉。
func (s *Store) ReplaceFindings(callID string, rows []FindingRow) error {
	return s.replaceFindings(callID, "rule", rows)
}

// ReplaceAIFindings 只替换该通话的 AI 结论，保留规则结论。
func (s *Store) ReplaceAIFindings(callID string, rows []FindingRow) error {
	return s.replaceFindings(callID, "ai", rows)
}

func (s *Store) replaceFindings(callID, source string, rows []FindingRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM diagnoses WHERE call_id=? AND COALESCE(source,'rule')=?", callID, source); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT INTO diagnoses(call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts," +
		"hop,src_component,dst_component,segment,is_problem,cause) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if r.Source == "" {
			r.Source = source
		}
		if _, err := stmt.Exec(callID, r.RuleID, r.Category, r.Severity, r.Confidence, r.Text, r.EvidenceJSON,
			r.Source, r.Ts, r.Hop, r.SrcComponent, r.DstComponent, r.Segment, boolInt(r.Problem), r.Cause); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// PurgeBefore 删除结束时间（无结束则开始时间）早于 cutoff 的通话及其全部关联行。
//
// 时间戳为 0/NULL 的通话视为“时间未知”，永不按保留期删除——否则一次迁移
// 遗留或畸形的时间值会让刚入库的通话被立刻清掉。
//
// rtp_hop_streams 不属于任何 call_id，只能按自己的 last_ts 单独裁剪；这里的
// 裁剪是它唯一的生命周期终点：收尾（ReplaceStreams）不删跳流，因为二次收尾/
// 重算 R-HOP-02 仍需要这些 hop 级证据。
func (s *Store) PurgeBefore(cutoffMs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const cond = `COALESCE(NULLIF(ended_at,0), started_at) > 0
		AND COALESCE(NULLIF(ended_at,0), started_at) < ?`
	for _, q := range []string{
		`DELETE FROM signaling_msgs WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM media_legs WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM rtp_streams WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM events WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM diagnoses WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM call_groups WHERE call_id IN (SELECT call_id FROM calls WHERE ` + cond + `)`,
		`DELETE FROM rtp_hop_streams WHERE last_ts > 0 AND last_ts < ?`,
	} {
		if _, err := tx.Exec(q, cutoffMs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM calls WHERE `+cond, cutoffMs); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeBeforeProject 只清理指定项目的到期数据（规格 §6.4：项目级保留天数）。
// 时间口径与 PurgeBefore 相同：结束时间（无结束/为 0 则开始时间）早于 cutoff
// 的通话视为到期，0/未知时间永不删除；到期通话的全部关联行随 calls 行一并
// 删除。rtp_hop_streams / ai_jobs 自带 project 列，直接按 project + 时间裁剪，
// 不经 calls 子查询（rtp_hop_streams 本就没有 call_id）。
func (s *Store) PurgeBeforeProject(project string, cutoffMs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const cond = `project=? AND COALESCE(NULLIF(ended_at,0), started_at) > 0
		AND COALESCE(NULLIF(ended_at,0), started_at) < ?`
	for _, tbl := range []string{"signaling_msgs", "media_legs", "rtp_streams", "events", "diagnoses", "call_groups"} {
		if _, err := tx.Exec(`DELETE FROM `+tbl+` WHERE call_id IN
			(SELECT call_id FROM calls WHERE `+cond+`)`, project, cutoffMs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM rtp_hop_streams WHERE project=? AND last_ts>0 AND last_ts<?`,
		project, cutoffMs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ai_jobs WHERE project=? AND updated_at>0 AND updated_at<?`,
		project, cutoffMs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM calls WHERE `+cond, project, cutoffMs); err != nil {
		return err
	}
	return tx.Commit()
}

// ListProjectNames 返回需要按保留期清理的项目：projects 表 ∪ calls ∪ agents
// 的去重项目名（排除空串）。agent 上报/历史通话出现过的项目即使未在管理台
// 登记也要清理，避免租户数据只增不减。
func (s *Store) ListProjectNames() ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM projects
		UNION SELECT project FROM calls UNION SELECT project FROM agents ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		if n != "" {
			out = append(out, n)
		}
	}
	return out, rows.Err()
}

func (s *Store) SaveEvents(rows []EventRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		"INSERT INTO events(call_id,kind,ts,detail,ref_json) VALUES(?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.CallID, r.Kind, r.Ts, r.Detail, r.RefJSON); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) SaveFindings(rows []FindingRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		"INSERT INTO diagnoses(call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts," +
			"hop,src_component,dst_component,segment,is_problem,cause) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.CallID, r.RuleID, r.Category, r.Severity, r.Confidence,
			r.Text, r.EvidenceJSON, r.Source, r.Ts, r.Hop, r.SrcComponent, r.DstComponent,
			r.Segment, boolInt(r.Problem), r.Cause); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateDiagSummary 回写通话的诊断摘要（calls.diag_summary；规则评估后由流水线调用）。
func (s *Store) UpdateDiagSummary(callID, summary string) error {
	_, err := s.db.Exec("UPDATE calls SET diag_summary=? WHERE call_id=?", summary, callID)
	return err
}

// DiagSummary 读取通话的诊断摘要（未写/通话不存在时为空串或 sql.ErrNoRows）。
func (s *Store) DiagSummary(callID string) (string, error) {
	var sum string
	err := s.db.QueryRow("SELECT COALESCE(diag_summary,'') FROM calls WHERE call_id=?", callID).Scan(&sum)
	if err != nil {
		return "", err
	}
	return sum, nil
}

// UpdateCallAnalysis 回写通话级根因（摘要文本 + 结构化 JSON）。
func (s *Store) UpdateCallAnalysis(callID, rootCause, rootCauseJSON string) error {
	_, err := s.db.Exec("UPDATE calls SET root_cause=?, root_cause_json=? WHERE call_id=?",
		rootCause, rootCauseJSON, callID)
	return err
}

// UpdateCallAI 回写 AI 任务状态与结果。
func (s *Store) UpdateCallAI(callID, status, aiJSON string) error {
	_, err := s.db.Exec("UPDATE calls SET ai_status=?, ai_json=? WHERE call_id=?", status, aiJSON, callID)
	return err
}

// SetCallProblem 设置单条通话的问题标记（AI 复核后校正用）。
func (s *Store) SetCallProblem(callID string, problem bool) error {
	_, err := s.db.Exec("UPDATE calls SET has_problem=? WHERE call_id=?", boolInt(problem), callID)
	return err
}

// SetCallRootCauseIfUnresolved 在通话根因仍是「未发现」口径（空/未发现…/
// 已采集段…）时用 AI 推测补写：AI 判定为故障后同步 has_problem，但根因
// 不跟上会出现列表「标红但未发现故障」的自相矛盾。规则根因（488/丢包等
// 真实结论）不匹配该口径，不会被覆盖。
func (s *Store) SetCallRootCauseIfUnresolved(callID, cause string) error {
	if cause == "" {
		return nil
	}
	_, err := s.db.Exec(`UPDATE calls SET root_cause=? WHERE call_id=? AND
		(COALESCE(root_cause,'')='' OR root_cause LIKE '未发现%' OR root_cause LIKE '已采集段%')`,
		cause, callID)
	return err
}

// UpdateGroupProblem 把组级问题标记同步到 B2BUA 两腿：任一条腿判定为问题，
// 整个逻辑通话都应在列表里标红（否则 A/B 腿只标一条，用户看到“漏标”）。
// 同步为问题时，把原本“未发现故障”的对端腿根因补成组级说明——否则列表
// 出现“标红但描述未发现故障”的自相矛盾（对端腿自己的规则结论是空的）。
func (s *Store) UpdateGroupProblem(groupID string, problem bool) error {
	if groupID == "" {
		return nil
	}
	q := `UPDATE calls SET has_problem=? WHERE call_id=? OR call_id IN
		(SELECT call_id FROM call_groups WHERE group_id=?)`
	args := []any{boolInt(problem), groupID, groupID}
	if problem {
		q = `UPDATE calls SET has_problem=1,
			root_cause=CASE WHEN has_problem=0 THEN '同组对端腿检出故障（B2BUA 组问题）' ELSE root_cause END
			WHERE call_id=? OR call_id IN (SELECT call_id FROM call_groups WHERE group_id=?)`
		args = []any{groupID, groupID}
	}
	_, err := s.db.Exec(q, args...)
	return err
}

// GroupHasProblem 返回组内是否已有任意一条腿被标记为问题。
func (s *Store) GroupHasProblem(groupID string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COALESCE(MAX(has_problem),0) FROM calls WHERE call_id=? OR call_id IN
		(SELECT call_id FROM call_groups WHERE group_id=?)`, groupID, groupID).Scan(&n)
	return n == 1, err
}

// UpsertAIJob 入队一次 AI 分析（按 call_id 去重）。相同内容哈希已完成时不重复
// 入队，由调用方先查 GetAIJob / AIJobStatus。symptom 是用户报告的故障现象（可为空），
// 参与内容哈希——同一通话补充/更换现象会重新入队再诊断。
// 同步把 calls.ai_status 置为 queued（保留既有 ai_json，避免重诊断期间清空历史结论）。
func (s *Store) UpsertAIJob(callID, hash, symptom string, now int64) error {
	// project/env 从 calls 行带入（任务只对已收尾通话入队），供按项目清理/
	// 统计使用；通话不存在时回落 default/default，避免 NULL。
	if _, err := s.db.Exec(`INSERT INTO ai_jobs(call_id,project,env,hash,status,attempts,error,symptom,created_at,updated_at)
		VALUES(?,
			COALESCE((SELECT project FROM calls WHERE call_id=?),'default'),
			COALESCE((SELECT env FROM calls WHERE call_id=?),'default'),
			?, 'queued',0,'',?,?,?)
		ON CONFLICT(call_id) DO UPDATE SET project=excluded.project,env=excluded.env,
		hash=excluded.hash,status='queued',
		attempts=0,error='',symptom=excluded.symptom,updated_at=excluded.updated_at`,
		callID, callID, callID, hash, symptom, now, now); err != nil {
		return err
	}
	_, err := s.db.Exec(`UPDATE calls SET ai_status='queued' WHERE call_id=?`, callID)
	return err
}

// AIJobInfo 是 ai_jobs 表单通话任务详情（含防重哈希、现象、错误、token 消耗与原始输出）。
type AIJobInfo struct {
	CallID           string
	Hash             string
	Status           string
	Symptom          string
	Error            string
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
	Model            string
	RawOutput        string // 原始输出（截断续写各轮拼接的全文 + 轮次标记），页面展示用
	UpdatedAt        int64
}

// AIJobStatus 返回任务内容哈希与状态；无任务时返回空串。
func (s *Store) AIJobStatus(callID string) (hash, status string, err error) {
	err = s.db.QueryRow("SELECT COALESCE(hash,''),COALESCE(status,'') FROM ai_jobs WHERE call_id=?", callID).
		Scan(&hash, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	return hash, status, err
}

// GetAIJob 读取单通话完整 AI 任务记录（不存在时 ok=false）。
func (s *Store) GetAIJob(callID string) (AIJobInfo, bool, error) {
	var info AIJobInfo
	info.CallID = callID
	err := s.db.QueryRow(`SELECT COALESCE(hash,''),COALESCE(status,''),COALESCE(symptom,''),
		COALESCE(error,''),COALESCE(prompt_tokens,0),COALESCE(completion_tokens,0),
		COALESCE(total_tokens,0),COALESCE(model,''),COALESCE(raw_output,''),COALESCE(updated_at,0)
		FROM ai_jobs WHERE call_id=?`, callID).
		Scan(&info.Hash, &info.Status, &info.Symptom, &info.Error,
			&info.PromptTokens, &info.CompletionTokens, &info.TotalTokens, &info.Model, &info.RawOutput, &info.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return AIJobInfo{}, false, nil
	}
	if err != nil {
		return AIJobInfo{}, false, err
	}
	return info, true, nil
}

// SetAIJobRawOutput 持久化一次诊断的原始输出（M12）：含截断续写各轮标记的
// 全文。页面「查看原始输出」与线下排查（<data>/ai_output 文件）共用同一份内容。
func (s *Store) SetAIJobRawOutput(callID, raw string, now int64) error {
	_, err := s.db.Exec(`UPDATE ai_jobs SET raw_output=?, updated_at=? WHERE call_id=?`, raw, now, callID)
	return err
}

// ResetStaleRunningAIJobs 在服务端启动时清理上次进程退出遗留的 queued/running 任务，
// 避免重启后通话永久停留在“诊断中”无法再次触发。
func (s *Store) ResetStaleRunningAIJobs(now int64) (int64, error) {
	const msg = "服务重启中断，请重新发起诊断"
	res, err := s.db.Exec(`UPDATE ai_jobs SET status='error', error=?, updated_at=?
		WHERE status IN ('queued','running')`, msg, now)
	if err != nil {
		return 0, err
	}
	if _, err := s.db.Exec(`UPDATE calls SET ai_status='error'
		WHERE ai_status IN ('queued','running')`); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// SetAIJobStatus 更新任务状态（running/done/error）与错误信息。
func (s *Store) SetAIJobStatus(callID, status, errMsg string, now int64) error {
	_, err := s.db.Exec(`UPDATE ai_jobs SET status=?, error=?, updated_at=?,
		attempts=attempts+CASE WHEN ?='running' THEN 1 ELSE 0 END WHERE call_id=?`,
		status, errMsg, now, status, callID)
	return err
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// defaultTenant 把空租户回落 default（旧数据/兼容调用），非空值原样返回。
func defaultTenant(v string) string {
	if v == "" {
		return "default"
	}
	return v
}

// CallFull 返回通话五元组详情：calls 行 + 信令消息 + 媒体腿 + RTP 流 + 诊断结论。
func (s *Store) CallFull(callID string) (CallRow, []MsgRow, []LegRow, []StreamRow, []FindingRow, error) {
	c, msgs, err := s.CallDetail(callID)
	if err != nil {
		return c, nil, nil, nil, nil, err
	}
	legs, err := s.listLegs(callID)
	if err != nil {
		return c, nil, nil, nil, nil, err
	}
	streams, err := s.listStreams(callID)
	if err != nil {
		return c, nil, nil, nil, nil, err
	}
	findings, err := s.listFindings(callID)
	if err != nil {
		return c, nil, nil, nil, nil, err
	}
	return c, msgs, legs, streams, findings, nil
}

func (s *Store) listLegs(callID string) ([]LegRow, error) {
	rows, err := s.db.Query(
		"SELECT call_id,hop,local_ep,remote_ep,codec,direction FROM media_legs WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LegRow
	for rows.Next() {
		var r LegRow
		var hop sql.NullString
		if err := rows.Scan(&r.CallID, &hop, &r.LocalEP, &r.RemoteEP, &r.Codec, &r.Direction); err != nil {
			return nil, err
		}
		r.Hop = hop.String
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) listStreams(callID string) ([]StreamRow, error) {
	rows, err := s.db.Query(
		"SELECT call_id,hop,src_ip,dst_ip,src_port,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts FROM rtp_streams WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StreamRow
	for rows.Next() {
		var r StreamRow
		var hop sql.NullString
		if err := rows.Scan(&r.CallID, &hop, &r.SrcIP, &r.DstIP, &r.SrcPort, &r.DstPort, &r.SSRC,
			&r.Packets, &r.Lost, &r.Reordered, &r.MaxJitterMs, &r.AvgJitterMs, &r.FirstTs, &r.LastTs); err != nil {
			return nil, err
		}
		r.Hop = hop.String
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) listFindings(callID string) ([]FindingRow, error) {
	rows, err := s.db.Query(
		"SELECT call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts,"+
			"COALESCE(hop,''),COALESCE(src_component,''),COALESCE(dst_component,''),"+
			"COALESCE(segment,''),COALESCE(is_problem,0),COALESCE(cause,'') "+
			"FROM diagnoses WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var r FindingRow
		var prob int
		if err := rows.Scan(&r.CallID, &r.RuleID, &r.Category, &r.Severity, &r.Confidence,
			&r.Text, &r.EvidenceJSON, &r.Source, &r.Ts, &r.Hop, &r.SrcComponent, &r.DstComponent,
			&r.Segment, &prob, &r.Cause); err != nil {
			return nil, err
		}
		r.Problem = prob == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

// 流来源标记（M8 last-writer-wins）：同一五元组流可能同时有 agent 包级统计
// 与 HEP RTCP 统计两个来源，单组件二选一切换窗口内两者并存。StreamSrcAgent
// 是 agent 包级统计（默认、旧行为），StreamSrcHEP 是 RTCP-HEP 统计。
const (
	StreamSrcAgent  = "agent"
	StreamSrcHEP    = "hep"
	StreamSrcWebRTC = "webrtc"
)

// HopStreamRow 是 agent/HEP/WebRTC 上报的跳级 RTP 增量（server 侧累加）。
// Hop 可选：单 Agent 多组件分流时携带目标逻辑组件名，空则由服务端回落 agent_id。
// Src 是来源标记：HEP 批次填 StreamSrcHEP；WebRTC 填 StreamSrcWebRTC；agent 填 StreamSrcAgent 或空。
type HopStreamRow struct {
	Hop              string
	SrcIP, DstIP     string
	SrcPort, DstPort int
	SSRC             uint32
	Packets, Lost    int
	Reordered        int
	MaxJitter        float64
	AvgJitter        float64
	FirstTs, LastTs  int64
	Src              string
}

// ListEventsByCall 查询通话关联的事件（时间升序）。
func (s *Store) ListEventsByCall(callID string) ([]EventRow, error) {
	rows, err := s.db.Query(`SELECT call_id,COALESCE(kind,''),COALESCE(ts,0),COALESCE(detail,''),COALESCE(ref_json,'{}')
		FROM events WHERE call_id=? ORDER BY ts, id`, callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventRow
	for rows.Next() {
		var r EventRow
		if err := rows.Scan(&r.CallID, &r.Kind, &r.Ts, &r.Detail, &r.RefJSON); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AgentRow 是已登记 agent 的元信息（含所属租户与 M10 心跳运行态）。
type AgentRow struct {
	Project, Env  string
	AgentID, Host string
	LastSeen      int64
	Source        string // 采集来源：agent（gRPC sidecar）| hep（HEP3 直报）；M9 前旧行为空
	Iface         string
	BPF           string
	Status        string // capturing | error | ""
	StatusDetail  string
	LocalIPs      string // JSON string[]
	DetectedJSON  string // JSON []DetectedComponent
	StartedAt     int64
	Version       string
	CaptureDisabled bool // M12：控制台停止采集标记（心跳下发，Agent 收到后丢包不落库）
	CaptureIP       string // 采集端 IP：部署 Agent 的主机/容器出口 IP（按上报链路对端地址登记）
}

// 采集来源常量：与流来源标记（StreamSrcAgent/StreamSrcHEP）同一套词汇。
const (
	AgentSrcGRPC   = "agent"
	AgentSrcHEP    = "hep"
	AgentSrcWebRTC = "webrtc"
)

// UpsertHopStreams 按 (project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc)
// 聚合：不同租户的同名 hop 各自聚合，互不覆盖。
//
// 聚合语义分两种（M8 last-writer-wins）：
//   - 同来源增量（与已存行 src 相同）：累加——包/丢包/乱序相加，max_jitter
//     取最大，avg_jitter 按包数加权平均，first_ts 取最早非零，last_ts 取最大；
//   - 异来源覆盖（src 不同，如切换窗口内 agent 统计被 RTCP 统计替换）：
//     整体替换该键的累计值——RTCP 报的是周期性累计值而非增量，叠加必双计。
//     切换窗口内旧的 agent 增量被 RTCP 增量覆盖，最终值正确；单一来源时
//     退化为普通累加，与 M8 之前行为一致。
func (s *Store) UpsertHopStreams(project, env, hop string, rows []HopStreamRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const q = `INSERT INTO rtp_hop_streams(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts,src)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc) DO UPDATE SET
 packets=CASE WHEN rtp_hop_streams.src=excluded.src
   THEN rtp_hop_streams.packets+excluded.packets ELSE excluded.packets END,
 lost=CASE WHEN rtp_hop_streams.src=excluded.src
   THEN rtp_hop_streams.lost+excluded.lost ELSE excluded.lost END,
 reordered=CASE WHEN rtp_hop_streams.src=excluded.src
   THEN rtp_hop_streams.reordered+excluded.reordered ELSE excluded.reordered END,
 max_jitter=CASE WHEN rtp_hop_streams.src=excluded.src
   THEN MAX(rtp_hop_streams.max_jitter,excluded.max_jitter) ELSE excluded.max_jitter END,
 avg_jitter=CASE WHEN rtp_hop_streams.src<>excluded.src THEN excluded.avg_jitter
   WHEN rtp_hop_streams.packets+excluded.packets>0
     THEN (rtp_hop_streams.avg_jitter*rtp_hop_streams.packets+excluded.avg_jitter*excluded.packets)/(rtp_hop_streams.packets+excluded.packets)
   ELSE excluded.avg_jitter END,
 first_ts=CASE WHEN rtp_hop_streams.src<>excluded.src THEN excluded.first_ts
   WHEN rtp_hop_streams.first_ts=0 OR (excluded.first_ts>0 AND excluded.first_ts<rtp_hop_streams.first_ts)
     THEN excluded.first_ts ELSE rtp_hop_streams.first_ts END,
 last_ts=MAX(rtp_hop_streams.last_ts,excluded.last_ts),
 src=excluded.src`
	stmt, err := tx.Prepare(q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		src := r.Src
		if src == "" {
			src = StreamSrcAgent
		}
		if _, err := stmt.Exec(project, env, hop, r.SrcIP, r.SrcPort, r.DstIP, r.DstPort, r.SSRC,
			r.Packets, r.Lost, r.Reordered, r.MaxJitter, r.AvgJitter, r.FirstTs, r.LastTs, src); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListHopStreams 返回某租户下某 hop 的全部跳级 RTP 聚合（确定性排序）。
func (s *Store) ListHopStreams(project, env, hop string) ([]HopStreamRow, error) {
	rows, err := s.db.Query("SELECT src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts,COALESCE(src,'') FROM rtp_hop_streams WHERE project=? AND env=? AND hop=? ORDER BY src_ip,src_port,dst_ip,dst_port,ssrc", project, env, hop)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HopStreamRow
	for rows.Next() {
		var r HopStreamRow
		if err := rows.Scan(&r.SrcIP, &r.SrcPort, &r.DstIP, &r.DstPort, &r.SSRC, &r.Packets, &r.Lost,
			&r.Reordered, &r.MaxJitter, &r.AvgJitter, &r.FirstTs, &r.LastTs, &r.Src); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertAgent 在指定租户登记/更新 agent（host 与 last_seen 均覆盖）。
// 主键是 (project, env, agent_id)：不同环境同名 agent 各自登记。
// source 标记采集来源（gRPC sidecar=agent）：已有行不降级——同名 agent 从
// HEP 切回 agent 上报时保留首次登记的来源，由管理台改。
func (s *Store) UpsertAgent(project, env, agentID, host string, now int64) error {
	return s.upsertAgentSrc(project, env, agentID, host, AgentSrcGRPC, now)
}

// UpsertAgentHEP 同 UpsertAgent，但来源标记为 hep（HEP capture-id 直报，
// 无 host 概念，host 落空串）。
func (s *Store) UpsertAgentHEP(project, env, agentID string, now int64) error {
	return s.upsertAgentSrc(project, env, agentID, "", AgentSrcHEP, now)
}

func (s *Store) upsertAgentSrc(project, env, agentID, host, source string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen,source) VALUES(?,?,?,?,?,?)
ON CONFLICT(project,env,agent_id) DO UPDATE SET host=excluded.host, last_seen=excluded.last_seen`,
		project, env, agentID, host, now, source)
	return err
}

// TouchAgent 只刷新本租户该 agent 的 last_seen，不清空已登记的 host 与来源。
func (s *Store) TouchAgent(project, env, agentID string, now int64) error {
	return s.TouchAgentSrc(project, env, agentID, AgentSrcGRPC, now)
}

// TouchAgentSrcIP 同 TouchAgentSrc，但可登记采集端 IP（上报链路的对端地址，
// 即部署 Agent 的主机/容器出口 IP）；空值不覆盖已登记值。
func (s *Store) TouchAgentSrcIP(project, env, agentID, source, captureIP string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen,source,capture_ip) VALUES(?,?,?,'',?,?,?)
ON CONFLICT(project,env,agent_id) DO UPDATE SET last_seen=excluded.last_seen,
	capture_ip=CASE WHEN excluded.capture_ip<>'' THEN excluded.capture_ip ELSE agents.capture_ip END`,
		project, env, agentID, now, source, captureIP)
	return err
}

// TouchAgentSrc 同 TouchAgent，但可指定登记来源；已有行不降级来源——
// 同一 agent_id 先后经两条路上报时保留首次登记值（管理台可手工改）。
func (s *Store) TouchAgentSrc(project, env, agentID, source string, now int64) error {
	return s.TouchAgentSrcIP(project, env, agentID, source, "", now)
}

// SetAgentSource 管理台手工修正采集来源（agent|hep）。
func (s *Store) SetAgentSource(project, env, agentID, source string) error {
	if source != AgentSrcGRPC && source != AgentSrcHEP {
		return errors.New("source 须为 agent 或 hep")
	}
	_, err := s.db.Exec(`UPDATE agents SET source=? WHERE project=? AND env=? AND agent_id=?`,
		source, project, env, agentID)
	return err
}

const agentSelectCols = `project,env,agent_id,COALESCE(host,''),last_seen,COALESCE(source,'agent'),
	COALESCE(iface,''),COALESCE(bpf,''),COALESCE(status,''),COALESCE(status_detail,''),
	COALESCE(local_ips,'[]'),COALESCE(detected_json,'[]'),COALESCE(started_at,0),COALESCE(version,''),COALESCE(capture_disabled,0),COALESCE(capture_ip,'')`

// ListAgents 返回全部租户的全部 agent，按 (project, env, agent_id) 排序。
func (s *Store) ListAgents() ([]AgentRow, error) {
	return s.listAgents("SELECT " + agentSelectCols + " FROM agents ORDER BY project,env,agent_id")
}

// ListAgentsByTenant 返回指定租户的 agent，按 agent_id 排序。
func (s *Store) ListAgentsByTenant(project, env string) ([]AgentRow, error) {
	return s.listAgents("SELECT "+agentSelectCols+" FROM agents WHERE project=? AND env=? ORDER BY agent_id", project, env)
}

// ListAgentsByProject 返回指定项目下全部环境的 agent，按 (env, agent_id) 排序。
func (s *Store) ListAgentsByProject(project string) ([]AgentRow, error) {
	return s.listAgents("SELECT "+agentSelectCols+" FROM agents WHERE project=? ORDER BY env,agent_id", project)
}

func scanAgentRow(scan func(dest ...any) error) (AgentRow, error) {
	var a AgentRow
	err := scan(&a.Project, &a.Env, &a.AgentID, &a.Host, &a.LastSeen, &a.Source,
		&a.Iface, &a.BPF, &a.Status, &a.StatusDetail,
		&a.LocalIPs, &a.DetectedJSON, &a.StartedAt, &a.Version, &a.CaptureDisabled, &a.CaptureIP)
	return a, err
}

func (s *Store) listAgents(q string, args ...any) ([]AgentRow, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRow
	for rows.Next() {
		a, err := scanAgentRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SaveGroups 写 callID → groupID 映射（幂等覆盖），并在同一事务内把该映射
// 同步到 calls.group_id：分组可能由收尾引擎在通话收尾之后重算（规范组 ID
// 变化或新成员加入），不同步会让 ListCalls/CallDetail 残留旧组。
// 对尚未收尾（calls 行不存在）的成员是 no-op，其自身收尾时会写入正确组 ID。
func (s *Store) SaveGroups(pairs map[string]string) error {
	if len(pairs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare("INSERT INTO call_groups(call_id,group_id) VALUES(?,?) ON CONFLICT(call_id) DO UPDATE SET group_id=excluded.group_id")
	if err != nil {
		return err
	}
	defer stmt.Close()
	update, err := tx.Prepare("UPDATE calls SET group_id=? WHERE call_id=?")
	if err != nil {
		return err
	}
	defer update.Close()
	for cid, gid := range pairs {
		if _, err := stmt.Exec(cid, gid); err != nil {
			return err
		}
		if _, err := update.Exec(gid, cid); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListCallIDsByHopsTime 返回指定租户下，在给定 hop 集合、时间窗内出现过信令
// 的通话 ID（关联候选）。
func (s *Store) ListCallIDsByHopsTime(project, env string, hops []string, fromMs, toMs int64) ([]string, error) {
	if len(hops) == 0 {
		return nil, nil
	}
	ph := make([]string, len(hops))
	args := make([]any, 0, len(hops)+4)
	args = append(args, project, env)
	for i, h := range hops {
		ph[i] = "?"
		args = append(args, h)
	}
	q := "SELECT DISTINCT call_id FROM signaling_msgs WHERE project=? AND env=? AND hop IN (" + strings.Join(ph, ",") + ") AND ts BETWEEN ? AND ? ORDER BY call_id"
	args = append(args, fromMs, toMs)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GroupOf 返回通话所属组 ID 与全部成员；未分组的通话自成一组。
func (s *Store) GroupOf(callID string) (string, []string, error) {
	var gid string
	err := s.db.QueryRow("SELECT group_id FROM call_groups WHERE call_id=?", callID).Scan(&gid)
	if err == sql.ErrNoRows {
		return callID, []string{callID}, nil // 未分组的通话自成一组
	}
	if err != nil {
		return "", nil, err
	}
	rows, err := s.db.Query("SELECT call_id FROM call_groups WHERE group_id=? ORDER BY call_id", gid)
	if err != nil {
		return "", nil, err
	}
	defer rows.Close()
	var members []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return "", nil, err
		}
		members = append(members, c)
	}
	return gid, members, rows.Err()
}
