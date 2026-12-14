package store

import (
	"database/sql"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

// MsgRow 是信令消息的入库行。
type MsgRow struct {
	CallID    string
	Hop       string // agent_id；M2 旧路径为空串
	SrcIP     string
	Ts        int64 // unix 毫秒
	Method    string
	Status    string
	IsRequest bool
	Raw       string
}

// CallRow 是通话聚合的入库行。
type CallRow struct {
	CallID     string
	From, To   string
	State      string
	StartedAt  int64 // unix 毫秒
	EndedAt    int64
	HasProblem bool
	GroupID    string // 跨机关联组 ID；M2 旧行为空
}

// CallFilter 是列表过滤条件（v1：时间倒序 + limit）。
type CallFilter struct {
	Limit       int
	OnlyProblem bool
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
	// 去重索引引用 hop 列，必须在 migrateM3 之后建；旧 M2 行 hop 为 NULL，不参与索引。
	if _, err := db.Exec(indexM3SQL); err != nil {
		return nil, fmt.Errorf("建M3索引: %w", err)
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
		(call_id,hop,ts,method,status,is_request,raw,src_ip) VALUES(?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		ir := 0
		if r.IsRequest {
			ir = 1
		}
		srcIP := any(nil)
		if r.SrcIP != "" {
			srcIP = r.SrcIP
		}
		if _, err := stmt.Exec(r.CallID, hop, r.Ts, r.Method, r.Status, ir, r.Raw, srcIP); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListMsgsByCall 返回通话的全部信令（含 hop/src_ip），按时间与插入顺序排序。
func (s *Store) ListMsgsByCall(callID string) ([]MsgRow, error) {
	rows, err := s.db.Query(
		"SELECT call_id,hop,src_ip,ts,method,status,is_request,raw FROM signaling_msgs WHERE call_id=? ORDER BY ts,id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MsgRow
	for rows.Next() {
		var m MsgRow
		var ir int
		var hop, srcIP sql.NullString
		if err := rows.Scan(&m.CallID, &hop, &srcIP, &m.Ts, &m.Method, &m.Status, &ir, &m.Raw); err != nil {
			return nil, err
		}
		m.Hop = hop.String
		m.SrcIP = srcIP.String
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
	_, err := s.db.Exec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(call_id) DO UPDATE SET state=excluded.state,
			from_uri=excluded.from_uri, to_uri=excluded.to_uri,
			ended_at=excluded.ended_at, has_problem=excluded.has_problem,
			group_id=COALESCE(NULLIF(excluded.group_id,''),group_id)`,
		c.CallID, c.From, c.To, c.State, c.StartedAt, c.EndedAt, hp, c.GroupID)
	return err
}

func (s *Store) ListCalls(f CallFilter) ([]CallRow, error) {
	q := "SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id FROM calls"
	args := []any{}
	if f.OnlyProblem {
		q += " WHERE has_problem=1"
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
		if err := rows.Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp, &gid); err != nil {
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
	var gid sql.NullString
	err := s.db.QueryRow(
		"SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem,group_id FROM calls WHERE call_id=?",
		callID).Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp, &gid)
	if err != nil {
		return c, nil, err
	}
	c.HasProblem = hp == 1
	c.GroupID = gid.String
	rows, err := s.db.Query(
		"SELECT hop,src_ip,ts,method,status,is_request,raw FROM signaling_msgs WHERE call_id=? ORDER BY ts,id",
		callID)
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	var msgs []MsgRow
	for rows.Next() {
		var m MsgRow
		var ir int
		var hop, srcIP sql.NullString
		if err := rows.Scan(&hop, &srcIP, &m.Ts, &m.Method, &m.Status, &ir, &m.Raw); err != nil {
			return c, nil, err
		}
		m.CallID = callID
		m.Hop = hop.String
		m.SrcIP = srcIP.String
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
	Source       string // "rule"
	Ts           int64  // unix 毫秒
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

// ReplaceFindings 删除该通话的全部诊断后重插（单事务，幂等）。
func (s *Store) ReplaceFindings(callID string, rows []FindingRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec("DELETE FROM diagnoses WHERE call_id=?", callID); err != nil {
		return err
	}
	stmt, err := tx.Prepare("INSERT INTO diagnoses(call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts) VALUES(?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(callID, r.RuleID, r.Category, r.Severity, r.Confidence, r.Text, r.EvidenceJSON, r.Source, r.Ts); err != nil {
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
		"INSERT INTO diagnoses(call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts) VALUES(?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(r.CallID, r.RuleID, r.Category, r.Severity, r.Confidence,
			r.Text, r.EvidenceJSON, r.Source, r.Ts); err != nil {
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
		"SELECT call_id,rule_id,category,severity,confidence,text,evidence_json,source,ts FROM diagnoses WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var r FindingRow
		if err := rows.Scan(&r.CallID, &r.RuleID, &r.Category, &r.Severity, &r.Confidence,
			&r.Text, &r.EvidenceJSON, &r.Source, &r.Ts); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// HopStreamRow 是 agent 上报的跳级 RTP 增量（server 侧累加）。
type HopStreamRow struct {
	SrcIP, DstIP     string
	SrcPort, DstPort int
	SSRC             uint32
	Packets, Lost    int
	Reordered        int
	MaxJitter        float64
	AvgJitter        float64
	FirstTs, LastTs  int64
}

// AgentRow 是已登记 agent 的元信息。
type AgentRow struct {
	AgentID, Host string
	LastSeen      int64
}

// UpsertHopStreams 按 (hop,src_ip,src_port,dst_ip,dst_port,ssrc) 累加：
// 包/丢包/乱序相加，max_jitter 取最大，avg_jitter 按包数加权平均，
// first_ts 取最早非零，last_ts 取最大。
func (s *Store) UpsertHopStreams(hop string, rows []HopStreamRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const q = `INSERT INTO rtp_hop_streams(hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(hop,src_ip,src_port,dst_ip,dst_port,ssrc) DO UPDATE SET
 packets=packets+excluded.packets,
 lost=lost+excluded.lost,
 reordered=reordered+excluded.reordered,
 max_jitter=MAX(max_jitter,excluded.max_jitter),
 avg_jitter=CASE WHEN packets+excluded.packets>0
   THEN (avg_jitter*packets+excluded.avg_jitter*excluded.packets)/(packets+excluded.packets)
   ELSE excluded.avg_jitter END,
 first_ts=CASE WHEN first_ts=0 OR (excluded.first_ts>0 AND excluded.first_ts<first_ts) THEN excluded.first_ts ELSE first_ts END,
 last_ts=MAX(last_ts,excluded.last_ts)`
	stmt, err := tx.Prepare(q)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(hop, r.SrcIP, r.SrcPort, r.DstIP, r.DstPort, r.SSRC,
			r.Packets, r.Lost, r.Reordered, r.MaxJitter, r.AvgJitter, r.FirstTs, r.LastTs); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListHopStreams 返回某 hop 的全部跳级 RTP 聚合（确定性排序）。
func (s *Store) ListHopStreams(hop string) ([]HopStreamRow, error) {
	rows, err := s.db.Query("SELECT src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts FROM rtp_hop_streams WHERE hop=? ORDER BY src_ip,src_port,dst_ip,dst_port,ssrc", hop)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HopStreamRow
	for rows.Next() {
		var r HopStreamRow
		if err := rows.Scan(&r.SrcIP, &r.SrcPort, &r.DstIP, &r.DstPort, &r.SSRC, &r.Packets, &r.Lost,
			&r.Reordered, &r.MaxJitter, &r.AvgJitter, &r.FirstTs, &r.LastTs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertAgent 登记/更新 agent（host 与 last_seen 均覆盖）。
func (s *Store) UpsertAgent(agentID, host string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(agent_id,host,last_seen) VALUES(?,?,?)
ON CONFLICT(agent_id) DO UPDATE SET host=excluded.host, last_seen=excluded.last_seen`, agentID, host, now)
	return err
}

// TouchAgent 只刷新 last_seen，不清空已登记的 host。
func (s *Store) TouchAgent(agentID string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(agent_id,host,last_seen) VALUES(?,?,?)
ON CONFLICT(agent_id) DO UPDATE SET last_seen=excluded.last_seen`, agentID, "", now)
	return err
}

// ListAgents 返回全部 agent，按 agent_id 排序。
func (s *Store) ListAgents() ([]AgentRow, error) {
	rows, err := s.db.Query("SELECT agent_id,host,last_seen FROM agents ORDER BY agent_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRow
	for rows.Next() {
		var a AgentRow
		if err := rows.Scan(&a.AgentID, &a.Host, &a.LastSeen); err != nil {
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

// ListCallIDsByHopsTime 返回在给定 hop 集合、时间窗内出现过信令的通话 ID（关联候选）。
func (s *Store) ListCallIDsByHopsTime(hops []string, fromMs, toMs int64) ([]string, error) {
	if len(hops) == 0 {
		return nil, nil
	}
	ph := make([]string, len(hops))
	args := make([]any, 0, len(hops)+2)
	for i, h := range hops {
		ph[i] = "?"
		args = append(args, h)
	}
	q := "SELECT DISTINCT call_id FROM signaling_msgs WHERE hop IN (" + strings.Join(ph, ",") + ") AND ts BETWEEN ? AND ? ORDER BY call_id"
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
