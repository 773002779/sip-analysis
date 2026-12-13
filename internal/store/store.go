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
}

// CallFilter 是列表过滤条件（v1：时间倒序 + limit）。
type CallFilter struct {
	Limit       int
	OnlyProblem bool
}

type Store struct{ db *sql.DB }

func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, err
	}
	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL", "PRAGMA busy_timeout=5000",
		"PRAGMA synchronous=NORMAL",
	} {
		if _, err := db.Exec(pragma); err != nil {
			return nil, fmt.Errorf("pragma %q: %w", pragma, err)
		}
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
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) SaveMsgs(rows []MsgRow) error {
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(
		"INSERT INTO signaling_msgs(call_id,ts,method,status,is_request,raw) VALUES(?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		ir := 0
		if r.IsRequest {
			ir = 1
		}
		if _, err := stmt.Exec(r.CallID, r.Ts, r.Method, r.Status, ir, r.Raw); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpsertCall(c CallRow) error {
	hp := 0
	if c.HasProblem {
		hp = 1
	}
	_, err := s.db.Exec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(call_id) DO UPDATE SET state=excluded.state,
			from_uri=excluded.from_uri, to_uri=excluded.to_uri,
			ended_at=excluded.ended_at, has_problem=excluded.has_problem`,
		c.CallID, c.From, c.To, c.State, c.StartedAt, c.EndedAt, hp)
	return err
}

func (s *Store) ListCalls(f CallFilter) ([]CallRow, error) {
	q := "SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem FROM calls"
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
		if err := rows.Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp); err != nil {
			return nil, err
		}
		c.HasProblem = hp == 1
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) CallDetail(callID string) (CallRow, []MsgRow, error) {
	var c CallRow
	var hp int
	err := s.db.QueryRow(
		"SELECT call_id,from_uri,to_uri,state,started_at,ended_at,has_problem FROM calls WHERE call_id=?",
		callID).Scan(&c.CallID, &c.From, &c.To, &c.State, &c.StartedAt, &c.EndedAt, &hp)
	if err != nil {
		return c, nil, err
	}
	c.HasProblem = hp == 1
	rows, err := s.db.Query(
		"SELECT ts,method,status,is_request,raw FROM signaling_msgs WHERE call_id=? ORDER BY ts,id",
		callID)
	if err != nil {
		return c, nil, err
	}
	defer rows.Close()
	var msgs []MsgRow
	for rows.Next() {
		var m MsgRow
		var ir int
		if err := rows.Scan(&m.Ts, &m.Method, &m.Status, &ir, &m.Raw); err != nil {
			return c, nil, err
		}
		m.CallID = callID
		m.IsRequest = ir == 1
		msgs = append(msgs, m)
	}
	return c, msgs, rows.Err()
}

// LegRow 是媒体腿的入库行（展示用编解码，offer/answer 拆分在管道层转换）。
type LegRow struct {
	CallID    string
	LocalEP   string
	RemoteEP  string
	Codec     string
	Direction string
}

// StreamRow 是 RTP 流统计的入库行。
type StreamRow struct {
	CallID      string
	SrcIP, DstIP string
	SrcPort     int
	DstPort     int
	SSRC        int
	Packets     int
	Lost        int
	Reordered   int
	MaxJitterMs float64
	AvgJitterMs float64
	FirstTs     int64 // unix 毫秒
	LastTs      int64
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
	Ts           int64 // unix 毫秒
}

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
		"INSERT INTO media_legs(call_id,local_ep,remote_ep,codec,direction) VALUES(?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range legs {
		if _, err := stmt.Exec(callID, r.LocalEP, r.RemoteEP, r.Codec, r.Direction); err != nil {
			return err
		}
	}
	return tx.Commit()
}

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
		"INSERT INTO rtp_streams(call_id,src_ip,dst_ip,src_port,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range rows {
		if _, err := stmt.Exec(callID, r.SrcIP, r.DstIP, r.SrcPort, r.DstPort, r.SSRC,
			r.Packets, r.Lost, r.Reordered, r.MaxJitterMs, r.AvgJitterMs, r.FirstTs, r.LastTs); err != nil {
			return err
		}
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
		"SELECT call_id,local_ep,remote_ep,codec,direction FROM media_legs WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LegRow
	for rows.Next() {
		var r LegRow
		if err := rows.Scan(&r.CallID, &r.LocalEP, &r.RemoteEP, &r.Codec, &r.Direction); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) listStreams(callID string) ([]StreamRow, error) {
	rows, err := s.db.Query(
		"SELECT call_id,src_ip,dst_ip,src_port,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts FROM rtp_streams WHERE call_id=? ORDER BY id",
		callID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StreamRow
	for rows.Next() {
		var r StreamRow
		if err := rows.Scan(&r.CallID, &r.SrcIP, &r.DstIP, &r.SrcPort, &r.DstPort, &r.SSRC,
			&r.Packets, &r.Lost, &r.Reordered, &r.MaxJitterMs, &r.AvgJitterMs, &r.FirstTs, &r.LastTs); err != nil {
			return nil, err
		}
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
