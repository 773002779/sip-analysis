package store

import (
	"database/sql"
	"fmt"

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
