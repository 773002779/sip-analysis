package store

const schemaSQL = `
CREATE TABLE IF NOT EXISTS calls (
    call_id     TEXT PRIMARY KEY,
    from_uri    TEXT, to_uri TEXT,
    state       TEXT,
    started_at  INTEGER, ended_at INTEGER,
    has_problem INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS signaling_msgs (
    id   INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL,
    ts      INTEGER NOT NULL,
    method  TEXT, status TEXT,
    is_request INTEGER,
    raw    TEXT
);
CREATE INDEX IF NOT EXISTS idx_msgs_call ON signaling_msgs(call_id, ts);
`

const schemaM2SQL = `
CREATE TABLE IF NOT EXISTS media_legs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL, local_ep TEXT, remote_ep TEXT,
    codec TEXT, direction TEXT
);
CREATE TABLE IF NOT EXISTS rtp_streams (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL, src_ip TEXT, dst_ip TEXT,
    src_port INTEGER, dst_port INTEGER, ssrc INTEGER,
    packets INTEGER, lost INTEGER, reordered INTEGER,
    max_jitter REAL, avg_jitter REAL,
    first_ts INTEGER, last_ts INTEGER
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL, kind TEXT, ts INTEGER,
    detail TEXT, ref_json TEXT
);
CREATE TABLE IF NOT EXISTS diagnoses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id TEXT NOT NULL, rule_id TEXT, category TEXT,
    severity TEXT, confidence REAL, text TEXT,
    evidence_json TEXT, source TEXT, ts INTEGER
);
CREATE INDEX IF NOT EXISTS idx_legs_call ON media_legs(call_id);
CREATE INDEX IF NOT EXISTS idx_streams_call ON rtp_streams(call_id);
CREATE INDEX IF NOT EXISTS idx_diag_call ON diagnoses(call_id);
`

// migrateM2 幂等加列（SQLite 无 IF NOT EXISTS 的 ALTER）。
var migrateM2 = []string{
	`ALTER TABLE calls ADD COLUMN quality_summary TEXT`,
	`ALTER TABLE calls ADD COLUMN diag_summary TEXT`,
}
