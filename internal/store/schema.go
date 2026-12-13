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
