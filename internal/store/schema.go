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

// schemaM3SQL 是 M3 新增表与索引（幂等）。
// idx_msgs_hop_ts 服务收尾引擎按 hop + 时间窗的候选扫描（关联分组）；
// 引用 migrateM3 加出的 hop 列，故 Open 必须先执行 migrateM3 再执行本 SQL。
// idx_hop_streams_last 服务保留清理按 last_ts 裁剪 rtp_hop_streams（该表没有
// call_id，不能随 calls 的删除联带清理）。
const schemaM3SQL = `
CREATE TABLE IF NOT EXISTS agents (
    agent_id TEXT PRIMARY KEY,
    host     TEXT,
    last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS rtp_hop_streams (
    hop TEXT NOT NULL,
    src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
    ssrc INTEGER, packets INTEGER, lost INTEGER, reordered INTEGER,
    max_jitter REAL, avg_jitter REAL, first_ts INTEGER, last_ts INTEGER,
    PRIMARY KEY(hop, src_ip, src_port, dst_ip, dst_port, ssrc)
);
CREATE TABLE IF NOT EXISTS call_groups (
    call_id  TEXT PRIMARY KEY,
    group_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_groups_gid ON call_groups(group_id);
CREATE INDEX IF NOT EXISTS idx_events_call ON events(call_id);
CREATE INDEX IF NOT EXISTS idx_msgs_hop_ts ON signaling_msgs(hop, ts);
CREATE INDEX IF NOT EXISTS idx_hop_streams_last ON rtp_hop_streams(last_ts);
`

// indexM3SQL 依赖 migrateM3 加出的 hop 列，必须在 ALTER 之后执行。
// 部分唯一索引（WHERE hop IS NOT NULL）保证 M2 旧行（hop NULL）互不冲突，
// 同时让 agent 重试/重发的完全相同报文被 INSERT OR IGNORE 静默去重。
const indexM3SQL = `
CREATE UNIQUE INDEX IF NOT EXISTS idx_msgs_dedup
    ON signaling_msgs(call_id, hop, ts, is_request, method, status, raw)
    WHERE hop IS NOT NULL;
`

// migrateM3 幂等加列（SQLite 无 IF NOT EXISTS 的 ALTER）。
var migrateM3 = []string{
	`ALTER TABLE calls ADD COLUMN group_id TEXT`,
	`ALTER TABLE signaling_msgs ADD COLUMN hop TEXT`,
	`ALTER TABLE signaling_msgs ADD COLUMN src_ip TEXT`,
	`ALTER TABLE media_legs ADD COLUMN hop TEXT`,
	`ALTER TABLE rtp_streams ADD COLUMN hop TEXT`,
}
