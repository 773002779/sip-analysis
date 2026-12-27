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

// indexM3SQL 是 M3 时代的旧去重索引（部分唯一索引：WHERE hop IS NOT NULL，
// 保证 M2 旧行 hop NULL 互不冲突，同时让 agent 重试/重发的完全相同报文被
// INSERT OR IGNORE 静默去重）。
//
// M7 起该索引不含租户列，会误伤「不同租户的相同报文」，Open 不再执行本 SQL；
// 现行去重由 indexM7SQL 的 idx_msgs_dedup_m7 承担（migrateM7 负责删除旧索引）。
// 常量保留给迁移测试构造 M3–M6 旧库形态。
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

// migrateM4 是组件归属/根因/AI 的加列（幂等）。
//   - diagnoses: 结论落到哪个组件段、是否为问题、根因摘要；
//   - calls: 通话级根因与 AI 状态；
//   - ai_jobs: 异步 AI 根因任务（按 call_id 去重 + 内容哈希）。
var migrateM4 = []string{
	`ALTER TABLE diagnoses ADD COLUMN hop TEXT`,
	`ALTER TABLE diagnoses ADD COLUMN src_component TEXT`,
	`ALTER TABLE diagnoses ADD COLUMN dst_component TEXT`,
	`ALTER TABLE diagnoses ADD COLUMN segment TEXT`,
	`ALTER TABLE diagnoses ADD COLUMN is_problem INTEGER DEFAULT 0`,
	`ALTER TABLE diagnoses ADD COLUMN cause TEXT`,
	`ALTER TABLE calls ADD COLUMN root_cause TEXT`,
	`ALTER TABLE calls ADD COLUMN root_cause_json TEXT`,
	`ALTER TABLE calls ADD COLUMN ai_status TEXT`,
	`ALTER TABLE calls ADD COLUMN ai_json TEXT`,
}

// migrateM5 是症状驱动再诊断的加列（幂等）：用户报告的故障现象随任务
// 持久化，worker 消费时并入 prompt（结合历史观测与现象重新诊断）。
var migrateM5 = []string{
	`ALTER TABLE ai_jobs ADD COLUMN symptom TEXT`,
}

// migrateM6 是信令目的端的加列（幂等）：时间线展示「源 → 目的」。
// 旧库（M5 及之前）的行这两列为 NULL，UI 显示 —，不影响其它字段。
var migrateM6 = []string{
	`ALTER TABLE signaling_msgs ADD COLUMN dst_ip TEXT`,
	`ALTER TABLE signaling_msgs ADD COLUMN dst_port INTEGER`,
}

// migrateM8 是流来源标记列（幂等）：rtp_hop_streams.src 标记该行统计来源
// （StreamSrcAgent / StreamSrcHEP），last-writer-wins 聚合语义按它判定；
// 旧行为空，读侧 COALESCE(src,'') 兜底归 agent。
var migrateM8 = []string{
	`ALTER TABLE rtp_hop_streams ADD COLUMN src TEXT NOT NULL DEFAULT ''`,
}

// schemaM9SQL 是 M9 建表（幂等）：agents.source 标记采集来源（agent gRPC / hep），
// 迁移后旧行按 'agent' 处理。
// M12 起候选组件功能整体移除：component_candidates 不再创建；旧库遗留的该表
// 由 migrateM12 统一 DROP（数据无下游消费，删除无副作用）。
const schemaM9SQL = ``

// migrateM9 是 agents 来源列加列（幂等）。agents 主键 (project,env,agent_id)
// 由 M7 重建保证存在；用独立 var 便于测试逐条断言。
var migrateM9 = []string{
	`ALTER TABLE agents ADD COLUMN source TEXT NOT NULL DEFAULT 'agent'`,
}

// migrateM10 是 M10 列扩展（幂等）：
//   - ai_jobs 记录单通话最近一次 AI 诊断的 token 用量与模型名；
//   - agents 记录 agent 心跳上报的运行态（iface/bpf/status/status_detail/local_ips/detected_json/started_at/version）。
//   （M12：component_candidates 相关加列随功能删除一并移除。）
var migrateM10 = []string{
	`ALTER TABLE ai_jobs ADD COLUMN prompt_tokens INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE ai_jobs ADD COLUMN completion_tokens INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE ai_jobs ADD COLUMN total_tokens INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE ai_jobs ADD COLUMN model TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE agents ADD COLUMN iface TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE agents ADD COLUMN bpf TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE agents ADD COLUMN status TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE agents ADD COLUMN status_detail TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE agents ADD COLUMN local_ips TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE agents ADD COLUMN detected_json TEXT NOT NULL DEFAULT '[]'`,
	`ALTER TABLE agents ADD COLUMN started_at INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE agents ADD COLUMN version TEXT NOT NULL DEFAULT ''`,
}

// schemaM10SQL 是 M10 新表（幂等）：
//   - ai_token_usage：每次真实大模型调用的 token 流水（支撑按天/按周/按月用量汇总与上限阻断）；
//   - agent_overrides：控制台修改的 agent 项目/环境归属（优先级高于 agent 本地 YAML，下发热生效）。
const schemaM10SQL = `
CREATE TABLE IF NOT EXISTS ai_token_usage (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    project           TEXT NOT NULL,
    call_id           TEXT NOT NULL,
    model             TEXT NOT NULL DEFAULT '',
    prompt_tokens     INTEGER NOT NULL DEFAULT 0,
    completion_tokens INTEGER NOT NULL DEFAULT 0,
    total_tokens      INTEGER NOT NULL DEFAULT 0,
    created_at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_token_usage_proj_ts ON ai_token_usage(project, created_at);
CREATE TABLE IF NOT EXISTS agent_overrides (
    agent_id   TEXT PRIMARY KEY,
    project    TEXT NOT NULL,
    env        TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    updated_by TEXT NOT NULL DEFAULT ''
);
`

// schemaM12SQL 是 M12 新表与加列（幂等）：
//   - envs：环境登记表。采集侧强制「先建项目/环境再上报」：gRPC/HEP/WebRTC
//     上报的 (project, env) 未在此登记时一律拒绝，杜绝无主数据自动成租户。
//   - agents.capture_disabled：控制台停止某 Agent 采集的标记，经心跳下发，
//     Agent 收到后丢弃抓到的信令与媒体包（真停止，不是仅解绑）。
const schemaM12SQL = `
CREATE TABLE IF NOT EXISTS envs (
    project      TEXT NOT NULL,
    env          TEXT NOT NULL,
    display_name TEXT NOT NULL DEFAULT '',
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER,
    PRIMARY KEY(project, env)
);
`

// migrateM12 是 M12 加列与清理（幂等）：
//   - agents.capture_disabled：控制台停止某 Agent 采集的标记（心跳下发，Agent 丢包）；
//   - agents.capture_ip：采集端 IP——部署 Agent 的主机/容器出口 IP（gRPC/HEP/
//     WebRTC 按上报链路的对端地址登记），管理台采集点列表直接展示；
//   - ai_jobs.raw_output：AI 原始输出（含截断续写各轮）的持久化，详情页「查看
//     原始输出」直接读库展示；同时落 <data>/ai_output 文件供线下排查；
//   - DROP 旧库遗留的 component_candidates：候选组件功能 M12 整体移除。
var migrateM12 = []string{
	`ALTER TABLE agents ADD COLUMN capture_disabled INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE agents ADD COLUMN capture_ip TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE ai_jobs ADD COLUMN raw_output TEXT NOT NULL DEFAULT ''`,
	`DROP TABLE IF EXISTS component_candidates`,
}

const schemaM4SQL = `
CREATE TABLE IF NOT EXISTS ai_jobs (
    call_id    TEXT PRIMARY KEY,
    hash       TEXT,
    status     TEXT,            -- queued|running|done|error|skipped
    attempts   INTEGER DEFAULT 0,
    error      TEXT,
    created_at INTEGER,
    updated_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_diag_problem ON diagnoses(is_problem);
`

// schemaKBSQL 是知识库与自定义规则表（幂等）。kb_entries 是人工确认的
// 根因案例：症状指纹命中的新通话直接展示已知根因（并计为已覆盖，
// 不再送 AI）；custom_rules 是反馈时勾选「写入规则」生成的数据规则，
// 收尾引擎运行时加载评估，无需改代码重新编译。
const schemaKBSQL = `
CREATE TABLE IF NOT EXISTS kb_entries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL,       -- 症状指纹：问题结论 ruleID@segment 升序拼接
    rule_ids    TEXT NOT NULL DEFAULT '[]',
    segment     TEXT,
    root_cause  TEXT NOT NULL,
    component   TEXT,
    notes       TEXT,
    source_call TEXT,
    hit_count   INTEGER DEFAULT 0,
    created_at  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_kb_fp ON kb_entries(fingerprint);
CREATE TABLE IF NOT EXISTS custom_rules (
    id         TEXT PRIMARY KEY,     -- 自定义规则 ID，如 C-0001
    title      TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'important',
    confidence REAL NOT NULL DEFAULT 0.8,
    problem    INTEGER NOT NULL DEFAULT 1,
    rule_ids   TEXT NOT NULL DEFAULT '[]', -- 需全部命中的内置规则 ID（JSON 数组）
    segment    TEXT NOT NULL DEFAULT '',    -- 组件段精确匹配（空=不限）
    sip_code   TEXT NOT NULL DEFAULT '',   -- 通话最终响应码匹配（空=不限）
    text       TEXT NOT NULL,
    cause      TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER
);
`

// schemaM7SQL 是租户登记与按环境组件清单（幂等）。
// projects 是多项目登记表；env_configs 按 (project, env) 存该环境的组件
// 清单 JSON（管理台/拓扑按租户读取，与 agent 上报的租户对齐）。
const schemaM7SQL = `
CREATE TABLE IF NOT EXISTS projects (
    name         TEXT PRIMARY KEY,
    display_name TEXT,
    enabled      INTEGER NOT NULL DEFAULT 1,
    created_at   INTEGER
);
CREATE TABLE IF NOT EXISTS env_configs (
    project     TEXT NOT NULL,
    env         TEXT NOT NULL,
    components_json TEXT NOT NULL,
    updated_at  INTEGER,
    updated_by  TEXT,
    PRIMARY KEY(project, env)
);
`

// indexM7SQL 依赖 migrateM7 加出的租户列、重建后的复合主键，必须在
// migrateM7 之后执行。
//   - idx_hop_streams_last：重建 rtp_hop_streams 主键会连带删除旧索引，
//     保留清理按 last_ts 裁剪依赖它，必须重建；
//   - idx_msgs_dedup_m7：去重键加入 (project, env)，不同租户的相同报文
//     各存一份、同租户完全重复仍被 INSERT OR IGNORE 吞掉。
const indexM7SQL = `
CREATE INDEX IF NOT EXISTS idx_calls_project_env ON calls(project, env, started_at);
CREATE INDEX IF NOT EXISTS idx_msgs_project_env_call ON signaling_msgs(project, env, call_id, ts);
CREATE INDEX IF NOT EXISTS idx_kb_project_fp ON kb_entries(project, fingerprint);
CREATE INDEX IF NOT EXISTS idx_rules_project ON custom_rules(project);
CREATE INDEX IF NOT EXISTS idx_hop_streams_last ON rtp_hop_streams(last_ts);
CREATE UNIQUE INDEX IF NOT EXISTS idx_msgs_dedup_m7
    ON signaling_msgs(project, env, call_id, hop, ts, is_request, method, status, raw)
    WHERE hop IS NOT NULL;
`

// schemaM72SQL 是管理员认证、会话、审计与运行时设置（M7.2，幂等）。
const schemaM72SQL = `
CREATE TABLE IF NOT EXISTS admins (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL,              -- super | project
    project       TEXT NOT NULL DEFAULT '',   -- 项目管理员绑定项目；super 为空
    disabled      INTEGER NOT NULL DEFAULT 0,
    must_change   INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER,
    last_login_at INTEGER
);
CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    admin_id   INTEGER NOT NULL,
    created_at INTEGER,
    expires_at INTEGER,
    ip         TEXT,
    user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
CREATE TABLE IF NOT EXISTS admin_audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id   INTEGER,
    username   TEXT,
    project    TEXT,
    action     TEXT,
    target     TEXT,
    detail     TEXT,
    ip         TEXT,
    created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit(created_at);
CREATE INDEX IF NOT EXISTS idx_admin_audit_project ON admin_audit(project, created_at);
CREATE TABLE IF NOT EXISTS settings (
    scope      TEXT NOT NULL,   -- global | project:<name>
    key        TEXT NOT NULL,
    value      TEXT NOT NULL,
    updated_at INTEGER,
    updated_by TEXT,
    PRIMARY KEY(scope, key)
);
`

// indexM72SQL 依赖 admin_audit/settings 表已建。
const indexM72SQL = `
CREATE INDEX IF NOT EXISTS idx_admins_project ON admins(project);
`

// M7.3：诊断 Skill——skills 是各作用域的当前记录（global | project:<name>），
// skill_versions 保存每次编辑的版本（内容不可变，回滚也生成新版本）。
const schemaM73SQL = `
CREATE TABLE IF NOT EXISTS skills (
    scope           TEXT PRIMARY KEY,          -- global | project:<name>
    name            TEXT NOT NULL,             -- global 或项目名
    enabled         INTEGER NOT NULL DEFAULT 1,
    current_version INTEGER NOT NULL,
    updated_at      INTEGER,
    updated_by      TEXT
);
CREATE TABLE IF NOT EXISTS skill_versions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scope       TEXT NOT NULL,
    version     INTEGER NOT NULL,
    content     TEXT NOT NULL,
    note        TEXT,
    created_by  TEXT,
    created_at  INTEGER,
    UNIQUE(scope, version)
);
`

// GlobalProject 是全局作用域在「项目维度」的保留名：规则知识库与自定义规则的
// 全局默认条目落在这个 project 下，诊断时项目查不到再回落这里。
// 项目创建校验禁止用户占用该名（ValidateTenantName 之外的第二道防线）。
const GlobalProject = "__global__"

// schemaM11SQL 是 M11 新增索引与表（在 migrateM11 加列/重建后执行，幂等）：
//   - idx_kb_proj_builtin：每作用域对同一内置规则至多一条覆盖记录；
//   - agent_components：物理采集 Agent 与逻辑组件的多对多绑定关系（单主机单 Agent 多组件采集）。
const schemaM11SQL = `
CREATE UNIQUE INDEX IF NOT EXISTS idx_kb_proj_builtin
    ON kb_entries(project, builtin_id) WHERE builtin_id <> '';
CREATE TABLE IF NOT EXISTS agent_components (
    project        TEXT NOT NULL,
    env            TEXT NOT NULL,
    agent_id       TEXT NOT NULL,
    component_name TEXT NOT NULL,
    role           TEXT NOT NULL DEFAULT '',
    ips            TEXT NOT NULL DEFAULT '[]',
    sip_ports      TEXT NOT NULL DEFAULT '[]',
    rtp_ports      TEXT NOT NULL DEFAULT '[]',
    source         TEXT NOT NULL DEFAULT 'console',
    updated_at     INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(project, env, agent_id, component_name)
);
CREATE INDEX IF NOT EXISTS idx_agent_comp_name ON agent_components(project, env, component_name);
`
