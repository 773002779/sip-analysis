# M7.1 多项目/环境数据面 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让一套 server 接收多套集群（project × env）的 agent 上报，通话/agent/RTP 跳流/知识库/规则按租户隔离，列表可按项目与环境筛选，组件清单按环境生效。

**Architecture:** agent 在配置里声明 `project/env`，随 gRPC `Batch` 上报；server 以 `(project, env)` 作为租户键，落到 `agents`、`signaling_msgs`、`rtp_hop_streams`、`calls`。SQLite 迁移把 `agents`/`rtp_hop_streams` 的主键重建为租户复合键，并给所有业务表加租户列（默认 `default/default` 兼容旧库）。拓扑组件清单从单一全局 `Inventory` 改为按 `(project, env)` 解析的 `InventoryProvider`（环境配置优先，YAML 兜底）。

**Tech Stack:** Go 1.27、SQLite（modernc.org/sqlite）、gRPC/protobuf、Vue 3、ECharts。

## Global Constraints

- 租户名 `project/env`：非空、≤64 字节、字符集 `[A-Za-z0-9._-]`，错误信息为中文。
- 所有新增列默认 `'default'`，旧库（M6 及以前）升级后历史数据归属 `default/default`，UI 不出现空租户。
- `agent_id` 只在 `(project, env)` 内唯一；不同环境同名 `kamailio` 必须是两条 agent 记录，互不覆盖。
- Call-ID 沿用 RFC 3261 全局唯一假设，`calls.call_id` 保持主键。
- 迁移必须幂等、在单事务内完成；失败回滚，不允许半迁移启动。
- 不引入新的 Go/npm 依赖。
- 每个任务结束时 `go build ./...` 与相关测试必须通过，并按任务提交一次。

---

## File Structure

| 文件 | 职责 |
|---|---|
| `internal/config/config.go` | agent 的 project/env 字段、默认值与校验 |
| `api/ingest.proto` + `internal/ingestpb/*` | Batch 增加 project/env 字段 |
| `internal/agent/agent.go` | 上报批次填入 project/env |
| `internal/store/schema.go` | M7 新表 SQL（projects/env_configs）、索引 |
| `internal/store/migrate_m7.go`（新建） | 租户列、主键重建、回填、去重索引迁移 |
| `internal/store/store.go` | 租户感知的 agent/跳流/通话/消息查询 |
| `internal/store/env.go`（新建） | 环境组件清单读写 |
| `internal/store/projects.go`（新建） | 项目登记与项目→环境聚合 |
| `internal/store/kb.go` | 知识库/自定义规则按项目隔离 |
| `internal/topology/provider.go`（新建） | 按租户解析组件清单 + 缓存 |
| `internal/server/runtime.go` | Ingest 带租户、项目自动登记、InventoryProvider |
| `internal/server/grpc.go` | 校验并透传租户 |
| `internal/server/finalize.go` | 按租户取清单/跳流/规则/合组，通话落租户 |
| `internal/web/handlers.go` / `server.go` | 列表筛选、项目元数据、按租户详情 |
| `web/src/api.js` / `views/CallList.vue` | 项目/环境下拉与筛选 |
| `deploy/docker/config/agents/*.yaml` | 6 份 sidecar 补租户字段 |

---

### Task 1: agent 配置增加 project/env

**Files:**
- Modify: `internal/config/config.go:40-60`（AgentConfig）、`internal/config/config.go:138-176`（LoadAgent/LoadStandalone）、`internal/config/config.go:285-315`（setAgentDefaults）
- Test: `internal/config/config_test.go`
- Modify: `deploy/docker/config/agents/{kamailio,freeswitch,rtpengine,natsim,ua-a,ua-b}.yaml`

**Interfaces:**
- Produces: `AgentConfig.Project string`、`AgentConfig.Env string`；`config.ValidateTenantName(kind, value string) error`；`ValidateAgentID` 行为不变。

- [ ] **Step 1: 写失败测试**

在 `internal/config/config_test.go` 末尾追加：

```go
func TestAgentTenantDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\n")
	c, err := LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "default" || c.Env != "default" {
		t.Fatalf("project/env 默认值应为 default/default，got %q/%q", c.Project, c.Env)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: demo\nenv: lab\n")
	c, err = LoadAgent(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "demo" || c.Env != "lab" {
		t.Fatalf("project/env 未生效：%q/%q", c.Project, c.Env)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nproject: bad/name\n")
	if _, err := LoadAgent(path); err == nil || !strings.Contains(err.Error(), "project") {
		t.Fatalf("非法 project 应报含 project 的中文错误，got %v", err)
	}

	write("agent_id: a1\nserver_addr: 127.0.0.1:9090\nenv: \"\"\n")
	c, err = LoadAgent(path)
	if err != nil || c.Env != "default" {
		t.Fatalf("空 env 应回落 default，got %q err=%v", c.Env, err)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/config -run TestAgentTenantDefaultsAndValidation -v
```

Expected: 编译失败或 `c.Project` 为空。

- [ ] **Step 3: 实现字段、默认值与校验**

`AgentConfig` 增加：

```go
	AgentID           string `yaml:"agent_id"`
	Project           string `yaml:"project"` // 项目（租户）；默认 default
	Env               string `yaml:"env"`     // 环境（一套集群）；默认 default
```

把 `ValidateAgentID` 的实现抽成通用函数，并新增租户校验：

```go
func ValidateAgentID(id string) error { return validateName("agent_id", id) }

// ValidateTenantName 校验 project/env：与 agent_id 相同的长度与字符集规则。
func ValidateTenantName(kind, v string) error { return validateName(kind, v) }

func validateName(kind, v string) error {
	if v == "" {
		return fmt.Errorf("%s 为空", kind)
	}
	if len(v) > MaxAgentIDLen {
		return fmt.Errorf("%s 过长（%d 字节，最多 %d）：%q", kind, len(v), MaxAgentIDLen, v)
	}
	for i := 0; i < len(v); {
		c := v[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '.' || c == '_' || c == '-' {
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(v[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("%s 含非法字节 %#x（值=%q；仅允许字母、数字、'.'、'_'、'-'）", kind, v[i], v)
		}
		return fmt.Errorf("%s 含非法字符 %q（值=%q；仅允许字母、数字、'.'、'_'、'-'）", kind, r, v)
	}
	return nil
}
```

`LoadAgent` 与 `LoadStandalone` 在默认值填充后追加：

```go
	if err := ValidateTenantName("project", c.Project); err != nil {
		return c, err
	}
	if err := ValidateTenantName("env", c.Env); err != nil {
		return c, err
	}
```

`setAgentDefaults` 追加：

```go
	if c.Project == "" {
		c.Project = "default"
	}
	if c.Env == "" {
		c.Env = "default"
	}
```

6 份 `deploy/docker/config/agents/*.yaml` 在 `agent_id` 行后补：

```yaml
project: default
env: default
```

- [ ] **Step 4: 运行测试**

```bash
go test ./internal/config -v
```

Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/config/config.go internal/config/config_test.go deploy/docker/config/agents/*.yaml
git commit -m "feat(config): agent 配置增加 project/env 租户字段"
```

---

### Task 2: Batch 协议增加 project/env 并由 agent 上报

**Files:**
- Modify: `api/ingest.proto:10-16`
- Modify: `internal/ingestpb/ingest.pb.go`（由脚本生成）
- Modify: `internal/agent/agent.go:85-88`
- Test: `internal/agent/agent_test.go:85-131`（扩展现有用例）

**Interfaces:**
- Produces: `ingestpb.Batch.GetProject() string`、`GetEnv() string`；agent 每批携带配置中的租户。

- [ ] **Step 1: 写失败测试**

修改 `TestRunSendsSIPAndStreams` 的 `cfg`：

```go
	cfg := config.AgentConfig{AgentID: "kam1", Host: "h", Project: "demo", Env: "lab",
		BatchMs: 10, QueueSize: 8, StreamIntervalSec: 1, RingDir: dir, RingBytes: 1 << 20}
```

在遍历 `sink.all()` 的循环里加断言：

```go
		if b.Project != "demo" || b.Env != "lab" {
			t.Fatalf("批次租户应为 demo/lab，got %q/%q", b.Project, b.Env)
		}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/agent -run TestRunSendsSIPAndStreams -v
```

Expected: 编译失败（`Batch` 没有 Project 字段）。

- [ ] **Step 3: 改 proto 并重新生成**

`api/ingest.proto` 的 `Batch` 增加：

```proto
message Batch {
  string agent_id = 1;
  string host = 2;
  int64 sent_at_ms = 3;
  repeated SipRecord sip = 4;
  repeated StreamDelta streams = 5;
  string project = 6;   // 项目（租户）
  string env = 7;       // 环境（一套集群）
}
```

生成：

```bash
export PATH="$(go env GOPATH)/bin:$LOCALAPPDATA/Microsoft/WinGet/Packages/Google.Protobuf_Microsoft.Winget.Source_8wekyb3d8bbwe/bin:$PATH"
./scripts/gen-proto.sh
git status --short internal/ingestpb
```

Expected: `internal/ingestpb/ingest.pb.go` 被更新，`ingest_grpc.pb.go` 不应有实质变化（若有行尾变化，`git checkout -- internal/ingestpb/ingest_grpc.pb.go` 还原）。

- [ ] **Step 4: agent 批次填租户**

`internal/agent/agent.go` 的批次构造改为：

```go
		b := &ingestpb.Batch{
			AgentId: toValidUTF8(cfg.AgentID), Host: toValidUTF8(cfg.Host),
			Project: toValidUTF8(cfg.Project), Env: toValidUTF8(cfg.Env),
			SentAtMs: time.Now().UnixMilli(), Sip: pending, Streams: streams,
		}
```

- [ ] **Step 5: 运行测试与构建**

```bash
go test ./internal/agent -run TestRunSendsSIPAndStreams -v
go build ./...
```

Expected: PASS、构建通过。

- [ ] **Step 6: 提交**

```bash
git add api/ingest.proto internal/ingestpb internal/agent/agent.go internal/agent/agent_test.go
git commit -m "feat(ingest): Batch 上报 project/env 租户"
```

---

### Task 3: M7 租户迁移（列、主键重建、去重索引、新表）

**Files:**
- Modify: `internal/store/schema.go`
- Create: `internal/store/migrate_m7.go`
- Modify: `internal/store/store.go:100-145`（Open 调用迁移）
- Create: `internal/store/migrate_m7_test.go`

**Interfaces:**
- Produces: `migrateM7(db *sql.DB) error`；`schemaM7SQL`；`projects`、`env_configs` 表；`agents`/`rtp_hop_streams` 复合主键；`signaling_msgs/calls/ai_jobs/kb_entries/custom_rules` 的 `project/env` 列。

- [ ] **Step 1: 写失败测试（旧库升级 + 隔离）**

新建 `internal/store/migrate_m7_test.go`：

```go
package store

import (
	"database/sql"
	"path/filepath"
	"testing"
)

// execAllM6 在给定 DB 上执行 M2–M6 的建表/迁移，模拟旧库。
func execAllM6(t *testing.T, db *sql.DB) {
	t.Helper()
	exec := func(q string) {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("执行旧库 SQL 失败: %v\n%s", err, q)
		}
	}
	for _, q := range []string{schemaSQL, schemaM2SQL} {
		exec(q)
	}
	for _, m := range migrateM2 {
		db.Exec(m)
	}
	for _, m := range migrateM3 {
		db.Exec(m)
	}
	for _, q := range []string{schemaM3SQL, indexM3SQL} {
		exec(q)
	}
	for _, m := range migrateM4 {
		db.Exec(m)
	}
	exec(schemaM4SQL)
	for _, m := range migrateM5 {
		db.Exec(m)
	}
	for _, m := range migrateM6 {
		db.Exec(m)
	}
	exec(schemaKBSQL)
}

func TestMigrateM7Tenant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", dsnWithPragmas(path))
	if err != nil {
		t.Fatal(err)
	}
	execAllM6(t, db)

	// M6 旧数据：没有租户列。
	mustExec := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("插入旧数据失败: %v", err)
		}
	}
	mustExec(`INSERT INTO agents(agent_id,host,last_seen) VALUES('kamailio','h1',100)`)
	mustExec(`INSERT INTO rtp_hop_streams(hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,last_ts)
		VALUES('kamailio','10.0.0.1',5000,'10.0.0.2',6000,7,10,1000)`)
	mustExec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem)
		VALUES('c1','100','200','ended',1000,2000,0)`)
	mustExec(`INSERT INTO signaling_msgs(call_id,hop,ts,method,status,is_request,raw)
		VALUES('c1','kamailio',1000,'INVITE','',1,'raw-1')`)
	mustExec(`INSERT INTO kb_entries(fingerprint,rule_ids,root_cause,created_at) VALUES('fp','[]','root',1)`)
	mustExec(`INSERT INTO custom_rules(id,title,text) VALUES('C-0001','t','x')`)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	st, err := Open(path)
	if err != nil {
		t.Fatalf("旧库升级失败: %v", err)
	}
	defer st.Close()

	// 旧行回填 default/default。
	var project, env string
	if err := st.db.QueryRow(`SELECT project,env FROM agents WHERE agent_id='kamailio'`).Scan(&project, &env); err != nil {
		t.Fatal(err)
	}
	if project != "default" || env != "default" {
		t.Fatalf("agents 旧行回填错误: %q/%q", project, env)
	}
	if err := st.db.QueryRow(`SELECT project,env FROM calls WHERE call_id='c1'`).Scan(&project, &env); err != nil {
		t.Fatal(err)
	}
	if project != "default" || env != "default" {
		t.Fatalf("calls 旧行回填错误: %q/%q", project, env)
	}
	var kbProject string
	if err := st.db.QueryRow(`SELECT project FROM kb_entries WHERE fingerprint='fp'`).Scan(&kbProject); err != nil || kbProject != "default" {
		t.Fatalf("kb_entries 旧行回填错误: %q err=%v", kbProject, err)
	}

	// 同名 agent 在两个租户下可以共存。
	if _, err := st.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen) VALUES('demo','lab','kamailio','h2',200)`); err != nil {
		t.Fatalf("复合主键未生效: %v", err)
	}
	var n int
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM agents WHERE agent_id='kamailio'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("应有两租户同名 agent，got %d err=%v", n, err)
	}

	// 同名 hop 的跳流按租户隔离。
	if _, err := st.db.Exec(`INSERT INTO rtp_hop_streams(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,last_ts)
		VALUES('demo','lab','kamailio','10.0.0.1',5000,'10.0.0.2',6000,7,10,1000)`); err != nil {
		t.Fatalf("跳流复合主键未生效: %v", err)
	}
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM rtp_hop_streams WHERE hop='kamailio'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("应有两租户同名 hop 跳流，got %d err=%v", n, err)
	}

	// 同一报文在两个租户各存一份；同租户完全重复仍被去重。
	res, err := st.db.Exec(`INSERT OR IGNORE INTO signaling_msgs(project,env,call_id,hop,ts,method,status,is_request,raw)
		VALUES('default','default','c1','kamailio',1000,'INVITE','',1,'raw-1')`)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 0 {
		t.Fatalf("同租户完全重复应被去重，affected=%d", n)
	}
	if _, err := st.db.Exec(`INSERT INTO signaling_msgs(project,env,call_id,hop,ts,method,status,is_request,raw)
		VALUES('demo','lab','c1','kamailio',1000,'INVITE','',1,'raw-1')`); err != nil {
		t.Fatalf("不同租户应可各存一份: %v", err)
	}
}

func TestMigrateM7Idempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m7.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	st.Close()
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("第二次打开不应失败: %v", err)
	}
	st2.Close()
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/store -run TestMigrateM7 -v
```

Expected: FAIL（`agents` 复合主键不存在，第二次插入报主键冲突）。

- [ ] **Step 3: 增加 M7 表 SQL 与索引**

`internal/store/schema.go` 追加：

```go
// schemaM7SQL 是租户登记与按环境组件清单（幂等）。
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

// indexM7SQL 依赖租户列，必须在 migrateM7 之后执行。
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
```

- [ ] **Step 4: 实现 migrateM7**

新建 `internal/store/migrate_m7.go`：

```go
package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// migrateM7 把单租户库升级为 (project, env) 租户模型：
//   - 给业务表加租户列（默认 default，旧行自动回填）；
//   - 重建 agents/rtp_hop_streams 主键为租户复合键（同名 agent 跨租户共存）；
//   - 去重索引加入租户，避免不同租户相同报文互相吞掉；
//   - 建 projects/env_configs 表。
//
// 整个迁移在一个事务内完成：SQLite 的 DDL 可回滚，失败不会留下半迁移库。
func migrateM7(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	addCols := []struct{ table, col, decl string }{
		{"agents", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"agents", "env", "TEXT NOT NULL DEFAULT 'default'"},
		{"rtp_hop_streams", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"rtp_hop_streams", "env", "TEXT NOT NULL DEFAULT 'default'"},
		{"signaling_msgs", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"signaling_msgs", "env", "TEXT NOT NULL DEFAULT 'default'"},
		{"calls", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"calls", "env", "TEXT NOT NULL DEFAULT 'default'"},
		{"ai_jobs", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"ai_jobs", "env", "TEXT NOT NULL DEFAULT 'default'"},
		{"kb_entries", "project", "TEXT NOT NULL DEFAULT 'default'"},
		{"custom_rules", "project", "TEXT NOT NULL DEFAULT 'default'"},
	}
	for _, c := range addCols {
		if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.table, c.col, c.decl)); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return fmt.Errorf("加列 %s.%s: %w", c.table, c.col, err)
		}
	}

	if err := rebuildAgentsM7(tx); err != nil {
		return err
	}
	if err := rebuildHopStreamsM7(tx); err != nil {
		return err
	}

	// 旧去重索引不含租户；新索引换了名字，先删旧的再建新的。
	if _, err := tx.Exec(`DROP INDEX IF EXISTS idx_msgs_dedup`); err != nil {
		return fmt.Errorf("删除旧去重索引: %w", err)
	}
	if _, err := tx.Exec(schemaM7SQL); err != nil {
		return fmt.Errorf("建 M7 表: %w", err)
	}
	if _, err := tx.Exec(indexM7SQL); err != nil {
		return fmt.Errorf("建 M7 索引: %w", err)
	}
	return tx.Commit()
}

// pkColumns 返回表的主键列（按 pk 序号排序）；表不存在时返回空。
func pkColumns(tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type col struct {
		name string
		pk   int
	}
	var cols []col
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		if pk > 0 {
			cols = append(cols, col{name, pk})
		}
	}
	for i := 0; i < len(cols); i++ {
		for j := i + 1; j < len(cols); j++ {
			if cols[j].pk < cols[i].pk {
				cols[i], cols[j] = cols[j], cols[i]
			}
		}
	}
	out := make([]string, len(cols))
	for i, c := range cols {
		out[i] = c.name
	}
	return out, rows.Err()
}

func sameCols(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func rebuildAgentsM7(tx *sql.Tx) error {
	pk, err := pkColumns(tx, "agents")
	if err != nil {
		return fmt.Errorf("读取 agents 主键: %w", err)
	}
	if sameCols(pk, []string{"project", "env", "agent_id"}) {
		return nil
	}
	steps := []string{
		`CREATE TABLE agents_m7(
			project TEXT NOT NULL DEFAULT 'default',
			env TEXT NOT NULL DEFAULT 'default',
			agent_id TEXT NOT NULL,
			host TEXT, last_seen INTEGER,
			PRIMARY KEY(project, env, agent_id))`,
		`INSERT INTO agents_m7(project,env,agent_id,host,last_seen)
			SELECT COALESCE(NULLIF(project,''),'default'), COALESCE(NULLIF(env,''),'default'),
			       agent_id, host, last_seen FROM agents`,
		`DROP TABLE agents`,
		`ALTER TABLE agents_m7 RENAME TO agents`,
	}
	for _, q := range steps {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("重建 agents: %w", err)
		}
	}
	return nil
}

func rebuildHopStreamsM7(tx *sql.Tx) error {
	pk, err := pkColumns(tx, "rtp_hop_streams")
	if err != nil {
		return fmt.Errorf("读取 rtp_hop_streams 主键: %w", err)
	}
	want := []string{"project", "env", "hop", "src_ip", "src_port", "dst_ip", "dst_port", "ssrc"}
	if sameCols(pk, want) {
		return nil
	}
	steps := []string{
		`CREATE TABLE rtp_hop_streams_m7(
			project TEXT NOT NULL DEFAULT 'default',
			env TEXT NOT NULL DEFAULT 'default',
			hop TEXT NOT NULL,
			src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
			ssrc INTEGER, packets INTEGER, lost INTEGER, reordered INTEGER,
			max_jitter REAL, avg_jitter REAL, first_ts INTEGER, last_ts INTEGER,
			PRIMARY KEY(project, env, hop, src_ip, src_port, dst_ip, dst_port, ssrc))`,
		`INSERT INTO rtp_hop_streams_m7(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,
			packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts)
		 SELECT COALESCE(NULLIF(project,''),'default'), COALESCE(NULLIF(env,''),'default'),
			hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts
		 FROM rtp_hop_streams`,
		`DROP TABLE rtp_hop_streams`,
		`ALTER TABLE rtp_hop_streams_m7 RENAME TO rtp_hop_streams`,
	}
	for _, q := range steps {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("重建 rtp_hop_streams: %w", err)
		}
	}
	return nil
}
```

- [ ] **Step 5: 在 Open 中执行迁移**

`internal/store/store.go` 在 `schemaKBSQL` 执行之后、`return &Store{db: db}, nil` 之前加：

```go
	if err := migrateM7(db); err != nil {
		return nil, fmt.Errorf("迁移M7: %w", err)
	}
```

- [ ] **Step 6: 运行迁移测试与全量测试**

```bash
go test ./internal/store -run TestMigrateM7 -v
go test ./internal/store
```

Expected: PASS。若旧测试因 `agents` 主键重建失败，说明 `UpsertAgent` 的旧 SQL 仍可插入（列有默认值），不应失败。

- [ ] **Step 7: 提交**

```bash
git add internal/store/schema.go internal/store/migrate_m7.go internal/store/migrate_m7_test.go internal/store/store.go
git commit -m "feat(store): M7 租户列与复合主键迁移"
```

---

### Task 4: agent / RTP 跳流的租户感知 API

**Files:**
- Modify: `internal/store/store.go:833-935`（AgentRow、HopStream、Agent 方法）
- Modify: `internal/server/runtime.go:60-130`（Ingest）
- Modify: `internal/server/grpc.go:36-50`
- Modify: `internal/server/finalize.go:120-180, 300-390, 555-600, 660-675`
- Test: `internal/store/tenant_test.go`（新建）、`internal/server/runtime_test.go`、`internal/server/grpc_test.go`

**Interfaces:**
- Produces:
  - `store.AgentRow{Project, Env, AgentID, Host string; LastSeen int64}`
  - `(*Store).UpsertAgent(project, env, agentID, host string, now int64) error`
  - `(*Store).TouchAgent(project, env, agentID string, now int64) error`
  - `(*Store).ListAgents() ([]AgentRow, error)`（含租户）
  - `(*Store).ListAgentsByTenant(project, env string) ([]AgentRow, error)`
  - `(*Store).UpsertHopStreams(project, env, hop string, rows []HopStreamRow) error`
  - `(*Store).ListHopStreams(project, env, hop string) ([]HopStreamRow, error)`
  - `(*Store).ListCallIDsByHopsTime(project, env string, hops []string, fromMs, toMs int64) ([]string, error)`
  - `(*Runtime).Ingest(agentID, project, env string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error`
  - `store.MsgRow.Project/Env`；`SaveMsgsHop` 按行写入租户，`ListMsgsByCall` 返回租户
  - `tenantOf(msgs []store.MsgRow) (project, env string)`（server 包内部，Task 5 复用）

- [ ] **Step 1: 写失败测试**

新建 `internal/store/tenant_test.go`：

```go
package store

import "testing"

func TestAgentAndHopStreamsTenantIsolation(t *testing.T) {
	st := openTestStore(t) // 复用 store_test.go 里的 helper；若没有，用 Open(filepath.Join(t.TempDir(),"t.db"))
	if err := st.UpsertAgent("demo", "lab", "kamailio", "h1", 100); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAgent("test", "stage", "kamailio", "h2", 200); err != nil {
		t.Fatal(err)
	}
	ags, err := st.ListAgents()
	if err != nil || len(ags) != 2 {
		t.Fatalf("应有两个租户的同名 agent，got %d err=%v", len(ags), err)
	}

	row := HopStreamRow{SrcIP: "10.0.0.1", SrcPort: 5000, DstIP: "10.0.0.2", DstPort: 6000, SSRC: 7, Packets: 10, LastTs: 1000}
	if err := st.UpsertHopStreams("demo", "lab", "kamailio", []HopStreamRow{row}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertHopStreams("test", "stage", "kamailio", []HopStreamRow{row}); err != nil {
		t.Fatal(err)
	}
	demo, err := st.ListHopStreams("demo", "lab", "kamailio")
	if err != nil || len(demo) != 1 || demo[0].Packets != 10 {
		t.Fatalf("demo 跳流错误: %+v err=%v", demo, err)
	}
	_ = st.TouchAgent("demo", "lab", "kamailio", 300)
	demoAgents, _ := st.ListAgentsByTenant("demo", "lab")
	if len(demoAgents) != 1 || demoAgents[0].LastSeen != 300 || demoAgents[0].Host != "h1" {
		t.Fatalf("TouchAgent 不应清空 host 或其他租户: %+v", demoAgents)
	}
}
```

若 `store_test.go` 没有 `openTestStore`，在本文件内定义：

```go
func openTestStore(t *testing.T) *Store {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/store -run TestAgentAndHopStreamsTenantIsolation -v
```

Expected: 编译失败（签名不匹配）。

- [ ] **Step 3: 改 store 的 agent/跳流方法**

`AgentRow`：

```go
type AgentRow struct {
	Project, Env  string
	AgentID, Host string
	LastSeen      int64
}
```

`UpsertAgent` / `TouchAgent` / `ListAgents` / 新增 `ListAgentsByTenant`：

```go
func (s *Store) UpsertAgent(project, env, agentID, host string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen) VALUES(?,?,?,?,?)
ON CONFLICT(project,env,agent_id) DO UPDATE SET host=excluded.host, last_seen=excluded.last_seen`,
		project, env, agentID, host, now)
	return err
}

func (s *Store) TouchAgent(project, env, agentID string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen) VALUES(?,?,?,'',?)
ON CONFLICT(project,env,agent_id) DO UPDATE SET last_seen=excluded.last_seen`, project, env, agentID, now)
	return err
}

func (s *Store) ListAgents() ([]AgentRow, error) {
	rows, err := s.db.Query("SELECT project,env,agent_id,COALESCE(host,''),last_seen FROM agents ORDER BY project,env,agent_id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRow
	for rows.Next() {
		var a AgentRow
		if err := rows.Scan(&a.Project, &a.Env, &a.AgentID, &a.Host, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) ListAgentsByTenant(project, env string) ([]AgentRow, error) {
	rows, err := s.db.Query("SELECT project,env,agent_id,COALESCE(host,''),last_seen FROM agents WHERE project=? AND env=? ORDER BY agent_id", project, env)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentRow
	for rows.Next() {
		var a AgentRow
		if err := rows.Scan(&a.Project, &a.Env, &a.AgentID, &a.Host, &a.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
```

`UpsertHopStreams` 的 SQL 改为：

```go
	const q = `INSERT INTO rtp_hop_streams(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts)
VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc) DO UPDATE SET
 packets=packets+excluded.packets,
 lost=lost+excluded.lost,
 reordered=reordered+excluded.reordered,
 max_jitter=MAX(max_jitter,excluded.max_jitter),
 avg_jitter=CASE WHEN packets+excluded.packets>0
   THEN (avg_jitter*packets+excluded.avg_jitter*excluded.packets)/(packets+excluded.packets)
   ELSE excluded.avg_jitter END,
 first_ts=CASE WHEN first_ts=0 OR (excluded.first_ts>0 AND excluded.first_ts<first_ts) THEN excluded.first_ts ELSE first_ts END,
 last_ts=MAX(last_ts,excluded.last_ts)`
```

函数签名改为 `UpsertHopStreams(project, env, hop string, rows []HopStreamRow)`，`stmt.Exec(project, env, hop, ...)`。

`ListHopStreams(project, env, hop string)` 的 WHERE 改为 `WHERE project=? AND env=? AND hop=?`。

- [ ] **Step 4: Runtime/GRPC 透传租户**

`Runtime.Ingest` 签名与实现：

```go
func (r *Runtime) Ingest(agentID, project, env string, sip []store.MsgRow, deltas []store.HopStreamRow, now time.Time) error {
	if err := config.ValidateAgentID(agentID); err != nil {
		return err
	}
	if err := config.ValidateTenantName("project", project); err != nil {
		return err
	}
	if err := config.ValidateTenantName("env", env); err != nil {
		return err
	}
	...
	for _, m := range sip {
		if m.CallID == "" { continue }
		m.Hop = agentID
		m.Project, m.Env = project, env
		clean = append(clean, m)
	}
	if len(clean) > 0 {
		if err := r.st.SaveMsgsHop(agentID, clean); err != nil { return err }
	}
	if len(deltas) > 0 {
		if err := r.st.UpsertHopStreams(project, env, agentID, deltas); err != nil { return err }
	}
	if err := r.st.TouchAgent(project, env, agentID, now.UnixMilli()); err != nil { return err }
	...
}
```

`grpc.go` 的 `Send`：

```go
	if err := config.ValidateTenantName("project", b.GetProject()); err != nil {
		return nil, err
	}
	if err := config.ValidateTenantName("env", b.GetEnv()); err != nil {
		return nil, err
	}
	if b.GetHost() != "" {
		if err := g.rt.st.UpsertAgent(b.GetProject(), b.GetEnv(), b.GetAgentId(), b.GetHost(), time.Now().UnixMilli()); err != nil {
			return nil, err
		}
	}
	if err := g.rt.Ingest(b.GetAgentId(), b.GetProject(), b.GetEnv(), sipRecordsToRows(b.GetSip()), deltasToRows(b.GetStreams()), time.Now()); err != nil {
```

`LocalSink.Ingest` 同样改为 `UpsertAgent(b.GetProject(), b.GetEnv(), ...)` 与 `Ingest(b.GetAgentId(), b.GetProject(), b.GetEnv(), ...)`。

- [ ] **Step 4b: 信令租户列随 Ingest 落库**

`Ingest` 已把 `m.Project/m.Env` 写到内存副本；本步让 `SaveMsgsHop` 真正落库，否则 `tenantOf`/合组查询会永远读回 default。

`MsgRow` 增加：

```go
	Project   string // 租户：项目；旧数据/兼容调用为 default
	Env       string // 租户：环境；同上
```

`SaveMsgsHop` 的 INSERT 改为：

```go
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO signaling_msgs
		(project,env,call_id,hop,ts,method,status,is_request,raw,src_ip,dst_ip,dst_port)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
```

循环里：

```go
		project, env := r.Project, r.Env
		if project == "" {
			project = "default"
		}
		if env == "" {
			env = "default"
		}
		if _, err := stmt.Exec(project, env, r.CallID, hop, r.Ts, r.Method, r.Status, ir, r.Raw,
			srcIP, dstIP, dstPort); err != nil {
```

`ListMsgsByCall` 的 SELECT 增加 `project,env` 并扫描到 `m.Project/m.Env`。

在 `internal/store/tenant_test.go` 追加：

```go
func TestMsgsTenantRoundTrip(t *testing.T) {
	st := openTestStore(t)
	rows := []MsgRow{
		{CallID: "c1", Hop: "kamailio", Ts: 1000, Method: "INVITE", IsRequest: true, Raw: "r1", Project: "demo", Env: "lab"},
		{CallID: "c1", Hop: "kamailio", Ts: 1001, Method: "INVITE", IsRequest: true, Raw: "r2", Project: "test", Env: "stage"},
	}
	if err := st.SaveMsgsHop("kamailio", rows); err != nil {
		t.Fatal(err)
	}
	got, err := st.ListMsgsByCall("c1")
	if err != nil || len(got) != 2 {
		t.Fatalf("应读回两条租户消息，got %d err=%v", len(got), err)
	}
	seen := map[string]bool{}
	for _, m := range got {
		seen[m.Project+"/"+m.Env] = true
	}
	if !seen["demo/lab"] || !seen["test/stage"] {
		t.Fatalf("消息租户未落库: %+v", got)
	}
}
```

- [ ] **Step 5: finalize 按租户取跳流与 agent**

先在本任务定义租户 helper（Task 5 继续使用）：

```go
// tenantOf 取通话的租户：同一 Call-ID 的消息应同租户，取首条非空值；
// 旧数据/异常情况回落到 default/default。
func tenantOf(msgs []store.MsgRow) (project, env string) {
	for _, m := range msgs {
		if m.Project != "" || m.Env != "" {
			project, env = m.Project, m.Env
			if project == "" {
				project = "default"
			}
			if env == "" {
				env = "default"
			}
			return project, env
		}
	}
	return "default", "default"
}
```

`hopStatsOf` 改为：

```go
func hopStatsOf(st *store.Store, project, env, hop string) ([]rtp.StreamStats, error) {
	rows, err := st.ListHopStreams(project, env, hop)
	...
}
```

`buildViews` 内先取租户 `project, env := tenantOf(msgs)`（helper 已在 Step 5 定义），然后：

```go
		hopStats, err := hopStatsOf(r.st, project, env, hop)
```

`appendRelayViews(callID)` 改为 `appendRelayViews(callID, project, env)`，内部 `ListAgentsByTenant(project, env)`、`hopStatsOf(r.st, project, env, a.AgentID)`。

`correlate` 内：

```go
	project, env := tenantOf(msgs)
	if ags, aerr := r.st.ListAgentsByTenant(project, env); aerr == nil { ... }
	ids, err := r.st.ListCallIDsByHopsTime(project, env, hops, from, to)
```

`mediaHops` / `relayIPs` 改为 `mediaHops(project, env)` / `relayIPs(project, env)`，内部用 `ListAgentsByTenant`；`finalizeMember` 先 `project, env := tenantOf(msgs)`，再传入 `rules.Input`。

`ListCallIDsByHopsTime` 本任务先加租户参数（SQL：`AND project=? AND env=?`），Task 5 完成调用侧。

- [ ] **Step 6: 修复所有编译错误**

```bash
go build ./...
```

按编译错误逐个更新调用点（`internal/server/*_test.go`、`internal/store/*_test.go` 里旧签名调用补 `"default","default"`）。

- [ ] **Step 7: 运行测试**

```bash
go test ./internal/store ./internal/server -v
go build ./...
```

Expected: PASS。

- [ ] **Step 8: 提交**

```bash
git add internal/store internal/server
git commit -m "feat(server): agent 与 RTP 跳流按租户隔离"
```

---

### Task 5: 通话/信令租户归属、列表筛选与合组隔离

**Files:**
- Modify: `internal/store/store.go`（MsgRow、CallRow、SaveMsgsHop、ListMsgsByCall、UpsertCall、ListCalls、CallDetail）
- Modify: `internal/server/finalize.go`（callRow、finalizeMember、tenantOf、summary）
- Modify: `internal/web/handlers.go:20-70`（列表筛选）
- Test: `internal/store/store_test.go`、`internal/web/server_test.go`、`internal/server/finalize_test.go`

**Interfaces:**
- Produces:
  - `MsgRow.Project/Env`、`CallRow.Project/Env`
  - `CallFilter.Project/Env`
  - `tenantOf(msgs []store.MsgRow) (project, env string)`（Task 4 已定义，本任务复用）
  - `ListCallIDsByHopsTime(project, env, hops, from, to)`（Task 4 已改签名）

- [ ] **Step 1: 写失败测试**

在 `internal/store/store_test.go` 追加：

```go
func TestCallsFilterByTenant(t *testing.T) {
	st := openTestStore(t)
	st.UpsertCall(CallRow{CallID: "c-demo", From: "100", To: "200", State: "ended", StartedAt: 100, Project: "demo", Env: "lab"})
	st.UpsertCall(CallRow{CallID: "c-test", From: "100", To: "200", State: "ended", StartedAt: 200, Project: "test", Env: "stage"})
	calls, err := st.ListCalls(CallFilter{Project: "demo", Env: "lab", Limit: 10})
	if err != nil || len(calls) != 1 || calls[0].CallID != "c-demo" {
		t.Fatalf("按租户过滤失败: %+v err=%v", calls, err)
	}
	if calls[0].Project != "demo" || calls[0].Env != "lab" {
		t.Fatalf("返回行缺少租户: %+v", calls[0])
	}
	all, _ := st.ListCalls(CallFilter{Limit: 10})
	if len(all) != 2 {
		t.Fatalf("不传租户应返回全部，got %d", len(all))
	}
}
```

在 `internal/web/server_test.go` 追加（沿用现有 `newTestServer`/`httptest` 模式）：

```go
func TestListCallsFilterByProjectEnv(t *testing.T) {
	h := setupWith(t, func(st *store.Store) {
		st.UpsertCall(store.CallRow{CallID: "w1", From: "100", To: "200", State: "ended", Project: "demo", Env: "lab"})
		st.UpsertCall(store.CallRow{CallID: "w2", From: "100", To: "200", State: "ended", Project: "test", Env: "stage"})
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	var got []store.CallRow
	resp, err := http.Get(srv.URL + "/api/calls?project=demo&env=lab")
	if err != nil {
		t.Fatal(err)
	}
	json.NewDecoder(resp.Body).Decode(&got)
	resp.Body.Close()
	if len(got) != 1 || got[0].CallID != "w1" {
		t.Fatalf("筛选结果错误: %+v", got)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/store -run TestCallsFilterByTenant -v
go test ./internal/web -run TestListCallsFilterByProjectEnv -v
```

Expected: 编译失败或筛选不生效。

- [ ] **Step 3: store 增加租户字段与 SQL**

`CallRow` 增加：

```go
	Project       string
	Env           string
```

`CallFilter` 增加：

```go
	Project string // 项目精确匹配（空=全部）
	Env     string // 环境精确匹配（空=全部）
```

`UpsertCall` 的 INSERT/UPDATE 改为：

```go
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
```

`ListCalls` 的 SELECT 增加 `project,env`，扫描 `&c.Project,&c.Env`；条件追加：

```go
	if f.Project != "" {
		conds = append(conds, "project=?")
		args = append(args, f.Project)
	}
	if f.Env != "" {
		conds = append(conds, "env=?")
		args = append(args, f.Env)
	}
```

`CallDetail` 的 SELECT 增加 `project,env` 并扫描。

新增 helper：

```go
func defaultTenant(v string) string {
	if v == "" {
		return "default"
	}
	return v
}
```

- [ ] **Step 4: finalize 落租户**

新增：

```go
// tenantOf 取通话的租户：同一 Call-ID 的消息应同租户，取首条非空值；
// 旧数据/异常情况回落到 default/default。
func tenantOf(msgs []store.MsgRow) (project, env string) {
	for _, m := range msgs {
		if m.Project != "" || m.Env != "" {
			project, env = m.Project, m.Env
			if project == "" { project = "default" }
			if env == "" { env = "default" }
			return project, env
		}
	}
	return "default", "default"
}
```

`callRow` 增加参数并填字段：

```go
func callRow(c *dialog.Call, gid string, hasProblem bool, project, env string) store.CallRow {
	row := store.CallRow{CallID: c.CallID, From: c.From, To: c.To, State: c.State.String(),
		HasProblem: hasProblem, GroupID: gid, Project: project, Env: env}
	...
}
```

`finalizeMember` 内 `msgs` 之后取 `project, env := tenantOf(msgs)`，`cr := callRow(merged, gid, hasProblem, project, env)`。

- [ ] **Step 5: web 列表透传租户参数**

`handleListCalls` 的 `CallFilter` 增加：

```go
			Project: strings.TrimSpace(q.Get("project")),
			Env:     strings.TrimSpace(q.Get("env")),
```

- [ ] **Step 6: 运行测试**

```bash
go test ./internal/store ./internal/server ./internal/web
go build ./...
```

Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add internal/store internal/server internal/web
git commit -m "feat(store): 通话与信令租户归属、列表筛选与合组隔离"
```

---

### Task 6: 按环境的组件清单（InventoryProvider）

**Files:**
- Create: `internal/store/env.go`
- Create: `internal/topology/provider.go`
- Modify: `internal/server/runtime.go`
- Modify: `internal/server/finalize.go`
- Modify: `internal/web/server.go` / `handlers.go`
- Test: `internal/topology/provider_test.go`、`internal/web/server_test.go`

**Interfaces:**
- Produces:
  - `store.EnvConfig{Project, Env string; Components []config.Component; UpdatedAt int64; UpdatedBy string}`
  - `(*Store).GetEnvConfig(project, env string) (store.EnvConfig, bool, error)`
  - `(*Store).PutEnvConfig(project, env string, comps []config.Component, by string, now int64) error`
  - `(*Store).DeleteEnvConfig(project, env string) error`
  - `topology.NewInventoryProvider(loader ComponentLoader, fallback []config.Component) *InventoryProvider`
  - `(*InventoryProvider).For(project, env string) *Inventory`
  - `(*InventoryProvider).Invalidate(project, env string)`

- [ ] **Step 1: 写失败测试**

新建 `internal/topology/provider_test.go`：

```go
package topology

import (
	"testing"

	"siptrace/internal/config"
)

func TestInventoryProviderEnvOverrideAndFallback(t *testing.T) {
	fallback := []config.Component{{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.20.0.10"}}}
	env := map[string][]config.Component{
		"test/stage": {{Name: "kamailio", Role: config.RoleSIPProxy, IPs: []string{"172.30.0.10"}}},
	}
	loader := func(project, e string) ([]config.Component, bool, error) {
		comps, ok := env[project+"/"+e]
		return comps, ok, nil
	}
	p := NewInventoryProvider(loader, fallback)

	if got := p.For("demo", "lab").NodeID("172.20.0.10"); got != "kamailio" {
		t.Fatalf("未配置环境应回落 YAML 清单，got %q", got)
	}
	if got := p.For("test", "stage").NodeID("172.30.0.10"); got != "kamailio" {
		t.Fatalf("环境清单未生效，got %q", got)
	}
	if got := p.For("test", "stage").NodeID("172.20.0.10"); got != "172.20.0.10" {
		t.Fatalf("环境覆盖后不应再使用全局 IP，got %q", got)
	}

	// 覆盖后失效缓存，下一次读取新清单。
	env["test/stage"] = []config.Component{{Name: "fs", Role: config.RoleB2BUA, IPs: []string{"172.30.0.20"}}}
	p.Invalidate("test", "stage")
	if got := p.For("test", "stage").NodeID("172.30.0.20"); got != "fs" {
		t.Fatalf("Invalidate 后未重新加载，got %q", got)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/topology -run TestInventoryProvider -v
```

Expected: 编译失败（`NewInventoryProvider` 未定义）。

- [ ] **Step 3: 实现 env_configs 存储**

新建 `internal/store/env.go`：

```go
package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"siptrace/internal/config"
)

// EnvConfig 是一个环境的组件清单覆盖；无记录表示继承 server.yaml 全局清单。
type EnvConfig struct {
	Project    string             `json:"project"`
	Env        string             `json:"env"`
	Components []config.Component `json:"components"`
	UpdatedAt  int64              `json:"updatedAt"`
	UpdatedBy  string             `json:"updatedBy"`
}

func (s *Store) GetEnvConfig(project, env string) (EnvConfig, bool, error) {
	var raw string
	var updatedAt int64
	var by sql.NullString
	err := s.db.QueryRow(`SELECT components_json,COALESCE(updated_at,0),updated_by
		FROM env_configs WHERE project=? AND env=?`, project, env).Scan(&raw, &updatedAt, &by)
	if errors.Is(err, sql.ErrNoRows) {
		return EnvConfig{}, false, nil
	}
	if err != nil {
		return EnvConfig{}, false, err
	}
	var comps []config.Component
	if err := json.Unmarshal([]byte(raw), &comps); err != nil {
		return EnvConfig{}, false, err
	}
	return EnvConfig{Project: project, Env: env, Components: comps, UpdatedAt: updatedAt, UpdatedBy: by.String}, true, nil
}

func (s *Store) PutEnvConfig(project, env string, comps []config.Component, by string, now int64) error {
	raw, err := json.Marshal(comps)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO env_configs(project,env,components_json,updated_at,updated_by)
		VALUES(?,?,?,?,?)
		ON CONFLICT(project,env) DO UPDATE SET components_json=excluded.components_json,
			updated_at=excluded.updated_at, updated_by=excluded.updated_by`,
		project, env, string(raw), now, by)
	return err
}

func (s *Store) DeleteEnvConfig(project, env string) error {
	_, err := s.db.Exec(`DELETE FROM env_configs WHERE project=? AND env=?`, project, env)
	return err
}
```

- [ ] **Step 4: 实现 InventoryProvider**

新建 `internal/topology/provider.go`：

```go
package topology

import (
	"sync"

	"siptrace/internal/config"
)

// ComponentLoader 返回某环境的组件清单；ok=false 表示未配置、应继承全局。
type ComponentLoader func(project, env string) ([]config.Component, bool, error)

// InventoryProvider 按 (project, env) 解析组件清单并缓存。
// 读库失败时回落全局清单：宁可展示 IP 节点，也不阻断收尾。
type InventoryProvider struct {
	loader   ComponentLoader
	fallback []config.Component

	mu    sync.RWMutex
	cache map[string]*Inventory
}

func NewInventoryProvider(loader ComponentLoader, fallback []config.Component) *InventoryProvider {
	return &InventoryProvider{loader: loader, fallback: fallback, cache: map[string]*Inventory{}}
}

func (p *InventoryProvider) For(project, env string) *Inventory {
	key := project + "\x1f" + env
	p.mu.RLock()
	inv := p.cache[key]
	p.mu.RUnlock()
	if inv != nil {
		return inv
	}
	comps := p.fallback
	cacheable := true
	if p.loader != nil {
		got, ok, err := p.loader(project, env)
		switch {
		case err != nil:
			cacheable = false // 读库失败不缓存，下次重试
		case ok:
			comps = got
		}
	}
	inv = NewInventory(comps)
	if !cacheable {
		return inv
	}
	p.mu.Lock()
	p.cache[key] = inv
	p.mu.Unlock()
	return inv
}

func (p *InventoryProvider) Invalidate(project, env string) {
	p.mu.Lock()
	delete(p.cache, project+"\x1f"+env)
	p.mu.Unlock()
}
```

- [ ] **Step 5: Runtime/Web 使用 provider**

`Runtime` 的 `inv *topology.Inventory` 改为 `inv *topology.InventoryProvider`；`NewRuntime`：

```go
	inv := topology.NewInventoryProvider(func(project, env string) ([]config.Component, bool, error) {
		cfg, ok, err := st.GetEnvConfig(project, env)
		return cfg.Components, ok, err
	}, cfg.Topology.Components)
	return &Runtime{st: st, cfg: cfg, inv: inv, ...}
```

`Inventory()` 方法保留但返回默认清单（供旧测试）：

```go
func (r *Runtime) Inventory() *topology.Inventory { return r.inv.For("default", "default") }

// InventoryProvider 暴露给 cmd 层，Web 与 Runtime 共用同一份缓存。
func (r *Runtime) InventoryProvider() *topology.InventoryProvider { return r.inv }
```

`finalizeMember`：

```go
	project, env := tenantOf(msgs)
	inv := r.inv.For(project, env)
	...
	Segment: analysis.SegmentOf(f, inv),
	...
	res := analysis.Analyze(merged, findings, inv)
```

`appendRelayViews`、`mediaHops`、`relayIPs` 内用 `r.inv.For(project, env)`。

Web `Options` 增加：

```go
	Inventories *topology.InventoryProvider
```

`cmd/siptrace/main.go` 构造一次 provider 并同时传给 Runtime 与 Web（Runtime 增加 `InventoryProvider()` 访问器）。`handleCallDetail` 在拿到 `c` 后：

```go
	inv := topology.NewInventory(nil)
	if o.Inventories != nil {
		inv = o.Inventories.For(c.Project, c.Env)
	}
	graph := topology.Build(inv, gmsgs, glegs, gstreams, refs)
	ladder := topology.BuildLadder(inv, gmsgs, refs)
```

`cmd/siptrace/main.go` 里 Web 选项加：

```go
		httpSrv = &http.Server{Addr: cfg.WebAddr, Handler: web.New(st, web.Options{
			Components:  cfg.Topology.Components,
			Inventories: rt.InventoryProvider(),
			AIEnabled:   cfg.AIEnabled(),
			Analyze:     aiq.Enqueue,
		})}
```

`coverageView` 增加 project/env 参数，使用 `o.Inventories.For(project, env)` 与 `st.ListAgentsByTenant(project, env)`。

- [ ] **Step 6: 运行测试**

```bash
go test ./internal/topology ./internal/server ./internal/web
go build ./...
```

Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add internal/store/env.go internal/topology/provider.go internal/server internal/web cmd/siptrace/main.go
git commit -m "feat(topology): 组件清单按项目/环境覆盖"
```

---

### Task 7: 知识库与自定义规则按项目隔离

**Files:**
- Modify: `internal/store/kb.go`
- Modify: `internal/rules/*.go`（CustomRule 增加 Project）
- Modify: `internal/server/finalize.go`（evalCustomRules）
- Modify: `internal/server/ai_queue.go`
- Modify: `internal/web/handlers.go`
- Test: `internal/store/kb_test.go`、`internal/web/server_test.go`

**Interfaces:**
- Produces:
  - `KBEntry.Project string`
  - `(*Store).InsertKB(e KBEntry)`（Project 空则 default）
  - `(*Store).ListKB(project string)`
  - `(*Store).KBByFingerprint(project, fp string)`
  - `(*Store).BumpKBHits(project, fp string)`
  - `(*Store).DeleteKB(project string, id int64)`
  - `rules.CustomRule.Project string`
  - `(*Store).ListCustomRules(project string)`、`ActiveCustomRules(project string)`、`DeleteCustomRule(project, id string)`

- [ ] **Step 1: 写失败测试**

`internal/store/kb_test.go` 追加：

```go
func TestKBFingerprintIsolatedByProject(t *testing.T) {
	st := openTestStore(t)
	if _, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-X@seg", RootCause: "demo 根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertKB(KBEntry{Project: "test", Fingerprint: "R-X@seg", RootCause: "test 根因", CreatedAt: 1}); err != nil {
		t.Fatal(err)
	}
	hits, err := st.KBByFingerprint("demo", "R-X@seg")
	if err != nil || len(hits) != 1 || hits[0].RootCause != "demo 根因" {
		t.Fatalf("知识库跨项目命中: %+v err=%v", hits, err)
	}
	if err := st.BumpKBHits("demo", "R-X@seg"); err != nil {
		t.Fatal(err)
	}
	testHits, _ := st.KBByFingerprint("test", "R-X@seg")
	if testHits[0].HitCount != 0 {
		t.Fatalf("命中计数不应跨项目累加: %+v", testHits[0])
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/store -run TestKBFingerprintIsolatedByProject -v
```

Expected: 编译失败。

- [ ] **Step 3: store 改造**

`KBEntry` 增加 `Project string \`json:"project"\``。

`InsertKB` 的 INSERT 增加 `project`，空值落 `default`。

`ListKB(project)` / `KBByFingerprint(project, fp)` / `BumpKBHits(project, fp)` / `DeleteKB(project, id)` 的 SQL 都加 `project=?`；`DeleteKB` 额外带项目条件避免越权删除。

`CustomRule`（`internal/rules`）增加 `Project string \`json:"project"\``；`SaveCustomRule` 写入 project（空=default）；`ListCustomRules(project)`、`ActiveCustomRules(project)`、`DeleteCustomRule(project, id)` 加过滤。

- [ ] **Step 4: 调用侧改造**

- `finalizeMember`：`r.evalCustomRules(inp, findings, project)`；`evalCustomRules` 内 `ActiveCustomRules(project)`。
- `autoEnqueueAI`：`KBByFingerprint(project, fp)`、`BumpKBHits(project, fp)`，函数增加 `project` 参数。
- `handleCallDetail`：`st.KBByFingerprint(c.Project, fp)`。
- `handleFeedback`（本阶段仍公开）：`InsertKB` 带 `g.Calls[0].Project`，`nextCustomRuleID(st, project)`、`SaveCustomRule` 带 project。
- `handleListKB`：按 `project` 查询参数过滤（本阶段公开接口保留，M7.4 再下线）。
- 测试里的 `InsertKB/ListKB/KBByFingerprint` 调用补项目参数。

- [ ] **Step 5: 运行测试**

```bash
go test ./internal/store ./internal/server ./internal/web
go build ./...
```

Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/store/kb.go internal/rules internal/server internal/web
git commit -m "feat(kb): 知识库与自定义规则按项目隔离"
```

---

### Task 8: 项目登记与 `/api/meta/projects`

**Files:**
- Create: `internal/store/projects.go`
- Modify: `internal/server/runtime.go`（Ingest 自动登记）
- Modify: `internal/web/server.go` / `handlers.go`
- Test: `internal/web/server_test.go`

**Interfaces:**
- Produces:
  - `(*Store).EnsureProject(name string, now int64) error`
  - `(*Store).ListProjectEnvs() ([]ProjectEnv, error)`，`ProjectEnv{Project, Env string; AgentsOnline, Calls24h, Problems24h int}`
  - `GET /api/meta/projects`

- [ ] **Step 1: 写失败测试**

`internal/web/server_test.go` 追加：

```go
func TestMetaProjects(t *testing.T) {
	now := time.Now().UnixMilli()
	h := setupWith(t, func(st *store.Store) {
		st.EnsureProject("demo", now)
		st.UpsertAgent("demo", "lab", "kamailio", "h", now)
		st.UpsertCall(store.CallRow{CallID: "w1", From: "1", To: "2", State: "ended",
			StartedAt: now, Project: "demo", Env: "lab", HasProblem: true})
	})
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/meta/projects")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got []store.ProjectEnv
	json.NewDecoder(resp.Body).Decode(&got)
	if len(got) != 1 || got[0].Project != "demo" || got[0].Env != "lab" ||
		got[0].AgentsOnline != 1 || got[0].Calls24h != 1 || got[0].Problems24h != 1 {
		t.Fatalf("项目元数据错误: %+v", got)
	}
}
```

- [ ] **Step 2: 运行测试，确认失败**

```bash
go test ./internal/web -run TestMetaProjects -v
```

Expected: 404 或编译失败。

- [ ] **Step 3: 实现 projects 存储**

新建 `internal/store/projects.go`：

```go
package store

import "time"

// ProjectEnv 是项目→环境的聚合行（公开元数据与筛选下拉使用）。
type ProjectEnv struct {
	Project      string `json:"project"`
	Env          string `json:"env"`
	AgentsOnline int    `json:"agentsOnline"`
	Calls24h     int    `json:"calls24h"`
	Problems24h  int    `json:"problems24h"`
}

func (s *Store) EnsureProject(name string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO projects(name,display_name,enabled,created_at) VALUES(?,?,1,?)
		ON CONFLICT(name) DO NOTHING`, name, name, now)
	return err
}

// ListProjectEnvs 以已登记 agent 为准列出 项目→环境，附在线数（2 分钟）
// 与 24h 通话/问题计数。尚无 agent 的项目不在列表中（避免空环境干扰筛选）。
func (s *Store) ListProjectEnvs() ([]ProjectEnv, error) {
	now := time.Now().UnixMilli()
	const q = `
SELECT a.project, a.env,
       SUM(CASE WHEN a.last_seen >= ? THEN 1 ELSE 0 END) AS online,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=?),0) AS calls24h,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=? AND c.has_problem=1),0) AS problems24h
FROM agents a
GROUP BY a.project, a.env
ORDER BY a.project, a.env`
	rows, err := s.db.Query(q, now-2*60*1000, now-24*3600*1000, now-24*3600*1000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProjectEnv
	for rows.Next() {
		var p ProjectEnv
		if err := rows.Scan(&p.Project, &p.Env, &p.AgentsOnline, &p.Calls24h, &p.Problems24h); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
```

- [ ] **Step 4: 自动登记项目**

`Runtime.Ingest` 开头（租户校验通过后）：

```go
	if err := r.st.EnsureProject(project, now.UnixMilli()); err != nil {
		log.Printf("登记项目 %s 失败: %v", project, err)
	}
```

（`log` 已在 runtime.go 引入；若没有则加。）

- [ ] **Step 5: 加公开路由**

`internal/web/server.go`：

```go
	mux.HandleFunc("GET /api/meta/projects", handleMetaProjects(st))
```

`handlers.go`：

```go
func handleMetaProjects(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, err := st.ListProjectEnvs()
		if err != nil {
			log.Printf("查询项目元数据失败: %v", err)
			http.Error(w, "查询项目元数据失败", http.StatusInternalServerError)
			return
		}
		writeJSON(w, rows)
	}
}
```

- [ ] **Step 6: 运行测试**

```bash
go test ./internal/web ./internal/store ./internal/server
go build ./...
```

Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add internal/store/projects.go internal/server/runtime.go internal/web
git commit -m "feat(web): 项目/环境元数据与自动登记"
```

---

### Task 9: 列表页项目/环境下拉

**Files:**
- Modify: `web/src/api.js`
- Modify: `web/src/views/CallList.vue`
- Rebuild: `web/dist`

**Interfaces:**
- Produces: `metaProjects()`；`listCalls` 接受 `project/env`。

- [ ] **Step 1: api.js 增加元数据与筛选参数**

```js
export const metaProjects = () => get('/api/meta/projects')

export function listCalls(params = {}) {
  const q = new URLSearchParams()
  if (params.project) q.set('project', params.project)
  if (params.env) q.set('env', params.env)
  // ...其余参数保持不变
}
```

- [ ] **Step 2: CallList 增加两个下拉**

在筛选区最前面加：

```html
<div class="field">
  <label>项目</label>
  <select v-model="project" @change="onProjectChange">
    <option value="">全部项目</option>
    <option v-for="p in projects" :key="p" :value="p">{{ p }}</option>
  </select>
</div>
<div class="field">
  <label>环境</label>
  <select v-model="env">
    <option value="">全部环境</option>
    <option v-for="e in envs" :key="e" :value="e">{{ e }}</option>
  </select>
</div>
```

脚本：

```js
const meta = ref([])
const project = ref(localStorage.getItem('siptrace.project') || '')
const env = ref(localStorage.getItem('siptrace.env') || '')
const projects = computed(() => [...new Set(meta.value.map(x => x.project))].sort())
const envs = computed(() => [...new Set(meta.value
  .filter(x => !project.value || x.project === project.value)
  .map(x => x.env))].sort())

function onProjectChange() {
  if (env.value && !envs.value.includes(env.value)) env.value = ''
}
onMounted(async () => {
  try { meta.value = await metaProjects() } catch { meta.value = [] }
  await load()
})
watch([project, env], () => {
  localStorage.setItem('siptrace.project', project.value)
  localStorage.setItem('siptrace.env', env.value)
})
```

`load()` 里 `listCalls({ project: project.value, env: env.value, ... })`。

- [ ] **Step 3: 构建并提交 dist**

```bash
cd web && npm run build
cd ..
git add web/src/api.js web/src/views/CallList.vue web/dist
git commit -m "feat(web): 列表页项目/环境筛选"
```

---

### Task 10: M7.1 验证与文档

**Files:**
- Modify: `docs/05-siptrace-lab-deployment.md`
- Modify: `README.md`
- Test: 全量命令 + 实验室双租户回放

- [ ] **Step 1: 全量测试与构建**

```bash
go vet ./...
go test ./...
go build ./...
cd web && npm run build
```

Expected: 全部通过。

- [ ] **Step 2: 实验室双租户验证**

在 VM 上（仓库根 `/opt/siptrace/src`）用现有 pcap 起第二个 agent：

```bash
cat > /tmp/agent-stage.yaml <<'EOF'
agent_id: replay-stage
project: test
env: stage
host: replay-stage
server_addr: 172.20.0.1:9090
replay_pcap: /opt/siptrace/testdata/lab.pcap
metrics_addr: :9110
ring_dir: /var/lib/siptrace/pcap/replay-stage
ring_bytes: 268435456
batch_ms: 200
queue_size: 4096
stream_interval_sec: 5
EOF
docker run --rm --network host -v /opt/siptrace/src/testdata:/opt/siptrace/testdata:ro \
  -v /var/lib/siptrace:/var/lib/siptrace \
  -v /tmp/agent-stage.yaml:/etc/siptrace/agent-stage.yaml:ro \
  siptrace:lab agent -config /etc/siptrace/agent-stage.yaml
```

（pcap 路径按实验室实际文件调整；若没有 pcap，用 `siptrace replay` 产生的库数据或临时抓包。）

预期：

- `/api/meta/projects` 出现 `default/lab`（现有 sidecar）与 `test/stage`；
- `GET /api/calls?project=test&env=stage` 只返回回放数据；
- 两套环境的 `kamailio` agent 都显示在线，`rtp_hop_streams` 计数互不覆盖；
- 详情页拓扑使用各自环境的组件清单。

- [ ] **Step 3: 更新文档**

`docs/05-siptrace-lab-deployment.md` 增加：

- agent 配置 `project/env` 说明与默认值；
- 多集群部署：每个环境一套 agent，server 单实例接收；
- 新环境上线步骤：配置 agent → 上报后自动出现 → 管理台按需覆盖组件清单。

`README.md` 配置章节补 `project/env`，API 章节补 `project/env` 查询参数与 `/api/meta/projects`。

- [ ] **Step 4: 提交**

```bash
git add docs/05-siptrace-lab-deployment.md README.md
git commit -m "docs: M7.1 多项目/环境数据面与部署说明"
```

---

## Self-Review

**Spec coverage（M7.1 范围）：**

| Spec 章节 | 覆盖任务 |
|---|---|
| 4.1 agent 配置 project/env | Task 1 |
| 4.2 Batch 协议 | Task 2 |
| 4.3 迁移（agents/rtp_hop_streams 复合主键、业务表租户列、projects/env_configs） | Task 3 |
| 4.4 租户边界（agent/跳流/信令/合组/组件清单/Call-ID 假设） | Task 4、5、6 |
| 4.5 公开 API 与列表筛选 | Task 5、8、9 |
| 8 知识库/规则项目隔离（数据面部分） | Task 7 |
| 13.1 store/config 测试、13.2 双租户验收 | 各任务 + Task 10 |

**未覆盖（属于后续计划）：** 认证/会话/审计/settings/加密（M7.2）、Skill 与 AI 配置（M7.3）、管理台与反馈迁移（M7.4）、拓扑分图（M7.5）。

**类型一致性检查：**

- `store.AgentRow` 的 `Project/Env` 在 Task 4 定义，Task 6/8 使用一致。
- `store.ListHopStreams(project, env, hop)` 在 Task 4 定义，Task 6 `hopStatsOf` 使用一致。
- `store.KBByFingerprint(project, fp)` 在 Task 7 定义，detail/autoEnqueue 使用一致。
- `topology.InventoryProvider.For(project, env)` 在 Task 6 定义，Runtime/Web 使用一致。
- `store.ProjectEnv` 字段名与 Task 8 测试、前端下拉一致（`project/env/agentsOnline/calls24h/problems24h`）。
