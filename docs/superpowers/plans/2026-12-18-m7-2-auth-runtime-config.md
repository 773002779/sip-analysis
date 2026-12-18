# M7.2 认证与运行时配置 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 为 siptrace 增加管理员登录/会话/权限隔离、审计、运行时参数（保留天数、AI 配置、加密密钥、环境组件清单）的存取与生效机制。

**Architecture:** 新增 `internal/auth`（密码、会话、密钥加密、启动引导）与 `internal/settings`（按项目解析有效配置）；`internal/store` 增加 admins/admin_sessions/admin_audit/settings 表与方法；`internal/web` 增加 `/api/admin/*` 路由与中间件，公开页保持匿名。所有写操作按项目隔离并写审计，密钥用 AES-256-GCM 加密后落库，主密钥只在 `server.yaml`。

**Tech Stack:** Go 1.27（`crypto/pbkdf2` 标准库）、SQLite（modernc.org/sqlite）、net/http 原生路由、Vue 3（本阶段只做 API，管理台前端在 M7.4）。

## Global Constraints

- 租户键 `(project, env)`：非空、≤64 字节、字符集 `[A-Za-z0-9._-]`，默认 `default`（复用 `config.ValidateTenantName`）。
- 密码策略：≥10 字符，且不等于用户名；PBKDF2-HMAC-SHA256，210000 次迭代、16 字节盐、32 字节输出，格式 `pbkdf2-sha256$210000$<salt-b64>$<hash-b64>`；比较用 `subtle.ConstantTimeCompare`。
- 会话 token：32 字节 `crypto/rand`，base64url；库中只存 SHA-256（hex）；cookie `siptrace_admin`，`HttpOnly; SameSite=Lax; Path=/`，HTTPS 时加 `Secure`；默认 12 小时固定过期，不滑动续期。
- 所有非 GET 管理接口（登录除外）必须带请求头 `X-Requested-With: siptrace-admin`，否则 403。
- 越权访问统一返回 404（不泄露资源存在性）；项目管理员只能操作自己项目，超级管理员对单项目接口必须显式带 `project`。
- 任何接口/日志/审计不得出现明文 API Key；GET 只返回 `apiKeySet` 与末 4 位掩码。
- 写操作全部写 `admin_audit`；`detail` 为 JSON，敏感值只记 `api_key_set=true/false`。
- 配置严格模式（`KnownFields(true)`）：新增键必须同步 `deploy/server.yaml.example` 与 README。

---

### Task 1: Admin 配置段与校验

**Files:**
- Modify: `internal/config/config.go`
- Modify: `internal/config/config_test.go`
- Modify: `deploy/server.yaml.example`
- Modify: `cmd/siptrace/main.go`（`standaloneServerConfig` 补默认值）

**Interfaces:**
- Produces: `config.AdminConfig{SessionHours int; MasterKey string}`；`ServerConfig.Admin`；`validateAdmin`；`config.ValidateComponents([]Component) error`（供管理 API 复用组件校验）。

- [ ] **Step 1: 写失败测试**

在 `internal/config/config_test.go` 追加：

```go
func TestAdminConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "server.yaml")
	base := "db: x.db\n"
	if err := os.WriteFile(path, []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := LoadServer(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.SessionHours != 12 {
		t.Fatalf("默认 session_hours 应为 12，got %d", c.Admin.SessionHours)
	}
	if c.Admin.MasterKey != "" {
		t.Fatalf("默认 master_key 应为空，got %q", c.Admin.MasterKey)
	}

	bad := "db: x.db\nadmin:\n  session_hours: 0\n"
	if err := os.WriteFile(path, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(path); err == nil {
		t.Fatal("session_hours=0 应报错")
	}

	badKey := "db: x.db\nadmin:\n  master_key: \"not-a-key\"\n"
	if err := os.WriteFile(path, []byte(badKey), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(path); err == nil {
		t.Fatal("非法 master_key 应在启动时报错")
	}
}

func TestValidateComponents(t *testing.T) {
	if err := ValidateComponents([]Component{{Name: "a", Role: RoleEndpoint, IPs: []string{"10.0.0.1"}}}); err != nil {
		t.Fatalf("合法组件被拒: %v", err)
	}
	if err := ValidateComponents([]Component{{Name: "a"}, {Name: "a"}}); err == nil {
		t.Fatal("重复组件名应报错")
	}
	if err := ValidateComponents([]Component{{Name: "a", IPs: []string{"bad-ip"}}}); err == nil {
		t.Fatal("非法 IP 应报错")
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/config/ -run 'TestAdminConfig|TestValidateComponents' -v`
Expected: FAIL（`Admin` 字段与 `ValidateComponents` 不存在）。

- [ ] **Step 3: 实现**

`internal/config/config.go` 增加：

```go
// AdminConfig 是管理员认证与密钥加密配置（M7.2）。
type AdminConfig struct {
	SessionHours int    `yaml:"session_hours"`
	MasterKey    string `yaml:"master_key"`
}

const (
	defaultSessionHours = 12
	// MasterKeyMinLen 是 master_key 的最小字符数（32 字节 base64 为 44）。
	MasterKeyMinLen = 32
)
```

`ServerConfig` 增加 `Admin AdminConfig \`yaml:"admin"\``。

`setServerDefaults` 增加：

```go
if c.Admin.SessionHours == 0 {
	c.Admin.SessionHours = defaultSessionHours
}
```

`LoadServer` 在 `validateAI` 后调用 `validateAdmin(c.Admin)`：

```go
// validateAdmin 校验会话时长与主密钥格式。master_key 允许为空（未用 AI Key
// 的部署不受影响），非空时必须是 64 位 hex 或 32 字节 base64——具体解码在
// auth.ParseMasterKey 完成，这里只做启动期快速失败。
func validateAdmin(a AdminConfig) error {
	if a.SessionHours <= 0 || a.SessionHours > 24*30 {
		return fmt.Errorf("取值非法：admin.session_hours 必须在 1..720 之间")
	}
	if a.MasterKey == "" {
		return nil
	}
	if _, err := ParseMasterKey(a.MasterKey); err != nil {
		return err
	}
	return nil
}

// ParseMasterKey 解析 AES-256 主密钥：64 位十六进制或 32 字节 base64。
func ParseMasterKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("admin.master_key 为空")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("admin.master_key 非法：需为 64 位十六进制或 32 字节 base64（AES-256）")
}
```

把 `validateTopology` 的函数体改为调用新导出的 `ValidateComponents`：

```go
// ValidateComponents 校验组件清单：名字唯一、角色合法、IP 可解析。
// 管理 API（M7.2）保存环境组件时复用同一口径。
func ValidateComponents(components []Component) error {
	seen := map[string]bool{}
	for _, cp := range components {
		if cp.Name == "" {
			return errors.New("topology.components 存在空 name")
		}
		if seen[cp.Name] {
			return fmt.Errorf("topology.components 组件名重复：%q", cp.Name)
		}
		seen[cp.Name] = true
		switch cp.Role {
		case "", RoleEndpoint, RoleSIPProxy, RoleB2BUA, RoleMediaRelay, RoleNAT, RoleOther:
		default:
			return fmt.Errorf("topology 组件 %q 的 role 非法：%q（可选 endpoint/sip-proxy/b2bua/media-relay/nat/other）", cp.Name, cp.Role)
		}
		for _, ip := range cp.IPs {
			if net.ParseIP(ip) == nil {
				return fmt.Errorf("topology 组件 %q 的 IP 非法：%q", cp.Name, ip)
			}
		}
	}
	return nil
}

func validateTopology(t TopologyConfig) error { return ValidateComponents(t.Components) }
```

`cmd/siptrace/main.go` 的 `defaultAgentConfig` 同文件里 `standaloneServerConfig` 增加：

```go
Admin: config.AdminConfig{SessionHours: 12},
```

`deploy/server.yaml.example` 追加：

```yaml
# 管理员认证（M7.2）：会话时长与 API Key 加密主密钥。
# master_key 留空时仍可登录/改非密钥参数，但保存模型 Key 会被拒绝；
# 生成方式：openssl rand -base64 32（或 openssl rand -hex 32）。
admin:
  session_hours: 12
  master_key: ""
```

- [ ] **Step 4: 跑测试确认通过**

Run: `go test ./internal/config/ -v`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/config/config.go internal/config/config_test.go deploy/server.yaml.example cmd/siptrace/main.go
git commit -m "feat(config): admin 会话与主密钥配置"
```

---

### Task 2: 认证/审计/设置库表与 store 方法

**Files:**
- Modify: `internal/store/schema.go`
- Modify: `internal/store/store.go`（`Open` 执行新 schema）
- Create: `internal/store/admin.go`
- Create: `internal/store/settings.go`
- Create: `internal/store/admin_test.go`

**Interfaces:**
- Produces:
  - `store.AdminRow{ID int64; Username, PasswordHash, Role, Project string; Disabled, MustChange bool; CreatedAt, LastLoginAt int64}`
  - `store.SessionRow{TokenHash string; AdminID int64; CreatedAt, ExpiresAt int64; IP, UserAgent string}`
  - `store.AuditRow{ID, AdminID int64; Username, Project, Action, Target, Detail, IP string; CreatedAt int64}`
  - `store.CreateAdmin(AdminRow) (int64, error)`、`AdminByUsername(username) (AdminRow, bool, error)`、`AdminByID(id) (AdminRow, bool, error)`、`ListAdmins() ([]AdminRow, error)`、`SetAdminPassword(id, hash string, mustChange bool, now int64) error`、`SetAdminDisabled(id int64, disabled bool) error`、`DeleteAdmin(id int64) error`、`CountEnabledSupers() (int, error)`
  - `store.CreateSession(SessionRow) error`、`SessionByHash(hash) (SessionRow, AdminRow, bool, error)`、`DeleteSession(hash string) error`、`DeleteAdminSessions(adminID int64) error`、`DeleteOtherSessions(adminID int64, keepHash string) error`、`DeleteExpiredSessions(now int64) error`、`TouchAdminLogin(id, now int64) error`
  - `store.WriteAudit(AuditRow) error`、`ListAudit(project string, limit int) ([]AuditRow, error)`
  - `store.GetSetting(scope, key string) (string, bool, error)`、`PutSetting(scope, key, value, updatedBy string, now int64) error`、`DeleteSetting(scope, key string) error`
  - `store.ListProjects() ([]ProjectRow, error)`、`SetProjectMeta(name, displayName string, enabled bool) error`

- [ ] **Step 1: 写失败测试**

创建 `internal/store/admin_test.go`：

```go
package store

import "testing"

func TestAdminCRUDAndSessions(t *testing.T) {
	st := openTestStore(t)
	id, err := st.CreateAdmin(AdminRow{Username: "admin", PasswordHash: "h", Role: "super", MustChange: true, CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	a, ok, err := st.AdminByUsername("admin")
	if err != nil || !ok || a.ID != id || a.Role != "super" || !a.MustChange {
		t.Fatalf("读取管理员错误: %+v ok=%v err=%v", a, ok, err)
	}
	if n, err := st.CountEnabledSupers(); err != nil || n != 1 {
		t.Fatalf("超级管理员计数错误: %d err=%v", n, err)
	}
	if err := st.CreateSession(SessionRow{TokenHash: "th", AdminID: id, ExpiresAt: 100}); err != nil {
		t.Fatal(err)
	}
	s, adm, ok, err := st.SessionByHash("th")
	if err != nil || !ok || s.AdminID != id || adm.Username != "admin" {
		t.Fatalf("会话读取错误: %+v %+v ok=%v err=%v", s, adm, ok, err)
	}
	if err := st.DeleteExpiredSessions(200); err != nil {
		t.Fatal(err)
	}
	if _, _, ok, _ := st.SessionByHash("th"); ok {
		t.Fatal("过期会话应被清理")
	}
	if err := st.DeleteAdmin(id); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.AdminByUsername("admin"); ok {
		t.Fatal("删除后不应再读到管理员")
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	st := openTestStore(t)
	if _, ok, err := st.GetSetting("global", "ai"); err != nil || ok {
		t.Fatalf("空设置应 ok=false: ok=%v err=%v", ok, err)
	}
	if err := st.PutSetting("project:demo", "retention_days", "30", "admin", 1); err != nil {
		t.Fatal(err)
	}
	v, ok, err := st.GetSetting("project:demo", "retention_days")
	if err != nil || !ok || v != "30" {
		t.Fatalf("设置读取错误: %q ok=%v err=%v", v, ok, err)
	}
	if err := st.DeleteSetting("project:demo", "retention_days"); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetSetting("project:demo", "retention_days"); ok {
		t.Fatal("删除后不应再读到设置")
	}
}

func TestAuditWriteAndList(t *testing.T) {
	st := openTestStore(t)
	for _, row := range []AuditRow{
		{AdminID: 1, Username: "a", Project: "demo", Action: "login", CreatedAt: 1},
		{AdminID: 2, Username: "b", Project: "test", Action: "settings.save", CreatedAt: 2},
	} {
		if err := st.WriteAudit(row); err != nil {
			t.Fatal(err)
		}
	}
	all, err := st.ListAudit("", 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("审计列表错误: %+v err=%v", all, err)
	}
	demo, err := st.ListAudit("demo", 10)
	if err != nil || len(demo) != 1 || demo[0].Action != "login" {
		t.Fatalf("按项目过滤错误: %+v err=%v", demo, err)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/store/ -run 'TestAdmin|TestSettings|TestAudit' -v`
Expected: FAIL（类型/方法不存在）。

- [ ] **Step 3: 实现 schema**

`internal/store/schema.go` 追加：

```go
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
```

`internal/store/store.go` 的 `Open` 在 `schemaM7SQL`/`indexM7SQL` 之后执行：

```go
if _, err := db.Exec(schemaM72SQL); err != nil {
	return nil, fmt.Errorf("建表M7.2: %w", err)
}
if _, err := db.Exec(indexM72SQL); err != nil {
	return nil, fmt.Errorf("索引M7.2: %w", err)
}
```

- [ ] **Step 4: 实现 store 方法**

创建 `internal/store/admin.go`：

```go
package store

import "database/sql"

// AdminRow 是管理员账号（密码只存 PBKDF2 哈希）。
type AdminRow struct {
	ID          int64
	Username    string
	PasswordHash string
	Role        string // super | project
	Project     string // 项目管理员绑定项目；super 为空
	Disabled    bool
	MustChange  bool
	CreatedAt   int64
	LastLoginAt int64
}

// SessionRow 是管理员会话（只存 token 的 SHA-256）。
type SessionRow struct {
	TokenHash string
	AdminID   int64
	CreatedAt int64
	ExpiresAt int64
	IP        string
	UserAgent string
}

// AuditRow 是管理操作审计。
type AuditRow struct {
	ID        int64
	AdminID   int64
	Username  string
	Project   string
	Action    string
	Target    string
	Detail    string
	IP        string
	CreatedAt int64
}

func scanAdmin(sc interface {
	Scan(...any) error
}) (AdminRow, error) {
	var a AdminRow
	var dis, must int
	err := sc.Scan(&a.ID, &a.Username, &a.PasswordHash, &a.Role, &a.Project,
		&dis, &must, &a.CreatedAt, &a.LastLoginAt)
	a.Disabled = dis == 1
	a.MustChange = must == 1
	return a, err
}

const adminCols = "id,username,password_hash,role,project,disabled,must_change,created_at,last_login_at"

func (s *Store) CreateAdmin(a AdminRow) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO admins(username,password_hash,role,project,disabled,must_change,created_at,last_login_at)
		VALUES(?,?,?,?,?,?,?,?)`, a.Username, a.PasswordHash, a.Role, a.Project,
		boolInt(a.Disabled), boolInt(a.MustChange), a.CreatedAt, a.LastLoginAt)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) AdminByUsername(username string) (AdminRow, bool, error) {
	a, err := scanAdmin(s.db.QueryRow("SELECT "+adminCols+" FROM admins WHERE username=?", username))
	if err == sql.ErrNoRows {
		return AdminRow{}, false, nil
	}
	return a, err == nil, err
}

func (s *Store) AdminByID(id int64) (AdminRow, bool, error) {
	a, err := scanAdmin(s.db.QueryRow("SELECT "+adminCols+" FROM admins WHERE id=?", id))
	if err == sql.ErrNoRows {
		return AdminRow{}, false, nil
	}
	return a, err == nil, err
}

func (s *Store) ListAdmins() ([]AdminRow, error) {
	rows, err := s.db.Query("SELECT " + adminCols + " FROM admins ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminRow
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) SetAdminPassword(id int64, hash string, mustChange bool, now int64) error {
	_, err := s.db.Exec("UPDATE admins SET password_hash=?,must_change=? WHERE id=?",
		hash, boolInt(mustChange), id)
	return err
}

func (s *Store) SetAdminDisabled(id int64, disabled bool) error {
	_, err := s.db.Exec("UPDATE admins SET disabled=? WHERE id=?", boolInt(disabled), id)
	return err
}

func (s *Store) DeleteAdmin(id int64) error {
	if _, err := s.db.Exec("DELETE FROM admins WHERE id=?", id); err != nil {
		return err
	}
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=?", id)
	return err
}

func (s *Store) CountEnabledSupers() (int, error) {
	var n int
	err := s.db.QueryRow("SELECT COUNT(*) FROM admins WHERE role='super' AND disabled=0").Scan(&n)
	return n, err
}

func (s *Store) CreateSession(r SessionRow) error {
	_, err := s.db.Exec(`INSERT INTO admin_sessions(token_hash,admin_id,created_at,expires_at,ip,user_agent)
		VALUES(?,?,?,?,?,?)`, r.TokenHash, r.AdminID, r.CreatedAt, r.ExpiresAt, r.IP, r.UserAgent)
	return err
}

func (s *Store) SessionByHash(hash string) (SessionRow, AdminRow, bool, error) {
	var r SessionRow
	err := s.db.QueryRow(`SELECT token_hash,admin_id,created_at,expires_at,ip,user_agent
		FROM admin_sessions WHERE token_hash=?`, hash).
		Scan(&r.TokenHash, &r.AdminID, &r.CreatedAt, &r.ExpiresAt, &r.IP, &r.UserAgent)
	if err == sql.ErrNoRows {
		return SessionRow{}, AdminRow{}, false, nil
	}
	if err != nil {
		return SessionRow{}, AdminRow{}, false, err
	}
	a, ok, err := s.AdminByID(r.AdminID)
	return r, a, ok && !a.Disabled, err
}

func (s *Store) DeleteSession(hash string) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE token_hash=?", hash)
	return err
}

func (s *Store) DeleteAdminSessions(adminID int64) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=?", adminID)
	return err
}

func (s *Store) DeleteOtherSessions(adminID int64, keepHash string) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE admin_id=? AND token_hash<>?", adminID, keepHash)
	return err
}

func (s *Store) DeleteExpiredSessions(now int64) error {
	_, err := s.db.Exec("DELETE FROM admin_sessions WHERE expires_at<=?", now)
	return err
}

func (s *Store) TouchAdminLogin(id, now int64) error {
	_, err := s.db.Exec("UPDATE admins SET last_login_at=? WHERE id=?", now, id)
	return err
}

func (s *Store) WriteAudit(r AuditRow) error {
	_, err := s.db.Exec(`INSERT INTO admin_audit(admin_id,username,project,action,target,detail,ip,created_at)
		VALUES(?,?,?,?,?,?,?,?)`, r.AdminID, r.Username, r.Project, r.Action, r.Target, r.Detail, r.IP, r.CreatedAt)
	return err
}

func (s *Store) ListAudit(project string, limit int) ([]AuditRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q := `SELECT id,admin_id,username,project,action,target,detail,ip,created_at FROM admin_audit`
	var args []any
	if project != "" {
		q += " WHERE project=?"
		args = append(args, project)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		if err := rows.Scan(&r.ID, &r.AdminID, &r.Username, &r.Project, &r.Action,
			&r.Target, &r.Detail, &r.IP, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
```

创建 `internal/store/settings.go`：

```go
package store

import "database/sql"

func (s *Store) GetSetting(scope, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow("SELECT value FROM settings WHERE scope=? AND key=?", scope, key).Scan(&v)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	return v, err == nil, err
}

func (s *Store) PutSetting(scope, key, value, updatedBy string, now int64) error {
	_, err := s.db.Exec(`INSERT INTO settings(scope,key,value,updated_at,updated_by) VALUES(?,?,?,?,?)
		ON CONFLICT(scope,key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at,
		updated_by=excluded.updated_by`, scope, key, value, now, updatedBy)
	return err
}

func (s *Store) DeleteSetting(scope, key string) error {
	_, err := s.db.Exec("DELETE FROM settings WHERE scope=? AND key=?", scope, key)
	return err
}

// ProjectRow 是管理台的项目视图（含环境数）。
type ProjectRow struct {
	Name        string
	DisplayName string
	Enabled     bool
	CreatedAt   int64
}

func (s *Store) ListProjects() ([]ProjectRow, error) {
	rows, err := s.db.Query(`SELECT p.name,COALESCE(NULLIF(p.display_name,''),p.name),p.enabled,p.created_at
		FROM projects p ORDER BY p.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProjectRow
	for rows.Next() {
		var r ProjectRow
		var en int
		if err := rows.Scan(&r.Name, &r.DisplayName, &en, &r.CreatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) SetProjectMeta(name, displayName string, enabled bool) error {
	_, err := s.db.Exec(`UPDATE projects SET display_name=?,enabled=? WHERE name=?`,
		displayName, boolInt(enabled), name)
	return err
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/store/ -run 'TestAdmin|TestSettings|TestAudit' -v`
Expected: PASS。再跑 `go test ./internal/store/` 全绿。

- [ ] **Step 6: 提交**

```bash
git add internal/store/schema.go internal/store/store.go internal/store/admin.go internal/store/settings.go internal/store/admin_test.go
git commit -m "feat(store): 管理员/会话/审计/设置表与访问方法"
```

---

### Task 3: 密码哈希与 token 工具

**Files:**
- Create: `internal/auth/password.go`
- Create: `internal/auth/password_test.go`
- Create: `internal/auth/token.go`

**Interfaces:**
- Produces:
  - `auth.HashPassword(pw string) (string, error)`
  - `auth.VerifyPassword(encoded, pw string) bool`
  - `auth.ValidatePassword(username, pw string) error`
  - `auth.RandomPassword() (string, error)`
  - `auth.NewToken() (token, hash string, err error)`
  - `auth.HashToken(token string) string`

- [ ] **Step 1: 写失败测试**

```go
package auth

import "testing"

func TestPasswordHashAndVerify(t *testing.T) {
	enc, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "pbkdf2-sha256$210000$") {
		t.Fatalf("哈希格式错误: %s", enc)
	}
	if !VerifyPassword(enc, "correct horse battery") {
		t.Fatal("正确密码应通过")
	}
	if VerifyPassword(enc, "wrong password") {
		t.Fatal("错误密码不应通过")
	}
	if VerifyPassword("garbage", "x") {
		t.Fatal("非法哈希应返回 false")
	}
}

func TestValidatePasswordPolicy(t *testing.T) {
	if err := ValidatePassword("admin", "short"); err == nil {
		t.Fatal("过短密码应报错")
	}
	if err := ValidatePassword("admin", "admin"); err == nil {
		t.Fatal("密码等于用户名应报错")
	}
	if err := ValidatePassword("admin", "long-enough-1"); err != nil {
		t.Fatalf("合法密码被拒: %v", err)
	}
}

func TestRandomPasswordAndToken(t *testing.T) {
	pw, err := RandomPassword()
	if err != nil || len(pw) != 16 {
		t.Fatalf("随机密码错误: %q err=%v", pw, err)
	}
	for _, r := range pw {
		if !strings.ContainsRune("ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789", r) {
			t.Fatalf("随机密码含易混字符 %q", r)
		}
	}
	tok, hash, err := NewToken()
	if err != nil || tok == "" || hash == "" || hash == tok {
		t.Fatalf("token 生成错误: %q %q err=%v", tok, hash, err)
	}
	if HashToken(tok) != hash {
		t.Fatal("HashToken 与 NewToken 不一致")
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/auth/ -v`
Expected: FAIL（包不存在）。

- [ ] **Step 3: 实现 `password.go`**

```go
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	pbkdf2Iter   = 210000
	pbkdf2KeyLen = 32
	saltLen      = 16
	minPassword  = 10
	// passwordAlphabet 去掉 0/O/1/l/I 等易混字符。
	passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
)

// HashPassword 生成 pbkdf2-sha256$210000$<salt-b64>$<hash-b64>。
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iter, pbkdf2KeyLen)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iter,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword 常量时间比较；格式非法一律返回 false。
func VerifyPassword(encoded, pw string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ValidatePassword 执行密码策略：≥10 字符且不等于用户名。
func ValidatePassword(username, pw string) error {
	if len([]rune(pw)) < minPassword {
		return fmt.Errorf("密码至少 %d 个字符", minPassword)
	}
	if username != "" && pw == username {
		return errors.New("密码不能与用户名相同")
	}
	return nil
}

// RandomPassword 生成 16 位初始密码（字母+数字，去掉易混字符）。
func RandomPassword() (string, error) {
	var b strings.Builder
	for i := 0; i < 16; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(passwordAlphabet))))
		if err != nil {
			return "", err
		}
		b.WriteByte(passwordAlphabet[n.Int64()])
	}
	return b.String(), nil
}
```

- [ ] **Step 4: 实现 `token.go`**

```go
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
)

// NewToken 返回 (base64url token, sha256 hex)。库中只存 hash。
func NewToken() (string, string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	return tok, HashToken(tok), nil
}

func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/auth/ -v`
Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/auth/password.go internal/auth/password_test.go internal/auth/token.go
git commit -m "feat(auth): PBKDF2 密码与会话 token 工具"
```

---

### Task 4: API Key 加密（AES-256-GCM）

**Files:**
- Create: `internal/auth/secret.go`
- Create: `internal/auth/secret_test.go`

**Interfaces:**
- Produces:
  - `auth.EncryptSecret(master []byte, plaintext string) (string, error)` → `enc:v1:<base64(nonce||ciphertext||tag)>`
  - `auth.DecryptSecret(master []byte, encoded string) (string, error)`
  - `auth.MaskSecret(plaintext string) string`（末 4 位）

- [ ] **Step 1: 写失败测试**

```go
package auth

import "testing"

func TestSecretRoundTripAndMask(t *testing.T) {
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
	}
	enc, err := EncryptSecret(master, "sk-test-1234abcd")
	if err != nil {
		t.Fatal(err)
	}
	if enc == "sk-test-1234abcd" || len(enc) < len("enc:v1:") {
		t.Fatalf("密文格式错误: %q", enc)
	}
	got, err := DecryptSecret(master, enc)
	if err != nil || got != "sk-test-1234abcd" {
		t.Fatalf("解密错误: %q err=%v", got, err)
	}
	enc2, _ := EncryptSecret(master, "sk-test-1234abcd")
	if enc2 == enc {
		t.Fatal("随机 nonce 应产生不同密文")
	}
	if got, err := DecryptSecret(make([]byte, 32), enc); err == nil || got != "" {
		t.Fatal("错误主密钥应解密失败")
	}
	if MaskSecret("sk-test-1234abcd") != "****abcd" {
		t.Fatalf("掩码错误: %q", MaskSecret("sk-test-1234abcd"))
	}
	if MaskSecret("") != "" {
		t.Fatal("空密钥掩码应为空")
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/auth/ -run TestSecret -v`
Expected: FAIL。

- [ ] **Step 3: 实现**

```go
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const secretAD = "siptrace-ai-key-v1"

// EncryptSecret 用 AES-256-GCM 加密 API Key：enc:v1:<base64(nonce||ciphertext||tag)>。
func EncryptSecret(master []byte, plaintext string) (string, error) {
	if len(master) != 32 {
		return "", errors.New("主密钥必须为 32 字节（AES-256）")
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plaintext), []byte(secretAD))
	raw := append(nonce, sealed...)
	return "enc:v1:" + base64.StdEncoding.EncodeToString(raw), nil
}

// DecryptSecret 解密；主密钥变更/数据损坏时返回错误（调用方视为未配置）。
func DecryptSecret(master []byte, encoded string) (string, error) {
	if len(master) != 32 {
		return "", errors.New("主密钥必须为 32 字节（AES-256）")
	}
	if !strings.HasPrefix(encoded, "enc:v1:") {
		return "", errors.New("密文前缀非法")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(encoded, "enc:v1:"))
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("密文长度非法")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], []byte(secretAD))
	if err != nil {
		return "", fmt.Errorf("解密失败: %w", err)
	}
	return string(plain), nil
}

// MaskSecret 返回末 4 位掩码；空值返回空串。
func MaskSecret(s string) string {
	if s == "" {
		return ""
	}
	if len(s) <= 4 {
		return "****"
	}
	return "****" + s[len(s)-4:]
}
```

- [ ] **Step 4: 跑测试**

Run: `go test ./internal/auth/ -v`
Expected: PASS。

- [ ] **Step 5: 提交**

```bash
git add internal/auth/secret.go internal/auth/secret_test.go
git commit -m "feat(auth): API Key AES-256-GCM 加密与掩码"
```

---

### Task 5: 认证 Service（启动引导/登录/会话/改密/限流）

**Files:**
- Create: `internal/auth/service.go`
- Create: `internal/auth/ratelimit.go`
- Create: `internal/auth/service_test.go`

**Interfaces:**
- Consumes: Task 1 `config.AdminConfig`、Task 2 store 方法、Task 3/4 工具。
- Produces:
```go
type Service struct{ /* ... */ }
func NewService(st *store.Store, cfg config.AdminConfig) (*Service, error)
func (s *Service) MasterKeyConfigured() bool
func (s *Service) Bootstrap(now time.Time) (initialPassword string, created bool, err error)
func (s *Service) Login(username, password, ip, ua string, now time.Time) (token string, admin store.AdminRow, err error)
func (s *Service) Session(token string, now time.Time) (store.AdminRow, bool, error)
func (s *Service) Logout(token string, ip string, now time.Time) error
func (s *Service) ChangePassword(admin store.AdminRow, oldPw, newPw, keepToken, ip string, now time.Time) error
func (s *Service) CreateAdmin(actor store.AdminRow, username, project, password, ip string, now time.Time) (store.AdminRow, error)
func (s *Service) ListAdmins() ([]store.AdminRow, error)
func (s *Service) SetDisabled(actor store.AdminRow, id int64, disabled bool, ip string, now time.Time) error
func (s *Service) ResetPassword(actor store.AdminRow, id int64, ip string, now time.Time) (string, error)
func (s *Service) DeleteAdmin(actor store.AdminRow, id int64, ip string, now time.Time) error
func (s *Service) Audit(a store.AdminRow, project, action, target, detail, ip string, now time.Time)
func (s *Service) EncryptKey(plain string) (string, error)
func (s *Service) DecryptKey(encoded string) (string, error)
```
- 错误：`auth.ErrInvalidCredentials`、`auth.ErrRateLimited`、`auth.ErrForbidden`、`auth.ErrNotFound`、`auth.ErrMasterKeyMissing`、`auth.ErrLastSuper`。

- [ ] **Step 1: 写失败测试**

```go
package auth

import (
	"path/filepath"
	"testing"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func newService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	return svc, st
}

func TestBootstrapCreatesSuperAdminOnce(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, created, err := svc.Bootstrap(now)
	if err != nil || !created || len(pw) != 16 {
		t.Fatalf("首次引导错误: %q created=%v err=%v", pw, created, err)
	}
	a, ok, _ := st.AdminByUsername("admin")
	if !ok || a.Role != "super" || !a.MustChange || !VerifyPassword(a.PasswordHash, pw) {
		t.Fatalf("超级管理员创建错误: %+v", a)
	}
	if _, created, err := svc.Bootstrap(now); err != nil || created {
		t.Fatalf("二次引导不应重复创建: created=%v err=%v", created, err)
	}
}

func TestLoginSessionLogoutAndRateLimit(t *testing.T) {
	svc, _ := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	tok, admin, err := svc.Login("admin", pw, "1.1.1.1", "ua", now)
	if err != nil || tok == "" || admin.Username != "admin" {
		t.Fatalf("登录失败: %q %+v err=%v", tok, admin, err)
	}
	got, ok, err := svc.Session(tok, now.Add(time.Hour))
	if err != nil || !ok || got.ID != admin.ID {
		t.Fatalf("会话读取失败: %+v ok=%v err=%v", got, ok, err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(13*time.Hour)); ok {
		t.Fatal("过期会话不应有效")
	}
	if err := svc.Logout(tok, "1.1.1.1", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(tok, now.Add(2*time.Minute)); ok {
		t.Fatal("登出后会话应失效")
	}
	// 5 次失败后第 6 次限流。
	for i := 0; i < 5; i++ {
		if _, _, err := svc.Login("admin", "wrong-password", "2.2.2.2", "ua", now); err != ErrInvalidCredentials {
			t.Fatalf("第 %d 次失败应返回 ErrInvalidCredentials，got %v", i+1, err)
		}
	}
	if _, _, err := svc.Login("admin", pw, "2.2.2.2", "ua", now); err != ErrRateLimited {
		t.Fatalf("应被限流，got %v", err)
	}
}

func TestChangePasswordRevokesOtherSessions(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	t1, admin, _ := svc.Login("admin", pw, "ip", "ua", now)
	t2, _, _ := svc.Login("admin", pw, "ip", "ua", now.Add(time.Minute))
	if err := svc.ChangePassword(admin, pw, "new-password-1", t1, "ip", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := svc.Session(t2, now.Add(3*time.Minute)); ok {
		t.Fatal("改密后其它会话应失效")
	}
	if _, ok, _ := svc.Session(t1, now.Add(3*time.Minute)); !ok {
		t.Fatal("当前会话应保留")
	}
	a, _, _ := st.AdminByUsername("admin")
	if a.MustChange {
		t.Fatal("改密后 must_change 应清除")
	}
	if _, _, err := svc.Login("admin", pw, "ip", "ua", now.Add(4*time.Minute)); err != ErrInvalidCredentials {
		t.Fatal("旧密码应失效")
	}
}

func TestCreateProjectAdminScopeAndDelete(t *testing.T) {
	svc, st := newService(t)
	now := time.Unix(1000, 0)
	pw, _, _ := svc.Bootstrap(now)
	_, super, _ := svc.Login("admin", pw, "ip", "ua", now)
	pa, err := svc.CreateAdmin(super, "pm-demo", "demo", "project-pass-1", "ip", now)
	if err != nil || pa.Role != "project" || pa.Project != "demo" || !pa.MustChange {
		t.Fatalf("创建项目管理员错误: %+v err=%v", pa, err)
	}
	if rows, _ := st.ListProjects(); len(rows) != 1 || rows[0].Name != "demo" {
		t.Fatalf("项目应自动登记: %+v", rows)
	}
	if _, err := svc.CreateAdmin(pa, "x", "demo", "project-pass-2", "ip", now); err != ErrForbidden {
		t.Fatalf("项目管理员不能创建账号，got %v", err)
	}
	if err := svc.SetDisabled(super, super.ID, true, "ip", now); err != ErrLastSuper {
		t.Fatalf("不能停用最后一个超级管理员，got %v", err)
	}
	if err := svc.DeleteAdmin(super, pa.ID, "ip", now); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.AdminByUsername("pm-demo"); ok {
		t.Fatal("删除后账号仍存在")
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/auth/ -run 'TestBootstrap|TestLogin|TestChange|TestCreate' -v`
Expected: FAIL。

- [ ] **Step 3: 实现 `ratelimit.go`**

```go
package auth

import (
	"sync"
	"time"
)

// LoginLimiter 是内存登录限流：同 username|ip 在窗口内失败 5 次后拒绝。
type LoginLimiter struct {
	mu      sync.Mutex
	fails   map[string]*failState
	window  time.Duration
	maxFail int
}

type failState struct {
	count int
	start time.Time
}

func NewLoginLimiter() *LoginLimiter {
	return &LoginLimiter{fails: map[string]*failState{}, window: 5 * time.Minute, maxFail: 5}
}

// Blocked 返回该 key 是否已被限流。
func (l *LoginLimiter) Blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.fails[key]
	if !ok {
		return false
	}
	if now.Sub(st.start) >= l.window {
		delete(l.fails, key)
		return false
	}
	return st.count >= l.maxFail
}

func (l *LoginLimiter) Fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.fails[key]
	if !ok || now.Sub(st.start) >= l.window {
		l.fails[key] = &failState{count: 1, start: now}
		return
	}
	st.count++
}

func (l *LoginLimiter) Reset(key string) {
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}
```

- [ ] **Step 4: 实现 `service.go`**

```go
package auth

import (
	"errors"
	"log"
	"time"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

var (
	ErrInvalidCredentials = errors.New("用户名或密码错误")
	ErrRateLimited        = errors.New("登录失败次数过多，请稍后再试")
	ErrForbidden          = errors.New("无权执行该操作")
	ErrNotFound           = errors.New("资源不存在")
	ErrMasterKeyMissing   = errors.New("未配置 admin.master_key，无法保存模型 Key")
	ErrLastSuper          = errors.New("不能停用或删除最后一个超级管理员")
)

type Service struct {
	st         *store.Store
	sessionDur time.Duration
	master     []byte
	limiter    *LoginLimiter
}

func NewService(st *store.Store, cfg config.AdminConfig) (*Service, error) {
	var master []byte
	if cfg.MasterKey != "" {
		b, err := config.ParseMasterKey(cfg.MasterKey)
		if err != nil {
			return nil, err
		}
		master = b
	}
	hours := cfg.SessionHours
	if hours <= 0 {
		hours = 12
	}
	return &Service{st: st, sessionDur: time.Duration(hours) * time.Hour,
		master: master, limiter: NewLoginLimiter()}, nil
}

func (s *Service) MasterKeyConfigured() bool { return len(s.master) == 32 }

// SessionHours 返回会话时长（小时），登录 handler 用它设置 cookie Max-Age。
func (s *Service) SessionHours() int64 { return int64(s.sessionDur / time.Hour) }

// Bootstrap 在 admins 表为空时创建超级管理员 admin，返回仅打印一次的初始密码。
func (s *Service) Bootstrap(now time.Time) (string, bool, error) {
	admins, err := s.st.ListAdmins()
	if err != nil {
		return "", false, err
	}
	if len(admins) > 0 {
		return "", false, nil
	}
	pw, err := RandomPassword()
	if err != nil {
		return "", false, err
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return "", false, err
	}
	if _, err := s.st.CreateAdmin(store.AdminRow{
		Username: "admin", PasswordHash: hash, Role: "super",
		MustChange: true, CreatedAt: now.UnixMilli(),
	}); err != nil {
		return "", false, err
	}
	if err := s.st.EnsureProject("default", now.UnixMilli()); err != nil {
		log.Printf("登记默认项目失败: %v", err)
	}
	return pw, true, nil
}

// Login 校验密码 → 生成会话；失败按 username|ip 计数限流。
func (s *Service) Login(username, password, ip, ua string, now time.Time) (string, store.AdminRow, error) {
	key := username + "|" + ip
	if s.limiter.Blocked(key, now) {
		s.Audit(store.AdminRow{Username: username}, "", "login.blocked", username, "", ip, now)
		return "", store.AdminRow{}, ErrRateLimited
	}
	a, ok, err := s.st.AdminByUsername(username)
	if err != nil {
		return "", store.AdminRow{}, err
	}
	if !ok || a.Disabled || !VerifyPassword(a.PasswordHash, password) {
		s.limiter.Fail(key, now)
		s.Audit(store.AdminRow{Username: username}, "", "login.fail", username, "", ip, now)
		return "", store.AdminRow{}, ErrInvalidCredentials
	}
	s.limiter.Reset(key)
	tok, hash, err := NewToken()
	if err != nil {
		return "", store.AdminRow{}, err
	}
	if err := s.st.CreateSession(store.SessionRow{
		TokenHash: hash, AdminID: a.ID, CreatedAt: now.UnixMilli(),
		ExpiresAt: now.Add(s.sessionDur).UnixMilli(), IP: ip, UserAgent: ua,
	}); err != nil {
		return "", store.AdminRow{}, err
	}
	_ = s.st.TouchAdminLogin(a.ID, now.UnixMilli())
	a.LastLoginAt = now.UnixMilli()
	s.Audit(a, "", "login.ok", username, "", ip, now)
	return tok, a, nil
}

func (s *Service) Session(token string, now time.Time) (store.AdminRow, bool, error) {
	if token == "" {
		return store.AdminRow{}, false, nil
	}
	row, a, ok, err := s.st.SessionByHash(HashToken(token))
	if err != nil || !ok {
		return store.AdminRow{}, false, err
	}
	if row.ExpiresAt <= now.UnixMilli() {
		_ = s.st.DeleteSession(row.TokenHash)
		return store.AdminRow{}, false, nil
	}
	return a, true, nil
}

func (s *Service) Logout(token, ip string, now time.Time) error {
	if token == "" {
		return nil
	}
	hash := HashToken(token)
	if _, a, ok, _ := s.st.SessionByHash(hash); ok {
		s.Audit(a, a.Project, "logout", a.Username, "", ip, now)
	}
	return s.st.DeleteSession(hash)
}

func (s *Service) ChangePassword(admin store.AdminRow, oldPw, newPw, keepToken, ip string, now time.Time) error {
	if !VerifyPassword(admin.PasswordHash, oldPw) {
		return ErrInvalidCredentials
	}
	if err := ValidatePassword(admin.Username, newPw); err != nil {
		return err
	}
	hash, err := HashPassword(newPw)
	if err != nil {
		return err
	}
	if err := s.st.SetAdminPassword(admin.ID, hash, false, now.UnixMilli()); err != nil {
		return err
	}
	if err := s.st.DeleteOtherSessions(admin.ID, HashToken(keepToken)); err != nil {
		return err
	}
	s.Audit(admin, admin.Project, "password.change", admin.Username, "", ip, now)
	return nil
}

func (s *Service) CreateAdmin(actor store.AdminRow, username, project, password, ip string, now time.Time) (store.AdminRow, error) {
	if actor.Role != "super" {
		return store.AdminRow{}, ErrForbidden
	}
	if err := config.ValidateTenantName("project", project); err != nil {
		return store.AdminRow{}, err
	}
	if err := ValidatePassword(username, password); err != nil {
		return store.AdminRow{}, err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return store.AdminRow{}, err
	}
	id, err := s.st.CreateAdmin(store.AdminRow{
		Username: username, PasswordHash: hash, Role: "project", Project: project,
		MustChange: true, CreatedAt: now.UnixMilli(),
	})
	if err != nil {
		return store.AdminRow{}, err
	}
	if err := s.st.EnsureProject(project, now.UnixMilli()); err != nil {
		return store.AdminRow{}, err
	}
	a, _, _ := s.st.AdminByID(id)
	s.Audit(actor, project, "admin.create", username, `{"project":"`+project+`"}`, ip, now)
	return a, nil
}

func (s *Service) ListAdmins() ([]store.AdminRow, error) { return s.st.ListAdmins() }

func (s *Service) SetDisabled(actor store.AdminRow, id int64, disabled bool, ip string, now time.Time) error {
	if actor.Role != "super" {
		return ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil || !ok {
		return ErrNotFound
	}
	if disabled && target.Role == "super" {
		n, err := s.st.CountEnabledSupers()
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastSuper
		}
	}
	if err := s.st.SetAdminDisabled(id, disabled); err != nil {
		return err
	}
	if disabled {
		_ = s.st.DeleteAdminSessions(id)
	}
	action := "admin.enable"
	if disabled {
		action = "admin.disable"
	}
	s.Audit(actor, target.Project, action, target.Username, "", ip, now)
	return nil
}

func (s *Service) ResetPassword(actor store.AdminRow, id int64, ip string, now time.Time) (string, error) {
	if actor.Role != "super" {
		return "", ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil || !ok {
		return "", ErrNotFound
	}
	pw, err := RandomPassword()
	if err != nil {
		return "", err
	}
	hash, err := HashPassword(pw)
	if err != nil {
		return "", err
	}
	if err := s.st.SetAdminPassword(id, hash, true, now.UnixMilli()); err != nil {
		return "", err
	}
	if err := s.st.DeleteAdminSessions(id); err != nil {
		return "", err
	}
	s.Audit(actor, target.Project, "admin.reset_password", target.Username, "", ip, now)
	return pw, nil
}

func (s *Service) DeleteAdmin(actor store.AdminRow, id int64, ip string, now time.Time) error {
	if actor.Role != "super" {
		return ErrForbidden
	}
	target, ok, err := s.st.AdminByID(id)
	if err != nil || !ok {
		return ErrNotFound
	}
	if target.Role == "super" {
		n, err := s.st.CountEnabledSupers()
		if err != nil {
			return err
		}
		if n <= 1 {
			return ErrLastSuper
		}
	}
	if err := s.st.DeleteAdmin(id); err != nil {
		return err
	}
	s.Audit(actor, target.Project, "admin.delete", target.Username, "", ip, now)
	return nil
}

// Audit 写一条审计；detail 由调用方保证不含敏感明文。
func (s *Service) Audit(a store.AdminRow, project, action, target, detail, ip string, now time.Time) {
	row := store.AuditRow{AdminID: a.ID, Username: a.Username, Project: project,
		Action: action, Target: target, Detail: detail, IP: ip, CreatedAt: now.UnixMilli()}
	if err := s.st.WriteAudit(row); err != nil {
		log.Printf("写审计失败: %v", err)
	}
}

func (s *Service) EncryptKey(plain string) (string, error) {
	if !s.MasterKeyConfigured() {
		return "", ErrMasterKeyMissing
	}
	return EncryptSecret(s.master, plain)
}

func (s *Service) DecryptKey(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	if !s.MasterKeyConfigured() {
		return "", ErrMasterKeyMissing
	}
	return DecryptSecret(s.master, encoded)
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/auth/ -v`
Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/auth/service.go internal/auth/ratelimit.go internal/auth/service_test.go
git commit -m "feat(auth): 启动引导、登录会话、改密与限流"
```

---

### Task 6: 管理接口中间件与登录/改密 API

**Files:**
- Create: `internal/web/admin.go`
- Create: `internal/web/admin_test.go`
- Modify: `internal/web/server.go`

**Interfaces:**
- Consumes: `auth.Service`（Task 5）。
- Produces:
  - `web.Options.Admin *auth.Service`
  - 路由：`POST /api/admin/login`、`POST /api/admin/logout`、`GET /api/admin/me`、`POST /api/admin/password`
  - 中间件 `adminAuth(svc, next)`：解析 cookie → 注入 `store.AdminRow` 到 context；未登录 401；`must_change` 未改密时除 `me/password/logout` 外返回 403 `{"error":"must_change_password"}`；非 GET 校验 `X-Requested-With: siptrace-admin`。
  - `adminFrom(r *http.Request) (store.AdminRow, bool)`；`requireSuper`、`requireProject(a, project)` 辅助。

- [ ] **Step 1: 写失败测试**

创建 `internal/web/admin_test.go`：

```go
package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/store"
)

func adminServer(t *testing.T) (*httptest.Server, *auth.Service, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "admin.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	svc, err := auth.NewService(st, config.AdminConfig{SessionHours: 12})
	if err != nil {
		t.Fatal(err)
	}
	pw, _, err := svc.Bootstrap(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(st, Options{Admin: svc}))
	t.Cleanup(srv.Close)
	return srv, svc, pw
}

func doJSON(t *testing.T, srv *httptest.Server, method, path, token string, body any, csrf bool) (*http.Response, map[string]any) {
	t.Helper()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, err := http.NewRequest(method, srv.URL+path, rd)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: token})
	}
	if csrf {
		req.Header.Set("X-Requested-With", "siptrace-admin")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	return resp, out
}

func TestAdminLoginFlow(t *testing.T) {
	srv, _, pw := adminServer(t)
	// 无 CSRF 头的登录允许（登录接口豁免）。
	resp, out := doJSON(t, srv, "POST", "/api/admin/login", "", map[string]string{"username": "admin", "password": pw}, false)
	if resp.StatusCode != 200 {
		t.Fatalf("登录失败: %d %v", resp.StatusCode, out)
	}
	token := out["token"].(string)
	// must_change 时其它接口 403。
	resp, out = doJSON(t, srv, "GET", "/api/admin/admins", token, nil, false)
	if resp.StatusCode != 403 || out["error"] != "must_change_password" {
		t.Fatalf("未改密应 403: %d %v", resp.StatusCode, out)
	}
	// 改密。
	resp, out = doJSON(t, srv, "POST", "/api/admin/password", token,
		map[string]string{"oldPassword": pw, "newPassword": "new-password-1"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("改密失败: %d %v", resp.StatusCode, out)
	}
	// 改密后可用；非 GET 缺 CSRF 头 403。
	resp, out = doJSON(t, srv, "GET", "/api/admin/me", token, nil, false)
	if resp.StatusCode != 200 || out["username"] != "admin" {
		t.Fatalf("me 失败: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "POST", "/api/admin/logout", token, nil, false)
	if resp.StatusCode != 403 {
		t.Fatalf("缺 CSRF 头应 403: %d", resp.StatusCode)
	}
	resp, _ = doJSON(t, srv, "POST", "/api/admin/logout", token, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("登出失败: %d", resp.StatusCode)
	}
}

func TestAdminRequiresLogin(t *testing.T) {
	srv, _, _ := adminServer(t)
	resp, _ := doJSON(t, srv, "GET", "/api/admin/me", "", nil, false)
	if resp.StatusCode != 401 {
		t.Fatalf("未登录应 401，got %d", resp.StatusCode)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/web/ -run TestAdmin -v`
Expected: FAIL（`Options.Admin` 不存在/404）。

- [ ] **Step 3: 实现 `admin.go`（中间件 + 4 个handler）**

```go
package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/store"
)

type adminCtxKey struct{}

func adminFrom(r *http.Request) (store.AdminRow, bool) {
	a, ok := r.Context().Value(adminCtxKey{}).(store.AdminRow)
	return a, ok
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func adminJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func adminErr(w http.ResponseWriter, code int, msg string) {
	adminJSON(w, code, map[string]string{"error": msg})
}

// adminAuth 解析会话并注入管理员；must_change 时只放行 me/password/logout。
func adminAuth(svc *auth.Service, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Header.Get("X-Requested-With") != "siptrace-admin" {
			adminErr(w, http.StatusForbidden, "csrf_check_failed")
			return
		}
		c, err := r.Cookie("siptrace_admin")
		if err != nil || c.Value == "" {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		a, ok, err := svc.Session(c.Value, time.Now())
		if err != nil || !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if a.MustChange && !(r.URL.Path == "/api/admin/me" || r.URL.Path == "/api/admin/password" ||
			r.URL.Path == "/api/admin/logout") {
			adminErr(w, http.StatusForbidden, "must_change_password")
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), adminCtxKey{}, a)))
	}
}

func handleAdminLogin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		now := time.Now()
		tok, a, err := svc.Login(strings.TrimSpace(body.Username), body.Password,
			clientIP(r), r.UserAgent(), now)
		switch {
		case errors.Is(err, auth.ErrRateLimited):
			adminErr(w, http.StatusTooManyRequests, err.Error())
			return
		case errors.Is(err, auth.ErrInvalidCredentials):
			adminErr(w, http.StatusUnauthorized, err.Error())
			return
		case err != nil:
			adminErr(w, http.StatusInternalServerError, "登录失败")
			return
		}
		secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
		http.SetCookie(w, &http.Cookie{Name: "siptrace_admin", Value: tok, Path: "/",
			HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: secure,
			MaxAge: int(svcSessionSeconds(svc))})
		adminJSON(w, http.StatusOK, map[string]any{"token": tok, "username": a.Username,
			"role": a.Role, "project": a.Project, "mustChange": a.MustChange})
	}
}

// svcSessionSeconds 统一从 Service 读取会话时长（NewService 已保证 >0）。
func svcSessionSeconds(svc *auth.Service) int64 { return svc.SessionHours() * 3600 }

func handleAdminLogout(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("siptrace_admin"); err == nil {
			_ = svc.Logout(c.Value, clientIP(r), time.Now())
		}
		http.SetCookie(w, &http.Cookie{Name: "siptrace_admin", Value: "", Path: "/", MaxAge: -1})
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminMe(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{"username": a.Username, "role": a.Role,
			"project": a.Project, "mustChange": a.MustChange, "lastLoginAt": a.LastLoginAt})
	}
}

func handleAdminPassword(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, _ := adminFrom(r)
		var body struct {
			OldPassword string `json:"oldPassword"`
			NewPassword string `json:"newPassword"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		c, _ := r.Cookie("siptrace_admin")
		if err := svc.ChangePassword(a, body.OldPassword, body.NewPassword, c.Value,
			clientIP(r), time.Now()); err != nil {
			switch {
			case errors.Is(err, auth.ErrInvalidCredentials):
				adminErr(w, http.StatusBadRequest, "原密码错误")
			default:
				adminErr(w, http.StatusBadRequest, err.Error())
			}
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
```

> `Service` 需要暴露 `SessionHours() int64`（返回 `int64(s.sessionDur / time.Hour)`），在 Task 5 的 `service.go` 中补上。

- [ ] **Step 4: 注册路由**

`internal/web/server.go` 的 `Options` 增加 `Admin *auth.Service`，并在 `New` 中：

```go
if o.Admin != nil {
	mux.HandleFunc("POST /api/admin/login", handleAdminLogin(o.Admin))
	mux.HandleFunc("POST /api/admin/logout", adminAuth(o.Admin, handleAdminLogout(o.Admin)))
	mux.HandleFunc("GET /api/admin/me", adminAuth(o.Admin, handleAdminMe(o.Admin)))
	mux.HandleFunc("POST /api/admin/password", adminAuth(o.Admin, handleAdminPassword(o.Admin)))
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/web/ -run TestAdmin -v`
Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/auth/service.go internal/web/admin.go internal/web/admin_test.go internal/web/server.go
git commit -m "feat(web): 管理登录/会话/改密 API 与权限中间件"
```

---

### Task 7: 账号管理 API、项目列表与审计 API

**Files:**
- Modify: `internal/web/admin.go`
- Modify: `internal/web/server.go`
- Modify: `internal/web/admin_test.go`

**Interfaces:**
- 路由（全部需超级管理员，除 audit 项目管理员可按自己项目过滤）：
  - `GET /api/admin/admins`
  - `POST /api/admin/admins` `{username, project, password}`
  - `POST /api/admin/admins/{id}/reset-password`
  - `POST /api/admin/admins/{id}/disable` / `enable`
  - `DELETE /api/admin/admins/{id}`
  - `GET /api/admin/projects`
  - `GET /api/admin/audit?project=&limit=`
- 项目管理员访问账号管理/项目列表 → 404。

- [ ] **Step 1: 写失败测试**

追加到 `internal/web/admin_test.go`：

```go
func loginAdmin(t *testing.T, srv *httptest.Server, user, pw string) string {
	t.Helper()
	_, out := doJSON(t, srv, "POST", "/api/admin/login", "", map[string]string{"username": user, "password": pw}, false)
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("登录 %s 失败: %v", user, out)
	}
	return tok
}

func TestAdminAccountsAPI(t *testing.T) {
	srv, svc, pw := adminServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	// 改密解除 must_change。
	if resp, _ := doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true); resp.StatusCode != 200 {
		t.Fatalf("超管改密失败: %d", resp.StatusCode)
	}
	resp, out := doJSON(t, srv, "POST", "/api/admin/admins", super,
		map[string]string{"username": "pm", "project": "demo", "password": "project-pass-1"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("创建项目管理员失败: %d %v", resp.StatusCode, out)
	}
	pmTok := loginAdmin(t, srv, "pm", "project-pass-1")
	resp, _ = doJSON(t, srv, "GET", "/api/admin/admins", pmTok, nil, false)
	if resp.StatusCode != 404 {
		t.Fatalf("项目管理员不应访问账号列表: %d", resp.StatusCode)
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/projects", super, nil, false)
	if resp.StatusCode != 200 {
		t.Fatalf("项目列表失败: %d %v", resp.StatusCode, out)
	}
	id := int64(outAdmins(t, srv, super)[1]["id"].(float64))
	resp, _ = doJSON(t, srv, "POST", "/api/admin/admins/"+itoa(id)+"/disable", super, nil, true)
	if resp.StatusCode != 200 {
		t.Fatalf("停用失败: %d", resp.StatusCode)
	}
	if _, ok, _ := svc.Session(pmTok, time.Now()); ok {
		t.Fatal("停用后会话应失效")
	}
}

func outAdmins(t *testing.T, srv *httptest.Server, token string) []map[string]any {
	t.Helper()
	resp, err := http.NewRequest("GET", srv.URL+"/api/admin/admins", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.AddCookie(&http.Cookie{Name: "siptrace_admin", Value: token})
	r, err := http.DefaultClient.Do(resp)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out struct{ Admins []map[string]any `json:"admins"` }
	json.NewDecoder(r.Body).Decode(&out)
	return out.Admins
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/web/ -run TestAdminAccounts -v`
Expected: FAIL（404）。

- [ ] **Step 3: 实现 handlers**

在 `internal/web/admin.go` 追加：

```go
// requireSuper 返回项目管理员不可见的 404（不泄露接口存在性）。
func requireSuper(w http.ResponseWriter, r *http.Request) (store.AdminRow, bool) {
	a, ok := adminFrom(r)
	if !ok || a.Role != "super" {
		adminErr(w, http.StatusNotFound, "not_found")
		return store.AdminRow{}, false
	}
	return a, true
}

func handleAdminListAdmins(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		rows, err := svc.ListAdmins()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询账号失败")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, a := range rows {
			out = append(out, map[string]any{"id": a.ID, "username": a.Username,
				"role": a.Role, "project": a.Project, "disabled": a.Disabled,
				"mustChange": a.MustChange, "lastLoginAt": a.LastLoginAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"admins": out})
	}
}

func handleAdminCreateAdmin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		var body struct {
			Username string `json:"username"`
			Project  string `json:"project"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		a, err := svc.CreateAdmin(actor, strings.TrimSpace(body.Username),
			strings.TrimSpace(body.Project), body.Password, clientIP(r), time.Now())
		if err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{"id": a.ID, "username": a.Username,
			"project": a.Project})
	}
}

func adminIDFromPath(r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id, err == nil && id > 0
}

func handleAdminResetPassword(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		pw, err := svc.ResetPassword(actor, id, clientIP(r), time.Now())
		if err != nil {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		adminJSON(w, http.StatusOK, map[string]string{"password": pw})
	}
}

func handleAdminSetDisabled(svc *auth.Service, disabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := svc.SetDisabled(actor, id, disabled, clientIP(r), time.Now()); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminDeleteAdmin(svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor, ok := requireSuper(w, r)
		if !ok {
			return
		}
		id, ok := adminIDFromPath(r)
		if !ok {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := svc.DeleteAdmin(actor, id, clientIP(r), time.Now()); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminProjects(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := requireSuper(w, r); !ok {
			return
		}
		rows, err := st.ListProjects()
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询项目失败")
			return
		}
		out := make([]map[string]any, 0, len(rows))
		for _, p := range rows {
			out = append(out, map[string]any{"name": p.Name, "displayName": p.DisplayName,
				"enabled": p.Enabled, "createdAt": p.CreatedAt})
		}
		adminJSON(w, http.StatusOK, map[string]any{"projects": out})
	}
}

func handleAdminAudit(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a, ok := adminFrom(r)
		if !ok {
			adminErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		project := strings.TrimSpace(r.URL.Query().Get("project"))
		if a.Role != "super" {
			project = a.Project
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		rows, err := st.ListAudit(project, limit)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "查询审计失败")
			return
		}
		if rows == nil {
			rows = []store.AuditRow{}
		}
		adminJSON(w, http.StatusOK, map[string]any{"audit": rows})
	}
}
```

- [ ] **Step 4: 注册路由**

`internal/web/server.go`：

```go
if o.Admin != nil {
	// ...Task 6 的四条...
	mux.HandleFunc("GET /api/admin/admins", adminAuth(o.Admin, handleAdminListAdmins(o.Admin)))
	mux.HandleFunc("POST /api/admin/admins", adminAuth(o.Admin, handleAdminCreateAdmin(o.Admin)))
	mux.HandleFunc("POST /api/admin/admins/{id}/reset-password", adminAuth(o.Admin, handleAdminResetPassword(o.Admin)))
	mux.HandleFunc("POST /api/admin/admins/{id}/disable", adminAuth(o.Admin, handleAdminSetDisabled(o.Admin, true)))
	mux.HandleFunc("POST /api/admin/admins/{id}/enable", adminAuth(o.Admin, handleAdminSetDisabled(o.Admin, false)))
	mux.HandleFunc("DELETE /api/admin/admins/{id}", adminAuth(o.Admin, handleAdminDeleteAdmin(o.Admin)))
	mux.HandleFunc("GET /api/admin/projects", adminAuth(o.Admin, handleAdminProjects(st)))
	mux.HandleFunc("GET /api/admin/audit", adminAuth(o.Admin, handleAdminAudit(st)))
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/web/ -run TestAdmin -v`
Expected: PASS（补 `strconv` 导入）。

- [ ] **Step 6: 提交**

```bash
git add internal/web/admin.go internal/web/server.go internal/web/admin_test.go
git commit -m "feat(web): 账号管理、项目列表与审计 API"
```

---

### Task 8: 设置解析（保留天数/AI 配置/密钥）与 settings 管理 API

**Files:**
- Create: `internal/settings/settings.go`
- Create: `internal/settings/settings_test.go`
- Create: `internal/web/admin_settings.go`
- Modify: `internal/web/admin_test.go`
- Modify: `internal/web/server.go`

**Interfaces:**
- Consumes: store settings、`auth.Service.EncryptKey/DecryptKey`、`config.AIConfig`。
- Produces:
```go
package settings

// AIOverride 是可持久化的 AI 配置覆盖（指针字段：nil=继承）。
type AIOverride struct {
	Enabled     *bool    `json:"enabled,omitempty"`
	BaseURL     *string  `json:"base_url,omitempty"`
	Model       *string  `json:"model,omitempty"`
	TimeoutMs   *int     `json:"timeout_ms,omitempty"`
	MaxTokens   *int     `json:"max_tokens,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
	Trigger     *string  `json:"trigger,omitempty"`
}

// AI 是合并后的有效配置。
type AI struct {
	Enabled     bool
	BaseURL     string
	Model       string
	APIKey      string
	TimeoutMs   int
	MaxTokens   int
	Temperature float64
	Trigger     string
}

func LoadAIOverride(st *store.Store, scope string) (AIOverride, bool, error)
func SaveAIOverride(st *store.Store, scope string, ov AIOverride, updatedBy string, now int64) error
func EffectiveAI(st *store.Store, project string, def config.AIConfig, decrypt func(string) (string, error)) (AI, error)
func EffectiveRetention(st *store.Store, project string, defDays int) (int, error)
func ScopeGlobal() string; func ScopeProject(project string) string
```
- 路由：
  - `GET /api/admin/settings?project=`
  - `PUT /api/admin/settings/retention` `{project, days}`
  - `PUT /api/admin/settings/ai` `{project, ai:{...}}`（project 空 = global）
  - `PUT /api/admin/settings/ai-key` `{project, apiKey}`；`DELETE /api/admin/settings/ai-key?project=`
- 权限：`global` 仅 super；`project:<p>` super 或该项目管理员；越权 404。
- 响应 GET：`{project, retentionDays, ai:{enabled,baseUrl,model,timeoutMs,maxTokens,temperature,trigger}, aiSource:{...}, apiKeySet, apiKeyMasked, masterKeyConfigured}`。

- [ ] **Step 1: 写失败测试（settings 包）**

```go
package settings

import (
	"path/filepath"
	"testing"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

func openSettingsStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

func TestEffectiveAILayers(t *testing.T) {
	st := openSettingsStore(t)
	def := config.AIConfig{Enabled: boolPtr(false), BaseURL: "http://yaml/v1", Model: "m",
		TimeoutMs: 20000, MaxTokens: 1200, Trigger: "uncovered"}
	// 全局启用与端点。
	if err := SaveAIOverride(st, ScopeGlobal(), AIOverride{
		Enabled: boolPtr(true), BaseURL: strPtr("http://global/v1"),
	}, "admin", 1); err != nil {
		t.Fatal(err)
	}
	ai, err := EffectiveAI(st, "demo", def, func(string) (string, error) { return "", nil })
	if err != nil || !ai.Enabled || ai.BaseURL != "http://global/v1" || ai.Model != "m" {
		t.Fatalf("全局覆盖错误: %+v err=%v", ai, err)
	}
	// 项目覆盖字段优先，其余继承全局。
	if err := SaveAIOverride(st, ScopeProject("demo"), AIOverride{
		Model: strPtr("proj-model"),
	}, "pm", 2); err != nil {
		t.Fatal(err)
	}
	ai, _ = EffectiveAI(st, "demo", def, func(string) (string, error) { return "", nil })
	if ai.Model != "proj-model" || ai.BaseURL != "http://global/v1" {
		t.Fatalf("项目覆盖错误: %+v", ai)
	}
	// 另一个项目不受影响。
	ai, _ = EffectiveAI(st, "test", def, func(string) (string, error) { return "", nil })
	if ai.Model != "m" {
		t.Fatalf("项目覆盖串租户: %+v", ai)
	}
}

func TestEffectiveRetention(t *testing.T) {
	st := openSettingsStore(t)
	if d, err := EffectiveRetention(st, "demo", 7); err != nil || d != 7 {
		t.Fatalf("默认保留天数错误: %d err=%v", d, err)
	}
	if err := st.PutSetting(ScopeProject("demo"), "retention_days", "30", "pm", 1); err != nil {
		t.Fatal(err)
	}
	if d, _ := EffectiveRetention(st, "demo", 7); d != 30 {
		t.Fatalf("项目保留天数错误: %d", d)
	}
	if _, err := EffectiveRetention(st, "test", 7); err != nil {
		t.Fatal(err)
	}
}

func boolPtr(b bool) *bool       { return &b }
func strPtr(s string) *string    { return &s }
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/settings/ -v`
Expected: FAIL（包不存在）。

- [ ] **Step 3: 实现 `settings.go`**

```go
package settings

import (
	"encoding/json"
	"errors"
	"strconv"

	"siptrace/internal/config"
	"siptrace/internal/store"
)

type AIOverride struct {
	Enabled     *bool    `json:"enabled,omitempty"`
	BaseURL     *string  `json:"base_url,omitempty"`
	Model       *string  `json:"model,omitempty"`
	TimeoutMs   *int     `json:"timeout_ms,omitempty"`
	MaxTokens   *int     `json:"max_tokens,omitempty"`
	Temperature *float64 `json:"temperature,omitempty"`
	Trigger     *string  `json:"trigger,omitempty"`
}

type AI struct {
	Enabled     bool
	BaseURL     string
	Model       string
	APIKey      string
	TimeoutMs   int
	MaxTokens   int
	Temperature float64
	Trigger     string
}

func ScopeGlobal() string             { return "global" }
func ScopeProject(project string) string { return "project:" + project }

// LoadAIOverride 读取某 scope 的 AI 覆盖；不存在时 ok=false。
func LoadAIOverride(st *store.Store, scope string) (AIOverride, bool, error) {
	raw, ok, err := st.GetSetting(scope, "ai")
	if err != nil || !ok {
		return AIOverride{}, false, err
	}
	var ov AIOverride
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		return AIOverride{}, false, err
	}
	return ov, true, nil
}

func SaveAIOverride(st *store.Store, scope string, ov AIOverride, updatedBy string, now int64) error {
	b, err := json.Marshal(ov)
	if err != nil {
		return err
	}
	return st.PutSetting(scope, "ai", string(b), updatedBy, now)
}

// EffectiveAI 按 项目 → 全局 → YAML 默认 逐字段合并，并解密项目/全局密钥。
func EffectiveAI(st *store.Store, project string, def config.AIConfig, decrypt func(string) (string, error)) (AI, error) {
	out := AI{
		Enabled:     def.Enabled != nil && *def.Enabled,
		BaseURL:     def.BaseURL,
		Model:       def.Model,
		TimeoutMs:   def.TimeoutMs,
		MaxTokens:   def.MaxTokens,
		Temperature: def.Temperature,
		Trigger:     def.Trigger,
	}
	for _, scope := range []string{ScopeGlobal(), ScopeProject(project)} {
		ov, ok, err := LoadAIOverride(st, scope)
		if err != nil {
			return AI{}, err
		}
		if !ok {
			continue
		}
		apply(&out, ov)
		enc, ok, err := st.GetSetting(scope, "ai_key")
		if err != nil {
			return AI{}, err
		}
		if ok && enc != "" {
			plain, err := decrypt(enc)
			if err == nil && plain != "" {
				out.APIKey = plain
			}
		}
	}
	return out, nil
}

func apply(out *AI, ov AIOverride) {
	if ov.Enabled != nil {
		out.Enabled = *ov.Enabled
	}
	if ov.BaseURL != nil {
		out.BaseURL = *ov.BaseURL
	}
	if ov.Model != nil {
		out.Model = *ov.Model
	}
	if ov.TimeoutMs != nil {
		out.TimeoutMs = *ov.TimeoutMs
	}
	if ov.MaxTokens != nil {
		out.MaxTokens = *ov.MaxTokens
	}
	if ov.Temperature != nil {
		out.Temperature = *ov.Temperature
	}
	if ov.Trigger != nil {
		out.Trigger = *ov.Trigger
	}
}

// EffectiveRetention 返回项目保留天数：项目设置 → YAML 默认。
func EffectiveRetention(st *store.Store, project string, defDays int) (int, error) {
	raw, ok, err := st.GetSetting(ScopeProject(project), "retention_days")
	if err != nil || !ok {
		return defDays, err
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, errors.New("项目保留天数非法")
	}
	return n, nil
}
```

- [ ] **Step 4: 实现 `admin_settings.go`**

```go
package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/settings"
	"siptrace/internal/store"
)

// resolveProject 解析并校验请求的项目：项目管理员只能操作自己项目；
// 超级管理员对单项目接口必须显式带 project。
func resolveProject(w http.ResponseWriter, r *http.Request, project string, required bool) (string, bool) {
	a, ok := adminFrom(r)
	if !ok {
		adminErr(w, http.StatusUnauthorized, "unauthorized")
		return "", false
	}
	project = strings.TrimSpace(project)
	if a.Role != "super" {
		if project != "" && project != a.Project {
			adminErr(w, http.StatusNotFound, "not_found")
			return "", false
		}
		return a.Project, true
	}
	if project == "" && required {
		adminErr(w, http.StatusBadRequest, "缺少 project 参数")
		return "", false
	}
	if project != "" {
		if err := config.ValidateTenantName("project", project); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return "", false
		}
	}
	return project, true
}

func handleAdminGetSettings(st *store.Store, svc *auth.Service, def config.ServerConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), true)
		if !ok {
			return
		}
		days, err := settings.EffectiveRetention(st, project, def.RetentionDays)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取保留天数失败")
			return
		}
		ai, err := settings.EffectiveAI(st, project, def.AI, svc.DecryptKey)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取 AI 配置失败")
			return
		}
		_, keySet, _ := st.GetSetting(settings.ScopeProject(project), "ai_key")
		if !keySet {
			_, keySet, _ = st.GetSetting(settings.ScopeGlobal(), "ai_key")
		}
		adminJSON(w, http.StatusOK, map[string]any{
			"project": project, "retentionDays": days,
			"ai": map[string]any{"enabled": ai.Enabled, "baseUrl": ai.BaseURL, "model": ai.Model,
				"timeoutMs": ai.TimeoutMs, "maxTokens": ai.MaxTokens,
				"temperature": ai.Temperature, "trigger": ai.Trigger},
			"apiKeySet": keySet, "masterKeyConfigured": svc.MasterKeyConfigured(),
		})
	}
}

func handleAdminPutRetention(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Project string `json:"project"`
			Days    int    `json:"days"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Days < 1 {
			adminErr(w, http.StatusBadRequest, "参数非法：days 必须 ≥1")
			return
		}
		project, ok := resolveProject(w, r, body.Project, true)
		if !ok {
			return
		}
		if err := st.PutSetting(settings.ScopeProject(project), "retention_days",
			strconv.Itoa(body.Days), adminUsername(r), time.Now().UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), project, "settings.retention", project,
			`{"days":`+strconv.Itoa(body.Days)+`}`, clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "retentionDays": body.Days})
	}
}

func adminUsername(r *http.Request) string { a, _ := adminFrom(r); return a.Username }
func adminOf(r *http.Request) store.AdminRow { a, _ := adminFrom(r); return a }

func handleAdminPutAI(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Project string               `json:"project"`
			AI      settings.AIOverride  `json:"ai"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		project, ok := resolveProject(w, r, body.Project, false)
		if !ok {
			return
		}
		scope := settings.ScopeGlobal()
		auditProject := ""
		if project != "" {
			scope = settings.ScopeProject(project)
			auditProject = project
		} else if a, _ := adminFrom(r); a.Role != "super" {
			adminErr(w, http.StatusNotFound, "not_found")
			return
		}
		if err := settings.SaveAIOverride(st, scope, body.AI, adminUsername(r), time.Now().UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai", scope, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminPutAIKey(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Project string `json:"project"`
			APIKey  string `json:"apiKey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.APIKey) == "" {
			adminErr(w, http.StatusBadRequest, "apiKey 不能为空")
			return
		}
		project, ok := resolveProject(w, r, body.Project, false)
		if !ok {
			return
		}
		scope, auditProject := settings.ScopeGlobal(), ""
		if project != "" {
			scope, auditProject = settings.ScopeProject(project), project
		}
		enc, err := svc.EncryptKey(strings.TrimSpace(body.APIKey))
		if errors.Is(err, auth.ErrMasterKeyMissing) {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "加密失败")
			return
		}
		if err := st.PutSetting(scope, "ai_key", enc, adminUsername(r), time.Now().UnixMilli()); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai_key", scope, `{"api_key_set":true}`, clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]any{"ok": true, "apiKeySet": true})
	}
}

func handleAdminDeleteAIKey(st *store.Store, svc *auth.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, ok := resolveProject(w, r, r.URL.Query().Get("project"), false)
		if !ok {
			return
		}
		scope, auditProject := settings.ScopeGlobal(), ""
		if project != "" {
			scope, auditProject = settings.ScopeProject(project), project
		}
		if err := st.DeleteSetting(scope, "ai_key"); err != nil {
			adminErr(w, http.StatusInternalServerError, "删除失败")
			return
		}
		svc.Audit(adminOf(r), auditProject, "settings.ai_key.clear", scope, `{"api_key_set":false}`, clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
```

- [ ] **Step 5: 注册路由并补测试**

`internal/web/server.go`：

```go
mux.HandleFunc("GET /api/admin/settings", adminAuth(o.Admin, handleAdminGetSettings(st, o.Admin, o.ServerConfig)))
mux.HandleFunc("PUT /api/admin/settings/retention", adminAuth(o.Admin, handleAdminPutRetention(st, o.Admin)))
mux.HandleFunc("PUT /api/admin/settings/ai", adminAuth(o.Admin, handleAdminPutAI(st, o.Admin)))
mux.HandleFunc("PUT /api/admin/settings/ai-key", adminAuth(o.Admin, handleAdminPutAIKey(st, o.Admin)))
mux.HandleFunc("DELETE /api/admin/settings/ai-key", adminAuth(o.Admin, handleAdminDeleteAIKey(st, o.Admin)))
```

`Options` 增加 `ServerConfig config.ServerConfig`；`cmd/siptrace/main.go` 的 `web.Options{...}` 增加 `ServerConfig: cfg`（runServer）与 `ServerConfig: scfg`（runStandalone）。

追加 API 测试：

```go
func TestAdminSettingsAndSecret(t *testing.T) {
	srv, svc, pw := adminServerWithConfig(t, config.ServerConfig{RetentionDays: 7,
		Admin: config.AdminConfig{SessionHours: 12,
			MasterKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}})
	super := loginAdmin(t, srv, "admin", pw)
	doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true)
	resp, out := doJSON(t, srv, "PUT", "/api/admin/settings/retention", super,
		map[string]any{"project": "demo", "days": 30}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("保存保留天数失败: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "PUT", "/api/admin/settings/ai-key", super,
		map[string]string{"project": "demo", "apiKey": "sk-secret-abcd"}, true)
	if resp.StatusCode != 200 {
		t.Fatalf("保存密钥失败: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/settings?project=demo", super, nil, false)
	if resp.StatusCode != 200 || out["apiKeySet"] != true || out["retentionDays"].(float64) != 30 {
		t.Fatalf("设置读取错误: %d %v", resp.StatusCode, out)
	}
	if strings.Contains(fmt.Sprint(out), "sk-secret-abcd") {
		t.Fatal("响应泄露明文 Key")
	}
	// 未配置主密钥：保存 Key 400。
	srv2, _, pw2 := adminServer(t)
	super2 := loginAdmin(t, srv2, "admin", pw2)
	doJSON(t, srv2, "POST", "/api/admin/password", super2,
		map[string]string{"oldPassword": pw2, "newPassword": "super-pass-12"}, true)
	resp, _ = doJSON(t, srv2, "PUT", "/api/admin/settings/ai-key", super2,
		map[string]string{"apiKey": "sk-x"}, true)
	if resp.StatusCode != 400 {
		t.Fatalf("未配置主密钥应 400: %d", resp.StatusCode)
	}
}
```

需要测试辅助 `adminServerWithConfig(t, cfg config.ServerConfig)`：与 `adminServer` 相同，但 `New(st, Options{Admin: svc, ServerConfig: cfg})`，且 `svc := auth.NewService(st, cfg.Admin)`。把 `adminServer` 改为调用它（cfg 默认 `Admin.SessionHours=12`）。

- [ ] **Step 6: 跑测试**

Run: `go test ./internal/settings/ ./internal/web/ -run 'TestEffective|TestAdminSettings' -v`
Expected: PASS。

- [ ] **Step 7: 提交**

```bash
git add internal/settings/ internal/web/admin_settings.go internal/web/admin_test.go internal/web/server.go cmd/siptrace/main.go
git commit -m "feat(settings): 按项目有效配置与设置/密钥管理 API"
```

---

### Task 9: 环境组件清单管理 API

**Files:**
- Create: `internal/web/admin_env.go`
- Modify: `internal/web/server.go`
- Modify: `internal/web/admin_test.go`

**Interfaces:**
- 路由：
  - `GET /api/admin/envs/{project}/{env}/components`
  - `PUT /api/admin/envs/{project}/{env}/components` `{components:[{name,role,ips}]}`
  - `DELETE /api/admin/envs/{project}/{env}/components`（恢复继承全局）
- 保存后调用 `o.Inventories.Invalidate(project, env)` 立即生效；校验复用 `config.ValidateComponents`。
- 权限：项目管理员只能自己项目，其它项目 404。

- [ ] **Step 1: 写失败测试**

```go
func TestAdminEnvComponents(t *testing.T) {
	srv, _, pw := adminServer(t)
	super := loginAdmin(t, srv, "admin", pw)
	doJSON(t, srv, "POST", "/api/admin/password", super,
		map[string]string{"oldPassword": pw, "newPassword": "super-pass-12"}, true)
	body := map[string]any{"components": []map[string]any{
		{"name": "kam-stage", "role": "sip-proxy", "ips": []string{"172.30.0.10"}},
	}}
	resp, out := doJSON(t, srv, "PUT", "/api/admin/envs/demo/lab/components", super, body, true)
	if resp.StatusCode != 200 {
		t.Fatalf("保存环境组件失败: %d %v", resp.StatusCode, out)
	}
	resp, out = doJSON(t, srv, "GET", "/api/admin/envs/demo/lab/components", super, nil, false)
	if resp.StatusCode != 200 || len(out["components"].([]any)) != 1 {
		t.Fatalf("读取环境组件错误: %d %v", resp.StatusCode, out)
	}
	// 非法 IP 拒绝。
	bad := map[string]any{"components": []map[string]any{{"name": "x", "ips": []string{"bad"}}}}
	resp, _ = doJSON(t, srv, "PUT", "/api/admin/envs/demo/lab/components", super, bad, true)
	if resp.StatusCode != 400 {
		t.Fatalf("非法组件应 400: %d", resp.StatusCode)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/web/ -run TestAdminEnvComponents -v`
Expected: FAIL。

- [ ] **Step 3: 实现 `admin_env.go`**

```go
package web

import (
	"encoding/json"
	"net/http"
	"time"

	"siptrace/internal/auth"
	"siptrace/internal/config"
	"siptrace/internal/store"
	"siptrace/internal/topology"
)

func envScopeProject(w http.ResponseWriter, r *http.Request) (string, string, bool) {
	project := r.PathValue("project")
	env := r.PathValue("env")
	if err := config.ValidateTenantName("project", project); err != nil {
		adminErr(w, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	if err := config.ValidateTenantName("env", env); err != nil {
		adminErr(w, http.StatusBadRequest, err.Error())
		return "", "", false
	}
	resolved, ok := resolveProject(w, r, project, true)
	if !ok || resolved != project {
		if ok {
			adminErr(w, http.StatusNotFound, "not_found")
		}
		return "", "", false
	}
	return project, env, true
}

func handleAdminGetEnvComponents(st *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScopeProject(w, r)
		if !ok {
			return
		}
		ec, ok, err := st.GetEnvConfig(project, env)
		if err != nil {
			adminErr(w, http.StatusInternalServerError, "读取失败")
			return
		}
		if !ok {
			adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env,
				"components": []config.Component{}, "inherited": true})
			return
		}
		adminJSON(w, http.StatusOK, map[string]any{"project": project, "env": env,
			"components": ec.Components, "inherited": false, "updatedAt": ec.UpdatedAt})
	}
}

func handleAdminPutEnvComponents(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScopeProject(w, r)
		if !ok {
			return
		}
		var body struct {
			Components []config.Component `json:"components"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			adminErr(w, http.StatusBadRequest, "请求体非法")
			return
		}
		if err := config.ValidateComponents(body.Components); err != nil {
			adminErr(w, http.StatusBadRequest, err.Error())
			return
		}
		now := time.Now().UnixMilli()
		if err := st.PutEnvConfig(store.EnvConfig{Project: project, Env: env,
			Components: body.Components, UpdatedAt: now, UpdatedBy: adminUsername(r)}); err != nil {
			adminErr(w, http.StatusInternalServerError, "保存失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "env.components.save", project+"/"+env, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

func handleAdminDeleteEnvComponents(st *store.Store, svc *auth.Service, inv *topology.InventoryProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		project, env, ok := envScopeProject(w, r)
		if !ok {
			return
		}
		if err := st.DeleteEnvConfig(project, env); err != nil {
			adminErr(w, http.StatusInternalServerError, "删除失败")
			return
		}
		if inv != nil {
			inv.Invalidate(project, env)
		}
		svc.Audit(adminOf(r), project, "env.components.clear", project+"/"+env, "{}", clientIP(r), time.Now())
		adminJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
```

- [ ] **Step 4: 注册路由**

```go
mux.HandleFunc("GET /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminGetEnvComponents(st)))
if o.Inventories != nil {
	mux.HandleFunc("PUT /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminPutEnvComponents(st, o.Admin, o.Inventories)))
	mux.HandleFunc("DELETE /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminDeleteEnvComponents(st, o.Admin, o.Inventories)))
} else {
	mux.HandleFunc("PUT /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminPutEnvComponents(st, o.Admin, nil)))
	mux.HandleFunc("DELETE /api/admin/envs/{project}/{env}/components", adminAuth(o.Admin, handleAdminDeleteEnvComponents(st, o.Admin, nil)))
}
```

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/web/ -run TestAdminEnvComponents -v`
Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/web/admin_env.go internal/web/server.go internal/web/admin_test.go
git commit -m "feat(web): 环境组件清单管理 API"
```

---

### Task 10: 按项目保留清理与维护循环

**Files:**
- Modify: `internal/store/store.go`
- Modify: `internal/store/tenant_test.go`
- Modify: `cmd/siptrace/main.go`
- Test: `internal/store/tenant_test.go`

**Interfaces:**
- Produces: `store.PurgeBeforeProject(project string, cutoffMs int64) error`、`store.ListProjectNames() ([]string, error)`。
- 维护循环改为每小时执行，按项目分别清理（项目 = `projects` 表 ∪ calls ∪ agents 中出现过的项目），未配置保留天数的项目用 YAML 默认。

- [ ] **Step 1: 写失败测试**

追加到 `internal/store/tenant_test.go`：

```go
func TestPurgeBeforeProject(t *testing.T) {
	st := openTestStore(t)
	old := time.Now().Add(-48 * time.Hour).UnixMilli()
	for _, c := range []CallRow{
		{CallID: "old-demo", Project: "demo", Env: "lab", StartedAt: old, EndedAt: old},
		{CallID: "old-test", Project: "test", Env: "stage", StartedAt: old, EndedAt: old},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SaveMsgs([]MsgRow{{CallID: "old-demo", Ts: old, Raw: "x", Project: "demo", Env: "lab"}}); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(-24 * time.Hour).UnixMilli()
	if err := st.PurgeBeforeProject("demo", cutoff); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CallDetail("old-demo"); err == nil {
		t.Fatal("demo 到期通话应被删除")
	}
	if _, _, err := st.CallDetail("old-test"); err != nil {
		t.Fatalf("test 通话不应被删除: %v", err)
	}
	names, err := st.ListProjectNames()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "test" {
		t.Fatalf("清理后项目列表错误: %v", names)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/store/ -run TestPurgeBeforeProject -v`
Expected: FAIL。

- [ ] **Step 3: 实现 `PurgeBeforeProject` 与 `ListProjectNames`**

```go
// PurgeBeforeProject 只清理指定项目的到期数据（规格 §6.4）。
func (s *Store) PurgeBeforeProject(project string, cutoffMs int64) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	const cond = `project=? AND COALESCE(NULLIF(ended_at,0), started_at) > 0
		AND COALESCE(NULLIF(ended_at,0), started_at) < ?`
	tables := []string{"signaling_msgs", "media_legs", "rtp_streams", "events", "diagnoses", "call_groups"}
	for _, tbl := range tables {
		if _, err := tx.Exec(`DELETE FROM `+tbl+` WHERE call_id IN
			(SELECT call_id FROM calls WHERE `+cond+`)`, project, cutoffMs); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM rtp_hop_streams WHERE project=? AND last_ts>0 AND last_ts<?`,
		project, cutoffMs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM ai_jobs WHERE project=? AND updated_at<?`,
		project, cutoffMs); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM calls WHERE `+cond, project, cutoffMs); err != nil {
		return err
	}
	return tx.Commit()
}

// ListProjectNames 返回需要清理的项目：projects 表 ∪ calls ∪ agents。
func (s *Store) ListProjectNames() ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM projects
		UNION SELECT project FROM calls UNION SELECT project FROM agents ORDER BY name`)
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
```

- [ ] **Step 4: 改维护循环**

`cmd/siptrace/main.go` 的 `runMaintenance` 替换为：

```go
// runMaintenance：每 5s 空闲收尾；每小时按项目保留天数清理（M7.2）。
// 启动先清理一次；standalone 没有管理台，所有项目都用 YAML 默认。
func runMaintenance(ctx context.Context, rt *server.Runtime, st *store.Store, scfg config.ServerConfig) {
	purge := func() {
		names, err := st.ListProjectNames()
		if err != nil {
			log.Printf("读取项目列表失败: %v", err)
			return
		}
		if len(names) == 0 {
			names = []string{"default"}
		}
		for _, p := range names {
			days, err := settings.EffectiveRetention(st, p, scfg.RetentionDays)
			if err != nil {
				log.Printf("读取项目 %s 保留天数失败，使用默认 %d 天: %v", p, scfg.RetentionDays, err)
				days = scfg.RetentionDays
			}
			cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour).UnixMilli()
			if err := st.PurgeBeforeProject(p, cutoff); err != nil {
				log.Printf("项目 %s 保留清理失败: %v", p, err)
			}
		}
		if err := st.DeleteExpiredSessions(time.Now().UnixMilli()); err != nil {
			log.Printf("清理过期会话失败: %v", err)
		}
	}
	purge()
	sweep := time.NewTicker(5 * time.Second)
	defer sweep.Stop()
	retention := time.NewTicker(time.Hour)
	defer retention.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			if err := rt.Sweep(time.Now()); err != nil {
				log.Printf("空闲收尾失败: %v", err)
			}
		case <-retention.C:
			purge()
		}
	}
}
```

`cmd/siptrace/main.go` 增加导入 `"siptrace/internal/settings"`。

- [ ] **Step 5: 跑测试**

Run: `go test ./internal/store/ ./cmd/siptrace/ -v`
Expected: PASS。

- [ ] **Step 6: 提交**

```bash
git add internal/store/store.go internal/store/tenant_test.go cmd/siptrace/main.go
git commit -m "feat(retention): 按项目保留清理与每小时维护"
```

---

### Task 11: 启动接线、文档与全量验证

**Files:**
- Modify: `cmd/siptrace/main.go`
- Modify: `README.md`
- Modify: `docs/05-siptrace-lab-deployment.md`
- Modify: `web/dist`（如果 Task 6-9 改动了前端；本阶段不改前端则无需）

**Interfaces:**
- runServer/runStandalone 在 `store.Open` 后创建 `auth.NewService`，调用 `Bootstrap`，首次创建时打印初始密码日志；把 `Admin` 与 `ServerConfig` 传给 `web.Options`。

- [ ] **Step 1: 接线**

`runServer` 中（`store.Open` 之后、`web.New` 之前）：

```go
svc, err := auth.NewService(st, cfg.Admin)
if err != nil {
	return err
}
if initial, created, err := svc.Bootstrap(time.Now()); err != nil {
	log.Printf("初始化管理员失败: %v", err)
} else if created {
	log.Printf("[siptrace] 首次启动：已创建超级管理员 admin，初始密码：%s（仅本次打印，登录后必须修改）", initial)
}
```

`web.Options{...}` 增加：

```go
Admin:        svc,
ServerConfig: cfg,
```

`runStandalone` 同样处理（`scfg.Admin`；standalone 默认 `SessionHours=12`、无主密钥），并把 `Admin: svc, ServerConfig: scfg` 传入 `web.Options`。

导入 `"siptrace/internal/auth"`。

- [ ] **Step 2: 启动冒烟（本机）**

```bash
go build -o .smoke/siptrace.exe ./cmd/siptrace
.smoke/siptrace.exe server -config .smoke/server.yaml   # 前台运行
# 另开终端：
curl -s http://127.0.0.1:18098/api/admin/me                       # 401
# 从 server 日志复制初始密码：
curl -s -c /tmp/c.txt -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<初始密码>"}' http://127.0.0.1:18098/api/admin/login
curl -s -b /tmp/c.txt http://127.0.0.1:18098/api/admin/me          # mustChange=true
curl -s -b /tmp/c.txt -H 'X-Requested-With: siptrace-admin' -H 'Content-Type: application/json' \
  -d '{"oldPassword":"<初始密码>","newPassword":"new-password-1"}' \
  http://127.0.0.1:18098/api/admin/password
curl -s -b /tmp/c.txt http://127.0.0.1:18098/api/admin/settings?project=default
```

预期：401 → 登录 200 → me 显示 `mustChange:true` → 改密 200 → 设置 200。

- [ ] **Step 3: 文档**

README：
- 配置章节新增 `admin.*` 两行（`session_hours`、`master_key`）；
- 新增「管理员与安全」小节：首启日志、强制改密、会话 12h、CSRF 头、登录限流、越权 404、审计；
- API 清单新增 `/api/admin/*` 分组（登录/登出/me/改密/账号/项目/审计/设置/密钥/环境组件）。

`docs/05-siptrace-lab-deployment.md` 新增「§9.2 管理员与运行时参数」：
- 首启取密码 → 改密 → 创建项目管理员；
- 保留天数按项目生效（每小时清理 + 保存后下次维护生效）；
- AI Key 加密与主密钥轮换说明（改 master_key 后需重录 Key）；
- 环境组件清单保存立即失效缓存。

- [ ] **Step 4: 全量验证**

```bash
go vet ./...
go test ./... -count=1
go build ./...
cd web && npm run build && cd ..
git status --porcelain -- web/dist   # 应为空（本阶段未改前端）
```

- [ ] **Step 5: 提交**

```bash
git add cmd/siptrace/main.go README.md docs/05-siptrace-lab-deployment.md
git commit -m "feat(server): 管理认证接线与 M7.2 文档"
```

---

## Self-Review

**Spec 覆盖（M7.2 = 规格 §5/§6）：**

| 章节 | 任务 |
|---|---|
| 5.1 账号模型/密码哈希/策略 | Task 2、3 |
| 5.2 首启引导/账号生命周期 | Task 5、6、7、11 |
| 5.3 会话/cookie/CSRF/限流 | Task 5、6 |
| 5.4 权限矩阵/越权 404 | Task 6、7、8、9 |
| 5.5 审计 | Task 2、5、7、8、9 |
| 6.1 settings 表/键 | Task 2、8 |
| 6.2 密钥加密/掩码/轮换 | Task 1、4、5、8 |
| 6.3 生效机制（保留/AI/组件） | Task 8、9、10（AI 任务侧在 M7.3 消费 `settings.EffectiveAI`） |
| 6.4 按项目保留清理 | Task 10 |
| 11.2 管理 API | Task 6–9 |
| 12 配置 | Task 1、11 |
| 13.2 验收 3/4/7 | Task 7、8、6 |

**未覆盖（属于后续计划）：** Skill 存储/版本/prompt 注入（M7.3）、AI 任务按项目配置与 skill 元数据（M7.3）、管理台前端（M7.4）、公开接口收敛（M7.4）、拓扑分图（M7.5）。

**类型一致性：**

- `config.AdminConfig` 在 Task 1 定义，Task 5/8/11 使用一致。
- `store.AdminRow`/`SessionRow`/`AuditRow` 在 Task 2 定义，Task 5/6/7 使用一致。
- `settings.AIOverride`/`AI` 在 Task 8 定义；Task 10 只用 `EffectiveRetention`；M7.3 将消费 `EffectiveAI`。
- `web.Options.Admin`/`ServerConfig` 在 Task 6/8 定义，Task 11 接线一致。
- `Service.SessionHours()` 在 Task 6 需要，Task 5 实现时补上。

**已知取舍：**
- 登录限流与 CSRF 为内存/头校验，单实例部署足够；多实例需外部存储（M7 非目标）。
- 会话固定 12h 不滑动续期（规格要求）。
- `settings.EffectiveAI` 在 M7.2 只被管理 API 使用，AIQueue 的按项目构造在 M7.3 切换。
