# M7.4 管理台与公开页收敛 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付需要登录的管理台（概览 / 项目参数 / 环境组件 / 管理员 / 通话反馈 / 知识库 / 自定义规则 / 诊断 Skill / 审计日志 九个标签页）及其后端 API；公开页收敛为「列表 + 详情 + AI 诊断」，公开的反馈与知识库路由下线。

**Architecture:** 后端在 `internal/web` 增加受 `adminAuth` 保护的管理路由，项目隔离统一走 `scopeProject`（项目管理员访问其它项目一律 404）；知识库 / 自定义规则 / 通话检索的查询放 `internal/store`，规则校验放 `internal/rules`。前端不引入 `vue-router`：`router.js` 用 hash 切换「列表 / 详情 / 管理台」，管理台内部用标签页；管理请求统一经 `adminApi.js`（非 GET 自动带 CSRF 头，401 跳登录，403 `must_change_password` 跳改密）。表单 ↔ 请求体的映射与校验抽成纯函数模块，用 Node 内置测试覆盖。

**Tech Stack:** Go `net/http`、SQLite（modernc）、Vue 3 `<script setup>`、Vite 5、ECharts 6、Node 24 内置 `node:test`（不新增 npm 依赖）。

## Global Constraints

- 权限口径（规格 §5.4）：匿名 401；项目管理员请求里出现其它项目名 → 404；超级管理员对单项目接口必须显式带 `?project=`（缺省 400），对「全部项目」接口（通话检索、概览）缺省即全部。统一错误格式 `{"error":"..."}`。
- 所有写操作写审计（`svc.Audit`），`detail` 只记 ID/开关等摘要，不记根因正文、绝不记密钥明文。
- 管理 API 的请求体上限 1MB（`http.MaxBytesReader`）；列表类 API 空集一律返回 `[]` 而不是 `null`。
- 不引入新 npm 依赖、不引入 UI 框架；单元测试只用 Node 内置 `node:test`。`cd web && node --test` 必须用不带参数的 `node --test`（Node 24 下 `node --test test/` 会把目录当测试文件）。
- `web/dist` 必须与源码同步并入库：每次改动 `web/src` 都要 `npm run build` 并一起提交，提交后 `git status --porcelain -- web/dist` 为空。
- Web 源码/产物一律 LF（`.gitattributes` 已覆盖 `web/src/**`、`web/test/**`、`web/dist/**`）。
- 公开页保持匿名访问；除下线两条公开路由外不改公开 API。
- 文案用中文；提交信息用中文（`feat(web): …` / `feat(store): …` / `feat(rules): …`）。
- 只改本计划列出的文件；不要提交 `.smoke/`、`.zcode/`、`.superpowers/`。

## 执行顺序

Task 1–4（后端）→ M7.3 全部 → Task 5–10（前端；Task 9 依赖 M7.3 的 `/api/admin/skill*` 路由）→ 端到端冒烟（Task 10）。

## File Structure

| 文件 | 职责 |
|---|---|
| `internal/store/kb.go`、`settings.go`、`projects.go`、`store.go`（修改） | 知识库读/改/检索、规则读取/创建（项目内自增号）/启停、项目查询、通话关键字检索、停用项目不进公开元数据 |
| `internal/store/kb_admin_test.go`（新建） | 上述查询的用例 |
| `internal/rules/custom.go`（修改） | `ValidateCustomRule` |
| `internal/web/admin_feedback.go`（新建） | `scopeProject`、管理台通话检索、反馈提交 |
| `internal/web/admin_kb.go`、`admin_rules.go`（新建） | 知识库 / 自定义规则管理 API |
| `internal/web/admin_overview.go`（新建） | 概览、项目新增/修改 |
| `internal/web/handlers.go`、`server.go`、`server_test.go`（修改） | 下线公开反馈与 `/api/kb`，注册管理路由 |
| `internal/web/admin_feedback_test.go`、`admin_kb_test.go`、`admin_rules_test.go`、`admin_overview_test.go`（新建） | 管理 API 用例 |
| `web/src/router.js`、`web/src/adminApi.js`、`web/src/adminModel.js`（新建） | hash 路由、管理请求封装、表单/权限纯函数 |
| `web/test/adminModel.test.js`、`web/test/router.test.js`（新建） | Node 内置测试 |
| `web/src/views/Admin*.vue`、`web/src/components/admin/*.vue`（新建） | 登录、改密、管理台外壳与各标签页 |
| `web/src/App.vue`、`api.js`、`views/CallDetail.vue`、`components/RootCausePanel.vue`（修改） | 路由切换、顶栏入口、公开页收敛 |
| `web/dist/**`（重建） | 构建产物 |
| `README.md`、`docs/06-siptrace-topology-rootcause-ai.md`、`docs/superpowers/specs/…-design.md` §11.2（修改） | 文档与路由表对齐 |

---

### Task 1: store —— 知识库 / 规则 / 通话检索 / 项目查询

**Files:**
- Modify: `internal/store/kb.go`
- Modify: `internal/store/settings.go`
- Modify: `internal/store/projects.go`
- Modify: `internal/store/store.go`
- Test: `internal/store/kb_admin_test.go`

**Interfaces:**
- Produces:
  - `GetKB(project string, id int64) (KBEntry, bool, error)`：id 不存在或属于其它项目时 `ok=false`
  - `UpdateKB(e KBEntry) (bool, error)`：只改人工字段（规则集合/组件段/根因/责任组件/备注），指纹与来源通话不可改
  - `SearchKB(project, q string) ([]KBEntry, error)`：关键字对指纹/根因/责任组件/备注做子串匹配，`q` 为空即全部
  - `GetCustomRule(project, id string) (rules.CustomRule, bool, error)`
  - `CreateCustomRule(r rules.CustomRule) (string, error)`：ID 在项目内自增（`C-0001` 起），取号与写入在同一条 `INSERT…SELECT … RETURNING` 里完成
  - `SetCustomRuleEnabled(project, id string, enabled bool) (bool, error)`
  - `GetProject(name string) (ProjectRow, bool, error)`
  - `ListAllProjectEnvs() ([]ProjectEnv, error)`：含已停用项目（管理台概览用）；`ListProjectEnvs()` 保持签名不变，但不再返回已停用的项目
  - `CallFilter.Q`：关键字，Call-ID / 主叫 / 被叫任一模糊命中即可，可与其它条件叠加

- [ ] **Step 1: 写失败测试**

新建 `internal/store/kb_admin_test.go`：

```go
package store

import (
	"testing"
	"time"

	"siptrace/internal/rules"
)

func TestKBGetUpdateSearch(t *testing.T) {
	st := openTestStore(t)
	id, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-MEDIA-03@natsim→ua-b",
		Segment: "natsim→ua-b", RootCause: "旧根因", RuleIDs: []string{"R-MEDIA-03"}, CreatedAt: 1})
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetKB("demo", id)
	if err != nil || !ok || got.RootCause != "旧根因" || len(got.RuleIDs) != 1 {
		t.Fatalf("读取知识库案例错误: ok=%v %+v err=%v", ok, got, err)
	}
	if _, ok, _ := st.GetKB("other", id); ok {
		t.Fatal("其它项目不应读到本项目的案例")
	}
	// 编辑人工字段：指纹、来源通话与命中数保持不变。
	if err := st.BumpKBHits("demo", "R-MEDIA-03@natsim→ua-b"); err != nil {
		t.Fatal(err)
	}
	ok, err = st.UpdateKB(KBEntry{Project: "demo", ID: id, Fingerprint: "changed", Segment: "fs→rtpengine",
		RootCause: "新根因", Component: "natsim", Notes: "已处置", RuleIDs: []string{"R-MEDIA-03", "R-SIG-01"}})
	if err != nil || !ok {
		t.Fatalf("更新知识库案例错误: ok=%v err=%v", ok, err)
	}
	got, _, _ = st.GetKB("demo", id)
	if got.RootCause != "新根因" || got.Component != "natsim" || got.Notes != "已处置" ||
		got.Segment != "fs→rtpengine" || len(got.RuleIDs) != 2 ||
		got.Fingerprint != "R-MEDIA-03@natsim→ua-b" || got.HitCount != 1 {
		t.Fatalf("更新后的案例错误: %+v", got)
	}
	// 跨项目更新不命中。
	if ok, _ := st.UpdateKB(KBEntry{Project: "other", ID: id, RootCause: "越权"}); ok {
		t.Fatal("不应能更新其它项目的案例")
	}
	// 关键字检索：指纹/根因/责任组件/备注的子串；空关键字即全部。
	if _, err := st.InsertKB(KBEntry{Project: "demo", Fingerprint: "R-SIG-01@x", RootCause: "另一条"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertKB(KBEntry{Project: "other", Fingerprint: "R-SIG-01@x", RootCause: "新根因别处"}); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]int{"新根因": 1, "natsim": 1, "已处置": 1, "R-SIG-01": 1, "": 2, "不存在": 0} {
		hits, err := st.SearchKB("demo", q)
		if err != nil || len(hits) != want {
			t.Fatalf("检索 %q 应命中 %d 条: %d %v", q, want, len(hits), err)
		}
	}
}

func TestCustomRuleCreateToggle(t *testing.T) {
	st := openTestStore(t)
	mk := func(project, title string) rules.CustomRule {
		return rules.CustomRule{Project: project, Title: title, Severity: rules.SeverityImportant,
			Confidence: 0.9, Problem: true, RuleIDs: []string{"R-MEDIA-03"}, Segment: "natsim→ua-b",
			Text: "结论", Cause: "根因", Enabled: true, CreatedAt: 1}
	}
	id, err := st.CreateCustomRule(mk("demo", "标题"))
	if err != nil || id != "C-0001" {
		t.Fatalf("首条规则 ID 应为 C-0001: %q %v", id, err)
	}
	// 非法 ID（手工导入的历史数据）不参与取号。
	if err := st.SaveCustomRule(rules.CustomRule{Project: "demo", ID: "legacy", Title: "t",
		Severity: rules.SeverityInfo, Text: "x", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	if id, err := st.CreateCustomRule(mk("demo", "标题")); err != nil || id != "C-0002" {
		t.Fatalf("第二条规则 ID 应为 C-0002: %q %v", id, err)
	}
	// 编号在各项目内独立；同号规则按项目区分。
	if id, err := st.CreateCustomRule(mk("other", "标题-其它")); err != nil || id != "C-0001" {
		t.Fatalf("其它项目应从 C-0001 起: %q %v", id, err)
	}
	got, ok, err := st.GetCustomRule("demo", "C-0001")
	if err != nil || !ok || got.Project != "demo" || got.Title != "标题" ||
		len(got.RuleIDs) != 1 || !got.Enabled || got.Cause != "根因" {
		t.Fatalf("读取规则错误: ok=%v %+v err=%v", ok, got, err)
	}
	if o, ok, _ := st.GetCustomRule("other", "C-0001"); !ok || o.Project != "other" || o.Title != "标题-其它" {
		t.Fatalf("其它项目的 C-0001 是另一条规则: ok=%v %+v", ok, o)
	}
	if _, ok, _ := st.GetCustomRule("third", "C-0001"); ok {
		t.Fatal("没有规则的项目不应读到别项目的同号规则")
	}
	if _, ok, _ := st.GetCustomRule("demo", "C-9999"); ok {
		t.Fatal("不存在的规则不应读到")
	}
	// 启停只影响本项目的那一条。
	if ok, err := st.SetCustomRuleEnabled("demo", "C-0001", false); err != nil || !ok {
		t.Fatalf("停用规则错误: ok=%v err=%v", ok, err)
	}
	active, _ := st.ActiveCustomRules("demo")
	if len(active) != 1 || active[0].ID != "C-0002" {
		t.Fatalf("停用后只剩 C-0002 启用: %+v", active)
	}
	if rs, _ := st.ActiveCustomRules("other"); len(rs) != 1 {
		t.Fatalf("其它项目的规则不应被影响: %+v", rs)
	}
	if ok, _ := st.SetCustomRuleEnabled("demo", "C-9999", true); ok {
		t.Fatal("不存在的规则不应被启停")
	}
	if ok, err := st.SetCustomRuleEnabled("demo", "C-0001", true); err != nil || !ok {
		t.Fatalf("重新启用规则错误: ok=%v err=%v", ok, err)
	}
	if active, _ = st.ActiveCustomRules("demo"); len(active) != 2 {
		t.Fatalf("重新启用后应有 2 条: %+v", active)
	}
}

func TestListCallsKeyword(t *testing.T) {
	st := openTestStore(t)
	for _, c := range []CallRow{
		{CallID: "call-abc", From: "sip:100@x", To: "sip:200@x", State: "ended", Project: "demo"},
		{CallID: "call-xyz", From: "sip:100@x", To: "sip:300@x", State: "ended", Project: "demo"},
		{CallID: "call-q", From: "sip:155@x", To: "sip:200@x", State: "ended", Project: "demo"},
		{CallID: "call-abc-other", From: "sip:100@x", To: "sip:200@x", State: "ended", Project: "other"},
	} {
		if err := st.UpsertCall(c); err != nil {
			t.Fatal(err)
		}
	}
	n := func(f CallFilter) int {
		f.Limit = 100
		rows, err := st.ListCalls(f)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
	// 关键字对 Call-ID/主叫/被叫任一命中即可，可与项目筛选叠加。
	for f, want := range map[CallFilter]int{
		{Q: "xyz"}: 1, {Q: "155"}: 1, {Q: "200"}: 3, {Q: "200", Project: "demo"}: 2, {}: 4,
	} {
		if got := n(f); got != want {
			t.Fatalf("筛选 %+v 应命中 %d 条，实际 %d", f, want, got)
		}
	}
}

func TestProjectLookupAndDisabledHidden(t *testing.T) {
	st := openTestStore(t)
	for _, name := range []string{"demo", "old"} {
		if err := st.EnsureProject(name, 5); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetProjectMeta("demo", "演示项目", true); err != nil {
		t.Fatal(err)
	}
	if err := st.SetProjectMeta("old", "旧项目", false); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	for _, p := range []string{"demo", "old"} {
		if err := st.UpsertAgent(p, "lab", "kamailio", "h", now); err != nil {
			t.Fatal(err)
		}
	}
	got, ok, err := st.GetProject("demo")
	if err != nil || !ok || got.DisplayName != "演示项目" || !got.Enabled {
		t.Fatalf("读取项目错误: ok=%v %+v err=%v", ok, got, err)
	}
	if old, _, _ := st.GetProject("old"); old.Enabled {
		t.Fatal("old 应为停用")
	}
	if _, ok, _ := st.GetProject("nope"); ok {
		t.Fatal("未登记的项目不应读到")
	}
	rows, err := st.ListProjects()
	if err != nil || len(rows) != 2 {
		t.Fatalf("项目列表错误: %v %+v", err, rows)
	}
	for _, r := range rows {
		if (r.Name == "old" && r.Enabled) || (r.Name == "demo" && (!r.Enabled || r.DisplayName != "演示项目")) {
			t.Fatalf("项目列表的启用状态/显示名错误: %+v", r)
		}
	}
	// 停用的项目不出现在公开筛选元数据里；管理台概览仍能看到。
	pub, err := st.ListProjectEnvs()
	if err != nil || len(pub) != 1 || pub[0].Project != "demo" {
		t.Fatalf("公开元数据不应包含已停用项目: %v %+v", err, pub)
	}
	all, err := st.ListAllProjectEnvs()
	if err != nil || len(all) != 2 {
		t.Fatalf("管理台概览应包含已停用项目: %v %+v", err, all)
	}
}
```

- [ ] **Step 2: 跑测试确认失败**

Run: `go test ./internal/store/ -run 'TestKBGetUpdateSearch|TestCustomRuleCreateToggle|TestListCallsKeyword|TestProjectLookupAndDisabledHidden' -v`
Expected: FAIL（`st.GetKB undefined`、`st.CreateCustomRule undefined`、`f.Q undefined` 等编译错误）。

- [ ] **Step 3: 实现 store 查询**

`internal/store/kb.go` 末尾追加：

```go
// GetKB 读取本项目一条知识库案例；id 不存在或属于其它项目时 ok=false。
func (s *Store) GetKB(project string, id int64) (KBEntry, bool, error) {
	out, err := s.scanKB(s.db.Query(`SELECT project,id,fingerprint,rule_ids,COALESCE(segment,''),root_cause,
		COALESCE(component,''),COALESCE(notes,''),COALESCE(source_call,''),hit_count,created_at
		FROM kb_entries WHERE project=? AND id=?`, defaultTenant(project), id))
	if err != nil || len(out) == 0 {
		return KBEntry{}, false, err
	}
	return out[0], true, nil
}

// UpdateKB 编辑知识库案例的人工字段：命中的规则集合、组件段、根因、责任
// 组件、备注。指纹与来源通话不可改——指纹决定「同类症状」的匹配，改指纹
// 等于另建案例。id 不存在或属于其它项目时 ok=false。
func (s *Store) UpdateKB(e KBEntry) (bool, error) {
	ids, _ := json.Marshal(e.RuleIDs)
	res, err := s.db.Exec(`UPDATE kb_entries SET rule_ids=?,segment=?,root_cause=?,component=?,notes=?
		WHERE project=? AND id=?`, string(ids), e.Segment, e.RootCause, e.Component, e.Notes,
		defaultTenant(e.Project), e.ID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// SearchKB 按关键字检索本项目知识库案例（指纹/根因/责任组件/备注的子串，
// 时间倒序）；q 为空时即全部案例。
func (s *Store) SearchKB(project, q string) ([]KBEntry, error) {
	query := `SELECT project,id,fingerprint,rule_ids,COALESCE(segment,''),root_cause,
		COALESCE(component,''),COALESCE(notes,''),COALESCE(source_call,''),hit_count,created_at
		FROM kb_entries WHERE project=?`
	args := []any{defaultTenant(project)}
	if q = strings.TrimSpace(q); q != "" {
		pat := "%" + q + "%"
		query += ` AND (fingerprint LIKE ? OR root_cause LIKE ? OR component LIKE ? OR notes LIKE ?)`
		args = append(args, pat, pat, pat, pat)
	}
	return s.scanKB(s.db.Query(query+" ORDER BY id DESC", args...))
}

// GetCustomRule 读取本项目一条自定义规则；不存在或属于其它项目时 ok=false。
func (s *Store) GetCustomRule(project, id string) (rules.CustomRule, bool, error) {
	out, err := s.listCustomRules(`SELECT project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at
		FROM custom_rules WHERE project=? AND id=?`, defaultTenant(project), id)
	if err != nil || len(out) == 0 {
		return rules.CustomRule{}, false, err
	}
	return out[0], true, nil
}

// CreateCustomRule 新建自定义规则，ID 在项目内自增（C-0001 起）：取号与写入
// 在同一条 INSERT…SELECT 里完成，并发创建不会撞号。
func (s *Store) CreateCustomRule(r rules.CustomRule) (string, error) {
	ids, _ := json.Marshal(r.RuleIDs)
	var id string
	err := s.db.QueryRow(`INSERT INTO custom_rules(project,id,title,severity,confidence,problem,rule_ids,segment,sip_code,text,cause,enabled,created_at)
		SELECT ?,'C-'||printf('%04d',COALESCE(MAX(CAST(substr(id,3) AS INTEGER)),0)+1),?,?,?,?,?,?,?,?,?,?,?
		FROM custom_rules WHERE project=? RETURNING id`,
		defaultTenant(r.Project), r.Title, r.Severity, r.Confidence, boolInt(r.Problem), string(ids),
		r.Segment, r.SIPCode, r.Text, r.Cause, boolInt(r.Enabled), r.CreatedAt, defaultTenant(r.Project)).Scan(&id)
	return id, err
}

// SetCustomRuleEnabled 启停本项目一条自定义规则；规则不存在或不属于本项目时
// ok=false。
func (s *Store) SetCustomRuleEnabled(project, id string, enabled bool) (bool, error) {
	res, err := s.db.Exec(`UPDATE custom_rules SET enabled=? WHERE project=? AND id=?`,
		boolInt(enabled), defaultTenant(project), id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
```

`internal/store/settings.go`：在文件末尾追加（与上一个函数之间空一行；`errors`、`sql` 已在 import 中）：

```go
// GetProject 读取项目登记行；未登记时 ok=false。
func (s *Store) GetProject(name string) (ProjectRow, bool, error) {
	var r ProjectRow
	var en int
	err := s.db.QueryRow(`SELECT name,COALESCE(NULLIF(display_name,''),name),enabled,COALESCE(created_at,0)
		FROM projects WHERE name=?`, name).Scan(&r.Name, &r.DisplayName, &en, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return ProjectRow{}, false, nil
	}
	if err != nil {
		return ProjectRow{}, false, err
	}
	r.Enabled = en == 1
	return r, true, nil
}
```

`internal/store/projects.go`：把 `ListProjectEnvs` 整个函数（连同它上面的两行注释）替换为下面这段（查询主体移到 `listProjectEnvs`，两个导出方法只是带不同开关的包装）：

```go
// listProjectEnvs 以已登记 agent 为准聚合 项目→环境：在线数（2 分钟内上报）
// 与 24h 通话/问题计数。尚无 agent 的项目不在列表中（避免空环境干扰筛选）；
// includeDisabled=false 时排除超级管理员已停用的项目。
func (s *Store) listProjectEnvs(includeDisabled bool) ([]ProjectEnv, error) {
	now := time.Now().UnixMilli()
	q := `
SELECT a.project, a.env,
       SUM(CASE WHEN a.last_seen >= ? THEN 1 ELSE 0 END) AS online,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=?),0) AS calls24h,
       COALESCE((SELECT COUNT(*) FROM calls c
                 WHERE c.project=a.project AND c.env=a.env AND c.started_at>=? AND c.has_problem=1),0) AS problems24h
FROM agents a`
	if !includeDisabled {
		q += ` WHERE NOT EXISTS (SELECT 1 FROM projects p WHERE p.name=a.project AND p.enabled=0)`
	}
	q += ` GROUP BY a.project, a.env ORDER BY a.project, a.env`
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

// ListProjectEnvs 以已登记 agent 为准列出 项目→环境（公开筛选下拉用）：附
// 在线数（2 分钟）与 24h 通话/问题计数。尚无 agent 的项目不在列表中（避免空
// 环境干扰筛选），超级管理员已停用的项目也不列出。
func (s *Store) ListProjectEnvs() ([]ProjectEnv, error) { return s.listProjectEnvs(false) }

// ListAllProjectEnvs 同 ListProjectEnvs，但包含已停用的项目（管理台概览用）。
func (s *Store) ListAllProjectEnvs() ([]ProjectEnv, error) { return s.listProjectEnvs(true) }
```

`internal/store/store.go`：`CallFilter` 增加 `Q` 字段，`ListCalls` 在环境条件之后增加关键字条件（三列 `OR`，共用同一个 `%关键字%` 参数）：

```go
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
```

```go
	if f.Q != "" {
		conds = append(conds, "(call_id LIKE ? OR from_uri LIKE ? OR to_uri LIKE ?)")
		pat := "%" + f.Q + "%"
		args = append(args, pat, pat, pat)
	}
```

注意：`ListCalls` 的 `Limit` 为 0 时 `LIMIT 0` 返回空集——调用方必须给默认 limit（接口层默认 100、上限 500）。

- [ ] **Step 4: 跑测试**

Run: `go test ./internal/store/ -count=1 && go vet ./internal/store/ && gofmt -l internal/store/kb.go internal/store/kb_admin_test.go internal/store/settings.go internal/store/projects.go internal/store/store.go`
Expected: `ok siptrace/internal/store`；gofmt 无输出。

- [ ] **Step 5: 提交**

```bash
git add internal/store/kb.go internal/store/kb_admin_test.go internal/store/settings.go internal/store/projects.go internal/store/store.go
git commit -m "feat(store): 知识库/规则管理查询、通话关键字检索与停用项目隐藏"
```

---


### Task 2: rules —— ValidateCustomRule

**Files:**
- Modify: `internal/rules/custom.go`
- Test: `internal/rules/custom_test.go`（若已有该文件则追加用例；没有则新建）

**Interfaces:**
- Produces: `rules.ValidateCustomRule(r CustomRule) error`——标题/结论文本必填（TrimSpace 后非空）、severity 枚举（严重/重要/提示）、confidence ∈ [0,1]、**至少一个匹配条件**（ruleIds 非空 或 segment 非空 或 sipCode 非空；无条件的规则会对所有带结论的通话生效）、sipCode 匹配 `^[1-6]\d\d$`。

**Steps:**

- [ ] Step 1: 写失败测试（无条件规则被拒、各字段越界被拒、合法规则通过、sipCode 999/099 被拒）
- [ ] Step 2: 确认编译失败（ValidateCustomRule undefined）
- [ ] Step 3: 实现。`.superpowers/sdd/m7.4-draft/validate_custom.go.txt` 是已验证的实现（含 sipCodePattern），追加到 `internal/rules/custom.go` 末尾；注意该文件使用 `regexp/strings/errors`，若 custom.go 未导入需补
- [ ] Step 4: `go test ./internal/rules/ -count=1 && go vet ./internal/rules/` → PASS
- [ ] Step 5: 提交 `git add internal/rules/custom.go internal/rules/custom_test.go && git commit -m "feat(rules): 自定义规则入参校验"`

### Task 3: web —— 管理台反馈/知识库/规则/概览 API 与公开路由下线

**Files:**
- Create: `internal/web/admin_feedback.go`、`admin_kb.go`、`admin_rules.go`、`admin_overview.go`（**直接以 `.superpowers/sdd/m7.4-draft/` 同名文件为准**——这些代码已在隔离副本通过 build/vet/test 与 45+6 项变异复核）
- Create: `internal/buildinfo/buildinfo.go`（内容以 `.superpowers/sdd/m7.4-draft/buildinfo.go.txt` 为准）
- Create: `internal/web/admin_feedback_test.go`、`admin_kb_test.go`、`admin_rules_test.go`、`admin_overview_test.go`、`kb_admin_test.go`（store 包）——**以 draft 同名文件为准**
- Modify: `internal/web/server.go`（注册路由）、`internal/web/handlers.go`（下线两个公开 handler）、`internal/web/server_test.go`（删旧用例加新用例）

**已验证的实现（草稿要点，执行时以 draft 文件为准）：**
- `admin_feedback.go`：`handleAdminListCalls`（Q/env/since/until，limit 默认 100 上限 500）+ `handleAdminFeedback`（LoadGroup → 通话项目 → 项目管理员跨项目 404 → Fingerprint → InsertKB → 可选 CreateCustomRule → 审计 `feedback.submit`）。
- `admin_kb.go`：kbBody/validate/entry + List/Create/Update/Delete KB（Update 时 `e.ID = id` 保留路径 ID）。
- `admin_rules.go`：ruleBody/newRuleBody（默认 重要/0.8/问题/启用）+ Create（自增号）/Update（`body.toRule(project, id, cur.CreatedAt)` 保留创建时间）/enable/disable/Delete。
- `admin_overview.go`：`handleAdminOverview`（projectCard：EffectiveRetention/EffectiveAI/APIKeySet；`buildinfo.Version`；项目管理员只见自己项目）+ `handleAdminCreateProject`（重名 409、display 缺省 name、≤64 字符）+ `handleAdminUpdateProject`（PATCH 语义）。
- 已知等价变异（勿再报测试缺口）：`SaveCustomRule` 的 UPSERT 不更新 `created_at`，handler 编辑时传什么时间都不改库值——测试已以 5ms 二次编辑探针钉住。

**server.go 路由注册**（在 `if o.Admin != nil` 块内、envs 路由之后追加；draft 的 `routes_a.txt`/`routes_b.txt`）：

```go
		// 管理台：概览、项目增改、通话检索与反馈（项目隔离：越权 404）。
		mux.HandleFunc("GET /api/admin/overview", adminAuth(o.Admin, handleAdminOverview(st, o.Admin, o.ServerConfig)))
		mux.HandleFunc("POST /api/admin/projects", adminAuth(o.Admin, handleAdminCreateProject(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/projects/{name}", adminAuth(o.Admin, handleAdminUpdateProject(st, o.Admin)))
		mux.HandleFunc("GET /api/admin/calls", adminAuth(o.Admin, handleAdminListCalls(st)))
		mux.HandleFunc("POST /api/admin/calls/{callID}/feedback", adminAuth(o.Admin, handleAdminFeedback(st, o.Admin)))
		mux.HandleFunc("GET /api/admin/kb", adminAuth(o.Admin, handleAdminListKB(st)))
		mux.HandleFunc("POST /api/admin/kb", adminAuth(o.Admin, handleAdminCreateKB(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/kb/{id}", adminAuth(o.Admin, handleAdminUpdateKB(st, o.Admin)))
		mux.HandleFunc("DELETE /api/admin/kb/{id}", adminAuth(o.Admin, handleAdminDeleteKB(st, o.Admin)))
		mux.HandleFunc("GET /api/admin/rules", adminAuth(o.Admin, handleAdminListRules(st)))
		mux.HandleFunc("POST /api/admin/rules", adminAuth(o.Admin, handleAdminCreateRule(st, o.Admin)))
		mux.HandleFunc("PUT /api/admin/rules/{id}", adminAuth(o.Admin, handleAdminUpdateRule(st, o.Admin)))
		mux.HandleFunc("POST /api/admin/rules/{id}/enable", adminAuth(o.Admin, handleAdminSetRuleEnabled(st, o.Admin, true)))
		mux.HandleFunc("POST /api/admin/rules/{id}/disable", adminAuth(o.Admin, handleAdminSetRuleEnabled(st, o.Admin, false)))
		mux.HandleFunc("DELETE /api/admin/rules/{id}", adminAuth(o.Admin, handleAdminDeleteRule(st, o.Admin)))
```

**公开路由下线**（`internal/web/server.go` 删两行）：
- `mux.HandleFunc("POST /api/calls/{callID}/feedback", handleFeedback(st))`
- `mux.HandleFunc("GET /api/kb", handleListKB(st))`

`internal/web/handlers.go` 删除 `handleFeedback`、`handleListKB`、`nextCustomRuleID`（仅被 handleFeedback 使用；`clip`/`feedbackTarget` 有其它引用，保留）。`server_test.go` 删除 `TestFeedbackRejectsNoProblem`、`TestKBListEndpoint`、`TestFeedbackAndKBProjectIsolation`、`TestListKBEmptyIsArray`，新增：

```go
// 公开反馈已下线：POST 落到 SPA 兜底（GET /），方法不允许 → 405。
func TestPublicFeedbackRetired(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/calls/w1/feedback", "application/json",
		strings.NewReader(`{"rootCause":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("公开反馈应已下线（405），实际 %d", resp.StatusCode)
	}
}

// 公开知识库已下线：GET /api/kb 落到 SPA 兜底 → 404。
func TestPublicKBRetired(t *testing.T) {
	srv := httptest.NewServer(setup(t))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/kb")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("公开知识库应已下线（404），实际 %d", resp.StatusCode)
	}
}
```

**步骤：**

- [ ] Step 1: Task 1 已完成（store 查询就位）后，先把 draft 的 4 个测试文件 + `kb_admin_test.go` 拷入对应包路径，`go test ./internal/web/ ./internal/store/ -count=1` → 编译失败（handler/查询未定义）
- [ ] Step 2: 拷入 4 个 handler 文件 + `internal/buildinfo/buildinfo.go`，server.go 注册路由，跑测试 → 全绿（此时公开路由还在）
- [ ] Step 3: 下线公开路由（删 handler 与路由行、删旧用例、加 2 个下线用例），`go build ./... && go vet ./internal/web/` → PASS
- [ ] Step 4: 变异自检（控制方执行）：① feedback 越权判断（`a.Role != "super" && project != a.Project` → `false`）被杀；② UpdateKB 忘带 `project=?` 条件被杀；③ rules Create 不走 CreateCustomRule（用 SaveCustomRule + 手工 ID）被杀；④ overview 项目过滤反转被杀；⑤ 公开反馈路由未删（路由仍存在）→ TestPublicFeedbackRetired 期望 405 得 201 被杀
- [ ] Step 5: `go test ./internal/... -count=1` 全绿后提交：
  `git add internal/web/admin_feedback.go internal/web/admin_kb.go internal/web/admin_rules.go internal/web/admin_overview.go internal/buildinfo/buildinfo.go internal/web/admin_feedback_test.go internal/web/admin_kb_test.go internal/web/admin_rules_test.go internal/web/admin_overview_test.go internal/store/kb_admin_test.go internal/web/server.go internal/web/handlers.go internal/web/server_test.go && git commit -m "feat(web): 管理台反馈/知识库/规则/概览 API，公开反馈与知识库路由下线"`

### Task 4: 前端纯函数 —— router / adminApi / adminModel

**Files:**
- Create: `web/src/router.js`、`web/src/adminApi.js`、`web/src/adminModel.js`（**直接以 `.superpowers/sdd/m7.4-draft/web/src/` 同名文件为准**）
- Create: `web/test/router.test.js`、`web/test/adminApi.test.js`、`web/test/adminModel.test.js`（以 draft 同名文件为准，16 用例）

**要点：**
- `router.js`：hash 路由（不引入 vue-router）；`#/`、`#/call/<id>`、`#/admin`、`#/admin/login`；`callPath(id)` 必须 encodeURIComponent。
- `adminApi.js`：`ApiError{status,message}`；非 GET 自动带 CSRF 头 `X-Requested-With: siptrace-admin`；401 → `handlers.unauthorized()`；403+`must_change_password` → `handlers.mustChange()`；`adminApi` 方法面覆盖 §11.2 全部路由（skill 相关方法在 M7.3 Task 6 完成后追加）。
- `adminModel.js`：TABS 九标签（admins 仅超管）、AI_FIELDS 双命名（form 字段 ↔ api 字段）、TRIGGER_OPTIONS、`settingsToForm`/`validateSettingsForm`/`aiOverridePayload`（继承且未改不带、已覆盖保留、改动带上、清空=恢复继承）、`sourceLabel`、组件/KB/规则/反馈表单互转与校验、`validatePassword`/`validateUsername`（与服务端同口径：≥10 字符、不得与用户名相同；2–32 字符、`[A-Za-z0-9._-]`）、`ACTION_LABEL`、`fmtTime`。

**步骤：**

- [ ] Step 1: 拷入 3 个源文件 + 3 个测试文件，`cd web && node --test`（必须不带参数）→ 16 用例全过（若 adminApi.test.js 里 skill 方法断言在 M7.3 未完成前失败，先注释该用例块并在 M7.3 完成后恢复）
- [ ] Step 2: `git add web/src/router.js web/src/adminApi.js web/src/adminModel.js web/test/router.test.js web/test/adminApi.test.js web/test/adminModel.test.js && git commit -m "feat(web): 管理台 hash 路由、请求封装与表单纯函数"`

### Task 5: 前端 —— 登录页、改密页与管理台外壳（App.vue + AdminRoot）

**Files:**
- Modify: `web/src/App.vue`（以 draft 的 App.vue 为准：hash 路由驱动 + 顶栏「管理员/←通话列表」）
- Create: `web/src/views/admin/AdminRoot.vue`（外壳：会话探测 `adminApi.me()` → 未登录渲染 Login、`must_change_password` 渲染 ChangePassword、正常渲染标签页容器）
- Create: `web/src/views/admin/Login.vue`（用户名/密码 → `adminApi.login`；`must_change_password=true` 时跳改密页）
- Create: `web/src/views/admin/ChangePassword.vue`（旧密码 + 新密码两遍 → `adminApi.changePassword`；成功后重新 `me()`）
- Create: `web/src/components/admin/TopBar.vue`（当前用户、角色徽章「超管/项目管理员(项目名)」、退出登录）

**步骤：**

- [ ] Step 1: 实现组件；`setAuthHandlers({unauthorized, mustChange})` 在 AdminRoot 挂载时注册（unauthorized → 切登录态、mustChange → 切改密页）
- [ ] Step 2: `cd web && npm run build` → 通过且 `git status --porcelain -- web/dist` 为空（构建产物同步）
- [ ] Step 3: `node --test` 全过；提交 `git add web/src/App.vue web/src/views/admin web/src/components/admin web/dist && git commit -m "feat(web): 管理台登录/改密/外壳与顶栏"`

### Task 6: 前端 —— 概览与项目参数标签页

**Files:**
- Create: `web/src/views/admin/OverviewTab.vue`（项目卡片列表：显示名/启停徽章、每环境一行（在线/24h 通话/问题数）、保留天数、AI 摘要（来源徽章 yaml/global/project）、密钥状态；超管显示「新增项目」「编辑」）
- Create: `web/src/views/admin/SettingsTab.vue`（保留天数 1–36500、AI 覆盖表单：enabled/baseUrl/model/timeoutMs/maxTokens/temperature/trigger，每字段显示 `sourceLabel`；API Key 设置/清除（回显 `apiKeyMasked`）；全局页与项目页共用，scope 决定请求参数）
- 复用: `adminModel.js` 的 `settingsToForm/validateSettingsForm/aiOverridePayload`

**步骤：**

- [ ] Step 1: 实现两个标签页；保存失败显示 `ApiError.message`；成功后重拉 settings 并提示生效
- [ ] Step 2: `npm run build` + `node --test` + `git status --porcelain -- web/dist` 为空
- [ ] Step 3: 提交 `git add web/src/views/admin web/dist && git commit -m "feat(web): 管理台概览与参数标签页"`

### Task 7: 前端 —— 环境组件、管理员、审计标签页

**Files:**
- Create: `web/src/views/admin/EnvTab.vue`（项目/环境下拉 → 组件行编辑表格（name/role/ips 多值输入）→ `rowsToComponents`/`validateComponentRows` → `putEnvComponents`；「恢复继承全局」= `deleteEnvComponents`；显示 inherited 徽章）
- Create: `web/src/views/admin/AdminsTab.vue`（仅超管：账号表格（用户名/项目/启停/建号时间）、创建管理员（用户名+项目+初始密码一次性展示）、重置密码、启停、删除）
- Create: `web/src/views/admin/AuditTab.vue`（审计表格：时间/操作人/项目/动作（ACTION_LABEL）/目标/IP；项目管理员恒为本项目，超管可选全部或单项目）

**步骤：**

- [ ] Step 1: 实现三个标签页
- [ ] Step 2: `npm run build` + `node --test` + dist 一致性
- [ ] Step 3: 提交 `git add web/src/views/admin web/dist && git commit -m "feat(web): 环境组件/管理员/审计标签页"`

### Task 8: 前端 —— 通话反馈、知识库、自定义规则标签页

**Files:**
- Create: `web/src/views/admin/FeedbackTab.vue`（检索条（关键字/环境/时间区间）→ 通话表格（Call-ID/项目/环境/主被叫/状态/问题/开始时间）→ 行展开反馈表单（rootCause/component/notes/writeRule）→ `adminApi.feedback`）
- Create: `web/src/views/admin/KBTab.vue`（项目选择 → 检索 → 表格 → 新建/编辑（编辑时指纹只读）→ 删除确认）
- Create: `web/src/views/admin/RulesTab.vue`（项目选择 → 表格 → 新建/编辑表单（severity/confidence/problem/ruleIds/segment/sipCode/text/cause）→ 启停/删除；`validateRuleForm` 拦截无条件规则）
- 复用: `componentsToRows/rowsToComponents`、`kbToForm/kbPayload`、`ruleToForm/rulePayload`

**步骤：**

- [ ] Step 1: 实现三个标签页
- [ ] Step 2: `npm run build` + `node --test` + dist 一致性
- [ ] Step 3: 提交 `git add web/src/views/admin web/dist && git commit -m "feat(web): 通话反馈/知识库/自定义规则标签页"`

### Task 9: 前端 —— 诊断 Skill 标签页（依赖 M7.3 Task 6 的路由）

**前置:** M7.3 Task 6 已合入（`/api/admin/skill*` 六条路由可用）。

**Files:**
- Create: `web/src/views/admin/SkillTab.vue`（作用域切换（全局 / 项目选择）→ 管理视图（record 存在性、effective 生效内容、source 徽章）→ 编辑 textarea（≤64KB）+ note → 保存为新版本；版本历史表格 → 回滚/恢复内置；项目页显示「停用覆盖=恢复继承全局」按钮）
- Modify: `web/src/adminApi.js`（追加 skill 六方法：`skill(scope)`、`skillVersions(scope)`、`saveSkill(scope, content, note)`、`restoreSkill(scope, version)`、`setSkillEnabled(scope, enabled)`、`skillBuiltin(scope)`；并在 Task 4 中被注释的 skill 用例恢复）
- Modify: `web/src/components/admin/`（AdminRoot 的 TABS 渲染保持——SkillTab 挂到 `skill` 标签）

**步骤：**

- [ ] Step 1: 追加 adminApi 方法 + 实现 SkillTab
- [ ] Step 2: `npm run build` + `node --test`（含恢复的 skill 用例）+ dist 一致性
- [ ] Step 3: 提交 `git add web/src/views/admin/SkillTab.vue web/src/adminApi.js web/test web/dist && git commit -m "feat(web): 诊断 Skill 标签页"`

### Task 10: 前端 —— 公开页收敛与端到端冒烟

**Files:**
- Modify: `web/src/api.js`（删 `feedbackCall`、`listKB`——公开路由已下线）
- Modify: `web/src/views/CallDetail.vue`（移除 feedback 相关 import/handler/模板绑定）
- Modify: `web/src/components/RootCausePanel.vue`（删除「人工反馈」表单区；保留规则/AI 结论展示与「深度诊断」按钮）
- Modify: `web/src/views/CallList.vue`（如引用了 knowledge/KB 则收敛为纯列表展示）

**步骤：**

- [ ] Step 1: 收敛公开页（删除反馈表单与 KB 引用；AI 诊断按钮保留——匿名可用）
- [ ] Step 2: `npm run build`、`node --test`、`git status --porcelain -- web/dist` 为空
- [ ] Step 3: 端到端冒烟（实验室或本地 siptrace.exe）：匿名列表/详情可看；`#/admin` 登录超管 → 概览 → 改参数 → 反馈入库 → 知识库/规则可见；项目管理员只见自己项目；未登录访问 `#/admin` 得登录页
- [ ] Step 4: 提交 `git add web/src/api.js web/src/views web/src/components web/dist && git commit -m "feat(web): 公开页收敛为列表+详情+AI 诊断"`

## 执行顺序（更新）

Task 1（store，代码已验证，见上文嵌入实现）→ Task 2（rules）→ Task 3（web 后端）→ Task 4（前端纯函数）→ Task 5–8（Vue 组件，可并行）→ **M7.3 全部** → Task 9（Skill 标签页）→ Task 10（公开页收敛 + 冒烟）。
