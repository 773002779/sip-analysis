package store

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
)

// execAllM6 在给定 DB 上执行 M2–M6 的建表/迁移，模拟旧库。
// 任何一条失败都必须让测试失败：否则旧库可能缺列/缺表，后续断言就建立
// 在错误的 schema 上，迁移测试会失去意义。
func execAllM6(t *testing.T, db *sql.DB) {
	t.Helper()
	exec := func(q string) {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("执行旧库 SQL 失败: %v\n%s", err, q)
		}
	}
	execAll := func(stmts []string) {
		for _, m := range stmts {
			exec(m)
		}
	}
	for _, q := range []string{schemaSQL, schemaM2SQL} {
		exec(q)
	}
	execAll(migrateM2)
	execAll(migrateM3)
	for _, q := range []string{schemaM3SQL, indexM3SQL} {
		exec(q)
	}
	execAll(migrateM4)
	exec(schemaM4SQL)
	execAll(migrateM5)
	execAll(migrateM6)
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
	// 跳流每列都给非零值，迁移后逐字段比对，防止重建表时漏拷列。
	mustExec(`INSERT INTO rtp_hop_streams(hop,src_ip,src_port,dst_ip,dst_port,ssrc,
			packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts)
		VALUES('kamailio','10.0.0.1',5000,'10.0.0.2',6000,7,
			10,2,3,0.5,0.25,900,1000)`)
	mustExec(`INSERT INTO calls(call_id,from_uri,to_uri,state,started_at,ended_at,has_problem)
		VALUES('c1','100','200','ended',1000,2000,0)`)
	mustExec(`INSERT INTO signaling_msgs(call_id,hop,ts,method,status,is_request,raw)
		VALUES('c1','kamailio',1000,'INVITE','',1,'raw-1')`)
	mustExec(`INSERT INTO ai_jobs(call_id,hash,status,attempts,created_at,updated_at,symptom)
		VALUES('c1','hash-1','done',2,1,2,'no audio')`)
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

	// 重建表必须逐字段保留旧行，不能只比较行数。
	var (
		agentProject, agentEnv, agentHost string
		agentLastSeen                     int64
	)
	if err := st.db.QueryRow(`SELECT project,env,host,last_seen FROM agents WHERE agent_id='kamailio'`).
		Scan(&agentProject, &agentEnv, &agentHost, &agentLastSeen); err != nil {
		t.Fatalf("读取迁移后 agent: %v", err)
	}
	if agentProject != "default" || agentEnv != "default" {
		t.Fatalf("agents 旧行回填错误: %q/%q", agentProject, agentEnv)
	}
	if agentHost != "h1" || agentLastSeen != 100 {
		t.Fatalf("agents 旧行字段未保留: host=%q last_seen=%d", agentHost, agentLastSeen)
	}

	var (
		hopProject, hopEnv, hop, srcIP, dstIP            string
		srcPort, dstPort, ssrc, packets, lost, reordered int64
		firstTS, lastTS                                  int64
		maxJitter, avgJitter                             float64
	)
	if err := st.db.QueryRow(`SELECT project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,
			packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts
		FROM rtp_hop_streams WHERE project='default' AND env='default' AND hop='kamailio'`).
		Scan(&hopProject, &hopEnv, &hop, &srcIP, &srcPort, &dstIP, &dstPort, &ssrc,
			&packets, &lost, &reordered, &maxJitter, &avgJitter, &firstTS, &lastTS); err != nil {
		t.Fatalf("读取迁移后跳流: %v", err)
	}
	if hopProject != "default" || hopEnv != "default" {
		t.Fatalf("rtp_hop_streams 旧行回填错误: %q/%q", hopProject, hopEnv)
	}
	if hop != "kamailio" || srcIP != "10.0.0.1" || srcPort != 5000 ||
		dstIP != "10.0.0.2" || dstPort != 6000 || ssrc != 7 {
		t.Fatalf("rtp_hop_streams 主键字段未保留: hop=%q %s:%d -> %s:%d ssrc=%d",
			hop, srcIP, srcPort, dstIP, dstPort, ssrc)
	}
	if packets != 10 || lost != 2 || reordered != 3 ||
		maxJitter != 0.5 || avgJitter != 0.25 || firstTS != 900 || lastTS != 1000 {
		t.Fatalf("rtp_hop_streams 统计字段未保留: packets=%d lost=%d reordered=%d "+
			"max_jitter=%v avg_jitter=%v first_ts=%d last_ts=%d",
			packets, lost, reordered, maxJitter, avgJitter, firstTS, lastTS)
	}

	// 其余业务表的旧行回填 default（有 env 列的表一并断言）。
	assertProjectEnv := func(label, query string) {
		t.Helper()
		var project, env string
		if err := st.db.QueryRow(query).Scan(&project, &env); err != nil {
			t.Fatalf("%s 旧行回填读取失败: %v", label, err)
		}
		if project != "default" || env != "default" {
			t.Fatalf("%s 旧行回填错误: %q/%q", label, project, env)
		}
	}
	assertProjectEnv("calls", `SELECT project,env FROM calls WHERE call_id='c1'`)
	assertProjectEnv("signaling_msgs", `SELECT project,env FROM signaling_msgs WHERE call_id='c1' AND raw='raw-1'`)
	assertProjectEnv("ai_jobs", `SELECT project,env FROM ai_jobs WHERE call_id='c1'`)
	assertProject := func(label, query string) {
		t.Helper()
		var project string
		if err := st.db.QueryRow(query).Scan(&project); err != nil {
			t.Fatalf("%s 旧行回填读取失败: %v", label, err)
		}
		if project != "default" {
			t.Fatalf("%s 旧行回填错误: %q", label, project)
		}
	}
	assertProject("kb_entries", `SELECT project FROM kb_entries WHERE fingerprint='fp'`)
	assertProject("custom_rules", `SELECT project FROM custom_rules WHERE id='C-0001'`)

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

	// 同名自定义规则在两个项目下各自从 C-0001 起（复合主键 (project, id)）。
	if _, err := st.db.Exec(`INSERT INTO custom_rules(project,id,title,text) VALUES('demo','C-0001','t2','x')`); err != nil {
		t.Fatalf("自定义规则复合主键未生效: %v", err)
	}
	if err := st.db.QueryRow(`SELECT COUNT(*) FROM custom_rules WHERE id='C-0001'`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("应有两项目同名自定义规则，got %d err=%v", n, err)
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

	// 索引与 M7 新表：旧去重索引已删除，租户去重索引与跳流清理索引重建完成。
	exists := func(kind, name string) bool {
		var c int
		if err := st.db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type=? AND name=?`, kind, name).Scan(&c); err != nil {
			t.Fatal(err)
		}
		return c == 1
	}
	if exists("index", "idx_msgs_dedup") {
		t.Fatal("旧去重索引 idx_msgs_dedup 应已删除")
	}
	for _, name := range []string{
		"idx_msgs_dedup_m7", "idx_calls_project_env", "idx_msgs_project_env_call",
		"idx_kb_project_fp", "idx_rules_project", "idx_hop_streams_last",
	} {
		if !exists("index", name) {
			t.Fatalf("缺少索引 %s", name)
		}
	}
	for _, name := range []string{"projects", "env_configs"} {
		if !exists("table", name) {
			t.Fatalf("缺少 M7 表 %s", name)
		}
	}
}

// TestMigrateM7ReopenCrossTenant 守住重开幂等：库里已有跨租户相同报文时，
// 第二次 Open 不能因重放旧版全局去重索引而报唯一冲突。
func TestMigrateM7ReopenCrossTenant(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dup.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, tenant := range [][2]string{{"default", "default"}, {"demo", "lab"}} {
		if _, err := st.db.Exec(`INSERT INTO signaling_msgs(project,env,call_id,hop,ts,method,status,is_request,raw)
			VALUES(?,?,'c1','kamailio',1000,'INVITE','',1,'raw-1')`, tenant[0], tenant[1]); err != nil {
			t.Fatalf("插入跨租户报文失败: %v", err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := Open(path)
	if err != nil {
		t.Fatalf("跨租户重复数据下重开失败: %v", err)
	}
	defer st2.Close()

	// 重开不丢数据：两租户的相同报文各保留一行。
	var n int
	if err := st2.db.QueryRow(`SELECT COUNT(*) FROM signaling_msgs WHERE call_id='c1'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("重开后应保留两行跨租户报文，got %d", n)
	}
	// 重开后租户化去重索引仍生效：同租户完全重复被静默忽略。
	for _, tenant := range [][2]string{{"default", "default"}, {"demo", "lab"}} {
		res, err := st2.db.Exec(`INSERT OR IGNORE INTO signaling_msgs(project,env,call_id,hop,ts,method,status,is_request,raw)
			VALUES(?,?,'c1','kamailio',1000,'INVITE','',1,'raw-1')`, tenant[0], tenant[1])
		if err != nil {
			t.Fatalf("重开后同租户重复插入报错: %v", err)
		}
		if affected, _ := res.RowsAffected(); affected != 0 {
			t.Fatalf("重开后同租户重复应被去重，tenant=%v affected=%d", tenant, affected)
		}
	}
}

func TestMigrateM7Idempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "m7.db")
	st, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// 先写入两租户数据，重开后的迁移若重复执行应保持结构与数据原样。
	if _, err := st.db.Exec(`INSERT INTO agents(project,env,agent_id,host,last_seen)
		VALUES('demo','lab','kamailio','h1',100)`); err != nil {
		t.Fatalf("写入 agent 失败: %v", err)
	}
	if _, err := st.db.Exec(`INSERT INTO rtp_hop_streams(project,env,hop,src_ip,src_port,dst_ip,dst_port,ssrc,
			packets,lost,reordered,max_jitter,avg_jitter,first_ts,last_ts)
		VALUES('demo','lab','kamailio','10.0.0.1',5000,'10.0.0.2',6000,7,10,2,3,0.5,0.25,900,1000)`); err != nil {
		t.Fatalf("写入跳流失败: %v", err)
	}
	agentsInfo := dumpTableInfo(t, st.db, "agents")
	hopInfo := dumpTableInfo(t, st.db, "rtp_hop_streams")
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("第二次打开不应失败: %v", err)
	}
	defer st2.Close()

	if got := dumpTableInfo(t, st2.db, "agents"); !sameCols(agentsInfo, got) {
		t.Fatalf("重开后 agents 表结构变化:\nbefore=%v\nafter=%v", agentsInfo, got)
	}
	if got := dumpTableInfo(t, st2.db, "rtp_hop_streams"); !sameCols(hopInfo, got) {
		t.Fatalf("重开后 rtp_hop_streams 表结构变化:\nbefore=%v\nafter=%v", hopInfo, got)
	}

	var (
		host     string
		lastSeen int64
	)
	if err := st2.db.QueryRow(`SELECT host,last_seen FROM agents
		WHERE project='demo' AND env='lab' AND agent_id='kamailio'`).Scan(&host, &lastSeen); err != nil {
		t.Fatalf("重开后 agent 丢失: %v", err)
	}
	if host != "h1" || lastSeen != 100 {
		t.Fatalf("重开后 agent 被改动: host=%q last_seen=%d", host, lastSeen)
	}
	var packets, lastTS int64
	if err := st2.db.QueryRow(`SELECT packets,last_ts FROM rtp_hop_streams
		WHERE project='demo' AND env='lab' AND hop='kamailio'`).Scan(&packets, &lastTS); err != nil {
		t.Fatalf("重开后跳流丢失: %v", err)
	}
	if packets != 10 || lastTS != 1000 {
		t.Fatalf("重开后跳流被改动: packets=%d last_ts=%d", packets, lastTS)
	}
}

// dumpTableInfo 把 PRAGMA table_info 的每列格式化为字符串，用于比较迁移前后表结构。
func dumpTableInfo(t *testing.T, db *sql.DB, table string) []string {
	t.Helper()
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		t.Fatalf("读取 %s 表结构失败: %v", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var cid, notnull, pk int
		var name, typ string
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("解析 %s 表结构失败: %v", table, err)
		}
		out = append(out, fmt.Sprintf("%d|%s|%s|%d|%v|%d", cid, name, typ, notnull, dflt, pk))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("读取 %s 表结构失败: %v", table, err)
	}
	return out
}
