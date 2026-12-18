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
	st2.Close()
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
