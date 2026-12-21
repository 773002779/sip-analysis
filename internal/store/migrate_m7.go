package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// migrateM7 把单租户库升级为 (project, env) 租户模型：
//   - 给业务表加租户列（默认 default，旧行自动回填，旧代码不传租户仍可插入）；
//   - 重建 agents/rtp_hop_streams 主键为租户复合键（同名 agent/hop 跨租户共存）；
//   - 重建 custom_rules 主键为 (project, id)（规则 ID 按项目独立编号）；
//   - 去重索引加入租户，避免不同租户的相同报文互相吞掉；
//   - 建 projects/env_configs 表并补租户维度索引。
//
// 整个迁移在一个事务内完成：SQLite 的 DDL 可回滚，失败不会留下半迁移库。
// 重复执行安全（加列忽略 duplicate column，主键重建按 PRAGMA 判等提前返回，
// 索引/表均 IF NOT EXISTS），因此每次 Open 都可以无条件调用。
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
			// 幂等：列已存在时报 duplicate column，忽略后继续。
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
	if err := rebuildCustomRulesM7(tx); err != nil {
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
	// PRAGMA table_info 按建表顺序返回，主键序号不一定与列序一致，先排序。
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

// rebuildAgentsM7 把 agents 主键从 (agent_id) 重建为 (project, env, agent_id)：
// 同名 agent 在不同租户下各自登记，互不覆盖。旧行租户列为空/空串时归 default。
func rebuildAgentsM7(tx *sql.Tx) error {
	pk, err := pkColumns(tx, "agents")
	if err != nil {
		return fmt.Errorf("读取 agents 主键: %w", err)
	}
	if sameCols(pk, []string{"project", "env", "agent_id"}) {
		return nil
	}
	// 列白名单：CREATE TABLE 与 INSERT SELECT 的列必须成对出现；
	// agents 将来新增列时必须同步加到这两处，否则重建会静默丢列。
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

// rebuildCustomRulesM7 把 custom_rules 主键从 (id) 重建为 (project, id)：
// 自定义规则 ID 按项目独立编号（不同项目各自从 C-0001 起），同名 ID 跨项目
// 共存。知识库反馈「写入规则」按通话项目落库，收尾引擎按项目加载。
func rebuildCustomRulesM7(tx *sql.Tx) error {
	pk, err := pkColumns(tx, "custom_rules")
	if err != nil {
		return fmt.Errorf("读取 custom_rules 主键: %w", err)
	}
	if sameCols(pk, []string{"project", "id"}) {
		return nil
	}
	// 列白名单：CREATE TABLE 与 INSERT SELECT 的列必须成对出现；
	// custom_rules 将来新增列时必须同步加到这两处，否则重建会静默丢列。
	steps := []string{
		`CREATE TABLE custom_rules_m7(
			project TEXT NOT NULL DEFAULT 'default',
			id TEXT NOT NULL,
			title TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'important',
			confidence REAL NOT NULL DEFAULT 0.8,
			problem INTEGER NOT NULL DEFAULT 1,
			rule_ids TEXT NOT NULL DEFAULT '[]',
			segment TEXT NOT NULL DEFAULT '',
			sip_code TEXT NOT NULL DEFAULT '',
			text TEXT NOT NULL,
			cause TEXT NOT NULL DEFAULT '',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER,
			PRIMARY KEY(project, id))`,
		`INSERT INTO custom_rules_m7(project,id,title,severity,confidence,problem,rule_ids,
			segment,sip_code,text,cause,enabled,created_at)
			SELECT COALESCE(NULLIF(project,''),'default'), id, title, severity, confidence,
				problem, rule_ids, segment, sip_code, text, cause, enabled, created_at
			FROM custom_rules`,
		`DROP TABLE custom_rules`,
		`ALTER TABLE custom_rules_m7 RENAME TO custom_rules`,
	}
	for _, q := range steps {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("重建 custom_rules: %w", err)
		}
	}
	return nil
}

// rebuildHopStreamsM7 把 rtp_hop_streams 主键加上 (project, env)，让不同环境
// 的同名 hop 跳流各自聚合。列定义与 M3 表保持一致，避免迁移丢字段。
func rebuildHopStreamsM7(tx *sql.Tx) error {
	pk, err := pkColumns(tx, "rtp_hop_streams")
	if err != nil {
		return fmt.Errorf("读取 rtp_hop_streams 主键: %w", err)
	}
	want := []string{"project", "env", "hop", "src_ip", "src_port", "dst_ip", "dst_port", "ssrc"}
	if sameCols(pk, want) {
		return nil
	}
	// 列白名单：CREATE TABLE 与 INSERT SELECT 的列必须成对出现；
	// rtp_hop_streams 将来新增列时必须同步加到这两处，否则重建会静默丢列。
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
