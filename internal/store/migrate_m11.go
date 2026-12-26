package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// migrateM11 幂等执行 M11 库结构升级：kb_entries 扩展为统一的「诊断规则知识库」
// 表（支持 21 条内置规则覆盖、启停、自然语言字段），并创建 agent_components 表
// 与 idx_kb_proj_builtin 唯一索引。
// （M12：component_candidates 候选组件功能整体移除，本迁移不再重建该表——
// 旧库遗留的候选表由 migrateM12 统一 DROP。）
func migrateM11(db *sql.DB) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	addCols := []struct{ table, col, decl string }{
		{"kb_entries", "builtin_id", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "title", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "category", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "severity", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "problem", "INTEGER NOT NULL DEFAULT 1"},
		{"kb_entries", "enabled", "INTEGER NOT NULL DEFAULT 1"},
		{"kb_entries", "condition_text", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "explanation", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "advice", "TEXT NOT NULL DEFAULT ''"},
		{"kb_entries", "updated_at", "INTEGER NOT NULL DEFAULT 0"},
	}
	for _, c := range addCols {
		if _, err := tx.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", c.table, c.col, c.decl)); err != nil {
			if strings.Contains(err.Error(), "duplicate column") {
				continue
			}
			return fmt.Errorf("M11 加列 %s.%s: %w", c.table, c.col, err)
		}
	}

	if _, err := tx.Exec(schemaM11SQL); err != nil {
		return fmt.Errorf("M11 建表/索引: %w", err)
	}
	return tx.Commit()
}
