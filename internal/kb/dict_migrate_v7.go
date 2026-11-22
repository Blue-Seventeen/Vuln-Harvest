// v6 → v7：给 `dict_value` 加 `last_hit_at`（最近一次实战命中的时刻）。
//
// # 为什么不等到做"时间衰减"时再加这一列
//
// 命中是**一次事件**，不记时间就永远补不回来。先落地"记录一次命中"、把时间存下来，衰减
// 那一步可以之后按需算——权重是派生值，什么时候开始用它都不需要再迁移。反过来先做衰减、
// 再加列，中间那段命中就永远没有时间，只能拿迁移时刻冒充，而那是个谎。
//
// # 空串表示"从没记录过命中"
//
// 不是 1970 年，也不是迁移时刻。存量数据的 `success_count` 全是 0（在此之前产品里没有任何
// 地方会写它），所以空串在这里既诚实又不会让将来的衰减把整库当成"很久以前"。
//
// 幂等：列已经在就只补建表。重跑迁移不该因为"没有这一列"而失败——v5→v6 那条踩过。
package kb

import "fmt"

func (d *DictDB) upgradeV6ToV7() error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("kb: begin v6→v7 migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var hasColumn bool
	rows, err := tx.Query(`SELECT name FROM pragma_table_info('dict_value')`)
	if err != nil {
		return fmt.Errorf("kb: v6→v7 read columns: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("kb: v6→v7 scan column: %w", err)
		}
		if name == "last_hit_at" {
			hasColumn = true
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("kb: v6→v7 read columns: %w", err)
	}
	rows.Close()

	if !hasColumn {
		// 默认空串、NOT NULL：SQLite 不允许 ALTER 加无默认值的 NOT NULL 列，而空串正好就是
		// "从没命中过"的表达。
		if _, err := tx.Exec(
			`ALTER TABLE dict_value ADD COLUMN last_hit_at TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("kb: v6→v7 add last_hit_at: %w", err)
		}
	}
	// 补建表：这个文件被跳过的历史教训（migrate 直接调迁移函数、没先跑 dictSchema）不再重演。
	if _, err := tx.Exec(dictSchema); err != nil {
		return fmt.Errorf("kb: v6→v7 create tables: %w", err)
	}
	return tx.Commit()
}
