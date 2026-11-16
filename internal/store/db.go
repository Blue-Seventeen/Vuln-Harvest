package store

import (
	"database/sql"
	_ "embed"
	"fmt"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed schema_v1.sql
var schemaV1 string

// pragmaDSN 是挂在数据库文件路径后面的连接级 PRAGMA 参数串。
//
// 拼写已用 pinned 的 modernc.org/sqlite v1.62.0 实测（路径含空格、中文、反斜杠均通过），
// 完整 DSN 形式即 <dbPath> + pragmaDSN：
//
//	?_busy_timeout=5000&_auto_vacuum=FULL&_pragma=secure_delete(1)&_foreign_keys=1&_journal_mode=WAL
//
// 混用 shorthand 键与 _pragma（secure_delete 没有 shorthand 键），理由见 dsn 的注释。
const pragmaDSN = "?_busy_timeout=5000&_auto_vacuum=FULL&_pragma=secure_delete(1)&_foreign_keys=1&_journal_mode=WAL"

// dsn 返回带连接级 PRAGMA 的 DSN。
//
// PRAGMA 由驱动在**每条新连接**的构造器里应用（modernc.org/sqlite v1.62.0：
// conn.go 的 newConn → applyQueryParams），所以池里任何一条连接都带着这些设置，
// 不再依赖"Open 里对某一条池化连接 Exec 一次"——那样连接一旦被回收，新连接就没有
// secure_delete / foreign_keys，REFERENCES ... ON DELETE CASCADE 会静默失效。
//
// 两个理由决定了上面 pragmaDSN 的写法：
//  1. 顺序：驱动按固定次序应用——_busy_timeout 与 _auto_vacuum 最先，然后 _pragma 列表，
//     再 _foreign_keys，最后 _journal_mode（见 driver.go 的 apply order）。因此
//     auto_vacuum=FULL 必定早于 journal_mode=WAL：切到 WAL 会先把文件头落盘，之后再设
//     auto_vacuum 就不写进文件头，新库会一直读回 NONE(0)。若五个全写成 _pragma，书写
//     顺序不起作用——驱动会把 _pragma 值按字典序排序后执行（sqlite.go 的
//     applyQueryParams），auto_vacuum 早于 journal_mode 只是字母序的巧合。
//  2. 校验：shorthand 键的值会被驱动校验，拼错直接让连接失败；_pragma 的值原样执行，
//     拼错会被 SQLite 当未知 PRAGMA 静默忽略。
func dsn(dbPath string) string {
	return dbPath + pragmaDSN
}

// Open 打开数据库。连接级 PRAGMA 全部通过 DSN 下发，由驱动在每条新连接上应用；
// auto_vacuum 仍须早于建表，而它早于 journal_mode 也由驱动的应用次序保证。
func Open(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	// 单连接的唯一理由是快照一致性：WAL 下多条池化连接各自持有快照，交错读会看不到
	// 对方刚提交的写。PRAGMA 已不依赖这一点（它们由 DSN 在每条连接上应用）。
	db.SetMaxOpenConns(1)
	// Ping 逼出一条真实连接，让坏路径、坏 DSN 在这一步就失败；驱动自身的错误只报
	// "unable to open database file (14)"，不带文件名，所以这里补上路径。
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	return db, nil
}

// Migrate 建表并记录 schema 版本。可重复调用：DDL 全是 IF NOT EXISTS，
// 版本写入用 INSERT OR IGNORE，所以每次运行对同一个库重放都是安全的。
func Migrate(db *sql.DB) error {
	// 按 ';' 切开逐条执行，并不是为了让 v1 能跑：v1.62.0 的 Exec 会顺着语句尾部一路
	// 执行，整个文件一次 Exec 也能建出全部 5 表 3 索引（已实测）。保留切分是为了让
	// **将来的**迁移在语句体（触发器体、字符串字面量）里出现 ';' 时立刻带上语句序号
	// 报错，而不是被拆成两半、静默执行出半条语句。其前提是每个迁移文件的字面量与
	// 注释里都不含 ';'——当前 v1 没有这种情况。
	for i, stmt := range strings.Split(schemaV1, ";") {
		stmt = strings.TrimSpace(stmt)
		if stmt == "" {
			continue
		}
		if _, err := db.Exec(stmt); err != nil {
			return fmt.Errorf("apply schema v1 statement %d: %w", i+1, err)
		}
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', '1')`); err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	return nil
}
