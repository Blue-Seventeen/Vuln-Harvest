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

// Open 打开数据库并设置连接级 PRAGMA。
// 注意：auto_vacuum 只能在**还没有任何表、文件头尚未落盘**的新库上设定，
// 因此这里先设 PRAGMA、由调用方再执行 Migrate 建表，且 auto_vacuum 要排在
// journal_mode 之前（见下方注释）。
func Open(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	// 单连接：WAL 下多个池化连接会各自持有不同的快照，
	// 而连接级 PRAGMA（secure_delete/foreign_keys）也只对设置它的那条连接生效。
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		// auto_vacuum 必须排在 journal_mode 之前：把库切到 WAL 会先把文件头落盘，
		// 之后再设 auto_vacuum 就只留在本连接内、不写进文件头，新库会一直是 NONE(0)。
		// 实测顺序 journal_mode=WAL 在前时 PRAGMA auto_vacuum 读回 0。
		"PRAGMA auto_vacuum=FULL",
		"PRAGMA journal_mode=WAL",
		"PRAGMA secure_delete=ON",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("pragma %q: %w", p, err)
		}
	}
	return db, nil
}

// Migrate 建表并记录 schema 版本。可重复调用：DDL 全是 IF NOT EXISTS，
// 版本写入用 INSERT OR IGNORE，所以每次运行对同一个库重放都是安全的。
func Migrate(db *sql.DB) error {
	// schema_v1.sql 是一个文件多条语句，而 Exec 能否一次执行多条语句取决于驱动，
	// 不能假定 modernc.org/sqlite 会把整段文本逐条跑完，因此这里按 ';' 切开逐条执行。
	// 本 schema 的字符串字面量里不含 ';'，所以朴素切分在这里是正确的。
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
