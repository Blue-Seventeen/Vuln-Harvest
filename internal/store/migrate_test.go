package store

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

// TestMigrateRollsBackOnBrokenSchema 证明 Migrate 的事务真的有效：一份故意写坏的 schema
// （先建一张表，再一句语法错误）必须让整个迁移**什么都不留下**。
//
// 这是 Finding 4 里"没有事务"那一半的守卫。没有事务时，失败会留下一个只建了一半、没有
// schema_version 的库，而启动闸门 RequireSchema 会永远拒绝它，给出一句照做也没用的建议
// （"run vhk serve once"——再跑一次还是同一个半截库）。
//
// 坏 SQL 通过 migrateSchema 的 schema 参数注入，不改真实 schema 文件。
func TestMigrateRollsBackOnBrokenSchema(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// 前半段是合法 DDL（会真的建出表），最后一句是语法错误。
	const broken = `CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS half_migrated (id INTEGER PRIMARY KEY);
CREATE TABLE oops (;`
	err = migrateSchema(db, broken)
	if err == nil {
		t.Fatal("a schema with a syntax error migrated successfully")
	}
	if !strings.Contains(err.Error(), "apply schema v1") {
		t.Errorf("the error must say which step failed, got: %v", err)
	}

	// 关键断言：一行表都不许留下（含 meta —— 它是在坏语句之前建的）。
	if n := countTables(t, db); n != 0 {
		names := tableNames(t, db)
		t.Fatalf("a failed migration left %d table(s) behind (%s): the transaction did not roll back", n, strings.Join(names, ", "))
	}
	// 版本也不许留下：留下它就是"半迁移"的标记。
	var version string
	err = db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
	if err == nil {
		t.Fatalf("a failed migration recorded schema_version=%q", version)
	} else if !strings.Contains(err.Error(), "no such table") {
		t.Fatalf("unexpected error looking for meta: %v", err)
	}

	// 坏 schema 之后，正常的 Migrate 仍然要能把这个库建好（证明失败没有留下任何残余状态）。
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate after a failed attempt: %v", err)
	}
	assertSchema(t, db)
}

// TestMigrateAcceptsSemicolonsInLiteralsAndComments 钉住"不再按 ';' 切分"这件事。
//
// 旧实现 strings.Split(schema, ";") 会让字符串字面量里的 ';' 把语句劈成两半（硬失败），
// 让注释里的 ';' 把注释尾巴当成一条语句执行（静默执行不存在的东西），并且让触发器体
// （必然含 ';'）无法表达。单条 Exec 之后，SQLite 自己按语法切分，这三种都能过。
func TestMigrateAcceptsSemicolonsInLiteralsAndComments(t *testing.T) {
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	const schema = `CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
-- 注释里带分号；以前这一句会把注释尾巴当成一条语句去执行
CREATE TABLE IF NOT EXISTS proof (
    body TEXT NOT NULL DEFAULT 'a;b',
    note TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS proof_trigger
BEFORE UPDATE ON proof
WHEN new.note = ''
BEGIN SELECT RAISE(ABORT, 'no note; refusing'); END;`
	if err := migrateSchema(db, schema); err != nil {
		t.Fatalf("a schema with semicolons in a literal, a comment and a trigger body must apply: %v", err)
	}

	if _, err := db.Exec(`INSERT INTO proof(note) VALUES('x')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var body string
	if err := db.QueryRow(`SELECT body FROM proof`).Scan(&body); err != nil {
		t.Fatalf("read the default: %v", err)
	}
	if body != "a;b" {
		t.Fatalf("body = %q, want the literal default %q (the splitter broke the literal)", body, "a;b")
	}
	// 触发器体里的 ';' 之后必须还是一条完整语句：这条 UPDATE 应当被触发器拒绝。
	if _, err := db.Exec(`UPDATE proof SET note=''`); err == nil {
		t.Fatal("the trigger whose body contains a ';' did not fire: the body was split apart")
	} else if !strings.Contains(err.Error(), "no note") {
		t.Fatalf("the trigger's own message must survive the split, got: %v", err)
	}
}

// TestMigrateRefusesADatabaseFromBeforeTheNewColumns 覆盖"CREATE TABLE IF NOT EXISTS 不会补列"
// 这个坑：一个早于本次 schema 的库会一路"迁移成功"（版本还是 1、表都在），直到第一次 INSERT
// 才报一句 no such column。Migrate 在版本写入之后显式核对列，把问题说在启动路径上。
func TestMigrateRefusesADatabaseFromBeforeTheNewColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	// 手工造一张"旧版"request 表：除了这次新加的 request_line / scheme_captured，别的都在。
	const oldRequest = `CREATE TABLE request (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL,
    source       TEXT NOT NULL,
    method       TEXT NOT NULL,
    scheme       TEXT NOT NULL DEFAULT '',
    host_key     TEXT NOT NULL,
    path         TEXT NOT NULL,
    query_keys   TEXT NOT NULL DEFAULT '',
    url_raw      TEXT NOT NULL,
    req_headers  TEXT NOT NULL DEFAULT '',
    req_body     BLOB,
    resp_status  INTEGER NOT NULL DEFAULT 0,
    resp_headers TEXT NOT NULL DEFAULT '',
    resp_body    BLOB,
    dedup_key    TEXT NOT NULL,
    hit_count    INTEGER NOT NULL DEFAULT 1,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    raw_ref      TEXT NOT NULL DEFAULT ''
)`
	if _, err := db.Exec(oldRequest); err != nil {
		t.Fatalf("create the old request table: %v", err)
	}

	err = Migrate(db)
	if err == nil {
		t.Fatal("Migrate accepted a database whose request table predates the current schema")
	}
	for _, want := range []string{"request.request_line", "delete the data directory", "vhk serve"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q must mention %q", err, want)
		}
	}
}

// countTables 数当前库里用户表的数量。
func countTables(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'`).Scan(&n); err != nil {
		t.Fatalf("count tables: %v", err)
	}
	return n
}

// tableNames 返回当前库里的表名，用于失败时的错误信息。
func tableNames(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		names = append(names, name)
	}
	return names
}
