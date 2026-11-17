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
	err = migrateSchema(db, broken, nil)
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
	if err := migrateSchema(db, schema, nil); err != nil {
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

// preWave1Schema 是本次改动之前的 v1 schema（提交 4bafe1f），故意留在这里当夹具：
// 没有 request_line / scheme_captured，也没有 response_evidence_never_cleared 触发器。
// 它代表"一个真实存在过的旧数据目录"，而不是随手造的一张缺列的表。
const preWave1Schema = `CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO meta(key, value) VALUES('schema_version', '1');
CREATE TABLE run (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_kind  TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'running'
);
CREATE TABLE request (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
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
);
CREATE UNIQUE INDEX ux_request_dedup ON request(run_id, dedup_key);
CREATE INDEX ix_request_host ON request(host_key);`

// writePreWave1Database 在 path 上落一个"旧数据目录"形态的库，并返回它的打开句柄。
func writePreWave1Database(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(preWave1Schema); err != nil {
		t.Fatalf("create the pre-wave-1 schema: %v", err)
	}
	return db
}

// TestMigrateRefusesAnOldDatabaseWithoutTouchingIt 是 I3 的核心：**绝不修改一个自己拒绝的库**。
//
// 以前列核对排在 Commit 之后，于是一个被拒绝的旧库已经被写过了（触发器、索引、版本号都落了盘）。
// 现在核对在事务里、Commit 之前，拒绝等于什么都没发生——这个测试逐项对比迁移前后的结构。
func TestMigrateRefusesAnOldDatabaseWithoutTouchingIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	db := writePreWave1Database(t, path)

	err := Migrate(db)
	if err == nil {
		t.Fatal("Migrate accepted a database whose request table predates the current schema")
	}
	if !strings.Contains(err.Error(), "predates schema v1") {
		t.Errorf("the refusal %q must say the database predates schema v1", err)
	}
	// 消息必须点名一个**真的缺了**的列（pre-wave-1 的表没有 request_line 与 scheme_captured），
	// 而不是点一个它其实有的列——那会让人去改错东西。
	if !strings.Contains(err.Error(), "request.request_line is missing") &&
		!strings.Contains(err.Error(), "request.scheme_captured is missing") {
		t.Errorf("the refusal %q must name a column the old table actually lacks", err)
	}
	for _, want := range []string{"delete the data directory", "vhk serve"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %q must mention %q", err, want)
		}
	}

	// 拒绝之后，这个库必须和拒绝之前一模一样。
	if got := readSmallText(t, db, `SELECT value FROM meta WHERE key='schema_version'`); got != "1" {
		t.Fatalf("schema_version = %q, want the original \"1\" (a refused migration must not write)", got)
	}
	if n := readCount(t, db, `SELECT COUNT(*) FROM sqlite_master WHERE type='trigger'`); n != 0 {
		t.Fatalf("a refused migration created %d trigger(s); the schema must not be applied at all", n)
	}
	for _, name := range []string{"request_line", "scheme_captured"} {
		if n := readCount(t, db, `SELECT COUNT(*) FROM pragma_table_info('request') WHERE name=?`, name); n != 0 {
			t.Fatalf("a refused migration added request.%s", name)
		}
	}
	// 事务回滚之后表集合也不许变多：旧库本来只有 meta/run/request。
	if got := tableNames(t, db); len(got) != 3 {
		t.Fatalf("tables after a refused migration = %v, want the three the old database had", got)
	}
}

// TestBothStartupGatesAgreeOnAnOldDatabase 是 I4：两条入口必须对同一个库给同一个答案。
//
// 版本号停在 "1" 上的旧库以前会被 `vhk mcp`（RequireSchemaAt 只比版本）**接受**，然后第一次读
// request 才炸 "no such column: request_line"；而 `vhk serve`（Migrate）会拒绝同一个库。
// 现在两边跑同一段列核对，因此拒绝理由逐字相同；新库则两边都通过。
func TestBothStartupGatesAgreeOnAnOldDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	writePreWave1Database(t, path)

	migrateErr := Migrate(mustOpenForTest(t, path))
	gateErr := RequireSchemaAt(path)
	if migrateErr == nil || gateErr == nil {
		t.Fatalf("both gates must refuse an old database: Migrate=%v RequireSchemaAt=%v", migrateErr, gateErr)
	}
	if migrateErr.Error() != gateErr.Error() {
		t.Fatalf("the two gates disagree about the same database:\n  Migrate:        %v\n  RequireSchemaAt: %v",
			migrateErr, gateErr)
	}

	// 新库：两条闸门都通过，且 RequireSchemaAt 不留痕迹（沿用 TestRequireSchemaAtLeavesTheDatabaseAlone 的判据）。
	fresh := filepath.Join(t.TempDir(), "vh.db")
	created, err := Open(fresh)
	if err != nil {
		t.Fatalf("open fresh: %v", err)
	}
	if err := Migrate(created); err != nil {
		created.Close()
		t.Fatalf("migrate fresh: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatalf("close fresh: %v", err)
	}
	if err := RequireSchemaAt(fresh); err != nil {
		t.Fatalf("RequireSchemaAt rejected a fresh database: %v", err)
	}
}

// requestWithoutDedupKey 是"看起来像 v1、其实缺一列"的夹具：request 表有 request_line 与
// scheme_captured，却没有 dedup_key。它代表一种真实存在过的形状——清单只列"后加的那几列"时，
// 两条闸门对它的回答**不一致**（实测：RequireSchemaAt 接受，Migrate 在建唯一索引时以
// "no such column: dedup_key" 失败）。
const requestWithoutDedupKey = `CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO meta(key, value) VALUES('schema_version', '1');
CREATE TABLE run (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_kind  TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'running'
);
CREATE TABLE request (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id          INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    source          TEXT NOT NULL,
    method          TEXT NOT NULL,
    scheme          TEXT NOT NULL DEFAULT '',
    scheme_captured INTEGER NOT NULL DEFAULT 0,
    host_key        TEXT NOT NULL,
    path            TEXT NOT NULL,
    query_keys      TEXT NOT NULL DEFAULT '',
    url_raw         TEXT NOT NULL,
    request_line    TEXT NOT NULL DEFAULT '',
    req_headers     TEXT NOT NULL DEFAULT '',
    req_body        BLOB,
    resp_status     INTEGER NOT NULL DEFAULT 0,
    resp_headers    TEXT NOT NULL DEFAULT '',
    resp_body       BLOB,
    hit_count       INTEGER NOT NULL DEFAULT 1,
    first_seen      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    raw_ref         TEXT NOT NULL DEFAULT ''
);`

// TestTheMissingRequestTableIsTheOneClassNameGatesDifferOn 钉住 I-1 的第三类形状，也就是
// "两道闸门同一判定"这句话**刻意不成立**的那一类。
//
// 形状：meta 在（版本 1）、request 表整个不存在。Migrate 会把它补出来（CREATE TABLE IF NOT
// EXISTS 对缺失的表真的有效），所以它接受并修复；RequireSchemaAt 从不写库，只能报告"跑一次
// vhk serve 就能补上"——而这句话在这个形状上确实管用（这正是它与"delete the data directory"
// 的区别）。
//
// 以前两种形状（表不存在、表存在但缺列）都说成 "predates schema v1 → 删掉数据目录"，于是对
// 一个**可修复**的库给出了破坏性的建议；而注释里又写着两边"逐字同一条消息"。这条用例把真实
// 分工钉下来：可修复的那一类两边不同，且各自的补救都是能执行的那一句。
func TestTheMissingRequestTableIsTheOneClassNameGatesDifferOn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// meta 在、版本对，但没有任何数据表。
	if _, err := writer.Exec(`CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
		INSERT INTO meta(key, value) VALUES('schema_version', '1');`); err != nil {
		writer.Close()
		t.Fatalf("create the fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// 两个闸门的判定确实不同——这是刻意的那一类。
	gateErr := RequireSchemaAt(path)
	if gateErr == nil {
		t.Fatal("RequireSchemaAt accepted a database with no request table")
	}
	if !strings.Contains(gateErr.Error(), "has no request table") {
		t.Fatalf("the probe must say the table is missing rather than that the database predates v1, got %v", gateErr)
	}
	if !strings.Contains(gateErr.Error(), "run `vhk serve` once") {
		t.Fatalf("the remedy must be the one that works here (vhk serve creates the table), got %v", gateErr)
	}
	if strings.Contains(gateErr.Error(), "delete the data directory") {
		t.Fatalf("a repairable database must not be told to delete its data directory: %v", gateErr)
	}

	// Migrate 会修复它，并且修复之后两个闸门都接受。
	db := mustOpenForTest(t, path)
	if err := Migrate(db); err != nil {
		t.Fatalf("Migrate must repair a database whose tables are missing: %v", err)
	}
	assertSchema(t, db)
	if err := RequireSchemaAt(path); err != nil {
		t.Fatalf("after the repair both gates must accept the database: %v", err)
	}
}

// TestBothGatesRefuseARequestTableWithoutDedupKey 是 C1.2 的第一个反例被修好的证据。
//
// 以前 requiredRequestColumns 只列"后加的"五列，于是同一个库：RequireSchemaAt 接受
// （它不查 dedup_key），Migrate 拒绝（schema 里的 ux_request_dedup 建不出来）。两条入口给
// 两个答案，而那句"两道启动闸门必须对同一个库给同一个答案"就是假的。
//
// 现在清单是 request 表的**全部**列，且 Migrate 在写入之前先跑同一段核对，所以两边逐字同一条
// 消息——这里断言的就是"逐字相同"。
func TestBothGatesRefuseARequestTableWithoutDedupKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "no-dedup.db")
	writer, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := writer.Exec(requestWithoutDedupKey); err != nil {
		writer.Close()
		t.Fatalf("create the fixture: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := fileFingerprint(t, path)

	migrateErr := Migrate(mustOpenForTest(t, path))
	gateErr := RequireSchemaAt(path)
	if migrateErr == nil || gateErr == nil {
		t.Fatalf("both gates must refuse a request table without dedup_key: Migrate=%v RequireSchemaAt=%v",
			migrateErr, gateErr)
	}
	if !strings.Contains(gateErr.Error(), "request.dedup_key is missing") {
		t.Fatalf("RequireSchemaAt must name the missing column, got %v", gateErr)
	}
	if migrateErr.Error() != gateErr.Error() {
		t.Fatalf("the two gates disagree about the same database:\n  Migrate:         %v\n  RequireSchemaAt: %v",
			migrateErr, gateErr)
	}
	// 而被拒绝的库一个字节都不许变（这是 Migrate 的 pre-flight 带来的好处：它在写入之前拒绝）。
	if after := fileFingerprint(t, path); after != before {
		t.Fatalf("a refused migration rewrote the database: %s -> %s", before, after)
	}
}

// TestBothGatesRefuseAnUnknownSchemaVersion 是 C1.2 的第二个反例被修好的证据。
//
// 以前 schema_version = "0" 时：Migrate **接受**（INSERT OR IGNORE 什么都不写，它也不回头
// 核对），RequireSchemaAt 拒绝，而且给的补救是"run vhk serve once to migrate it"——那句话
// 永远做不到（再跑一次还是 0）。现在 Migrate 在事务里把版本读回来核对，两边都拒绝，且给出的
// 补救是能真正执行的（删掉数据目录重建）。
func TestBothGatesRefuseAnUnknownSchemaVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	created, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(created); err != nil {
		created.Close()
		t.Fatalf("migrate: %v", err)
	}
	if _, err := created.Exec(`UPDATE meta SET value='0' WHERE key='schema_version'`); err != nil {
		created.Close()
		t.Fatalf("rewrite the version: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	migrateErr := Migrate(mustOpenForTest(t, path))
	gateErr := RequireSchemaAt(path)
	if migrateErr == nil || gateErr == nil {
		t.Fatalf("both gates must refuse schema_version=\"0\": Migrate=%v RequireSchemaAt=%v", migrateErr, gateErr)
	}
	// 版本这一类也是"逐字同一条消息"：两个闸门共用 versionMismatch（以前两处各写一份，措辞不同）。
	if migrateErr.Error() != gateErr.Error() {
		t.Fatalf("the two gates word the same version mismatch differently:\n  Migrate:         %v\n  RequireSchemaAt: %v",
			migrateErr, gateErr)
	}
	for name, err := range map[string]error{"Migrate": migrateErr, "RequireSchemaAt": gateErr} {
		if !strings.Contains(err.Error(), `"0"`) {
			t.Errorf("%s: the refusal must quote the stored version, got %v", name, err)
		}
		// 照做也没用的建议比没有建议更糟：这条必须指向"删掉数据目录重建"。
		if !strings.Contains(err.Error(), "delete the data directory") {
			t.Errorf("%s: the remedy must be one that works, got %v", name, err)
		}
		if strings.Contains(err.Error(), "run `vhk serve` once to migrate it") {
			t.Errorf("%s: INSERT OR IGNORE cannot rewrite a version row, so this remedy is unusable: %v", name, err)
		}
	}
	// 版本行没有被 Migrate 悄悄留下一个"看起来迁移过"的状态。
	var version string
	check, err := OpenExisting(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer check.Close()
	if err := check.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		t.Fatalf("read version: %v", err)
	}
	if version != "0" {
		t.Fatalf("schema_version = %q, want the untouched \"0\"", version)
	}
}

// mustOpenForTest 打开一个已存在的库，失败即终止测试。
func mustOpenForTest(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open %q: %v", path, err)
	}
	t.Cleanup(func() { db.Close() })
	return db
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
