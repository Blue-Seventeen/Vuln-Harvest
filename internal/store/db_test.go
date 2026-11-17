package store

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// assertPragmas 断言这条连接上的四个 PRAGMA 都是生效值。
// 对**新建连接**调用它才有意义：同一条设置过 PRAGMA 的连接读回来必然是自己设的值，
// 只有新连接读回同样的值才能证明这些 PRAGMA 是逐连接下发的。
func assertPragmas(t *testing.T, db *sql.DB) {
	t.Helper()
	var autoVacuum, secureDelete, foreignKeys int
	var journalMode string
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
		t.Fatalf("pragma auto_vacuum: %v", err)
	}
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if err := db.QueryRow("PRAGMA secure_delete").Scan(&secureDelete); err != nil {
		t.Fatalf("pragma secure_delete: %v", err)
	}
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("pragma foreign_keys: %v", err)
	}
	if autoVacuum != 1 {
		t.Fatalf("want auto_vacuum=FULL(1), got %d", autoVacuum)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("want journal_mode=wal, got %q", journalMode)
	}
	if secureDelete != 1 {
		t.Fatalf("want secure_delete=1, got %d", secureDelete)
	}
	if foreignKeys != 1 {
		t.Fatalf("want foreign_keys=1, got %d", foreignKeys)
	}
}

func TestNewDBUsesFullAutoVacuum(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want auto_vacuum=FULL(1), got %d", v)
	}
}

func TestSecureDeleteIsOn(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA secure_delete").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want secure_delete=1, got %d", v)
	}
}

// assertSchema 断言 schema 版本是本 build 写的那个，v2 的六张表都在，且 run 带 project_id。
//
// 版本号从常量读，不再写死 "1"：上一轮把版本升到 2 时，写死字面量的用例只会以一句
// "want schema_version=1, got \"2\"" 变红，看起来像迁移坏了，其实是被测对象换了。
func assertSchema(t *testing.T, db *sql.DB) {
	t.Helper()
	var version string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		t.Fatalf("schema_version: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("want schema_version=%s, got %q", schemaVersion, version)
	}
	for _, name := range []string{"meta", "project", "run", "request", "finding", "finding_event"} {
		var got string
		if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&got); err != nil {
			t.Fatalf("table %s missing: %v", name, err)
		}
	}
	if err := requireRunColumns(db); err != nil {
		t.Fatalf("run table is not the v2 shape: %v", err)
	}
	// 默认项目必须真的在：run 的 project_id 是 NOT NULL，一行为空的项目表等于"库建好了但没地方挂"。
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM project`).Scan(&n); err != nil {
		t.Fatalf("count projects: %v", err)
	}
	if n != 1 {
		t.Fatalf("default project rows = %d, want exactly 1 (Migrate creates 默认项目 on first start)", n)
	}
}

// TestMigrateIsIdempotentOnExistingDB 覆盖 resolution #5：同一路径重复 Open+Migrate
// 必须安全（后续任务每次运行都会重开同一个库），并且 v1 的 schema 真的落盘了。
// 三个检查面刻意分开，避免"同一条连接的读回值"冒充持久化：
//  1. 第一轮建完新库就关掉句柄；
//  2. 用**不带任何 DSN 参数**的连接读 auto_vacuum/journal_mode——那条连接不设任何
//     PRAGMA，读到的只能是文件里的状态；
//  3. 第二轮重开时在新连接上断言四个 PRAGMA，证明它们是逐连接下发的（Finding 1）。
func TestMigrateIsIdempotentOnExistingDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")

	db, err := Open(path)
	if err != nil {
		t.Fatalf("open #1: %v", err)
	}
	t.Cleanup(func() { db.Close() }) // 兜底：断言失败时句柄也关掉，否则 Windows 拒绝删 TempDir
	for i := 0; i < 2; i++ {         // 同一次打开内再重放一次
		if err := Migrate(db); err != nil {
			t.Fatalf("migrate #1.%d: %v", i+1, err)
		}
	}
	assertSchema(t, db)
	if err := db.Close(); err != nil {
		t.Fatalf("close #1: %v", err)
	}

	raw, err := sql.Open("sqlite", path) // 不带 pragma 参数：只能看到文件状态
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	t.Cleanup(func() { raw.Close() })
	var autoVacuum int
	var journalMode string
	if err := raw.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
		t.Fatalf("raw pragma auto_vacuum: %v", err)
	}
	if err := raw.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("raw pragma journal_mode: %v", err)
	}
	if autoVacuum != 1 {
		t.Fatalf("file header wants auto_vacuum=FULL(1), got %d", autoVacuum)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("file wants journal_mode=wal, got %q", journalMode)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("raw close: %v", err)
	}

	db2, err := Open(path) // 重开同一个库
	if err != nil {
		t.Fatalf("open #2: %v", err)
	}
	t.Cleanup(func() { db2.Close() })
	assertPragmas(t, db2) // 新连接上四个 PRAGMA 都必须生效
	for i := 0; i < 2; i++ {
		if err := Migrate(db2); err != nil {
			t.Fatalf("migrate #2.%d: %v", i+1, err)
		}
	}
	assertSchema(t, db2)
	if err := db2.Close(); err != nil {
		t.Fatalf("close #2: %v", err)
	}
}

// TestForeignKeysAreEnforced 证明外键真的在执行，而不只是 PRAGMA 报了个数：
// 先插一条合法的 run→request→finding 链作为正例，再插 run_id 不存在的 finding，
// 必须被外键拦住。schema_v1.sql 里每个 REFERENCES ... ON DELETE CASCADE 都依赖这一点。
func TestForeignKeysAreEnforced(t *testing.T) {
	db := openTestDB(t)

	// v2：run 必须挂在一个项目下。Migrate 建出了默认项目（id 1），这里显式用它。
	res, err := db.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at)
		VALUES(1, 'cidr', '10.0.0.0/30', '2026-01-01T00:00:00Z')`)
	if err != nil {
		t.Fatalf("insert run: %v", err)
	}
	runID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("run id: %v", err)
	}

	res, err = db.Exec(`INSERT INTO request(run_id, source, method, host_key, path, url_raw, dedup_key, first_seen, last_seen)
		VALUES(?, 'crawler', 'GET', 'example.com', '/', 'http://example.com/', 'k1', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, runID)
	if err != nil {
		t.Fatalf("insert request: %v", err)
	}
	requestID, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("request id: %v", err)
	}

	// 正例：合法引用链必须插入成功，否则下面的失败可能来自别的约束（NOT NULL 等）。
	if _, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, created_at, updated_at)
		VALUES(?, ?, 'sqli', '疑似注入', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, runID, requestID); err != nil {
		t.Fatalf("insert finding with valid chain: %v", err)
	}

	// 反例：run_id 不存在，必须报外键错误。
	_, err = db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, created_at, updated_at)
		VALUES(?, ?, 'sqli', '孤儿 finding', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, runID+1000, requestID)
	if err == nil {
		t.Fatal("want foreign key violation for unknown run_id, got nil")
	}
	if !strings.Contains(strings.ToUpper(err.Error()), "FOREIGN KEY") {
		t.Fatalf("want FOREIGN KEY constraint error, got %v", err)
	}

	// 反例：request_id 不存在同样必须被拦住（finding → request 也是一条 CASCADE 边）。
	_, err = db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, created_at, updated_at)
		VALUES(?, ?, 'sqli', '孤儿 finding', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`, runID, requestID+1000)
	if err == nil {
		t.Fatal("want foreign key violation for unknown request_id, got nil")
	}
	if !strings.Contains(strings.ToUpper(err.Error()), "FOREIGN KEY") {
		t.Fatalf("want FOREIGN KEY constraint error, got %v", err)
	}
}

// TestOpenExistingEscapesThePath `file:` 前缀让 SQLite 把整个 DSN 当 URI 解析，所以路径里的
// `#`（fragment 起点）与 `%HH` 必须被转义：未转义时 `C:\work\build #3\data\vh.db` 会在 `#`
// 处截断，打开的**是另一个文件**，而且 mode=rw 跟着失效——恰好做成了这个函数要防止的事。
func TestOpenExistingEscapesThePath(t *testing.T) {
	// 空格与 `#` 都是 Windows 上合法的目录名字符。
	dir := filepath.Join(t.TempDir(), "build #3", "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	dbPath := filepath.Join(dir, "vh.db")

	// 建库走 Open 的裸路径 DSN：不带 file: 前缀，SQLite 不按 URI 解析，所以它是对的。
	created, err := Open(dbPath)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := Migrate(created); err != nil {
		created.Close()
		t.Fatalf("migrate: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	again, err := OpenExisting(dbPath)
	if err != nil {
		t.Fatalf("OpenExisting on %q: %v", dbPath, err)
	}
	t.Cleanup(func() { again.Close() })

	// 唯一的判据：这条连接到底开着哪个文件。截断过的路径会在这里露馅。
	var seq int
	var name, resolved string
	if err := again.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &resolved); err != nil {
		t.Fatalf("PRAGMA database_list: %v", err)
	}
	if want, err := filepath.Abs(dbPath); err == nil && resolved != want {
		if resolved != dbPath {
			t.Fatalf("OpenExisting opened %q, want %q", resolved, want)
		}
	}
	assertSchema(t, again)

	// 同一目录下一个不存在的路径仍然必须被拒绝，而不是被创建。
	missing := filepath.Join(dir, "nope.db")
	if db, err := OpenExisting(missing); err == nil {
		db.Close()
		t.Fatal("OpenExisting created a missing database under a path with '#' and a space")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("OpenExisting created %q (stat error: %v)", missing, err)
	}
}

// TestOpenExistingDoesNotCreateTheFile 是"库必须已经存在"的结构性版本：
// 不是调用方先 stat 再决定，而是驱动**不能**创建它（SQLite 的 mode=rw）。
// 一个只有表没有数据的空库会被当成健康的服务，然后对任何查询都答"没有"。
func TestOpenExistingDoesNotCreateTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	db, err := OpenExisting(path)
	if err == nil {
		db.Close()
		t.Fatal("OpenExisting opened (and therefore created) a missing database")
	}
	if !strings.Contains(err.Error(), path) {
		t.Errorf("the error must name the path %q, got %v", path, err)
	}
	if _, statErr := os.Stat(path); !os.IsNotExist(statErr) {
		t.Fatalf("OpenExisting created %s (stat error: %v)", path, statErr)
	}
}

// TestOpenExistingKeepsTheConnectionPragmas file: 前缀换了 DSN 的形态，四个连接级 PRAGMA
// 必须跟着走到新连接上——否则 secure_delete / foreign_keys 会在"只打开已存在库"这条
// 路径上静默失效，而那条路径正是 MCP 用的。
func TestOpenExistingKeepsTheConnectionPragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vh.db")
	created, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(created); err != nil {
		created.Close()
		t.Fatalf("migrate: %v", err)
	}
	if err := created.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	again, err := OpenExisting(path)
	if err != nil {
		t.Fatalf("OpenExisting on an existing database: %v", err)
	}
	t.Cleanup(func() { again.Close() })
	assertPragmas(t, again)
	assertSchema(t, again)
}

// TestRequireSchemaAt 挡住"文件在、表不在"的库：空文件、手工放的空库、别人的 sqlite 库。
// 它给出的必须是能照做的一句话，因为调用方（vhk mcp）会把这句原样打给操作者。
func TestRequireSchemaAt(t *testing.T) {
	// 反例一：文件存在但一张表都没有。
	emptyPath := filepath.Join(t.TempDir(), "empty.db")
	emptyDB, err := Open(emptyPath)
	if err != nil {
		t.Fatalf("open empty: %v", err)
	}
	if err := emptyDB.Close(); err != nil {
		t.Fatalf("close empty: %v", err)
	}
	if err := RequireSchemaAt(emptyPath); err == nil {
		t.Fatal("RequireSchemaAt accepted a database with no schema")
	} else if !strings.Contains(err.Error(), "vhk serve") {
		t.Errorf("the refusal must name the remedy, got %q", err)
	}

	// 反例二：有表，但不是我们的（别人的 sqlite 库）。
	//
	// 文件先凭空建出来：openWithoutPragmas 的 DSN 是 file:…?mode=rw，它按契约**不创建**库，
	// 所以夹具必须自己把文件放好（一个 0 字节文件会被 SQLite 当成空白库，随后的 CREATE TABLE
	// 把它写成真正的库）。
	foreignPath := filepath.Join(t.TempDir(), "foreign.db")
	if err := os.WriteFile(foreignPath, nil, 0o600); err != nil {
		t.Fatalf("materialise the foreign database: %v", err)
	}
	foreignDB, err := openWithoutPragmas(foreignPath)
	if err != nil {
		t.Fatalf("open foreign: %v", err)
	}
	if _, err := foreignDB.Exec(`CREATE TABLE theirs(x)`); err != nil {
		foreignDB.Close()
		t.Fatalf("create foreign table: %v", err)
	}
	if err := foreignDB.Close(); err != nil {
		t.Fatalf("close foreign: %v", err)
	}
	if err := RequireSchemaAt(foreignPath); err == nil {
		t.Fatal("RequireSchemaAt accepted a database that is not ours")
	} else if !strings.Contains(err.Error(), "vhk serve") {
		t.Errorf("the foreign-database refusal must name the remedy, got %q", err)
	}

	// 反例三：文件不存在。拒绝，而且**不创建**它。
	missingPath := filepath.Join(t.TempDir(), "nope.db")
	if err := RequireSchemaAt(missingPath); err == nil {
		t.Fatal("RequireSchemaAt accepted a missing database")
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("RequireSchemaAt created %s (stat error: %v)", missingPath, err)
	}

	// 正例：迁移过的库。
	migratedPath := filepath.Join(t.TempDir(), "vh.db")
	migrated, err := Open(migratedPath)
	if err != nil {
		t.Fatalf("open migrated: %v", err)
	}
	if err := Migrate(migrated); err != nil {
		migrated.Close()
		t.Fatalf("migrate: %v", err)
	}
	if err := migrated.Close(); err != nil {
		t.Fatalf("close migrated: %v", err)
	}
	if err := RequireSchemaAt(migratedPath); err != nil {
		t.Fatalf("RequireSchemaAt rejected a migrated database: %v", err)
	}
}

// TestRequireSchemaAtLeavesTheDatabaseAlone 探测一个我们要**拒绝**的库时，一个字节都不能改。
//
// 这就是"不管用 OpenExisting 探"的理由：那条 DSN 会下发 _journal_mode=WAL，而切 WAL 是对
// 文件头的持久变更。判据是文件指纹（尺寸 + SHA-256）与"没有留下 -wal/-shm"，
// 而不是"读回来的日志模式还是 delete"——后者只能证明某一条连接看到了什么。
func TestRequireSchemaAtLeavesTheDatabaseAlone(t *testing.T) {
	// 回滚日志模式的"别人的库"：最容易被顺手改成 WAL 的那一种。
	// 文件先凭空建出来（openWithoutPragmas 的 mode=rw 不创建库）。
	foreignPath := filepath.Join(t.TempDir(), "theirs.db")
	if err := os.WriteFile(foreignPath, nil, 0o600); err != nil {
		t.Fatalf("materialise the foreign database: %v", err)
	}
	foreignDB, err := openWithoutPragmas(foreignPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := foreignDB.Exec(`CREATE TABLE theirs(x)`); err != nil {
		foreignDB.Close()
		t.Fatalf("create table: %v", err)
	}
	if err := foreignDB.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := fileFingerprint(t, foreignPath)

	if err := RequireSchemaAt(foreignPath); err == nil {
		t.Fatal("the probe accepted a database that is not ours")
	}
	if after := fileFingerprint(t, foreignPath); after != before {
		t.Fatalf("RequireSchemaAt modified the database it refused: %s -> %s", before, after)
	}
	assertNoSidecars(t, foreignPath)

	// 同一个判据用在**我们自己**的库上：探测通过，同样不留痕迹。
	ownPath := filepath.Join(t.TempDir(), "vh.db")
	own, err := Open(ownPath)
	if err != nil {
		t.Fatalf("open own: %v", err)
	}
	if err := Migrate(own); err != nil {
		own.Close()
		t.Fatalf("migrate: %v", err)
	}
	if err := own.Close(); err != nil {
		t.Fatalf("close own: %v", err)
	}
	beforeOwn := fileFingerprint(t, ownPath)
	if err := RequireSchemaAt(ownPath); err != nil {
		t.Fatalf("RequireSchemaAt rejected our own database: %v", err)
	}
	if after := fileFingerprint(t, ownPath); after != beforeOwn {
		t.Fatalf("RequireSchemaAt modified a database it accepted: %s -> %s", beforeOwn, after)
	}
	assertNoSidecars(t, ownPath)
}

// TestProbeSchemaOnCopyLeavesTheDatabaseAlone 是 C-1 在 store 层的对应物。
//
// 夹具是三种外来库里最贵的一种：WAL 模式、-wal 里还有未 checkpoint 的帧（写者死了）。直接
// 探测（RequireSchemaAt）会打开它，SQLite 在最后一条连接关闭时把 WAL 折回主库并删掉
// -wal/-shm——实测主库从 4096 字节变成 8192 字节、哈希改变。拒绝路径要同时说出"这不是我们
// 的库"和"没有动过它"，只有 ProbeSchemaOnCopy（在副本上探测）能让第二句为真。
func TestProbeSchemaOnCopyLeavesTheDatabaseAlone(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vh.db")

	// 造一个外来 WAL 库，并在连接还开着的时候把三个文件复制走（于是副本带着未 checkpoint 的 -wal）。
	src := filepath.Join(t.TempDir(), "vh.db")
	live, err := sql.Open("sqlite", src)
	if err != nil {
		t.Fatalf("open foreign db: %v", err)
	}
	live.SetMaxOpenConns(1)
	var mode string
	if err := live.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
		live.Close()
		t.Fatalf("switch to WAL: %v", err)
	}
	if _, err := live.Exec(`CREATE TABLE theirs(x TEXT)`); err != nil {
		live.Close()
		t.Fatalf("create table: %v", err)
	}
	if _, err := live.Exec(`INSERT INTO theirs(x) VALUES('evidence')`); err != nil {
		live.Close()
		t.Fatalf("insert: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(src + suffix)
		if err != nil {
			live.Close()
			t.Fatalf("read %s: %v", src+suffix, err)
		}
		if err := os.WriteFile(dbPath+suffix, b, 0o600); err != nil {
			live.Close()
			t.Fatalf("write %s: %v", dbPath+suffix, err)
		}
	}
	if err := live.Close(); err != nil {
		t.Fatalf("close fixture writer: %v", err)
	}
	if _, err := os.Stat(dbPath + "-wal"); err != nil {
		t.Fatalf("fixture: the pending -wal is missing (%v)", err)
	}

	before := []string{
		fileFingerprint(t, dbPath),
		fileFingerprint(t, dbPath+"-wal"),
		fileFingerprint(t, dbPath+"-shm"),
	}
	if err := ProbeSchemaOnCopy(dbPath); err == nil {
		t.Fatal("ProbeSchemaOnCopy accepted a database with no meta table")
	} else if !strings.Contains(err.Error(), "no schema of ours") {
		t.Fatalf("the refusal must say this database is not ours, got %v", err)
	}
	after := []string{
		fileFingerprint(t, dbPath),
		fileFingerprint(t, dbPath+"-wal"),
		fileFingerprint(t, dbPath+"-shm"),
	}
	for i, name := range []string{"vh.db", "vh.db-wal", "vh.db-shm"} {
		if before[i] != after[i] {
			t.Fatalf("%s changed while probing a copy: %s -> %s", name, before[i], after[i])
		}
	}
}

// TestProbeErrorNamesTheRealDatabase 钉住一条可用性要求：探测失败的消息必须点名**真实**的库，
// 而不是那个临时副本。用户没法对一个 <tmp>\vhk-schema-probe-… 目录做任何事。
func TestProbeErrorNamesTheRealDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vh.db")
	// 一个不是 SQLite 的文件：复制会成功，探测在读第一张表时失败。
	if err := os.WriteFile(dbPath, []byte("this is not a database, it is twelve bytes of prose"), 0o600); err != nil {
		t.Fatalf("write the fixture: %v", err)
	}

	err := ProbeSchemaOnCopy(dbPath)
	if err == nil {
		t.Fatal("ProbeSchemaOnCopy accepted a file that is not a SQLite database")
	}
	msg := err.Error()
	if !strings.Contains(msg, dbPath) {
		t.Fatalf("the error must name the real database %q, got %q", dbPath, msg)
	}
	if strings.Contains(msg, "vhk-schema-probe-") {
		t.Fatalf("the error leaks the temporary copy's path, which the user cannot act on: %q", msg)
	}
	if !strings.Contains(msg, "never opened") {
		t.Fatalf("the error must still say the original was not opened: %q", msg)
	}

	// 快路（没有伴生文件 → immutable）也必须点名真实文件，且不许出现临时路径。
	fastMsg := ""
	if err := ProbeSchemaWithoutWriting(dbPath); err != nil {
		fastMsg = err.Error()
	} else {
		t.Fatal("ProbeSchemaWithoutWriting accepted a file that is not a SQLite database")
	}
	if !strings.Contains(fastMsg, dbPath) {
		t.Fatalf("the fast path's error must name the real database %q, got %q", dbPath, fastMsg)
	}
	if strings.Contains(fastMsg, "vhk-schema-probe-") {
		t.Fatalf("the fast path must not mention a temporary copy it never made: %q", fastMsg)
	}
}

// TestImmutableDSNWouldReadAStaleDatabase 把"为什么不用 mode=ro&immutable=1"钉成可重跑的测量。
//
// 形状：我们的库，主库文件里是合法的 v1，而 -wal 里有一条尚未 checkpoint 的
// `UPDATE meta SET value='0'`。那种库今天会被拒绝（闸门读 WAL，看到 0）。
//
// `mode=ro&immutable=1` 不看 WAL，只读主库 → 看到 v1 → **接受**。这就是"过期读把拒绝变成
// 接受"的那个方向，也是这条 DSN 被否决的唯一理由（它确实不改任何文件、也确实快）。谁将来
// 想用它换掉复制，先让这条用例红一次再决定。
func TestImmutableDSNWouldReadAStaleDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vh.db")

	// 造形状：先 checkpoint 出合法状态，再写一条只落在 WAL 里的降级。
	src := filepath.Join(t.TempDir(), "vh.db")
	writer, err := Open(src)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(writer); err != nil {
		writer.Close()
		t.Fatalf("migrate: %v", err)
	}
	if _, err := writer.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		writer.Close()
		t.Fatalf("checkpoint: %v", err)
	}
	if _, err := writer.Exec(`UPDATE meta SET value='0' WHERE key='schema_version'`); err != nil {
		writer.Close()
		t.Fatalf("downgrade: %v", err)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(src + suffix)
		if err != nil {
			writer.Close()
			t.Fatalf("read %s: %v", src+suffix, err)
		}
		if err := os.WriteFile(dbPath+suffix, b, 0o600); err != nil {
			writer.Close()
			t.Fatalf("write %s: %v", dbPath+suffix, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// immutable=1：只看主库，于是看到的是旧的 v1。
	dsn, err := fileURI(dbPath, "mode=ro&immutable=1")
	if err != nil {
		t.Fatalf("fileURI: %v", err)
	}
	stale, err := open(dbPath, dsn)
	if err != nil {
		t.Fatalf("open immutable: %v", err)
	}
	var version string
	if err := stale.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		stale.Close()
		t.Fatalf("read meta over the immutable connection: %v", err)
	}
	if err := stale.Close(); err != nil {
		t.Fatalf("close immutable: %v", err)
	}
	// 主库文件里的版本必须是**本 build 写的那个**，WAL 里是 "0"：要证明的是"immutable 读不到 WAL"，
	// 所以两个值必须不同，而且验的是"它读到了主库那份"。
	if version != schemaVersion {
		t.Fatalf("the immutable connection read version %q; this test exists because it reads the stale "+
			"value %q while the WAL holds \"0\" — if that changed, re-measure before trusting it",
			version, schemaVersion)
	}

	// 今天的探测读 WAL，拒绝它。RequireSchemaAt 会顺手 checkpoint 这份夹具（它打开的是原件），
	// 所以放在最后一步。
	gateErr := RequireSchemaAt(dbPath)
	if gateErr == nil {
		t.Fatal("RequireSchemaAt accepted a database whose committed schema_version is 0")
	}
	if !strings.Contains(gateErr.Error(), `"0"`) {
		t.Fatalf("the refusal must quote the version it read, got %v", gateErr)
	}
}

// ---------------------------------------------------------------- 条件 1 与条件 2
//
// 下面三条把"快路只在没有伴生文件时成立"从注释变成测试。它们看的不只是结论，还有**结论是怎么
// 得出的**：给 probeRoute 装一个记录器，断言这次探测实际走了哪条路。

// routeRecorder 装上 probeRoute / probeAfterRead / probeBetweenCopies 钩子，测试结束时
// （t.Cleanup）恢复成 nil，所以别的用例不会被这些钩子影响。
func routeRecorder(t *testing.T) *[]string {
	t.Helper()
	routes := new([]string)
	oldRoute, oldAfter, oldBetween := probeRoute, probeAfterRead, probeBetweenCopies
	probeRoute = func(route string) { *routes = append(*routes, route) }
	t.Cleanup(func() { probeRoute, probeAfterRead, probeBetweenCopies = oldRoute, oldAfter, oldBetween })
	return routes
}

// buildShapeD 造形状 D：我们的库，主库里是合法的 v1，`-wal` 里是一条尚未 checkpoint 的
// `UPDATE meta SET value='0'`。
func buildShapeD(t *testing.T, dst string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "vh.db")
	writer, err := Open(src)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(writer); err != nil {
		writer.Close()
		t.Fatalf("migrate: %v", err)
	}
	if _, err := writer.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		writer.Close()
		t.Fatalf("checkpoint: %v", err)
	}
	if _, err := writer.Exec(`UPDATE meta SET value='0' WHERE key='schema_version'`); err != nil {
		writer.Close()
		t.Fatalf("downgrade: %v", err)
	}
	copyTriple(t, src, dst, writer)
}

// buildShapeE 造形状 E：我们的库，主库文件里还没有 meta，schema 全在 `-wal` 里
// （`vhk serve` 建完库立刻崩溃）。
func buildShapeE(t *testing.T, dst string) {
	t.Helper()
	src := filepath.Join(t.TempDir(), "vh.db")
	writer, err := Open(src)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(writer); err != nil {
		writer.Close()
		t.Fatalf("migrate: %v", err)
	}
	copyTriple(t, src, dst, writer) // 不 checkpoint：schema 与版本都还在 WAL 里
}

// copyTriple 在连接还开着（或已关闭）时把 db 与伴生文件按当前状态复制到 dst。
func copyTriple(t *testing.T, src, dst string, writer *sql.DB) {
	t.Helper()
	for _, suffix := range []string{"", "-wal", "-shm"} {
		b, err := os.ReadFile(src + suffix)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			writer.Close()
			t.Fatalf("read %s: %v", src+suffix, err)
		}
		if err := os.WriteFile(dst+suffix, b, 0o600); err != nil {
			writer.Close()
			t.Fatalf("write %s: %v", dst+suffix, err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

// TestConditionalProbePicksTheCopyWhenAWALExists 是**条件 2**：有 -wal 时必须走复制，
// 并且给出与今天相同的判定（D → 拒绝，E → 接受）。
//
// 它挡的是"把规则简化成总是用 immutable"：那样 D 会被**接受**（读到主库里的旧 v1），
// E 会被**拒绝**（读不到 WAL 里的 schema），两条都会红。
func TestConditionalProbePicksTheCopyWhenAWALExists(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T, dst string)
		want  string // "refuse" / "accept"
	}{
		{"D main=v1, WAL says 0", buildShapeD, "refuse"},
		{"E main empty, WAL holds the schema", buildShapeE, "accept"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			routes := routeRecorder(t)
			dbPath := filepath.Join(t.TempDir(), "vh.db")
			c.build(t, dbPath)

			err := ProbeSchemaWithoutWriting(dbPath)
			if c.want == "refuse" && err == nil {
				t.Fatalf("a database whose committed state is invalid must be refused")
			}
			if c.want == "accept" && err != nil {
				t.Fatalf("a healthy database whose schema lives in its -wal must be accepted, got %v", err)
			}
			if len(*routes) != 1 || (*routes)[0] != "copy" {
				t.Fatalf("with a -wal present the probe must take the copy path and nothing else, took %v", *routes)
			}
		})
	}
}

// newCleanDB 造一个已经 checkpoint、并且**干净关闭**的库：干净关闭会让 SQLite 删掉 -wal/-shm，
// 所以返回的路径旁边没有伴生文件——正是快路（immutable）成立的那个状态。
func newCleanDB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vh.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := Migrate(db); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		db.Close()
		t.Fatalf("checkpoint: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return path
}

// copyMainOnly 只复制主库文件（调用方保证源库旁边没有伴生文件）。
func copyMainOnly(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
}

// TestConditionalProbeDiscardsAVerdictIfASidecarAppears 是**条件 1**：判决做两次，第二次必须赢。
//
// 手法：钩子在 immutable 读完、第二次 stat 之前，用一个**保持打开**的第二条连接写一条
// `UPDATE meta SET value='0'`——于是 WAL 在探测过程中出现。第一次（immutable）读到的是主库里的
// v1，会"接受"；第二次 stat 看见 -wal，那次判决必须整体作废，改在副本上重做，最终结论是
// **拒绝**。
//
// 断言不只是"结论正确"，还有**结论来自哪条路**（routes == [immutable, copy after an
// immutable read]）：靠错误路线碰巧得到正确答案，在下一个输入上就是错的。
func TestConditionalProbeDiscardsAVerdictIfASidecarAppears(t *testing.T) {
	routes := routeRecorder(t)

	// 干净的起点：合法的 v1，已经 checkpoint 并干净关闭，旁边没有伴生文件。
	dbPath := filepath.Join(t.TempDir(), "vh.db")
	copyMainOnly(t, newCleanDB(t), dbPath)
	if snap, err := snapshotProbeFiles(dbPath); err != nil || snap.anySidecar() {
		t.Fatalf("the fixture must start with no sidecars (err=%v)", err)
	}

	// 时间窗：immutable 已经读完、第二次 stat 还没做。这条连接一直开着。
	var intruder *sql.DB
	probeAfterRead = func() {
		conn, err := Open(dbPath) // 我们的 DSN：会建出 -wal/-shm
		if err != nil {
			t.Errorf("the intruder connection could not open: %v", err)
			return
		}
		if _, err := conn.Exec(`UPDATE meta SET value='0' WHERE key='schema_version'`); err != nil {
			t.Errorf("the intruder could not downgrade the version: %v", err)
		}
		intruder = conn
	}
	t.Cleanup(func() {
		if intruder != nil {
			intruder.Close()
		}
	})

	err := ProbeSchemaWithoutWriting(dbPath)
	if err == nil {
		t.Fatalf("the verdict formed before the -wal appeared must be discarded; the committed state is " +
			"invalid, so the answer is a refusal")
	}
	if !strings.Contains(err.Error(), `"0"`) {
		t.Fatalf("the final refusal must come from the copy (which reads the -wal) and quote version 0, got %v", err)
	}
	want := []string{"immutable", "copy after an immutable read"}
	if len(*routes) != len(want) || (*routes)[0] != want[0] || (*routes)[1] != want[1] {
		t.Fatalf("expected the probe to abandon the immutable verdict and redo the check on a copy, routes = %v", *routes)
	}
}

// TestProbeSchemaCopyFailureIsExplicitAndLeavesTheFileAlone 是复制路径的失败分支：复制都做不
// 出来时必须**显式报错**，不许回退到"打开原件探测"。
//
// 夹具：`vh.db` 是真的库文件，而 `vh.db-wal` 是一个**目录**。伴生文件存在 → 走复制 →
// 复制 -wal 失败 → 报错。
func TestProbeSchemaCopyFailureIsExplicitAndLeavesTheFileAlone(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vh.db")
	copyMainOnly(t, newCleanDB(t), dbPath)
	if err := os.Mkdir(dbPath+"-wal", 0o755); err != nil {
		t.Fatalf("make vh.db-wal a directory: %v", err)
	}
	before := fileFingerprint(t, dbPath)

	err := ProbeSchemaWithoutWriting(dbPath)
	if err == nil {
		t.Fatal("a probe that cannot read the database must fail, not answer")
	}
	if !strings.Contains(err.Error(), "copying") || !strings.Contains(err.Error(), "-wal") {
		t.Fatalf("the error must say the copy failed, got %v", err)
	}
	if !strings.Contains(err.Error(), "refusing to open the original") {
		t.Fatalf("the error must say it refused instead of opening the original, got %v", err)
	}
	if after := fileFingerprint(t, dbPath); after != before {
		t.Fatalf("the failed probe changed vh.db: %s -> %s", before, after)
	}
}

// fileFingerprint 是"这个文件没被改过"的判据：尺寸 + 内容哈希。
func fileFingerprint(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return fmt.Sprintf("%d bytes sha256=%x", len(b), sha256.Sum256(b))
}

// assertNoSidecars 断言探测没有留下 -wal/-shm：一个"只读意图"的连接不该创建文件。
func assertNoSidecars(t *testing.T, dbPath string) {
	t.Helper()
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
			t.Errorf("%s exists after the probe (stat error: %v); a read-only-intent probe must not create files",
				dbPath+suffix, err)
		}
	}
}

// checkpointInPlace 在**被探测的那个文件**上跑一次 wal_checkpoint(TRUNCATE)，并且**保持那条
// 连接打开**。
//
// 这是评审把 85–145 ms 的窗口填满时的那种写者：checkpoint 把 -wal 里的页折回主库（主库内容
// 变了），而连接还开着时 -wal 留在磁盘上、被截成 0 字节。于是"复制主库"发生在 checkpoint 之前、
// "复制伴生文件"发生在之后，副本 = 旧主库 + 一个空的 -wal —— 既不是 before 也不是 after。
func checkpointInPlace(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	conn, err := Open(dbPath)
	if err != nil {
		t.Errorf("the intruder connection could not open: %v", err)
		return nil
	}
	var busy, log, done int64
	if err := conn.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &done); err != nil {
		t.Errorf("the intruder could not checkpoint: %v", err)
	}
	if busy != 0 {
		t.Errorf("the fixture could not checkpoint (busy=%d log=%d done=%d)", busy, log, done)
	}
	return conn
}

// TestProbeSchemaCopyRefusesAMixedState 是"副本必须对应一个状态"的判据。
//
// 手法：复制主库之后、复制伴生文件之前（probeBetweenCopies 钩子），在被探测的文件上落一次
// wal_checkpoint(TRUNCATE)。副本于是变成"主库是 checkpoint 之前的、伴生文件是之后的"——
// 一份**既不是 before 也不是 after** 的数据库：形状 D（主库 v1、-wal 里 version=0）在它上面
// 读到 v1 并被**接受**，而真状态是拒绝。
//
// 判据：探测必须给出**真状态**的判决（拒绝，并点名版本 0），而不是那份混合副本的判决。
//
// 变异（把 probeOneCopy 里"再快照一次 + 比较"那一段删掉，即"复制完就探测"）：第一次尝试的
// 混合副本会被接受，本用例红。
func TestProbeSchemaCopyRefusesAMixedState(t *testing.T) {
	routes := routeRecorder(t)
	dbPath := filepath.Join(t.TempDir(), "vh.db")
	buildShapeD(t, dbPath) // 主库 v1，-wal 里是一条尚未 checkpoint 的 version=0
	if _, err := os.Stat(dbPath + "-wal"); err != nil {
		t.Fatalf("fixture: the pending -wal is missing (%v)", err)
	}

	injected := 0
	var intruder *sql.DB
	probeBetweenCopies = func() {
		injected++
		if injected == 1 {
			intruder = checkpointInPlace(t, dbPath)
		}
	}
	t.Cleanup(func() {
		if intruder != nil {
			intruder.Close()
		}
	})

	err := ProbeSchemaWithoutWriting(dbPath)
	if err == nil {
		t.Fatalf("the probe accepted a verdict taken from a copy that never corresponded to one " +
			"state: the file's real state is schema_version 0, which this build must refuse")
	}
	if !strings.Contains(err.Error(), `"0"`) {
		t.Fatalf("the refusal must come from the settled state (version 0), got %v", err)
	}
	if injected < 2 {
		t.Fatalf("the mixed copy was not abandoned: the probe made %d copy attempt(s)", injected)
	}
	if want := []string{"copy"}; len(*routes) != 1 || (*routes)[0] != want[0] {
		t.Fatalf("routes = %v, want %v", *routes, want)
	}
	// 改了文件的是夹具自己；探测本身仍然不写。这里只断言探测没有额外留下伴生文件之外的东西。
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("the database file disappeared: %v", err)
	}
}

// TestConditionalProbeNoticesAWriteThatLeavesNoSidecar 是快路复查的判据（Condition 1 的第二半）。
//
// 以前复查只看"有没有伴生文件"。一个**开→写→关**在窗口内完成的写者留下的不是 -wal 而是
// "没有 -wal"：SQLite 在最后一条连接关闭时把 WAL 折回主库并删掉 -wal/-shm。于是那次过期的
// 判决被留下来——主库已经变成 version=0，而判决还是"接受"。
//
// 判据：复查比的是主库与三个伴生文件的尺寸/mtime/身份/头部字节，所以这次写必须让快路的
// 判决作废，改在副本上重做，最终结论是拒绝。
//
// 变异（把复查改回"有没有伴生文件"）：写完之后旁边什么都没有，快路的"接受"被原样返回，
// 本用例红。
func TestConditionalProbeNoticesAWriteThatLeavesNoSidecar(t *testing.T) {
	routes := routeRecorder(t)

	dbPath := filepath.Join(t.TempDir(), "vh.db")
	copyMainOnly(t, newCleanDB(t), dbPath) // 合法的 v1、干净关闭、旁边没有伴生文件
	if snap, err := snapshotProbeFiles(dbPath); err != nil || snap.anySidecar() {
		t.Fatalf("the fixture must start with no sidecars (err=%v)", err)
	}

	probeAfterRead = func() {
		conn, err := Open(dbPath)
		if err != nil {
			t.Errorf("the intruder connection could not open: %v", err)
			return
		}
		if _, err := conn.Exec(`UPDATE meta SET value='0' WHERE key='schema_version'`); err != nil {
			t.Errorf("the intruder could not downgrade the version: %v", err)
		}
		// 关库：WAL 被折回主库，-wal/-shm 被删掉。复查时一个伴生文件都看不到。
		if err := conn.Close(); err != nil {
			t.Errorf("the intruder could not close: %v", err)
		}
	}
	t.Cleanup(func() { probeAfterRead = nil })

	err := ProbeSchemaWithoutWriting(dbPath)
	if err == nil {
		t.Fatal("the verdict formed before a complete open-write-close must be discarded: the committed " +
			"schema_version is now 0, so the answer is a refusal")
	}
	if !strings.Contains(err.Error(), `"0"`) {
		t.Fatalf("the final refusal must come from the settled state and quote version 0, got %v", err)
	}
	want := []string{"immutable", "copy after an immutable read"}
	if len(*routes) != len(want) || (*routes)[0] != want[0] || (*routes)[1] != want[1] {
		t.Fatalf("expected the probe to abandon the immutable verdict and redo the check on a copy, "+
			"routes = %v", *routes)
	}

	// 拒绝消息必须说这条路上真正发生的事：原件先被只读地读过一次，然后才在副本上探测。
	// "the original was never opened" 在**这条**路上是假的（直接走副本时才为真），而以前两条
	// 路共用同一句话——只钉了直接那条，所以没人红。
	if strings.Contains(err.Error(), "never opened") {
		t.Fatalf("the refusal claims the original was never opened, but this run read it in place "+
			"with mode=ro&immutable=1 before falling back to the copy: %v", err)
	}
	if !strings.Contains(err.Error(), "read-only in-place read") {
		t.Fatalf("the refusal must say what actually happened (a read-only in-place read, then a temporary "+
			"copy), got %v", err)
	}
}

// TestConditionalProbeResolvesSymlinksBeforeLookingForSidecars 钉住"伴生文件按名字找"的另一半。
//
// 一个名字是指向 vh.db 的符号链接时，它旁边并没有 link.db-wal：同一份文件因此在两个名字下
// 走两条不同的探测路（真名走复制、链接名走 immutable 快路），而两条路对同一个状态的判决可以
// 相反——形状 D 下真名拒绝、链接名接受。现在两个名字都先解析成真实路径，所以都走复制、都拒绝。
//
// 变异（去掉 resolveProbeTarget）：链接名走 immutable、读到主库里的 v1 并接受，本用例红。
func TestConditionalProbeResolvesSymlinksBeforeLookingForSidecars(t *testing.T) {
	routes := routeRecorder(t)
	dir := t.TempDir()
	realPath := filepath.Join(dir, "vh.db")
	buildShapeD(t, realPath) // 主库 v1，-wal 里 version=0：真状态是拒绝

	linkPath := filepath.Join(dir, "link.db")
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("this machine cannot create a symlink (%v); the sidecar-name rule stays unproved here", err)
	}

	for _, path := range []string{realPath, linkPath} {
		err := ProbeSchemaWithoutWriting(path)
		if err == nil {
			t.Fatalf("%s: accepted a database whose committed schema_version is 0 (the -wal says so); "+
				"a symlink must not send the probe down the fast path", path)
		}
		if !strings.Contains(err.Error(), `"0"`) {
			t.Fatalf("%s: the refusal must quote version 0, got %v", path, err)
		}
	}
	// 两个名字都必须走复制：链接背后那份文件的 -wal 只有解析之后才看得见。
	for i, route := range *routes {
		if route != "copy" {
			t.Fatalf("probe %d took the %q route; with a -wal present both names must copy, routes = %v",
				i, route, *routes)
		}
	}
	if len(*routes) != 2 {
		t.Fatalf("routes = %v, want two copy probes (one per name)", *routes)
	}
}
