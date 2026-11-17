package store

import (
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

//go:embed schema_v1.sql
var schemaV1 string

// schemaVersion 是当前 schema 版本。
//
// Migrate 写它、RequireSchema 校验它：两处共用同一个常量，否则"写进去的版本"与"要求的版本"
// 会各自漂，而漂了没有任何编译错误。
const schemaVersion = "1"

// pragmaParams 是不带前导 '?' 的 PRAGMA 参数串，两条 DSN 构造共用。
//
// 拼写已用 pinned 的 modernc.org/sqlite v1.62.0 实测（路径含空格、中文、反斜杠均通过），
// 完整 DSN 形式即 <dbPath> + pragmaDSN：
//
//	?_busy_timeout=5000&_auto_vacuum=FULL&_pragma=secure_delete(1)&_foreign_keys=1&_journal_mode=WAL
//
// 混用 shorthand 键与 _pragma（secure_delete 没有 shorthand 键），理由见 dsn 的注释。
const pragmaParams = "_busy_timeout=5000&_auto_vacuum=FULL&_pragma=secure_delete(1)&_foreign_keys=1&_journal_mode=WAL"

// pragmaDSN 是 pragmaParams 直接挂在数据库路径后面的形态。
const pragmaDSN = "?" + pragmaParams

// dsn 返回带连接级 PRAGMA 的 DSN。
//
// PRAGMA 由驱动在**每条新连接**的构造器里应用（modernc.org/sqlite v1.62.0：
// conn.go 的 newConn → applyQueryParams），所以池里任何一条连接都带着这些设置，
// 不再依赖"Open 里对某一条池化连接 Exec 一次"——那样连接一旦被回收，新连接就没有
// secure_delete / foreign_keys，REFERENCES ... ON DELETE CASCADE 会静默失效。
//
// 两个理由决定了上面 pragmaParams 的写法：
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
//
// 路径不存在时 Open 会**创建**一个新库。需要"只打开已存在的库"的调用方用 OpenExisting。
func Open(dbPath string) (*sql.DB, error) {
	return open(dbPath, dsn(dbPath))
}

// OpenExisting 打开一个**必须已经存在**的数据库，且不允许驱动创建它。
//
// 差别只在 DSN：`file:` 前缀让 SQLite 自己解析 `mode=rw`（驱动总是以 SQLITE_OPEN_URI 打开，
// 见 pinned 驱动 conn.go 的 newConn），于是缺失的文件不会被创建，而是直接 SQLITE_CANTOPEN。
// `vhk mcp` 用它，理由与 purge 相同：一个"只有表、没有数据"的空库会被当成健康的服务，
// 然后对任何查询都答"没有"——空库是最坏的一种错误信息，它看不出自己被骗了。
//
// 顺带关掉了"先 stat 再 Open"之间那个窗口：创建与否交给驱动决定，不由两次观察之间的
// 状态决定。注意 mode=rw 仍然可写，所以连接级 PRAGMA（含 journal_mode=WAL）照常生效；
// 只有 mode=ro 才会让这些 PRAGMA 在非 WAL 的库上把打开变成 SQLITE_READONLY。
func OpenExisting(dbPath string) (*sql.DB, error) {
	return open(dbPath, openExistingDSN(dbPath))
}

// openExistingDSN 构造"库必须已存在"的 DSN：file:<转义后的路径>?mode=rw + PRAGMA 串。
func openExistingDSN(dbPath string) string {
	return fileURI(dbPath, "mode=rw&"+pragmaParams)
}

// fileURI 把数据库路径编成 SQLite 的 `file:` URI。
//
// 路径必须**百分号转义**再拼进去：带 `file:` 前缀时 SQLite 会把它当 URI 解析，于是 `#`
// 会被当成 fragment 起点（`C:\work\build #3\data\vh.db` 在 Windows 上完全合法）、`%HH`
// 会被解码。未转义时那个路径会**截断成别的一个文件**，而 query 里的 mode=rw 也跟着失效——
// 于是"只打开已存在的库"恰好做成了它要防止的事：在别处新建一个空库。
// `Open` 的裸路径 DSN 不受影响，因为 SQLite 只在名字以 `file:` 开头时才按 URI 解析。
//
// 形状是 `file://` + 以 "/" 开头的转义路径 + "?" + query，**authority 段永远为空**。
// 两个前导斜杠缺一不可：
//   - 没有它，`file:C:/work/vh.db` 会被当成"相对路径 + 一个叫 C 的 authority"；
//   - 有了它但用 `file://C:/...`，`C:` 又会被解析成 authority 的主机名；
//   - UNC 路径（`\\server\share\vh.db`）转成斜杠后本身就以 "//" 开头，于是得到
//     `file:////server/share/vh.db`：authority 为空、路径是 `//server/share/vh.db`，
//     SQLite 在 Windows 上按 UNC 打开。旧写法 `file://server/share/vh.db` 会让 SQLite
//     把 "server" 当 authority 并直接报 `SQL logic error: invalid uri authority: server`，
//     于是 `vhk mcp` 拒绝一个存在且健康的网络共享库，而 `vhk serve`/`vhk purge` 接受的
//     是同一个文件（它们的 DSN 不带 `file:` 前缀，不按 URI 解析）。
//
// 五种形状（普通盘符、带空格、带 `#`、带 `%`、UNC 含 `\\localhost\share`）各有测试：
// TestFileURIIsAuthorityFree / TestOpenExistingResolvesTheIntendedFile / TestOpenExistingHandlesUNCPaths.
func fileURI(dbPath, query string) string {
	p := filepath.ToSlash(dbPath)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "file://" + (&url.URL{Path: p}).EscapedPath() + "?" + query
}

// open 是两条打开路径的公共部分：sql.Open + 单连接 + Ping 逼出真实连接。
func open(dbPath, dataSource string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dataSource)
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

// RequireSchemaAt 在一条**既不创建文件、也不下发 PRAGMA** 的连接上探测 schema 版本，
// 用来回答"这个库是不是我们的"。
//
// DSN 是 `file:<路径>?mode=rw`：mode=rw 保证缺失的文件不会被建出来（裸路径 DSN 会建），
// 而不下发 _journal_mode=WAL 保证我们不会把一个**要拒绝**的库改成 WAL——切 WAL 是对文件头的
// 持久变更（inspect.go 因为同样的理由不用 Open）。探测发生在"是否接受这个库"之前，
// 所以它一个字节都不能改，否则就成了"拒绝一个库的同时又改了它"。
//
// 实测（pinned 驱动）：mode=rw 且无 PRAGMA 的连接读回滚日志库与 WAL 库都不新建 -wal/-shm、
// 也不改文件头；而 mode=ro 的 URI 反而会在 WAL 库上留下 -shm/-wal，所以刻意不用它。
//
// 两道启动闸门必须对同一个库给同一个答案，所以这里除了版本，还做与 Migrate 完全相同的
// 列核对（同一段代码，同一条消息）：版本号停在 "1" 上的旧库会被两边一起拒。只比版本号的
// 后果是 `vhk mcp` 接受一个 `vhk serve` 会拒绝的库，然后在第一次读 request 时以
// "no such column: request_line" 的形式炸在运行期——两条入口，两种说法，还都不在启动时。
func RequireSchemaAt(dbPath string) error {
	db, err := open(dbPath, fileURI(dbPath, "mode=rw"))
	if err != nil {
		return fmt.Errorf("%w (run `vhk serve` once if this file is not ours)", err)
	}
	defer db.Close()
	if err := requireSchema(db); err != nil {
		return err
	}
	return requireRequestColumns(db)
}

// requireSchema 是 RequireSchemaAt 的探测本体，单独拆出来是为了让"读什么"与"怎么打开"分开。
func requireSchema(db *sql.DB) error {
	var version string
	err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("this database has no schema of ours (meta.schema_version is missing): " +
			"run `vhk serve` once to create it")
	}
	if err != nil {
		if strings.Contains(err.Error(), "no such table") {
			return errors.New("this database has no schema of ours (there is no meta table): " +
				"run `vhk serve` once to create it")
		}
		return fmt.Errorf("probe the database schema (run `vhk serve` once if this file is not ours): %w", err)
	}
	if version != schemaVersion {
		return fmt.Errorf("this database has schema version %q but this build understands %q: "+
			"run `vhk serve` once to migrate it", version, schemaVersion)
	}
	return nil
}

// Migrate 建表并记录 schema 版本。可重复调用：DDL 全是 IF NOT EXISTS，
// 版本写入用 INSERT OR IGNORE，所以每次运行对同一个库重放都是安全的。
//
// 整个 schema 文件是**一条 Exec**，且与版本写入在**同一个事务**里。以前是按 ';' 切开逐条
// Exec，那个切分器自己就是缺陷源：字符串字面量里的 ';' 会把它劈成两半（硬失败），注释里的
// ';' 会把注释尾巴当成一条语句执行（静默执行不存在的东西），触发器的 BEGIN…END 体里必然含
// ';'（于是触发器根本无法表达），而且没有事务——任何一条失败都留下一个只建了一半、没有
// schema_version 的库，重启后启动闸门永远拒绝它并给出一句照做也没用的建议。
//
// 单条 Exec 让 SQLite 自己按它的语法切分语句（实测 pinned 的 modernc.org/sqlite v1.62.0
// 会顺着文件一路执行完，含触发器体）；事务让"失败"等于"什么都没发生"。
//
// 迁移之后还有一步核对（requireRequestColumns）：CREATE TABLE IF NOT EXISTS 不会给已存在的
// 表补列，所以一个更早的库会"迁移成功"却在第一次 INSERT 才报 no such column。核对必须
// **在事务里、Commit 之前**：否则一个被拒绝的库已经被写过了（触发器、索引、schema_version
// 全都落了盘），而这个代码库别处都写着"绝不修改一个自己拒绝的库"。现在拒绝等于什么都没发生。
func Migrate(db *sql.DB) error {
	return migrateSchema(db, schemaV1, requiredRequestColumns)
}

// migrateSchema 应用一份 schema、写版本、核对必须存在的列，三步在同一个事务里。
//
// 两个参数都是给测试用的接缝：测试注入一份**故意写坏的** schema，证明失败时库还是空的
// （TestMigrateRollsBackOnBrokenSchema）；注入一份自造的 schema 时 requiredColumns 传 nil，
// 表示"这份夹具没有 request 表，不需要核对"（TestMigrateAcceptsSemicolonsInLiteralsAndComments）。
// 生产路径只有 Migrate 一个调用方，参数是内嵌的 schemaV1 与 requiredRequestColumns。
func migrateSchema(db *sql.DB, schema string, requiredColumns []string) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	// 提交成功后 Rollback 是空操作；这里只兜失败的路径。
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("apply schema v1: %w", err)
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)`, schemaVersion); err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	if err := requireColumns(tx, "request", requiredColumns); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

// requiredRequestColumns 是 schema v1 里 request 表的证据/派生列里"后加的"那几列的期望集合。
//
// 为什么要单独校验：CREATE TABLE IF NOT EXISTS 对**已经存在**的表什么都不做，它不会给旧表补列。
// 于是一个早于本次 schema 的库会一路"迁移成功"（版本还是 1、表都在），直到第一次 INSERT 才报
// 一句 no such column。那既不是可照做的错误，也把一个 schema 问题伪装成了导入问题。
//
// M1 尚未发布、没有任何需要保留的数据，所以处置就是删掉数据目录重建；但这句话必须在启动时
// 说，而不是等到用户导入了半天才出现。
//
// 版本号因此不需要动：两条闸门（Migrate 与 RequireSchemaAt）都跑这段核对，一个停在 "1" 上的
// 旧库会被两边以同一条消息拒绝。把版本号改成 "2" 更糟——旧库的 schema_version 还是 "1"，
// 而 Migrate 的 INSERT OR IGNORE 不会把它改成 2，于是"run vhk serve once to migrate it"的
// 建议永远做不到（正是发现 4 里被批评的那类建议）。
var requiredRequestColumns = []string{"url_raw", "request_line", "scheme_captured", "req_headers", "resp_headers"}

// rowsQuerier 是 *sql.DB 与 *sql.Tx 共有的那一条读方法：列核对既要在迁移事务里跑（Migrate），
// 也要在只读探测里跑（RequireSchemaAt），而这两处拿到的句柄类型不同。
type rowsQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// requireRequestColumns 用生产 schema 的列集合核对 request 表。
func requireRequestColumns(q rowsQuerier) error {
	return requireColumns(q, "request", requiredRequestColumns)
}

// requireColumns 核对 table 真的有 wanted 里的每一列；wanted 为空表示这份 schema 不归这里管
// （测试夹具），直接通过。
func requireColumns(q rowsQuerier, table string, wanted []string) error {
	if len(wanted) == 0 {
		return nil
	}
	rows, err := q.Query(`SELECT name FROM pragma_table_info('` + table + `')`)
	if err != nil {
		return fmt.Errorf("read %s columns: %w", table, err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("read %s columns: %w", table, err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read %s columns: %w", table, err)
	}
	// 先关闭再返回：连接池只有一条连接，别把游标留给下一条语句。
	rows.Close()

	for _, name := range wanted {
		if !have[name] {
			return fmt.Errorf("this database predates schema v1 (%s.%s is missing; "+
				"CREATE TABLE IF NOT EXISTS cannot add columns to an existing table): "+
				"delete the data directory and run `vhk serve` once to create a fresh database", table, name)
		}
	}
	return nil
}
