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
func fileURI(dbPath, query string) string {
	escaped := (&url.URL{Path: filepath.ToSlash(dbPath)}).EscapedPath()
	return "file:" + escaped + "?" + query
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
func RequireSchemaAt(dbPath string) error {
	db, err := open(dbPath, fileURI(dbPath, "mode=rw"))
	if err != nil {
		return fmt.Errorf("%w (run `vhk serve` once if this file is not ours)", err)
	}
	defer db.Close()
	return requireSchema(db)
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
	if _, err := db.Exec(`INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', ?)`, schemaVersion); err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	return nil
}
