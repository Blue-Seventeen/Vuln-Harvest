package store

import (
	"bytes"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// schemaV2 是本 build 写入的 schema（v2：项目 + 批次两层，见 schema_v2.sql）。
//
//go:embed schema_v2.sql
var schemaV2 string

// schemaV1 是**上一版**的 schema，现在只作为升级夹具的定义留在这里：migrate_test.go 用它造一个
// 真实的 v1 库，再要求 Migrate 把它升到 v2（见 TestMigrateUpgradesAV1DatabaseInPlace）。
// 生产路径从不执行它——升级走的是 migrateSchema 里的加表/加列/挪字段，而不是重放 v1。
//
//go:embed schema_v1.sql
var schemaV1 string

// schemaVersion 是当前 schema 版本。
//
// Migrate 写它、RequireSchema 校验它：两处共用同一个常量，否则"写进去的版本"与"要求的版本"
// 会各自漂，而漂了没有任何编译错误。
//
// v2 是一个**可升级**的版本：v1 的库不再需要删掉重建，`vhk serve` 会在启动时把它升上来
// （见 migrateSchema 里那句 upgrade）。
const schemaVersion = "2"

// schemaPreviousVersion 是 Migrate 认得、并且**能升级**的上一个版本号。
//
// 只有它一个：更早的版本（"0"、或者没有任何 schema 行）没有可走的升级路径，两道闸门都拒绝，
// 拒绝文本由 versionMismatch 统一生成。把老版本号一个个列进来会让人以为"保留了很多兼容区间"，
// 而实际上只有 v1 的形状被真正测过。
const schemaPreviousVersion = "1"

// pragmaParams 是不带前导 '?' 的 PRAGMA 参数串，两条 DSN 构造共用。
//
// 拼写已用 pinned 的 modernc.org/sqlite v1.62.0 实测（路径含空格、中文、反斜杠均通过），
// 完整 DSN 形式见 fileURI：file:///<路径>?<pragmaParams>（Open）或
// file:///<路径>?mode=rw&<pragmaParams>（OpenExisting）。
//
// PRAGMA 由驱动在**每条新连接**的构造器里应用（conn.go 的 newConn → applyQueryParams），
// 所以池里任何一条连接都带着这些设置，不再依赖"Open 里对某一条池化连接 Exec 一次"——那样
// 连接一旦被回收，新连接就没有 secure_delete / foreign_keys，REFERENCES ... ON DELETE
// CASCADE 会静默失效。
//
// 两个理由决定了上面的写法：
//  1. 顺序：驱动按固定次序应用——_busy_timeout 与 _auto_vacuum 最先，然后 _pragma 列表，
//     再 _foreign_keys，最后 _journal_mode（见 driver.go 的 apply order）。因此
//     auto_vacuum=FULL 必定早于 journal_mode=WAL：切到 WAL 会先把文件头落盘，之后再设
//     auto_vacuum 就不写进文件头，新库会一直读回 NONE(0)。若五个全写成 _pragma，书写
//     顺序不起作用——驱动会把 _pragma 值按字典序排序后执行（sqlite.go 的
//     applyQueryParams），auto_vacuum 早于 journal_mode 只是字母序的巧合。
//  2. 校验：shorthand 键的值会被驱动校验，拼错直接让连接失败；_pragma 的值原样执行，
//     拼错会被 SQLite 当未知 PRAGMA 静默忽略。
//
// 混用 shorthand 键与 _pragma，是因为 secure_delete 没有 shorthand 键。
const pragmaParams = "_busy_timeout=5000&_auto_vacuum=FULL&_pragma=secure_delete(1)&_foreign_keys=1&_journal_mode=WAL"

// Open 打开数据库（不存在时创建）。连接级 PRAGMA 全部通过 DSN 下发，由驱动在每条新连接上
// 应用；auto_vacuum 仍须早于建表，而它早于 journal_mode 也由驱动的应用次序保证。
//
// DSN 走 fileURI，也就是 **file: URI + 百分号转义 + 绝对路径**。以前这里直接用
// `路径 + "?" + PRAGMA 串`：SQLite 只在名字以 file: 开头时才按 URI 解析，但 `?` 在**裸路径**
// 里仍然是查询串的起点，于是路径里带 `?` 的库（Windows 上合法的目录名，实测
// `…\acme?2026\vh.db`）会被静默打开成另一个文件（`…\acme`）——而 Open 的两条调用链是
// `vhk serve`（建库/迁移）与 `vhk purge`（不可逆删除）。OpenExisting 在 wave 1 已经改走
// fileURI，Open 当时漏了。
//
// 路径不存在时 Open 会**创建**一个新库。需要"只打开已存在的库"的调用方用 OpenExisting。
func Open(dbPath string) (*sql.DB, error) {
	dataSource, err := fileURI(dbPath, pragmaParams)
	if err != nil {
		return nil, err
	}
	return open(dbPath, dataSource)
}

// OpenExisting 打开一个**必须已经存在**的数据库，且不允许驱动创建它。
//
// 差别只在 DSN：`mode=rw` 让 SQLite 自己解析（驱动总是以 SQLITE_OPEN_URI 打开，
// 见 pinned 驱动 conn.go 的 newConn），于是缺失的文件不会被创建，而是直接 SQLITE_CANTOPEN。
// `vhk mcp` 用它，理由与 purge 相同：一个"只有表、没有数据"的空库会被当成健康的服务，
// 然后对任何查询都答"没有"——空库是最坏的一种错误信息，它看不出自己被骗了。
//
// 顺带关掉了"先 stat 再 Open"之间那个窗口：创建与否交给驱动决定，不由两次观察之间的
// 状态决定。注意 mode=rw 仍然可写，所以连接级 PRAGMA（含 journal_mode=WAL）照常生效；
// 只有 mode=ro 才会让这些 PRAGMA 在非 WAL 的库上把打开变成 SQLITE_READONLY。
func OpenExisting(dbPath string) (*sql.DB, error) {
	dataSource, err := openExistingDSN(dbPath)
	if err != nil {
		return nil, err
	}
	return open(dbPath, dataSource)
}

// openExistingDSN 构造"库必须已存在"的 DSN：file:<转义后的路径>?mode=rw + PRAGMA 串。
func openExistingDSN(dbPath string) (string, error) {
	return fileURI(dbPath, "mode=rw&"+pragmaParams)
}

// fileURI 把数据库路径编成 SQLite 的 `file:` URI。
//
// 路径必须**绝对**：相对路径在 URI 里没有基准目录，`file://` + "/" + "vh.db" 会被解释成
// 盘根下的 `\vh.db`（实测）。以前本函数静默做了这件事——今天从 CLI 走不到（数据目录由
// resolveDataDir 解析成绝对路径），但一个"悄悄换了目标文件"的打开函数是整条工具链里最不该
// 有的东西：调用方以为在清空 A，实际动的是 B。所以现在它显式报错，由调用方把路径写绝对。
//
// 路径必须**百分号转义**再拼进去：带 `file:` 前缀时 SQLite 会把它当 URI 解析，于是 `#`
// 会被当成 fragment 起点（`C:\work\build #3\data\vh.db` 在 Windows 上完全合法）、`%HH`
// 会被解码。未转义时那个路径会**截断成别的一个文件**，而 query 里的 mode=rw 也跟着失效——
// 于是"只打开已存在的库"恰好做成了它要防止的事：在别处新建一个空库。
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
//     是同一个文件。
//
// 五种形状（普通盘符、带空格、带 `#`、带 `%`、UNC 含 `\\localhost\share`）各有测试：
// TestFileURIIsAuthorityFree / TestOpenExistingResolvesTheIntendedFile / TestOpenExistingHandlesUNCPaths，
// 外加 TestOpenResolvesAPathWithAQuestionMark 与 TestFileURIRejectsRelativePaths。
func fileURI(dbPath, query string) (string, error) {
	if !filepath.IsAbs(dbPath) {
		return "", fmt.Errorf("open sqlite %q: the database path must be absolute, "+
			"because a file: URI has no working directory to resolve a relative path against "+
			"(it would be read as a path under the current drive root)", dbPath)
	}
	p := filepath.ToSlash(dbPath)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "file://" + (&url.URL{Path: p}).EscapedPath() + "?" + query, nil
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

// RequireSchemaAt 在一条**不下发任何 PRAGMA、也不创建文件**的连接上探测 schema 与列集合，
// 用来回答"这个库是不是我们的"。
//
// DSN 是 `file:<路径>?mode=rw`：mode=rw 保证缺失的文件不会被建出来（裸路径 DSN 会建），
// 也不下发 _journal_mode=WAL，所以它不会把一个回滚日志模式的库改成 WAL（inspect.go 因为
// 同样的理由不用 Open）。
//
// **但它仍然会打开那个文件，而打开/关闭一个 WAL 库本身就是一次写。** SQLite 在最后一条连接
// 干净关闭时做一次 checkpoint：把 -wal 折回主库，并删掉 -wal/-shm。实测三种外来库：
//   - 回滚日志：不变；
//   - WAL、干净关闭（没有 -wal）：主库内容不变、无伴生文件；
//   - WAL、有尚未 checkpoint 的 -wal（写者死了，例如另一个工具的取证库）：**主库哈希改变，
//     -wal 与 -shm 被删除**。
//
// 所以"探测"与"探测时一个字节都不许改"是两件事。要求后者（拒绝路径）的调用方必须用
// ProbeSchemaOnCopy：在副本上探测。本函数只适合"探测完反正要打开原件"的路径。
func RequireSchemaAt(dbPath string) error {
	dataSource, err := fileURI(dbPath, "mode=rw")
	if err != nil {
		return err
	}
	db, err := open(dbPath, dataSource)
	if err != nil {
		return fmt.Errorf("%w (run `vhk serve` once if this file is not ours)", err)
	}
	defer db.Close()
	if err := requireSchemaMeta(db); err != nil {
		return err
	}
	// 列核对排在版本之前：一个连 request 列都不全的库（早于 v1 的形状）**升级也救不了**，它该
	// 得到"删库重建"，而那正是 Migrate 的 pre-flight 给它的同一句话。反过来（先报版本、再让
	// "跑一次 vhk serve"失败）就是一条照做也没用的建议。
	if err := requireRequestColumns(db); err != nil {
		return err
	}
	// v1 的库在这里被拦下，但它得到的是"跑一次 vhk serve 就能就地升级"——本命令只读，做不到
	// 那件事，所以它拒绝而不是硬读一个自己看不懂的形状。
	if err := requireVersionMatches(db); err != nil {
		return err
	}
	// v2 的 run 表必须带 project_id：一个"版本写着 2、run 却是 v1 形状"的库是一次失败的升级
	// 留下的半截库，比一个明说自己是 v1 的库更危险（它看起来是新的）。
	return requireRunColumns(db)
}

// ProbeSchemaWithoutWriting 是两道启动闸门与 purge 拒绝路径**唯一**该用的入口：它在不改动
// 原件的条件下回答"这个库是不是我们的"。
//
// 两条路，按状态选：
//
//  1. **快路**（`vh.db` 旁边没有 -wal/-shm/-journal 时）：`file:…?mode=ro&immutable=1`。
//     SQLite 把 immutable=1 当作"这个文件不会变"：不加锁、不做日志/WAL 恢复、不写主库，
//     也不写伴生文件。没有伴生文件时，主库文件就是已提交状态的全部，所以这条路读到的就是
//     真状态；而一旦有 -wal，它就是**过期**的读法（见下面的表格）。
//  2. **慢路**（有伴生文件、或 stat 出错、或快路读过之后这个库变了）：ProbeSchemaOnCopy，
//     把库与伴生文件复制到临时目录再探测。它读得到 WAL，也不碰原件。
//
// 两条路都会先解析符号链接（见 resolveProbeTarget）：伴生文件是按名字找的，一个指向 vh.db
// 的链接旁边并没有 link.db-wal，不解析就会让同一份文件在两个名字下走两条不同的路。
//
// # 判决要做两次，而且第二次必须赢
//
// 快路的正确性依赖"探测期间没有人写"。写者不一定留下伴生文件：一个"开→写→关"在窗口内
// 完成时，SQLite 会在关库时把 WAL 折回主库并删掉 -wal/-shm，于是复查时旁边一个伴生文件都
// 没有——只看"有没有伴生文件"的判据会把那次过期的判决留下来。所以复查比的是主库与三个
// 伴生文件的**尺寸、mtime、身份（os.SameFile）与头部的 100 个字节**（见 probeFileState：
// 实测发现 mtime 在这里根本不动，头部里的 change counter 才是承重的那个信号）。任何一项
// 变了（或读不出来），**第一次的判决整体作废**：不合并、不"大体相信"，而是在副本上重做一次，
// 并且只采用副本的结论。在变化的文件上得出的结论不是结论。
//
// 这条判据的边界：它比较的是文件元数据与头部，不是全文。一个写者若只改了正文深处、而头部
// 的计数器与元数据都没动（非 SQLite 的改写就是这样），这里看不出来。要关掉那个洞需要数据库
// 级的锁或快照，M1 不做，也不声称做了。
//
// 于是同一个库在同一条命令里可能被探测两次（先 immutable、再复制）。这是刻意的，也是这条
// 路径唯一的额外开销；目的就是"快"永远不参与最终判决。
//
// # 为什么快路必须挂在这个条件上（实测，48 MiB 证据库、pinned 驱动）
//
//	形状                                     mode=rw（旧）        mode=ro&immutable=1
//	A 外来库，WAL，干净关闭                   不变，拒绝            不变，拒绝
//	B 外来库，WAL，有未 checkpoint 的 -wal     主库变 + 删 -wal/shm 不变，拒绝
//	C 外来库，回滚日志                         不变，拒绝            不变，拒绝
//	D 我们的库：主库 v1，-wal 里 version=0     拒绝（读 WAL）       **接受**（只读主库，过期）
//	E 我们的库：主库无 meta，schema 全在 WAL   接受（读 WAL）       **拒绝**（只读主库，过期）
//
// D 是危险方向：把"拒绝"读成"接受"。E 是它的镜像。两条都只在**有 -wal** 时出现，所以条件
// 就是"没有伴生文件"——而不是"通常没有"。
//
// 耗时（同一次测量）：mode=rw 13.7 ms、mode=ro&immutable=1 2.5 ms、mode=ro 8.9 ms、
// **复制整库 464 ms**。所以快路把常见情形从 464 ms 降到 2.5 ms，而这笔省下来的钱由上面的
// 两次判决守着。
func ProbeSchemaWithoutWriting(dbPath string) error {
	target, err := resolveProbeTarget(dbPath)
	if err != nil {
		return err
	}

	// 快路的判决要能作废，就必须知道"读之前它长什么样"，所以这份快照先取。
	before, err := snapshotProbeFiles(target)
	if err != nil || before.anySidecar() {
		// 不确定，或者已知有伴生文件：走向慢而确定的那一边。
		reportProbeRoute("copy")
		return ProbeSchemaOnCopy(target)
	}

	fastErr := requireSchemaImmutable(target)
	reportProbeRoute("immutable")
	if probeAfterRead != nil {
		probeAfterRead()
	}
	after, err := snapshotProbeFiles(target)
	if err != nil || !before.sameAs(after) {
		// 快路读过之后这个库变了（或读不出状态）：那次判决作废，重来一次（这次在副本上）。
		// 同一个库因此在同一条命令里被探测两次——刻意如此，见上面"判决要做两次"。
		// afterFastRead=true：拒绝消息里必须承认原件刚刚被只读地读过一次。
		reportProbeRoute("copy after an immutable read")
		return probeSchemaOnCopy(target, true)
	}
	return fastErr
}

// resolveProbeTarget 把符号链接解析成真实路径，供一切按**名字**找文件的地方使用。
//
// 伴生文件的名字是 `<db>-wal` / `<db>-shm` / `<db>-journal`。一个名字是 vh.db 的符号链接
// 旁边并没有 `link-wal`，于是同一份文件在两个名字下会走两条不同的探测路（真名走复制、链接名
// 走 immutable 快路），而两条路对同一个状态的判决可以相反（形状 D：主库 v1、-wal 里
// version=0 → 真名拒绝、链接名接受）。实测过这个形状。
//
// 解析之后两个名字看同一组文件。**剩下的边界：硬链接解析不出来**——两个硬链接名在文件系统
// 里彼此无关，EvalSymlinks 对它们原样返回；被硬链接过的库仍可能因为"从哪个名字问"而得到不同
// 的判决。要关掉它得靠文件身份反查目录（Windows 上没有便宜的做法），M1 不做，也不声称做了。
//
// 错误消息里点名的是解析后的真实路径：那是操作者能照着处理的那个文件。
func resolveProbeTarget(dbPath string) (string, error) {
	resolved, err := filepath.EvalSymlinks(dbPath)
	if err != nil {
		return "", fmt.Errorf("probe %s: resolve the real path (symlinks are followed before the "+
			"sidecar files are looked up): %w", dbPath, err)
	}
	return resolved, nil
}

// probeFileSuffixes 是探测要看的那组文件：主库 + 三个伴生文件。伴生文件的清单只有这一份，
// sidecars 也从它派生。
var probeFileSuffixes = []string{"", "-wal", "-shm", "-journal"}

// probeFileState 是一个文件在某一刻的样子：存在与否、尺寸、mtime、身份，以及**头部的字节**。
//
// 四样都要比，而且第五样（头部）不是锦上添花：
//
//   - 只看"在不在"会漏掉"开→写→关"——关库时 SQLite 把 WAL 折回主库**并删掉** -wal/-shm，
//     复查时旁边一个伴生文件都没有，而主库已经换了内容；
//   - 只看尺寸会漏掉同尺寸改写（实测：53248 字节的库改一行，尺寸不变）；
//   - 不看身份会让"被换成另一个文件"看起来像一次修改（os.SameFile 比卷号 + 文件索引）；
//   - **只看 mtime 在本平台上不够**：实测一个开着→写→关的写者把 WAL 折回主库之后，文件内容
//     的 sha256 变了、-wal/-shm 消失了，而 os.Stat 读到的 LastWriteTime 与写入前**完全一样**
//     （2 秒后再看仍然一样）。NTFS 的 LastWriteTime 由缓存管理器延迟更新，GetFileAttributesEx
//     读到的是旧值。所以判据里必须有内容层面的东西。
//
// 头部那 100 字节就是那个"内容层面的东西"，它廉价且够用：SQLite 的头部里 offset 24 是
// file change counter（每次把改动写进主库时递增），offset 92 是 version-valid-for。一次提交
// 只要落了主库，这两个计数器就变；而**只看主库**（快路）本来就是这条判据的语境。它不是哈希：
// 一次不碰头部的、非 SQLite 的改写看不出来——这条边界写在 ProbeSchemaWithoutWriting 上。
type probeFileState struct {
	present bool
	size    int64
	mod     time.Time
	info    os.FileInfo
	head    []byte
}

// probeHeadBytes 是进入状态比较的头部字节数。SQLite 的头部是 100 字节，计数器都在里面。
const probeHeadBytes = 100

// sameAs 报告两个状态是不是同一个文件的同一个版本。
func (s probeFileState) sameAs(o probeFileState) bool {
	if s.present != o.present {
		return false
	}
	if !s.present {
		return true
	}
	return s.size == o.size && s.mod.Equal(o.mod) && bytes.Equal(s.head, o.head) && os.SameFile(s.info, o.info)
}

// probeSnapshot 是这组文件在同一瞬间的四个状态，顺序与 probeFileSuffixes 一一对应。
type probeSnapshot []probeFileState

// snapshotProbeFiles 依次读取主库与三个伴生文件的状态；不存在的记成 present=false。
// 任何 stat/读取错误都返回它，由调用方当作"不确定"处理（走向复制）。
func snapshotProbeFiles(target string) (probeSnapshot, error) {
	snap := make(probeSnapshot, 0, len(probeFileSuffixes))
	for _, suffix := range probeFileSuffixes {
		path := target + suffix
		info, err := os.Stat(path)
		if err != nil {
			if os.IsNotExist(err) {
				snap = append(snap, probeFileState{})
				continue
			}
			return nil, fmt.Errorf("stat %s: %w", path, err)
		}
		// 目录（例如有人把 vh.db-wal 做成了一个目录）只记元数据，不去读头部：读它必然失败，
		// 而那条失败会盖掉真正有用的那条错误——"复制不出来，因此拒绝打开原件"。目录会在
		// 复制那一步以一个明确的错误被拒绝。
		var head []byte
		if info.Mode().IsRegular() {
			head, err = readHead(path)
			if err != nil {
				return nil, fmt.Errorf("read the first %d bytes of %s: %w", probeHeadBytes, path, err)
			}
		}
		snap = append(snap, probeFileState{
			present: true, size: info.Size(), mod: info.ModTime(), info: info, head: head,
		})
	}
	return snap, nil
}

// readHead 读一个文件的前 probeHeadBytes 个字节（不足就返回全部）。它不是"打开数据库"：
// 只是一次普通文件读，不经过 SQLite。
func readHead(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, probeHeadBytes)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// anySidecar 报告三个伴生文件里有没有任何一个存在。
func (s probeSnapshot) anySidecar() bool {
	for i := 1; i < len(s); i++ {
		if s[i].present {
			return true
		}
	}
	return false
}

// sameAs 报告两份快照是不是同一个状态。
func (s probeSnapshot) sameAs(o probeSnapshot) bool {
	if len(s) != len(o) {
		return false
	}
	for i := range s {
		if !s[i].sameAs(o[i]) {
			return false
		}
	}
	return true
}

// difference 说出两份快照差在哪一项（相同时返回空串）。它只报文件名后缀与数字，不报路径：
// 调用方已经在那条消息里点名了库。
func (s probeSnapshot) difference(o probeSnapshot) string {
	if len(s) != len(o) {
		return "the set of files around the database changed"
	}
	for i, suffix := range probeFileSuffixes {
		name := "vh.db" + suffix
		a, b := s[i], o[i]
		switch {
		case a.present && !b.present:
			return name + " went away"
		case !a.present && b.present:
			return name + " appeared"
		case a.present && b.present:
			if a.size != b.size {
				return fmt.Sprintf("%s changed size (%d -> %d bytes)", name, a.size, b.size)
			}
			if !bytes.Equal(a.head, b.head) {
				return name + " changed content (its first bytes differ)"
			}
			if !a.mod.Equal(b.mod) {
				return fmt.Sprintf("%s was modified (%s -> %s)", name,
					a.mod.UTC().Format(time.RFC3339Nano), b.mod.UTC().Format(time.RFC3339Nano))
			}
			if !os.SameFile(a.info, b.info) {
				return name + " was replaced by a different file"
			}
		}
	}
	return ""
}

// 伴生文件的存在性由 probeSnapshot.anySidecar 回答：探针自己的两条路都只看那份快照（连"在
// 不在"一起比尺寸、mtime、身份与头部字节），所以这里没有第二个按名字统计伴生文件的函数。

// 三个只在测试里赋值的钩子；生产路径上它们是 nil，代价是三次 nil 判断。
var (
	// probeAfterRead 在 immutable 读完、第二次快照之前调用一次：测试用它在那段窗口里制造
	// "有人在写"，从而逼出"判决作废、重来一次"。
	probeAfterRead func()
	// probeBetweenCopies 在复制主库之后、复制伴生文件之前调用一次：测试用它把一次
	// `wal_checkpoint(TRUNCATE)` 塞进那段窗口，造出一份"主库是 checkpoint 之前的、伴生文件
	// 是 checkpoint 之后的"副本——既不是 before 也不是 after。
	probeBetweenCopies func()
	// probeRoute 记录这次探测实际走过的路（"immutable" / "copy" /
	// "copy after an immutable read"）：测试用它断言判决来自哪条路，而不只是断言判决本身。
	probeRoute func(route string)
)

func reportProbeRoute(route string) {
	if probeRoute != nil {
		probeRoute(route)
	}
}

// requireSchemaImmutable 是快路的探测本体：`mode=ro&immutable=1`。
//
// 它单独出现时**不安全**（有 -wal 时读到的是旧状态），只允许从 ProbeSchemaWithoutWriting
// 的快路里调用，而且调用方必须在之后复查伴生文件。
func requireSchemaImmutable(dbPath string) error {
	dsn, err := fileURI(dbPath, "mode=ro&immutable=1")
	if err != nil {
		return err
	}
	db, err := open(dbPath, dsn)
	if err != nil {
		return fmt.Errorf("%w (run `vhk serve` once if this file is not ours)", err)
	}
	defer db.Close()
	if err := requireSchemaMeta(db); err != nil {
		return immutableNote(err, dbPath)
	}
	if err := requireRequestColumns(db); err != nil {
		return immutableNote(err, dbPath)
	}
	if err := requireVersionMatches(db); err != nil {
		return immutableNote(err, dbPath)
	}
	if err := requireRunColumns(db); err != nil {
		return immutableNote(err, dbPath)
	}
	return nil
}

// immutableNote 给快路的错误补一句"这条路做了什么"，并点名真实文件——只读不是"没打开"，
// 说成"没打开"反而会误导：它被打开了，只是没有写。
func immutableNote(err error, dbPath string) error {
	return fmt.Errorf("%s (the schema check opened %s read-only with immutable=1: no locks, no journal "+
		"or WAL recovery, no writes)", err, dbPath)
}

// ProbeSchemaOnCopy 与 RequireSchemaAt 回答同一个问题，但从不**以数据库方式**打开被探测的
// 文件：它先把 <db>（以及存在时的 -wal / -shm / -journal）逐字节复制进一个临时目录，在副本上
// 跑同一个探测，然后删掉副本。原件这个进程只 stat 过、读取复制过，没有被任何 SQLite 连接
// 打开过——所以"没有改动它"由构造保证，不靠参数挑选。
//
// 它是 ProbeSchemaWithoutWriting 的**慢路**：有伴生文件时走这里，因为只有副本能同时做到
// "读得到 WAL"与"不碰原件"。没有伴生文件时那条路径走 immutable 快路（测量与理由在
// ProbeSchemaWithoutWriting 的注释里，包含 mode=rw / immutable / copy 的耗时）。
//
// 一条"只在没有伴生文件时才用 immutable"的规则为什么必须存在（实测，48 MiB 证据库、
// pinned 驱动）：
//
//	形状                                    mode=rw（旧的）      mode=ro&immutable=1
//	A 外来库，WAL，干净关闭                  不变，拒绝            不变，拒绝
//	B 外来库，WAL，有未 checkpoint 的 -wal    主库变 + 删 -wal/-shm 不变，拒绝
//	C 外来库，回滚日志                        不变，拒绝            不变，拒绝
//	D 我们的库：主库 v1，-wal 里写着 version=0 拒绝（读到 0）      **接受**（只读到主库的 1）
//	E 我们的库：主库还没有 meta，-wal 里有 schema 接受            **拒绝**（只读到主库）
//
// 只要还有 -wal 没被 checkpoint，主库文件就不是全貌，而"只读主库"无法知道 WAL 里有什么：
// D 会把"拒绝"读成"接受"（这个闸门存在的全部意义就是不接受一个我们读不懂的库），E 会把一个
// 健康的库读成"不是我们的"。
//
// 复制失败（磁盘满、权限、原件本身不可读）时**显式报错，不回退到探测原件**：回退会把
// "没改过它"重新变成一句要看运气的话。
//
// # 副本必须对应一个状态，否则重做
//
// 一次复制不是原子的：主库与伴生文件是两次读。实测过的窗口（33 MB 库，85–145 ms）：复制主库
// 与复制伴生文件之间落一次 `wal_checkpoint(TRUNCATE)`，副本就变成"主库是 checkpoint 之前的、
// 伴生文件是之后的"——一份既不是 before 也不是 after 的数据库。形状 D 在那份副本上读到主库
// 里的 v1 并被**接受**，而同一个库的真状态是拒绝；接受方向最贵，它会让随后的
// `vhk purge --yes` 去删一个本 build 声称清不掉的库。
//
// 所以每次复制都夹在两次快照之间，任何一项变了就**整份作废、重做**；最多 probeCopyAttempts
// 次，仍然不稳就显式拒绝并说明"这个库在被探测期间一直在变"。判决只在"副本与某个单一状态
// 对应"时才采用。
//
// 快照比的是**尺寸、mtime、文件身份与头 100 个字节**（见 probeFileState 与 probeSnapshot）。
// 头部那一条不是补充说明，而是这条判据在本平台上真正承重的部分：实测一个开着→写→关的写者
// 把 WAL 折回主库之后，文件 sha256 变了、伴生文件消失了，而 os.Stat 读到的尺寸与 LastWriteTime
// 与写入前完全一样。只看元数据的话，这类写根本看不见。
//
// 这条判据的边界也要说准：比的是元数据与**头部**，不是全文。一个写者若只改正文深处、而头部
// 计数器与元数据都没动（非 SQLite 的改写就是这样），这里看不出来；要关掉那个洞需要数据库级
// 的锁或快照，M1 不做。
func ProbeSchemaOnCopy(dbPath string) error { return probeSchemaOnCopy(dbPath, false) }

// probeSchemaOnCopy 是 ProbeSchemaOnCopy 的实现。afterFastRead 表示这次副本探测是
// "immutable 快路之后的重做"——**消息必须说出这一点**：直接走副本时原件确实没被打开过，
// 而重做时原件刚刚被只读地打开过（mode=ro&immutable=1）。同一个句子在两条路上不可能同时
// 为真，所以它不是一个常量。
func probeSchemaOnCopy(dbPath string, afterFastRead bool) error {
	target, err := resolveProbeTarget(dbPath)
	if err != nil {
		return err
	}
	var last error
	for attempt := 1; attempt <= probeCopyAttempts; attempt++ {
		err := probeOneCopy(target, afterFastRead)
		if err == nil {
			return nil
		}
		if !errors.Is(err, errProbeSourceChanged) {
			return err
		}
		last = err
	}
	return fmt.Errorf("probe %s: refusing to answer: the files around this database were still "+
		"changing after %d copies, so no copy of it corresponds to a single consistent state "+
		"(last observation: %v). Nothing was written: stop whatever is writing to this database and "+
		"run this again", target, probeCopyAttempts, last)
}

// probeCopyAttempts 是"拿到一份前后一致的副本"最多试几次。
//
// 3 是刻意的上界：一次一致状态就能得出判决，而一个持续被写的库（例如还在跑的服务）永远拿不到
// 一致状态——那种情况下正确的答案是拒绝，不是再试一百次。
const probeCopyAttempts = 3

// errProbeSourceChanged 标记"复制期间源文件变了"，它是唯一会被重试的失败。别的失败（复制读
// 不动、副本不一致以外的错误）立刻上交：重试一次读不动的文件不会有第二个结果。
var errProbeSourceChanged = errors.New("the database changed while it was being copied")

// probeOneCopy 复制一次，并且**只在副本与源文件的一个状态对应时**采用它的判决。
//
//  1. 快照主库与三个伴生文件（尺寸 + mtime + 身份 + 头 100 字节）；
//  2. 复制主库；
//  3. 复制伴生文件（按第 1 步看到的存在性）；
//  4. 再快照一次：任何一项变了就交回 errProbeSourceChanged，由 ProbeSchemaOnCopy 重做；
//  5. 副本的尺寸必须等于第 1 步记下的尺寸（源文件在复制途中变大时，io.Copy 会把多出来的
//     字节一起搬进来，而第 4 步看到的可能是"已经稳定下来"的状态）；
//  6. 只有到这一步才在副本上跑探测。
//
// afterFastRead 只影响**拒绝时的措辞**（见 probeSchemaOnCopy）：两条路上的"原件怎么了"
// 不一样。
func probeOneCopy(target string, afterFastRead bool) error {
	before, err := snapshotProbeFiles(target)
	if err != nil {
		return fmt.Errorf("probe %s: %w", target, err)
	}

	dir, err := os.MkdirTemp("", "vhk-schema-probe-")
	if err != nil {
		return fmt.Errorf("probe %s: cannot create a temporary directory: %w (refusing to open the "+
			"original: opening a database with a pending -wal checkpoints into it)", target, err)
	}
	defer os.RemoveAll(dir)

	probePath := filepath.Join(dir, filepath.Base(target))
	if err := copyFile(target, probePath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("%w: vh.db went away", errProbeSourceChanged)
		}
		return fmt.Errorf("probe %s: copying it to %s failed: %w (refusing to open the original: "+
			"opening a database with a pending -wal checkpoints into it)", target, probePath, err)
	}

	// 测试用的窗口：主库已经复制、伴生文件还没复制。生产路径上这个钩子是 nil。
	if probeBetweenCopies != nil {
		probeBetweenCopies()
	}

	// 伴生文件决定副本是不是"同一个状态"：少了 -wal，副本就是一份更旧的快照；少了 -journal，
	// 一个热日志库的副本看起来像干净的。所以三个都按第 1 步看到的存在性原样带走。
	for i, suffix := range probeFileSuffixes {
		if suffix == "" || !before[i].present {
			continue
		}
		src := target + suffix
		if err := copyFile(src, probePath+suffix); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("%w: vh.db%s went away", errProbeSourceChanged, suffix)
			}
			return fmt.Errorf("probe %s: copying %s failed: %w (refusing to open the original: a copy "+
				"that is missing a sidecar is not the same database)", target, src, err)
		}
	}

	after, err := snapshotProbeFiles(target)
	if err != nil {
		return fmt.Errorf("%w: %v", errProbeSourceChanged, err)
	}
	if !before.sameAs(after) {
		return fmt.Errorf("%w: %s", errProbeSourceChanged, before.difference(after))
	}

	// 副本自身的尺寸必须与第 1 步记下的一致：源文件在复制途中变大时，io.Copy 会把多出来的
	// 字节一起搬进来，而第 4 步看到的可能是"已经稳定下来"的状态。
	for i, suffix := range probeFileSuffixes {
		if !before[i].present {
			continue
		}
		copied, err := os.Stat(probePath + suffix)
		if err != nil {
			return fmt.Errorf("probe %s: the copy of vh.db%s is missing: %w", target, suffix, err)
		}
		if copied.Size() != before[i].size {
			return fmt.Errorf("%w: the copy of vh.db%s is %d bytes, the file was %d bytes",
				errProbeSourceChanged, suffix, copied.Size(), before[i].size)
		}
	}

	if err := RequireSchemaAt(probePath); err != nil {
		// 错误里可能出现的是**副本**路径（`open sqlite <tmp>`）：用户没法对一个临时目录做
		// 任何事，所以先把路径换回真实的那一个。
		msg := strings.ReplaceAll(err.Error(), probePath, target)
		return errors.New(msg + probeRefusalNote(target, afterFastRead))
	}
	return nil
}

// probeRefusalNote 是拒绝消息里那句"原件怎么了"。两条路必须是**两句不同的话**：
//   - 直接走副本（ProbeSchemaOnCopy 从入口就被调用）：原件没有以任何方式被打开过，
//     "never opened" 是事实；
//   - immutable 快路读过之后重做（afterFastRead）：原件**刚刚**被只读地打开过
//     （mode=ro&immutable=1），此时再说"never opened"就是假话。这条消息以前对两条路用
//     同一句话，于是它在第二条路上是假的——用例只钉了第一条路，所以没人红。
func probeRefusalNote(target string, afterFastRead bool) string {
	if afterFastRead {
		return " (the schema check ran on a temporary copy, after a read-only in-place read of " +
			target + ": neither read writes to it)"
	}
	return " (the schema check ran on a temporary copy, so " + target +
		" itself was never opened)"
}

// copyFile 逐字节复制一个文件；目标以 0600 创建（探测副本里有取证数据）。
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// requireSchemaMeta 回答"这个文件是不是我们的库"：meta 表在、schema_version 行在。
//
// 它**不判断版本**：版本判断在 requireVersionMatches，两者分开是因为"这是不是我们的库"与
// "这个 build 认不认它"是两件事——一个 v1 的库是我们的（该升级），一个没有 meta 的文件不是
// 我们的（没有任何补救能把它变成我们的）。
func requireSchemaMeta(q queryRower) error {
	var version string
	err := q.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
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
	return nil
}

// requireVersionMatches 回答"这个 build 认不认这个库的版本"。
//
// v1 在这里得到的是**一条能照做的建议**（跑一次 vhk serve 就地升级），其它版本得到的是
// "删库重建"——两条话都由 versionMismatch 生成，Migrate 用的是同一个函数。
func requireVersionMatches(q queryRower) error {
	var version string
	if err := q.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		return fmt.Errorf("read schema_version: %w", err)
	}
	if version != schemaVersion {
		return versionMismatch(version)
	}
	return nil
}

// versionMismatch 是**唯一**一条"版本不对"的拒绝文本，两个闸门共用它。
//
// 以前 requireSchema 与 requireVersion 各写一份措辞不同的文本，而注释里写着"拒绝时逐字同一
// 条消息"——那句话只在列缺失那一类上成立。文本收在一处之后，声明才对得上实现。
//
// 补救办法必须是真的能做到的那一个，所以它分两种版本说：
//   - v1 → v2 是**有升级路径**的（migrateSchema 里的 upgrade 段落），补救就是"跑一次 vhk serve"；
//   - 其它版本（"0"、或者别的数字）没有升级路径，Migrate 会拒绝它，所以只能删库重建。
//
// 以前这里对两种版本说同一句"delete the data directory"——在 v1 上那句话是过重的（数据本来
// 保得住），而在"0"上是唯一能照做的一句。
func versionMismatch(found string) error {
	if found == schemaPreviousVersion {
		return fmt.Errorf("this database records schema version %q and this build writes %q: run "+
			"`vhk serve` once and it upgrades this database in place (v1 → v2 adds the project table "+
			"and run.project_id, and keeps every captured request). `vhk mcp` is read-only and does not "+
			"migrate, so it refuses instead of serving a database it cannot read",
			found, schemaVersion)
	}
	return fmt.Errorf("this database records schema version %q and this build writes %q; there is no "+
		"upgrade path from %q to %q, so `vhk serve` cannot open it either: delete the data directory "+
		"and run `vhk serve` once to create a fresh database",
		found, schemaVersion, found, schemaVersion)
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
// 迁移之前先做一次列核对（pre-flight），迁移之后再核对一次，两者的结论必须一致。
//
// 为什么要有 pre-flight：CREATE TABLE IF NOT EXISTS 不会给已存在的表补列，所以一个更早的库
// 会"迁移成功"却在第一次 INSERT 才报 no such column；更糟的是它可能在建唯一索引时就以一句
// "no such column: dedup_key" 失败——那是 schema 应用的错误，与 RequireSchemaAt 说的那句话
// 不是同一条消息。pre-flight 让**两个闸门在同一个库上说同一句话**（见 requireSchema 里对
// 两类例外的说明：表根本不存在时两边刻意不同，因为 Migrate 会把它补出来）。
//
// 事务之后的核对保留着：它是"写完之后这个库确实可用"的最后一道自检，代价只有一次
// pragma_table_info。版本也在这里读回来核对（升级路径会改写版本行，见 recordVersion）。
//
// 关于"回滚等于什么都没发生"，这句话到这里为止要说得准一点：**没有任何 schema 对象被写进去**
// （触发器、索引、版本行、新增的表，全在同一个事务里回滚）。但文件本身不是一字节未动：
// store.Open 的 DSN 会在连接建立时把 `_journal_mode=WAL` 应用到文件头，一个回滚日志模式的
// 老库在我们开始这个事务之前就已经被切成 WAL 了。那是**服务路径的已知副作用**（Open 需要
// WAL：单连接快照、清空的 checkpoint 都依赖它），不是这个函数造成的，也不能靠把核对挪进
// 事务里避免——想"探测一个库而不动它"的调用方必须走 ProbeSchemaOnCopy：在本函数这条路径上，
// "打开"已经发生了。
func Migrate(db *sql.DB) error {
	return migrateSchema(db, schemaV2, requiredRequestColumns)
}

// migrateSchema 应用一份 schema、写版本、核对必须存在的列，三步在同一个事务里。
//
// 两个参数都是给测试用的接缝：测试注入一份**故意写坏的** schema，证明失败时库还是空的
// （TestMigrateRollsBackOnBrokenSchema）；注入一份自造的 schema 时 requiredColumns 传 nil，
// 表示"这份夹具没有 request 表，不需要核对"（TestMigrateAcceptsSemicolonsInLiteralsAndComments）。
// 生产路径只有 Migrate 一个调用方，参数是内嵌的 schemaV1 与 requiredRequestColumns。
func migrateSchema(db *sql.DB, schema string, requiredColumns []string) error {
	// ours 判据与 pre-flight 用的是同一个：requiredColumns 非空 = 这是**我们的** schema
	// （生产路径传 requiredRequestColumns），为空 = 测试注入的夹具。夹具不走版本门、不走
	// project 那套升级步骤——它连 meta 都不一定有。
	ours := len(requiredColumns) > 0

	// pre-flight：只在 request 表**已经存在**时核对列（新库还没有这张表，没有东西可查）。
	// 它在任何写入之前，所以一个被拒绝的旧库连一行都不会被写。
	if ours {
		if err := requireColumnsIfTableExists(db, "request", requiredColumns); err != nil {
			return err
		}
	}

	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin schema migration: %w", err)
	}
	// 提交成功后 Rollback 是空操作；这里只兜失败的路径。
	defer func() { _ = tx.Rollback() }()

	// upgrade：版本门 → 改 run 的表形状。两步都在 schema 之前，因为它们要判断的是"这个库
	// **现在**长什么样"，而 schema 一执行就会把缺失的表都建出来，那时候就分不清"本来没有"
	// 与"刚建好"了。
	if ours {
		if err := requireUpgradableVersion(tx); err != nil {
			return err
		}
		if err := prepareRunTableForV2(tx); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(schema); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}

	// 建表之后才谈得上"这批 run 属于哪个项目"：project 表刚刚才被 schema 建出来。
	if ours {
		if err := ensureDefaultProject(tx); err != nil {
			return err
		}
		if err := bindOrphanRuns(tx); err != nil {
			return err
		}
	}

	if err := recordVersion(tx); err != nil {
		return err
	}
	if err := requireVersion(tx); err != nil {
		return err
	}
	if err := requireColumns(tx, "request", requiredColumns); err != nil {
		return err
	}
	if ours {
		if err := requireColumns(tx, "run", requiredRunColumns); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit schema migration: %w", err)
	}
	return nil
}

// requireUpgradableVersion 在写入之前判断"这个库的版本是不是我能处理的"，并且**只在 v1 上放行
// 一次升级**：
//   - 没有 meta 表、或者 meta 里没有 schema_version 行：这是一个新库（或者是"半迁移"——建表
//     之前就失败了）。都不是拒绝的理由，后面的 DDL 与 recordVersion 会把它补好；
//   - "1"（v1）：升级路径存在，放行，由 prepareRunTableForV2 加列/挪字段，最后由 recordVersion
//     把版本改成 "2"；
//   - "2"：已经是本 build 的形状，重放 DDL 即可；
//   - 别的任何值：versionMismatch 拒绝（与 RequireSchemaAt 逐字同一条消息）。
//
// 它必须在**任何写入之前**跑：一个被拒绝的库一个字节都不许变，这条与 pre-flight 的判据相同。
func requireUpgradableVersion(q queryRower) error {
	var version string
	err := q.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		if strings.Contains(err.Error(), "no such table") {
			return nil // 还没有 meta 表：新库
		}
		return fmt.Errorf("read schema_version: %w", err)
	}
	if version == schemaVersion || version == schemaPreviousVersion {
		return nil
	}
	return versionMismatch(version)
}

// prepareRunTableForV2 把一个 v1 的 run 表改成 v2 的形状：加 project_id、去掉 scope_json。
//
// 新库上它什么都不做（run 表还不存在，schema 会按 v2 直接建出来）。
//
// # 为什么是 ALTER 而不是"重建表"
//
// 重建（CREATE run_v2 / 复制 / DROP run / RENAME）会丢掉所有已捕获的请求，两条路都实测过：
//   - 直接 DROP 父表：SQLite 对 DROP TABLE 做一次隐式 DELETE，request.run_id 的 ON DELETE
//     CASCADE 因此真的级联删掉了请求（实测 2 行 → 0 行）；
//   - 先 ALTER TABLE run RENAME 再建新表：SQLite 3.54 在重命名时**无条件**改写其它表的
//     REFERENCES 子句（把 request.run_id 改成指向新名字），于是随后 DROP 旧名又把请求级联删掉
//     一次，并且剩下的请求指向一张不存在的表。legacy_alter_table=ON、foreign_keys=OFF 都没能
//     阻止这次改写（都实测过）。而 SQLite 也不允许用 ALTER 加一个"带 REFERENCES 的 NOT NULL
//     列"（Cannot add a REFERENCES column with non-NULL default value）。
//
// 所以升级路径只能加列。代价是**升级上来的库**里 project_id 上没有外键，取而代之由
// schema_v2.sql 里的 run_project_must_exist_insert/update 两条触发器守着；新库里那个外键仍然在，
// 两条守卫因此同时存在（行为一致，拒绝它的是谁取决于库的出身）。这句话写在 schema_v2.sql 里，
// 两处说法必须一致。
//
// scope_json 用的是 ALTER TABLE ... DROP COLUMN（SQLite 3.35+）。v1 里没有任何代码写过这一列，
// 所以丢掉的只可能是 '{}' 这个默认值；v2 的 project 仍保留一个不解释的历史 scope_json 列。
func prepareRunTableForV2(tx *sql.Tx) error {
	cols, err := tableColumns(tx, "run")
	if err != nil {
		return err
	}
	if cols == nil {
		return nil // 还没有 run 表：新库，交给 schema
	}
	if !cols["project_id"] {
		// DEFAULT 0 是给"加列这一刻"用的占位：bindOrphanRuns 随后会把每一行改到默认项目上。
		// 不能写成 DEFAULT 1 再指望它——默认项目确实是 id 1（ensureDefaultProject 显式写入），
		// 但那是一条"两个地方各自假设"的规则，而这里已经有一步真的去绑定了。
		if _, err := tx.Exec(`ALTER TABLE run ADD COLUMN project_id INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("upgrade v1 → v2: add run.project_id: %w", err)
		}
	}
	if cols["scope_json"] {
		if _, err := tx.Exec(`ALTER TABLE run DROP COLUMN scope_json`); err != nil {
			return fmt.Errorf("upgrade v1 → v2: drop run.scope_json (it moved to project): %w", err)
		}
	}
	return nil
}

// tableColumns 读出 table 的列集合；表不存在时返回 (nil, nil)。
//
// 用 sqlite_master 判"在不在"，而不是 pragma_table_info 得到 0 行——后者对"表不存在"与
// "表存在但没有列"给同一个答案，而这里两种情况的处置不同（新库 vs 坏库）。
func tableColumns(q columnReader, table string) (map[string]bool, error) {
	var name string
	err := q.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up table %s: %w", table, err)
	}
	return columnSet(q, table)
}

// DefaultProjectName 是首次启动时自动建的那一个项目的名字。
//
// 一个项目都没有的库在界面上会是一片空白，而"项目"这一层本来是给操作者组织批次用的；
// 先给一个默认项目，`vhk serve` 首次启动之后 run 就有地方挂了。多项目的管理还没实现
// （见 UI 的项目管理页写着缺什么）。
const DefaultProjectName = "默认项目"

// ensureDefaultProject 在 project 表为空时建出默认项目，id 显式为 1。
//
// 显式 id 不是洁癖：从 v1 升级上来的库用 ALTER 加的 project_id 列带 DEFAULT 0（见
// prepareRunTableForV2），随后的 bindOrphanRuns 把它改到 MIN(project.id) 上；把默认项目的 id
// 钉成 1 让"那个 DEFAULT 0 的占位"与"唯一那个项目"之间的关系不依赖 AUTOINCREMENT 的实现细节。
func ensureDefaultProject(tx *sql.Tx) error {
	var n int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM project`).Scan(&n); err != nil {
		return fmt.Errorf("count projects: %w", err)
	}
	if n > 0 {
		return nil
	}
	if _, err := tx.Exec(
		`INSERT INTO project(id, name, status, scope_json, created_at, notes) VALUES(1, ?, 'active', '{}', ?, '')`,
		DefaultProjectName, now(),
	); err != nil {
		return fmt.Errorf("create the default project: %w", err)
	}
	return nil
}

// bindOrphanRuns 把"没有项目、或者指向一个不存在的项目"的 run 绑到最早的那个项目上。
//
// 升级路径上它做的是全部的工作（v1 的每一行 project_id 都是那个 DEFAULT 0 占位）；新库上它
// 一行都不碰。NULL 也要算进来：列在升级路径上是 NOT NULL，但一个手工改过的库可能不是。
func bindOrphanRuns(tx *sql.Tx) error {
	if _, err := tx.Exec(`UPDATE run SET project_id = (SELECT MIN(id) FROM project)
		WHERE project_id IS NULL OR project_id NOT IN (SELECT id FROM project)`); err != nil {
		return fmt.Errorf("bind existing runs to the default project: %w", err)
	}
	return nil
}

// recordVersion 写 schema_version。
//
// 与以前那句 INSERT OR IGNORE 的差别是**升级**这一件事：v1 的库里已经有一行 '1'，而
// INSERT OR IGNORE 不会改写它，于是"迁移成功、版本还是 1"会让两道闸门从此一直拒绝这个库，
// 而每一次启动都"成功"地重新迁移一遍。所以这里用 upsert：本 build 跑完之后，版本行只能是
// 它写的那个值。
func recordVersion(tx *sql.Tx) error {
	if _, err := tx.Exec(`INSERT INTO meta(key, value) VALUES('schema_version', ?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value`, schemaVersion); err != nil {
		return fmt.Errorf("record schema_version: %w", err)
	}
	return nil
}

// requireVersion 在事务里读回 schema_version，要求它真的等于本 build 写的版本。
//
// 少了这一步，一个 meta 里写着别的版本的库会被 Migrate 当成"我已经迁过了"：历史上这里用的是
// INSERT OR IGNORE，它对已存在的版本行什么都不写，而 Migrate 又不回头看一眼，于是那句
// "我迁移好了"是一句没核对过的话。发现这个缺陷的形状是 schema_version = "0"：Migrate 接受、
// RequireSchemaAt 拒绝，而 RequireSchemaAt 给的补救永远做不到。现在版本行由 recordVersion
// 写成"本 build 的版本"，这里读回来核对，两边对同一个库给同一个答案。
func requireVersion(q queryRower) error {
	var version string
	err := q.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("record schema_version: the row is missing right after writing it")
	}
	if err != nil {
		return fmt.Errorf("read back schema_version: %w", err)
	}
	if version != schemaVersion {
		return versionMismatch(version)
	}
	return nil
}

// requireColumnsIfTableExists 是 migrateSchema 的 pre-flight：表不在就算通过（新库），表在就按
// 同一份清单核对。判据用 sqlite_master，而不是"查 pragma_table_info 得到 0 行"——后者对
// "表不存在"与"表存在但没有列"给出同一个答案，而这两种情况的处置不同。
func requireColumnsIfTableExists(q rowsQuerier, table string, wanted []string) error {
	rows, err := q.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table)
	if err != nil {
		return fmt.Errorf("look up table %s: %w", table, err)
	}
	exists := rows.Next()
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("look up table %s: %w", table, err)
	}
	rows.Close()
	if !exists {
		return nil
	}
	return requireColumns(q, table, wanted)
}

// requiredRequestColumns 是 schema v2 里 request 表的**全部**列，用来回答"这个库是不是我们的"。
//
// 为什么要单独校验：CREATE TABLE IF NOT EXISTS 对**已经存在**的表什么都不做，它不会给旧表补列。
// 于是一个早于本次 schema 的库会一路"迁移成功"，直到第一次 INSERT 才报一句 no such column。
// 那既不是可照做的错误，也把一个 schema 问题伪装成了导入问题。
//
// 为什么是全部列而不是"后加的那几列"：清单短一列，两条闸门就可能在同一个库上给出不同的
// 判定。实测形状是一个缺 dedup_key 的 request 表——旧的清单里没有它，于是 RequireSchemaAt
// 接受，而 Migrate 在建唯一索引 ux_request_dedup 时以 "no such column: dedup_key" 失败。
// 清单必须是 schema 文件的列集合本身，加列时两边一起加（schema 文件与这里只隔几百行）。
//
// 这份清单**跨版本是稳定的**：v2 没有动 request 表，所以它同时就是 v1 的列集合，也就是
// pre-flight 能在升级之前用同一份判据判断"这个库的 request 表是不是我们的"的原因。
//
// v1 时代这里写着"版本号因此不需要动，一个停在 1 上的旧库会被两边拒绝"——那是当时没有升级
// 路径时的事实。现在有了升级路径（migrateSchema 的 upgrade 段落），版本号是 "2"，而一个停在
// "1" 上的库会被 Migrate 升级、被 RequireSchemaAt 以"跑一次 vhk serve"拒绝（它能做到）。
var requiredRequestColumns = []string{
	"id", "run_id", "source", "method", "scheme", "scheme_captured", "host_key", "path",
	"query_keys", "url_raw", "request_line", "req_headers", "req_body",
	"resp_status", "resp_headers", "resp_body", "dedup_key", "hit_count",
	"first_seen", "last_seen", "raw_ref",
}

// requiredRunColumns 是 v2 里 run 表的全部列。
//
// 它只比 request 的清单短一点，但回答的是同一类问题：一个"版本写着 2、run 却没有 project_id"
// 的库不是我们认识的 v2（那是一次失败的升级之后留下的半截库）。两条闸门都用这份清单，所以
// 两个入口对同一个坏库说同一句话。
var requiredRunColumns = []string{
	"id", "project_id", "seed_kind", "seed_value", "started_at", "status",
}

// rowsQuerier 是 *sql.DB 与 *sql.Tx 共有的那一条查询方法：列核对既要在迁移事务里跑（Migrate），
// 也要在只读探测里跑（RequireSchemaAt），而这两处拿到的句柄类型不同。查询与 QueryRow 都需要，
// 所以接口只声明 Query，单行读取用它自己再包一层（见 requireVersion 用的 queryRower）。
type rowsQuerier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// queryRower 是 rowsQuerier 的单行版本，requireVersion 在两个闸门里都要用。
type queryRower interface {
	QueryRow(query string, args ...any) *sql.Row
}

// columnReader 是"既能查多行、也能查一行"的最小接口：*sql.DB 与 *sql.Tx 都满足它，所以
// tableColumns 在迁移事务里与在测试里（拿着 *sql.DB）用的是同一段代码。
type columnReader interface {
	rowsQuerier
	queryRower
}

// requireRequestColumns 用生产 schema 的列集合核对 request 表。
func requireRequestColumns(q rowsQuerier) error {
	return requireColumns(q, "request", requiredRequestColumns)
}

// requireRunColumns 用 v2 的列集合核对 run 表（v2 加了 project_id）。
func requireRunColumns(q rowsQuerier) error {
	return requireColumns(q, "run", requiredRunColumns)
}

// columnSet 读出 table 的列集合。调用方自己决定"表不存在"算不算错（requireColumns 把它变成
// 一句可照做的错误，tableColumns 把它变成 nil）。
func columnSet(q rowsQuerier, table string) (map[string]bool, error) {
	rows, err := q.Query(`SELECT name FROM pragma_table_info('` + table + `')`)
	if err != nil {
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	have := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return nil, fmt.Errorf("read %s columns: %w", table, err)
		}
		have[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("read %s columns: %w", table, err)
	}
	// 先关闭再返回：连接池只有一条连接，别把游标留给下一条语句。
	rows.Close()
	return have, nil
}

// requireColumns 核对 table 真的有 wanted 里的每一列；wanted 为空表示这份 schema 不归这里管
// （测试夹具），直接通过。
func requireColumns(q rowsQuerier, table string, wanted []string) error {
	if len(wanted) == 0 {
		return nil
	}
	have, err := columnSet(q, table)
	if err != nil {
		return err
	}

	// 一张表都没有 = **表不存在**，不是"表存在但列不对"。这两种形状的补救不一样：表不存在
	// 时 `vhk serve` 的 CREATE TABLE IF NOT EXISTS 真的会把它建出来（Migrate 因此会修复它），
	// 而列不对时那句建议是无效的（建表语句不会改已存在的表）。以前两种都说成"predates schema
	// v1 → 删掉数据目录"，于是对一个**可修复**的库给出了破坏性的建议。
	if len(have) == 0 {
		return fmt.Errorf("this database has no %s table of ours (the table does not exist): "+
			"run `vhk serve` once and `CREATE TABLE IF NOT EXISTS` will create it", table)
	}

	for _, name := range wanted {
		if !have[name] {
			return fmt.Errorf("this database predates schema v1 (%s.%s is missing; "+
				"CREATE TABLE IF NOT EXISTS cannot add columns to an existing table): "+
				"delete the data directory and run `vhk serve` once to create a fresh database", table, name)
		}
	}
	return nil
}
