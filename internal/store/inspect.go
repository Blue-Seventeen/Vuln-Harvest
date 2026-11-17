package store

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DBSizes 是数据库文件与它两个伴生文件的**实测字节数**（os.Stat 量出来的）。
//
// 刻意不是 page_count * page_size：那只是 SQLite 自己的说法，说对了也不能证明文件缩了。
// 删数据之后真正决定"用户看到多少磁盘被占用"的是这三个文件的尺寸——WAL 与 SHM 也是它的一部分，
// 只看主库会把刚刚写进 WAL 的几 MB 当成"已释放"。
type DBSizes struct {
	DB  int64
	WAL int64
	SHM int64
}

// Total 是三个文件之和：FreedBytes 就是它的前后差。
func (s DBSizes) Total() int64 { return s.DB + s.WAL + s.SHM }

// FileSizes 量出 <dbPath>、<dbPath>-wal、<dbPath>-shm 的真实字节数。
//
// 主库不存在时报错而不是报 0：一个"0 字节的数据库"不是可用的测量结果，
// 调用方（清空前的计划、清空后的核对）拿它算差值会得出一个假数字。
// 两个伴生文件不存在则记 0——那是正常状态（干净关库会删掉 -wal/-shm）。
func FileSizes(dbPath string) (DBSizes, error) {
	if _, err := os.Stat(dbPath); err != nil {
		if os.IsNotExist(err) {
			return DBSizes{}, fmt.Errorf("measure %s: no such file", dbPath)
		}
		return DBSizes{}, fmt.Errorf("measure %s: %w", dbPath, err)
	}
	var sizes DBSizes
	for _, part := range []struct {
		path string
		dst  *int64
	}{
		{dbPath, &sizes.DB},
		{dbPath + "-wal", &sizes.WAL},
		{dbPath + "-shm", &sizes.SHM},
	} {
		n, err := statSize(part.path)
		if err != nil {
			return sizes, err
		}
		*part.dst = n
	}
	return sizes, nil
}

func statSize(path string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return 0, fmt.Errorf("stat %s: is a directory", path)
	}
	return info.Size(), nil
}

// InspectReport 是独立核对的结果。
//
// "独立"是它的全部价值：它只由"按路径重开库 + 数行 + stat 文件"得出，
// 既不读 PurgeReport，也不共享清空期间留下的任何状态。清空进程自报的计数
// 无论多么自洽，都不能代替这个第二个观察者。
type InspectReport struct {
	// Rows 是整库的行数，每张表一行。
	Rows map[string]int64
	// ScopeRows 是**这次清空的范围**内的行数：整库清空时等于 Rows；按 run 清空时只是那个
	// run 的行。它存在的理由就是"删后的这一半"——只看整库行数的话，"删了同样行数的错误
	// run"与"删对了"完全同形（见 VerifyReport 里 ScopeEmpty 的注释）。
	ScopeRows map[string]int64
	// SchemaVersion 是核对时读回来的 meta.schema_version；空串表示读不到（没有这一行或
	// 读失败）。它让"schema_version 必须活下来"成为一条可核对的判据，而不是一句注释。
	SchemaVersion string
	DBBytes       int64
	WALBytes      int64
	SHMBytes      int64
	Leftovers     []string // <data>/raw 下的直接条目：nil 表示该目录不存在，空切片表示存在但为空
}

// inspectTables 是要数行的表：四张数据表 + meta。
//
// meta 不在清空的删除范围内，但它必须活下来（schema_version）——把它一起数出来，
// "保留"这件事才有独立证据，而不只是靠 purge 的注释保证。
var inspectTables = []string{"request", "finding", "finding_event", "run", "meta"}

// Inspect 按路径自己打开数据库，数每张表的行（整库与这个范围各一份）、读回 schema_version、
// 量三个文件的字节数、列出 <data>/raw 的条目。
//
// 顺序上的三个要点：
//   - 先 stat 再打开。SQLite 打开一个不存在的路径会**创建**它，而核对动作不许有副作用：
//     一次 Inspect 不该在磁盘上留下一个空库，也不该让"库不存在"这个事实变成"库存在但没数据"。
//   - 尺寸在打开**之前**量。打开这个库本身就会建出 -wal/-shm，量到的就变成"核对程序自己的
//     脚印"，而不是清空动作留下的那个状态。报出来的数字要描述被核对的对象，不是核对者。
//   - 行数在打开之后数（那是唯一的读法）。于是报告里"文件多大"与"有多少行"来自同一次
//     短窗口内的两次观察——它们属于同一个瞬间，不会出现"文件是清空前的、行是清空后的"。
//
// sc 只影响 ScopeRows：整库清空时它是 Rows 的副本（范围就是整库），按 run 清空时它是那个
// run 的四张表行数。范围映射与删除共用 scopeWhere，所以"数的是不是删的那个范围"不需要再论证。
//
// 连接用 openWithoutPragmas：不带任何连接级 PRAGMA，所以核对不会把老库的日志模式改掉。
//
// 它仍然是一个**读写打开**，因此会在一个带未 checkpoint -wal 的库上做一次 checkpoint（见
// RequireSchemaAt 的实测）。这里刻意不改成 ProbeSchemaOnCopy 那套副本规则：Inspect 只在
// 清空之后、对我们自己的库运行，而那个时刻改文件本来就是预期行为，读到的必须是清空后的真实
// 状态——核对一份副本会核对错对象。
//
// 出错时返回一份已经填好的报告加错误：调用方可以把已经拿到的行数打出来，
// 不必因为"残留列不出来"就丢掉"行数是多少"这个已经获得的证据。
func Inspect(dbPath, dataDir string, sc Scope) (InspectReport, error) {
	if err := sc.validate(); err != nil {
		return InspectReport{}, fmt.Errorf("inspect: %w", err)
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return InspectReport{}, fmt.Errorf("inspect: no database at %s (refusing to create one)", dbPath)
		}
		return InspectReport{}, fmt.Errorf("inspect: stat %s: %w", dbPath, err)
	}
	if info.IsDir() {
		return InspectReport{}, fmt.Errorf("inspect: %s is a directory", dbPath)
	}

	sizes, err := FileSizes(dbPath)
	if err != nil {
		return InspectReport{}, fmt.Errorf("inspect: %w", err)
	}

	db, err := openWithoutPragmas(dbPath)
	if err != nil {
		return InspectReport{}, err
	}
	defer db.Close()

	rep := InspectReport{
		Rows:      make(map[string]int64, len(inspectTables)),
		ScopeRows: make(map[string]int64, len(purgeTableOrder)),
		DBBytes:   sizes.DB,
		WALBytes:  sizes.WAL,
		SHMBytes:  sizes.SHM,
	}
	for _, table := range inspectTables {
		var n int64
		if err := db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&n); err != nil {
			return rep, fmt.Errorf("inspect: count %s: %w", table, err)
		}
		rep.Rows[table] = n
	}
	// 范围内的行数走与删除同一份范围定义（scopeWhere）；meta 没有范围，不在其中。
	for _, table := range purgeTableOrder {
		where, args, err := scopeWhere(table, sc)
		if err != nil {
			return rep, err
		}
		var n int64
		if err := db.QueryRow("SELECT COUNT(*) FROM "+table+where, args...).Scan(&n); err != nil {
			return rep, fmt.Errorf("inspect: count %s in scope: %w", table, err)
		}
		rep.ScopeRows[table] = n
	}
	var version sql.NullString
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return rep, fmt.Errorf("inspect: read schema_version: %w", err)
		}
		// 没有这一行不是读失败：正是"schema_version 不见了"，由 VerifyPurge 判为失败。
	} else if version.Valid {
		rep.SchemaVersion = version.String
	}

	leftovers, err := rawLeftovers(dataDir)
	if err != nil {
		return rep, err
	}
	rep.Leftovers = leftovers
	return rep, nil
}

// openWithoutPragmas 开一条**无连接级 PRAGMA** 的连接，给清空后的独立核对（Inspect）用。
//
// 为什么不用 Open：Open 会给每条连接下发 _journal_mode=WAL，而**设置 WAL 是对文件的持久变更**。
// 拿它去核对一个回滚日志模式的老库，就会顺手把那个库改成 WAL——核对动作的契约是"没有副作用"。
//
// DSN 走 fileURI（`file:…?mode=rw`），不是裸路径 + 查询串：
//   - 裸路径里的 `?`/`#` 仍然被 SQLite 当成查询串/fragment 的起点，于是路径会被**截断成另一个
//     文件**（fileURI 的注释里记着那次实测：`…\acme?2026\vh.db` 被打开成了 `…\acme`）。在
//     Windows 上 `?` 不是合法目录字符，所以 CLI 走不到；但 Inspect 在 POSIX 上会被编译并运行，
//     那时它会去核对（并创建）错的那个文件。
//   - mode=rw 让"这条连接不创建库"由 SQLite 自己保证，不再只靠调用方先 stat 过：缺文件时
//     得到的是一个显式错误（SQLITE_CANTOPEN），不是磁盘上多出来的一个空库。
//
// 启动时的 schema 探测（RequireSchemaAt）走的是另一种 DSN：它比这里更早，不能假设文件存在，
// 所以用 file: URI + mode=rw（不创建）且同样不下发 PRAGMA。
//
// 单连接的理由与 Open 相同：多条池化连接各自持有快照，交错读会数出互相矛盾的数。
// 代价是没有 busy_timeout：库被占用时立刻报错，而不是等 5 秒——对"这件事没做成"，
// 早说比晚说好。
func openWithoutPragmas(dbPath string) (*sql.DB, error) {
	dataSource, err := fileURI(dbPath, "mode=rw")
	if err != nil {
		return nil, err
	}
	return open(dbPath, dataSource)
}

// OpenBare 是 openWithoutPragmas 的导出形态，给"只看不改"的**计划**路径用。
//
// `vhk purge` 没有 --yes 时只报计划：那个动作不该改被观察的对象。用 store.Open 会在连接建立
// 时把 _journal_mode=WAL 写进文件头（对一个回滚日志模式的老库是一次持久变更），而计划阶段连
// 删除都还没发生——一份"将要失去什么"的报告没有理由先改写那个文件。
//
// 它**不创建**库：DSN 是 file:<转义后的路径>?mode=rw，缺文件时 SQLite 直接报 SQLITE_CANTOPEN
// （由驱动保证，不是靠调用方先 stat）。它也不给自己加 busy_timeout：只读计数被占用时
// 立刻报错，比等 5 秒再报错好。真正的清空仍然走 store.Open：secure_delete / auto_vacuum
// 那套 PRAGMA 是删除契约的一部分，不能省。
func OpenBare(dbPath string) (*sql.DB, error) {
	return openWithoutPragmas(dbPath)
}

// rawLeftovers 列出 <data>/raw 下的直接条目。它不递归、不删除、不动任何东西。
//
// 这个目录 M1 还不创建（原始留档属于 C2/M2），所以通常不存在——不存在就是零残留，
// 而不是"没有检查"。目录存在时把条目名报出来，是因为清空命令对它们没有所有权：
// 它们可能是操作者自己放进去的东西（用户的原始包、截图、笔记），本产品既不该删，
// 也不该假装它们不存在。目录条目带尾分隔符，读的人不会把子目录误当成文件。
//
// 返回值区分两种"空"：目录不存在返回 nil，目录存在但为空返回空切片。
// 两者对操作者的含义不同（"没有这个目录" vs "目录在、里面没东西"），
// 打印时必须分开说，不能都写成"没有残留"。
func rawLeftovers(dataDir string) ([]string, error) {
	if dataDir == "" {
		return nil, nil
	}
	dir := filepath.Join(dataDir, "raw")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		// 包括"raw 存在但不是目录"：这时读不到内容，就不能说"没有残留"。
		return nil, fmt.Errorf("inspect leftovers: read %s: %w", dir, err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() {
			name += string(os.PathSeparator)
		}
		names = append(names, name)
	}
	return names, nil
}
