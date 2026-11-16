package store

import (
	"database/sql"
	"fmt"
)

// purgeTableOrder 是清空时的删除顺序：先子表，后父表。
//
// 不靠 ON DELETE CASCADE"顺手"删掉子行，有两个理由：
//  1. 级联删除不计入 RowsAffected。报告里写着"删除 1 行"而实际连级联删了 13 行，
//     是两种完全不同的核对结论，而清空命令的输出正是操作者唯一的凭据；
//  2. 顺序显式写下来的话，即使外键被关掉，也不会留下孤儿行。
//
// meta 不在这个列表里：schema_version 必须活着，否则下一次 serve 打开的是一个没有版本的库。
var purgeTableOrder = []string{"finding_event", "finding", "request", "run"}

// PurgeReport 是一次清空动作的**自报**结果：这个进程认为自己删了什么、释放了多少字节。
//
// 它刻意不是验证。一个把删除数与释放量都算错的进程，自报也会自洽；验证只能来自
// 另一个观察者——关掉句柄、按路径重开、数一遍行、量一遍文件（见 Inspect）。
//
// FreedBytes 由**真实文件尺寸**的差得出（db + -wal + -shm），而不是 page_count * page_size。
// 它可能为负：那说明三个文件反而变大了（例如压缩失败、WAL 长出来了），
// 负数照样如实报出来，不做截断——把 -5000 报成 0 就是一次漂亮的谎言。
type PurgeReport struct {
	DeletedRows map[string]int64
	FreedBytes  int64
	Compacted   bool   // false 表示压缩没做成
	CompactErr  string // 没做成的原因，Compacted 为 true 时为空
}

// PurgeRun 删除某个 run 及其全部下级数据：finding_event → finding → request → run。
//
// runID 不存在时不算错误：四张表都删 0 行，报告如实写 0。清空命令的"计划"输出
// 已经把每个范围的行数打出来了，操作者在按下 -yes 之前就看得到 0，
// 因此这里不必再用一次报错来防手误；而保全"可重复执行"更重要。
func PurgeRun(db *sql.DB, runID int64) (PurgeReport, error) {
	if runID <= 0 {
		return PurgeReport{}, fmt.Errorf("purge run: run id must be positive, got %d", runID)
	}
	return purge(db, runID)
}

// PurgeAll 清空四张数据表，保留 meta（见 purgeTableOrder）。
//
// 它**不删任何文件**：数据目录里可能躺着用户自己的东西，本产品只拥有自己建的表。
// <data>/raw 下的条目由 Inspect 报出来，交给人处理。
//
// 另外两张由 SQLite 自己维护的表刻意不动：meta（schema_version 必须活着）与
// sqlite_sequence（AUTOINCREMENT 的计数器）。后者不含任何采集内容，只是一串行号上限；
// 留着它的后果是清空之后 id 继续往前走，而不是从 1 重新发号。这比"顺手清掉它"更安全：
// 复用旧的 run id 会让旧报告里的 run_id 指向一个完全不同的批次。
func PurgeAll(db *sql.DB) (PurgeReport, error) {
	return purge(db, 0)
}

// CountRun 数出某个 run 范围下四张表各有多少行，不动任何数据。
// 它服务于 -yes 之前的"将要删除什么"：操作者必须先看见数字，再决定要不要确认。
func CountRun(db *sql.DB, runID int64) (map[string]int64, error) {
	if runID <= 0 {
		return nil, fmt.Errorf("count run: run id must be positive, got %d", runID)
	}
	return countScoped(db, runID)
}

// CountAll 数出整库四张表的行数，不动任何数据。
func CountAll(db *sql.DB) (map[string]int64, error) { return countScoped(db, 0) }

// purge 是 PurgeRun/PurgeAll 的共同实现：量尺寸 → 在一个事务里删 → 压缩 → 再量尺寸。
//
// runID == 0 表示不限范围（整库）。这一个哨兵值只活在包内部，对调用方是两个具名函数。
func purge(db *sql.DB, runID int64) (PurgeReport, error) {
	rep := PurgeReport{DeletedRows: make(map[string]int64, len(purgeTableOrder))}

	before, err := mainFileSizes(db)
	if err != nil {
		return rep, fmt.Errorf("measure before purge: %w", err)
	}
	if err := deleteScoped(db, runID, rep.DeletedRows); err != nil {
		return rep, err
	}
	// 压缩失败不中止：行已经删了，报告仍然有意义。失败原因如实记进 CompactErr，
	// 由调用方决定怎么呈现——这里既不改写成成功，也不悄悄重试。
	rep.Compacted, rep.CompactErr = compact(db)
	after, err := mainFileSizes(db)
	if err != nil {
		return rep, fmt.Errorf("measure after purge: %w", err)
	}
	// 正的差值才是"释放"。反过来的减法会得到一个漂亮的负数，看起来像"什么都没省"。
	rep.FreedBytes = before.Total() - after.Total()
	return rep, nil
}

// deleteScoped 在一个事务里按 purgeTableOrder 删除。
//
// 一个事务的理由：半途失败时不会有"finding 没了但 request 还在"的中间态落盘，
// 读者不必从回滚去推断清空到底做完了没有。
func deleteScoped(db *sql.DB, runID int64, out map[string]int64) error {
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin purge: %w", err)
	}
	// 提交成功后再 Rollback 是空操作；这里只用于失败路径。
	defer func() { _ = tx.Rollback() }()

	for _, table := range purgeTableOrder {
		where, args := scopeWhere(table, runID)
		res, err := tx.Exec("DELETE FROM "+table+where, args...)
		if err != nil {
			return fmt.Errorf("purge %s: %w", table, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("purge %s: rows affected: %w", table, err)
		}
		out[table] = n
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit purge: %w", err)
	}
	return nil
}

// countScoped 与 deleteScoped 共用同一份范围映射：数的和删的必须是同一个范围，
// 否则"计划里说要删 3 行、实际删了 2 行"这种偏差会无声地发生。
func countScoped(db *sql.DB, runID int64) (map[string]int64, error) {
	out := make(map[string]int64, len(purgeTableOrder))
	for _, table := range purgeTableOrder {
		where, args := scopeWhere(table, runID)
		var n int64
		if err := db.QueryRow("SELECT COUNT(*) FROM "+table+where, args...).Scan(&n); err != nil {
			return out, fmt.Errorf("count %s: %w", table, err)
		}
		out[table] = n
	}
	return out, nil
}

// scopeWhere 给一张表配上它的范围条件。
//
// 表名只来自 purgeTableOrder 这个内部常量列表，永远不会是外部输入，
// 所以这里可以用字符串拼接；参数一律走占位符。
func scopeWhere(table string, runID int64) (string, []any) {
	if runID == 0 {
		return "", nil
	}
	switch table {
	case "finding_event":
		// finding_event 没有 run_id 列：它的范围由所属 finding 决定。
		return " WHERE finding_id IN (SELECT id FROM finding WHERE run_id=?)", []any{runID}
	case "run":
		return " WHERE id=?", []any{runID}
	default:
		return " WHERE run_id=?", []any{runID}
	}
}

// compact 回收空间：wal_checkpoint(TRUNCATE) → VACUUM → wal_checkpoint(TRUNCATE)。
//
// 三步都必须在事务**之外**（VACUUM 不能在事务里跑）。第一次 checkpoint 把已经提交的删除
// 折回主库并清空 WAL；VACUUM 重写整库、消除碎片；第二次 checkpoint 把 VACUUM 写出来的页面
// 折回主库并把 WAL 截到 0——少了这一步，紧接着量到的"释放字节数"里会混着一份刚写出来的 WAL，
// 数字对操作者就没有意义了。
//
// 任何一步失败都返回 (false, 原因)，而不是吞掉或重试：并发读者、被占用的文件都会让这两条
// PRAGMA 做不成事，而"没压缩成"与"压缩了"对用户是两个不同的结论，不允许含糊。
func compact(db *sql.DB) (bool, string) {
	if err := checkpoint(db); err != nil {
		return false, err.Error()
	}
	if _, err := db.Exec(`VACUUM`); err != nil {
		return false, "vacuum: " + err.Error()
	}
	if err := checkpoint(db); err != nil {
		return false, err.Error()
	}
	return true, ""
}

// checkpoint 执行 PRAGMA wal_checkpoint(TRUNCATE)，并把 busy 当成失败。
//
// 这条 PRAGMA 不报错地"做不成"：有并发读者时它返回 busy=1，WAL 不会被截断。
// 只看 err 会得到一个成功的假象，所以三列都要读：busy、WAL 里的帧数、已 checkpoint 的帧数。
func checkpoint(db *sql.DB) error {
	var busy, log, done int64
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &done); err != nil {
		return fmt.Errorf("wal checkpoint: %w", err)
	}
	if busy != 0 {
		return fmt.Errorf("wal checkpoint: database is busy (busy=%d, log=%d, checkpointed=%d): "+
			"another connection is using it, so the WAL was not truncated", busy, log, done)
	}
	return nil
}

// mainFileSizes 找出主库文件的真实路径（PRAGMA database_list），再量三个文件的尺寸。
//
// 不接收路径参数是刻意的：PurgeRun/PurgeAll 的签名里只有 *sql.DB，而"到底在量哪个文件"
// 必须由这条连接自己回答，不能由调用方猜——猜错就会去量一个无关文件，报出一个看似合理的假数字。
func mainFileSizes(db *sql.DB) (DBSizes, error) {
	rows, err := db.Query(`PRAGMA database_list`)
	if err != nil {
		return DBSizes{}, fmt.Errorf("database_list: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var (
			seq  int64
			name string
			file string
		)
		if err := rows.Scan(&seq, &name, &file); err != nil {
			return DBSizes{}, fmt.Errorf("database_list: %w", err)
		}
		if name != "main" {
			continue
		}
		if file == "" {
			return DBSizes{}, fmt.Errorf("main database has no file on disk")
		}
		return FileSizes(file)
	}
	if err := rows.Err(); err != nil {
		return DBSizes{}, fmt.Errorf("database_list: %w", err)
	}
	return DBSizes{}, fmt.Errorf("database_list: no main database")
}
