package store

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// sampleRec 造一条可落库的记录。URLRaw 是抓到的 request-target（这里用 absolute-form 的形态，
// 因为样本是从 URL 造出来的）；scheme 与 host_key 必须已经派生，否则 InsertOrMergeRequest
// 会显式拒绝——空派生字段会让规范 URL 退化，所有样本塌成一个去重键。
func sampleRec(path string) httpreq.Record {
	return httpreq.Record{
		Method:  "GET",
		Scheme:  "http",
		HostKey: "example.com",
		Path:    path,
		URLRaw:  rawText("http://example.com" + path),
	}
}

// openTestDBIn 在给定目录里开库并迁移，返回句柄与库文件路径。
// 需要"清空之后再按路径重开核对"的测试必须自己掌握目录与路径。
func openTestDBIn(t *testing.T, dir string) (*sql.DB, string) {
	t.Helper()
	dbPath := filepath.Join(dir, "vh.db")
	db, err := Open(dbPath)
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	t.Cleanup(func() { db.Close() }) // 兜底：断言失败时句柄也要关，否则 Windows 拒绝删目录
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db, dbPath
}

// seedRun 在一个 run 下落一条请求，并给它挂一条 finding 与一条 finding_event。
func seedRun(t *testing.T, db *sql.DB, runID int64, path string) (requestID, findingID int64) {
	t.Helper()
	requestID, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec(path), "inline")
	if err != nil {
		t.Fatalf("insert request %s: %v", path, err)
	}
	res, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, created_at, updated_at)
		VALUES(?,?,?,?,?,?)`,
		runID, requestID, "secret", "finding for "+path, "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("insert finding %s: %v", path, err)
	}
	if findingID, err = res.LastInsertId(); err != nil {
		t.Fatalf("finding id %s: %v", path, err)
	}
	if _, err := db.Exec(`INSERT INTO finding_event(finding_id, actor, from_verdict, to_verdict, note, at)
		VALUES(?,?,?,?,?,?)`,
		findingID, "human", "suspected", "confirmed", "event for "+path, "2026-01-01T00:00:00Z"); err != nil {
		t.Fatalf("insert finding_event %s: %v", path, err)
	}
	return requestID, findingID
}

func countRows(t *testing.T, db *sql.DB, table string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestPurgeRunOfAMissingRunIsAStoreLevelNoOp 钉住"库层面的空操作"这一半（B4 的另一半在 CLI）。
//
// PurgeScope(RunScope(id)) 对一个不存在的 run 不报错、四张表各删 0 行：清空命令要能被重复
// 执行，而"这个 id 已经没有数据可删"与"这次删除失败"是两件事。**变的是呈现与退出码，不是
// 这里**：`vhk purge --run 999 --yes` 以前会把这个空操作包装成一次成功（exit 0 +
// "committed (irreversible)"），现在 CLI 会说"没有这个 run、什么都没删"并返回非零。
func TestPurgeRunOfAMissingRunIsAStoreLevelNoOp(t *testing.T) {
	dir := t.TempDir()
	db, _ := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "exists")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	seedRun(t, db, runID, "/exists")

	rep, err := PurgeScope(db, RunScope(runID+1000))
	if err != nil {
		t.Fatalf("PurgeScope of a missing run must not fail at the store level: %v", err)
	}
	if !rep.Committed {
		t.Fatalf("the (empty) delete transaction still commits: %+v", rep)
	}
	for table, n := range rep.DeletedRows {
		if n != 0 {
			t.Fatalf("deleted %d rows from %s for a run that does not exist (%v)", n, table, rep.DeletedRows)
		}
	}
	if got := countRows(t, db, "request"); got != 1 {
		t.Fatalf("the existing run lost rows: request = %d, want 1", got)
	}
}

// TestPurgeRunRemovesOnlyThatRun 覆盖"按范围清空"：目标 run 的三层数据（请求、结论、判定事件）
// 与 run 自身都必须消失，另一个 run 必须一行不少。
//
// 断言的数字全部写到具体值：DeletedRows 只是本进程的自报数，所以要另外按路径重开一次库，
// 用 Inspect 独立数一遍剩余行——那是"另一个观察者"，不是把同一个计数器抄两遍。
func TestPurgeRunRemovesOnlyThatRun(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	keep, err := EnsureRun(db, "url", "keep-me")
	if err != nil {
		t.Fatalf("ensure run keep: %v", err)
	}
	drop, err := EnsureRun(db, "url", "drop-me")
	if err != nil {
		t.Fatalf("ensure run drop: %v", err)
	}
	seedRun(t, db, keep, "/keep")
	seedRun(t, db, drop, "/drop")

	rep, err := PurgeScope(db, RunScope(drop))
	if err != nil {
		t.Fatalf("purge run %d: %v", drop, err)
	}
	if !rep.Committed {
		t.Fatalf("report must say the delete transaction committed: %+v", rep)
	}
	want := map[string]int64{"finding_event": 1, "finding": 1, "request": 1, "run": 1}
	for table, n := range want {
		if got := rep.DeletedRows[table]; got != n {
			t.Fatalf("deleted %s = %d, want %d (report %v)", table, got, n, rep.DeletedRows)
		}
	}

	// 纯本进程的检查：另一个 run 的行必须原样在库里。
	for _, table := range []struct{ name, query string }{
		{"request", `SELECT COUNT(*) FROM request WHERE run_id=?`},
		{"finding", `SELECT COUNT(*) FROM finding WHERE run_id=?`},
	} {
		var n int64
		if err := db.QueryRow(table.query, keep).Scan(&n); err != nil {
			t.Fatalf("count %s of kept run: %v", table.name, err)
		}
		if n != 1 {
			t.Fatalf("kept run must survive: %s = %d, want 1", table.name, n)
		}
	}
	if n := countRows(t, db, "finding_event"); n != 1 {
		t.Fatalf("kept run's finding_event = %d, want 1", n)
	}

	// 独立观察者：关掉句柄，按路径重开数一遍。
	if err := db.Close(); err != nil {
		t.Fatalf("close before inspect: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if got := insp.Rows["run"]; got != 1 {
		t.Fatalf("inspect run = %d, want 1 (only the kept run)", got)
	}
	if got := insp.Rows["request"]; got != 1 {
		t.Fatalf("inspect request = %d, want 1", got)
	}
	if got := insp.Rows["finding"]; got != 1 {
		t.Fatalf("inspect finding = %d, want 1", got)
	}
	if got := insp.Rows["finding_event"]; got != 1 {
		t.Fatalf("inspect finding_event = %d, want 1 (the kept run's event)", got)
	}
}

// TestPurgeAllEmptiesDataAndKeepsSchemaVersion 覆盖全清的两条硬要求：
// 四张数据表必须归零；meta 必须留下 schema_version，否则下一次 serve 打开的是
// 一个"没有版本的空库"，要么被当成不匹配，要么被重新迁移。
func TestPurgeAllEmptiesDataAndKeepsSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	for i := 0; i < 3; i++ {
		runID, err := EnsureRun(db, "url", fmt.Sprintf("run-%d", i))
		if err != nil {
			t.Fatalf("ensure run %d: %v", i, err)
		}
		seedRun(t, db, runID, fmt.Sprintf("/p%d", i))
	}

	rep, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if !rep.Committed {
		t.Fatalf("report must say the delete transaction committed: %+v", rep)
	}
	if got := rep.DeletedRows["request"]; got != 3 {
		t.Fatalf("deleted request = %d, want 3 (%v)", got, rep.DeletedRows)
	}
	if got := rep.DeletedRows["run"]; got != 3 {
		t.Fatalf("deleted run = %d, want 3 (%v)", got, rep.DeletedRows)
	}
	if _, ok := rep.DeletedRows["meta"]; ok {
		t.Fatalf("meta must not be in the delete set, got %v", rep.DeletedRows)
	}

	for _, table := range []string{"finding_event", "finding", "request", "run"} {
		if n := countRows(t, db, table); n != 0 {
			t.Fatalf("after purge all, %s = %d, want 0", table, n)
		}
	}
	var version string
	if err := db.QueryRow(`SELECT value FROM meta WHERE key='schema_version'`).Scan(&version); err != nil {
		t.Fatalf("schema_version must survive purge all: %v", err)
	}
	if version != schemaVersion {
		t.Fatalf("schema_version = %q, want the version this build writes (%q)", version, schemaVersion)
	}

	// 独立观察者：重开一次，确认不是本进程的读视图在说谎。
	if err := db.Close(); err != nil {
		t.Fatalf("close before inspect: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	for _, table := range []string{"finding_event", "finding", "request", "run"} {
		if got := insp.Rows[table]; got != 0 {
			t.Fatalf("inspect %s = %d, want 0", table, got)
		}
	}
	if got := insp.Rows["meta"]; got != 1 {
		t.Fatalf("inspect meta = %d, want 1 (schema_version)", got)
	}
}

// TestPurgeAllReclaimsFileSpace 是"压缩真的回收了空间"的唯一硬证据：
// 先写进可测量的数据（300 条 × ~4 KiB 请求体），记下三个文件的真实字节数，
// 全清之后再量一次——必须明显变小。
//
// 断言用的是 os 层面的文件尺寸（FileSizes / Inspect），不是 page_count * page_size：
// 后者只是 SQLite 自己的说法，说对了也不能证明文件真的缩了。
func TestPurgeAllReclaimsFileSpace(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "bulk")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	const rows = 300
	const bodySize = 4096
	for i := 0; i < rows; i++ {
		rec := sampleRec(fmt.Sprintf("/bulk/%03d", i))
		rec.ReqBody = rawText(strings.Repeat(fmt.Sprintf("%04d", i), bodySize/4))
		if _, _, err := InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
			t.Fatalf("insert bulk row %d: %v", i, err)
		}
	}
	if got := countRows(t, db, "request"); got != rows {
		t.Fatalf("seeded request rows = %d, want %d", got, rows)
	}

	before, err := FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes before: %v", err)
	}
	if before.Total() < 1<<20 {
		t.Fatalf("fixture too small to measure: %d bytes (want >= 1 MiB)", before.Total())
	}

	rep, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if !rep.Committed {
		t.Fatalf("report must say the delete transaction committed: %+v", rep)
	}
	if !rep.Compacted {
		t.Fatalf("compaction did not run: CompactErr=%q", rep.CompactErr)
	}
	if rep.CompactErr != "" {
		t.Fatalf("CompactErr = %q, want empty when Compacted", rep.CompactErr)
	}

	// 独立观察者量尺寸：关掉句柄，重开一次再 stat。
	if err := db.Close(); err != nil {
		t.Fatalf("close before inspect: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	after := DBSizes{DB: insp.DBBytes, WAL: insp.WALBytes, SHM: insp.SHMBytes}
	// 口径与 PurgeReport.FreedBytes 一致：db + -wal（不含 -shm，它只在有连接打开时存在）。
	freed := durableBytes(before) - durableBytes(after)
	const minFreed = 800 << 10 // 800 KiB：留足余量，但只要回收没生效就必定失败
	t.Logf("sizes: before db=%d wal=%d shm=%d durable=%d; after db=%d wal=%d shm=%d durable=%d; freed=%d; report FreedBytes=%d",
		before.DB, before.WAL, before.SHM, durableBytes(before),
		after.DB, after.WAL, after.SHM, durableBytes(after), freed, rep.FreedBytes)
	if freed < minFreed {
		t.Fatalf("space not reclaimed: before %d durable bytes, after %d, freed %d (want >= %d)",
			durableBytes(before), durableBytes(after), freed, minFreed)
	}
	if durableBytes(after) > 1<<20 {
		t.Fatalf("after purge db+wal still hold %d bytes, want well under 1 MiB", durableBytes(after))
	}

	// PurgeReport 自报的释放量必须与两次独立实测一致。两边数的是同一组文件（db+wal），
	// 所以容差可以很小：8 KiB 只用来吸收"打开库本身写出的那一个 WAL 帧"（实测 4152 字节）。
	if diff := rep.FreedBytes - freed; diff > 8<<10 || diff < -(8<<10) {
		t.Fatalf("FreedBytes = %d, but real sizes say %d (diff %d)", rep.FreedBytes, freed, diff)
	}
}

// TestPurgeAllReclaimsSpaceWithoutAutoVacuum 是"VACUUM 这一步真的在干活"的证据。
//
// 上一条测试跑的是本产品自己建的库（auto_vacuum=FULL，建库时就写进了文件头），
// 那种库在提交时就会把空闲页挪到文件尾并截断——实测把 VACUUM 删掉，那条测试**照样通过**
// （前后都是 13 页）。所以它证明不了 VACUUM 有用。
//
// 这一条换成一个 auto_vacuum=NONE 的库：空间只会在 VACUUM 时回收，而这正是"升级前留下的老库"
// 或任何非本产品建的库的形状。删掉 VACUUM，这条断言必定失败。
func TestPurgeAllReclaimsSpaceWithoutAutoVacuum(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	// 裸 DSN：不设 auto_vacuum（默认 NONE），不使用 WAL。这就是一个"老库"。
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var autoVacuum int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&autoVacuum); err != nil {
		t.Fatalf("pragma auto_vacuum: %v", err)
	}
	if autoVacuum != 0 {
		t.Fatalf("fixture wants auto_vacuum=NONE(0), got %d", autoVacuum)
	}

	runID, err := EnsureRun(db, "url", "legacy")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	const rows = 300
	for i := 0; i < rows; i++ {
		rec := sampleRec(fmt.Sprintf("/legacy/%03d", i))
		rec.ReqBody = rawText(strings.Repeat(fmt.Sprintf("%04d", i), 1024))
		if _, _, err := InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
			t.Fatalf("insert row %d: %v", i, err)
		}
	}
	before, err := FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes before: %v", err)
	}
	if before.Total() < 1<<20 {
		t.Fatalf("fixture too small to measure: %d bytes", before.Total())
	}

	rep, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if !rep.Compacted {
		t.Fatalf("compaction failed on a legacy database: CompactErr=%q", rep.CompactErr)
	}
	after, err := FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes after: %v", err)
	}
	const minFreed = 800 << 10
	if freed := before.Total() - after.Total(); freed < minFreed {
		t.Fatalf("space not reclaimed on an auto_vacuum=NONE database: before %d, after %d, freed %d (want >= %d); "+
			"this is what a skipped VACUUM looks like", before.Total(), after.Total(), freed, minFreed)
	}
}

// TestPurgeAllReportsCommittedRowsWhenMeasurementFails 覆盖清空最危险的一条路径：
// 删除事务已经提交（行真的没了、不可撤销），随后量尺寸失败。
//
// 此时的契约是：**报告必须带着已提交的计数一起返回**，错误只是补充说明，不能取代计数。
// 一个把计数丢掉、只留一个错误的实现，会让操作者在数据已经消失之后拿不到任何行数证据——
// 而这正是清空命令唯一的价值。
func TestPurgeAllReportsCommittedRowsWhenMeasurementFails(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	for i := 0; i < 3; i++ {
		runID, err := EnsureRun(db, "url", fmt.Sprintf("m%d", i))
		if err != nil {
			t.Fatalf("ensure run: %v", err)
		}
		seedRun(t, db, runID, fmt.Sprintf("/m%d", i))
	}

	orig := measureFiles
	calls := 0
	measureFiles = func(db *sql.DB) (DBSizes, error) {
		calls++
		if calls > 1 { // 第一次（删之前）正常，第二次（删之后）失败
			return DBSizes{}, errors.New("injected: measurement failed after the delete was committed")
		}
		return orig(db)
	}
	t.Cleanup(func() { measureFiles = orig })

	rep, err := PurgeScope(db, AllScope())
	if err == nil {
		t.Fatalf("want an error from the post-commit measurement, got nil")
	}
	if !strings.Contains(err.Error(), "committed") {
		t.Fatalf("the error must say the deletions are already committed, got %v", err)
	}
	if !rep.Committed {
		t.Fatalf("report must say the transaction was committed: %+v", rep)
	}
	if got := rep.DeletedRows["request"]; got != 3 {
		t.Fatalf("committed deletion count lost: DeletedRows = %v, want request=3", rep.DeletedRows)
	}
	if got := rep.DeletedRows["run"]; got != 3 {
		t.Fatalf("committed deletion count lost: DeletedRows = %v, want run=3", rep.DeletedRows)
	}
	// 独立证据：行真的没了，所以这份计数不是自说自话。
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if got := insp.Rows["request"]; got != 0 {
		t.Fatalf("inspect request = %d, want 0 (the delete was committed)", got)
	}
	if got := insp.Rows["meta"]; got != 1 {
		t.Fatalf("inspect meta = %d, want 1", got)
	}
}

// TestPurgeAllRolledBackDeletesAreNotReported 是上一条的镜像：事务没提交，就一行也没删，
// 报告里绝不能出现任何行数。
//
// 手法是不加任何生产代码钩子——用一条 BEFORE DELETE 触发器把 run 的删除打成失败。
// 此时 finding_event/finding/request 已经在这个事务里删过了，只有回滚能救回来：
// 所以这条测试同时证明了两件事——(a) 计数只在提交后才交出去；(b) 失败的事务确实回滚了。
func TestPurgeAllRolledBackDeletesAreNotReported(t *testing.T) {
	dir := t.TempDir()
	db, _ := openTestDBIn(t, dir)

	for i := 0; i < 3; i++ {
		runID, err := EnsureRun(db, "url", fmt.Sprintf("r%d", i))
		if err != nil {
			t.Fatalf("ensure run: %v", err)
		}
		seedRun(t, db, runID, fmt.Sprintf("/r%d", i))
	}
	if _, err := db.Exec(`CREATE TRIGGER t9_block_run_delete BEFORE DELETE ON run
		BEGIN SELECT RAISE(ABORT, 'injected: run delete blocked'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	rep, err := PurgeScope(db, AllScope())
	if err == nil {
		t.Fatalf("want the delete to fail, got nil")
	}
	if rep.Committed {
		t.Fatalf("report claims a commit for a transaction that failed: %+v", rep)
	}
	if len(rep.DeletedRows) != 0 {
		t.Fatalf("rolled-back deletions must not be reported, got DeletedRows = %v", rep.DeletedRows)
	}
	// 回滚必须真的发生：所有行都还在。
	for _, table := range []string{"request", "finding", "finding_event", "run"} {
		if n := countRows(t, db, table); n != 3 {
			t.Fatalf("after the failed purge, %s = %d, want 3 (the transaction must be rolled back)", table, n)
		}
	}
}

// markerInFile 报告 marker 是否出现在 path 的字节里（读不到就失败：读不到 ≠ 不在）。
func markerInFile(t *testing.T, path, marker string) bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return bytes.Contains(b, []byte(marker))
}

// TestPurgeAllReportsCompactionFailure 覆盖 Compacted=false 这一支：纠正 4 要求
// "压缩不成要如实记录原因、并且照样返回行数"，但此前每个测试都断言 Compacted=true。
//
// 手法：另一个连接持有一个打开的读事务（读快照），WAL 就无法被截断，于是
// PRAGMA wal_checkpoint(TRUNCATE) 返回 busy=1。这不是人造的钩子，而是真实的并发读者场景
// （例如把库放进 DB 浏览器里看着的时候执行清空）。
func TestPurgeAllReportsCompactionFailure(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "busy")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	seedRun(t, db, runID, "/busy")
	// 一条独特的标记字符串放进请求体，用来回答"行删了，字节还在不在文件里"。
	const marker = "CAPTURED-MARKER-4f0a9c"
	if _, err := db.Exec(`UPDATE request SET req_body=? WHERE run_id=?`, []byte(marker), runID); err != nil {
		t.Fatalf("seed the marker: %v", err)
	}

	// 第二个连接：打开一个读事务并真的读一次，持有快照不放。
	reader, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open reader: %v", err)
	}
	defer reader.Close()
	reader.SetMaxOpenConns(1)
	tx, err := reader.Begin()
	if err != nil {
		t.Fatalf("begin read tx: %v", err)
	}
	defer tx.Rollback()
	var seen int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&seen); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if seen != 1 {
		t.Fatalf("reader sees %d requests, want 1", seen)
	}

	rep, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("purge must not fail just because compaction cannot run: %v", err)
	}
	if rep.Compacted {
		t.Fatalf("compaction must report failure while a reader holds a snapshot: %+v", rep)
	}
	if rep.CompactErr == "" {
		t.Fatalf("Compacted=false must carry the reason")
	}
	if !strings.Contains(rep.CompactErr, "busy") {
		t.Fatalf("CompactErr should name the busy checkpoint, got %q", rep.CompactErr)
	}
	if !rep.Committed {
		t.Fatalf("the deletes are committed even though compaction failed: %+v", rep)
	}
	if got := rep.DeletedRows["request"]; got != 1 {
		t.Fatalf("rows must still be reported when compaction fails: DeletedRows = %v", rep.DeletedRows)
	}

	// 行删了，字节呢？**这正是"压缩失败"与"删除完成"必须分开说的理由**，所以这里把它量出来，
	// 而不是在注释里断言。判据不是"标记必须在主库里"（checkpoint 之后它也会被覆盖），而是
	// "标记仍能在 db 或 -wal 里找到"——压缩没做成时，至少有一处还留着它。
	inDB := markerInFile(t, dbPath, marker)
	inWAL := markerInFile(t, dbPath+"-wal", marker)
	t.Logf("after a failed compaction the marker is in db=%v wal=%v", inDB, inWAL)
	if !inDB && !inWAL {
		t.Fatalf("the marker is in neither %s nor %s: if compaction really failed, the bytes cannot all "+
			"be gone from the files", dbPath, dbPath+"-wal")
	}
	// 行本身确实没了（用本连接读，与文件里的字节无关）。
	if n := countRows(t, db, "request"); n != 0 {
		t.Fatalf("request rows = %d after the purge, want 0", n)
	}
}

// TestPurgeTableListsCoverEveryTable 是"检查看得见被检查对象"的机械守卫。
//
// purgeTableOrder（删什么）与 inspectTables（核什么）是两份手写的表名清单：两份都在 v1 里
// 写对了，但 v2 新加一张表时，它既不会被删、也不会被数——于是核对仍然会说 "agree"，
// 而那张表的数据一直躺在库里。这个项目已经四次栽在"检查看不见自己要检查的东西"上（见
// progress.md），所以这里把它钉成测试：库里的每一张表必须要么在删除清单里，
// 要么在显式的"幸存者清单"里（并且写清为什么它能活）。
func TestPurgeTableListsCoverEveryTable(t *testing.T) {
	db := openTestDB(t)

	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	defer rows.Close()
	var existing []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table name: %v", err)
		}
		existing = append(existing, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("list tables: %v", err)
	}
	if len(existing) == 0 {
		t.Fatal("no tables found: the schema did not migrate")
	}

	// 幸存者：保留是刻意的，理由必须写在这里。
	survivors := map[string]string{
		"meta":            "schema_version must survive a purge",
		"sqlite_sequence": "AUTOINCREMENT counters; holding no captured data and keeping ids from being reused",
		// project 是**容器**，不是采集内容：清空的是"这些目标上抓到了什么"，不是"这些批次属于谁"。
		// 把它一起删掉的话，下一次 serve 会重建一个 id 不同的默认项目，而旧报告里的 run 全部
		// 指向一个不存在的项目——清空动作不该改写归属关系。M1 的 purge 范围只有 run 与整库
		// （见 verify.go 的 Scope），"按项目清空"是 M2 的话题：那时 project 会进 purgeTableOrder。
		"project": "the container the runs belong to; purging captures must not rewrite ownership (M1 has no per-project purge)",
	}
	purged := make(map[string]bool, len(purgeTableOrder))
	for _, table := range purgeTableOrder {
		purged[table] = true
	}

	for _, name := range existing {
		if purged[name] {
			continue
		}
		if why, ok := survivors[name]; ok {
			if why == "" {
				t.Fatalf("table %q is listed as a survivor without a reason", name)
			}
			continue
		}
		t.Fatalf("table %q is neither in purgeTableOrder nor an explicitly listed survivor: "+
			"add it to purgeTableOrder (and to inspectTables so the read-back can see it), or list it as a survivor with a reason", name)
	}
	// 反向：删除清单里的每个名字都必须是真的表（防手误、防改名后静默失效）。
	for _, table := range purgeTableOrder {
		found := false
		for _, name := range existing {
			if name == table {
				found = true
			}
		}
		if !found {
			t.Fatalf("purgeTableOrder names %q, which is not a table in this database", table)
		}
	}
	// 核对清单必须覆盖删除清单：少一张表，核对就看不见那张表被删干净了没有。
	inspected := make(map[string]bool, len(inspectTables))
	for _, table := range inspectTables {
		inspected[table] = true
	}
	for _, table := range purgeTableOrder {
		if !inspected[table] {
			t.Fatalf("purgeTableOrder purges %q but inspectTables never counts it: the read-back could not verify it", table)
		}
	}
}

// TestInspectAfterPurgeReportsZerosAndRealSizes 覆盖 Inspect 的两条契约：
// 清空后四张数据表为零、meta 留一行；尺寸报的是真实文件字节数（含 -wal）。
func TestInspectAfterPurgeReportsZerosAndRealSizes(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "gone")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	seedRun(t, db, runID, "/gone")

	if _, err := PurgeScope(db, AllScope()); err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// 打开库本身会建出 -wal/-shm，所以"核对前"的真实状态要在 Inspect 之前量：
	// Inspect 报的必须是它找到的那个状态，而不是它自己留下的脚印。
	expected, err := FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes: %v", err)
	}

	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	for _, table := range []string{"finding_event", "finding", "request", "run"} {
		if got := insp.Rows[table]; got != 0 {
			t.Fatalf("inspect %s = %d, want 0", table, got)
		}
	}
	if got := insp.Rows["meta"]; got != 1 {
		t.Fatalf("inspect meta = %d, want 1", got)
	}

	// 尺寸必须与真实文件一致：硬编码 0 或者 page_count*page_size 都对不上这三个断言。
	if insp.DBBytes != expected.DB || insp.WALBytes != expected.WAL || insp.SHMBytes != expected.SHM {
		t.Fatalf("inspect sizes %d/%d/%d, real files %d/%d/%d",
			insp.DBBytes, insp.WALBytes, insp.SHMBytes, expected.DB, expected.WAL, expected.SHM)
	}
	if insp.DBBytes <= 0 {
		t.Fatalf("inspect DBBytes = %d, want the real file size (> 0)", insp.DBBytes)
	}
}

// TestInspectReportsLiveWALSize 让 -wal 真的非零：句柄不关，写进去的行还在 WAL 里，
// Inspect 必须把那个字节数报出来。上一个测试里的 -wal 是 0（刚 checkpoint 过），
// 只靠它证明不了"报的是真实大小"。
func TestInspectReportsLiveWALSize(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "wal")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	for i := 0; i < 50; i++ {
		rec := sampleRec(fmt.Sprintf("/wal/%03d", i))
		rec.ReqBody = rawText(strings.Repeat("x", 1024))
		if _, _, err := InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	// 句柄刻意不关：这正是"另开一个连接看同一个库"的场景，也是 -wal 非零的原因。
	onDisk, err := FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if onDisk.WAL <= 0 {
		t.Fatalf("fixture did not produce a WAL file (%d bytes)", onDisk.WAL)
	}
	if insp.WALBytes != onDisk.WAL {
		t.Fatalf("inspect WALBytes = %d, real -wal = %d", insp.WALBytes, onDisk.WAL)
	}
	if got := insp.Rows["request"]; got != 50 {
		t.Fatalf("inspect request = %d, want 50", got)
	}
}

// TestInspectDoesNotChangeJournalMode 是"核对没有副作用"的第二条证据（第一条是不创建缺失的库）：
// 拿 Inspect 去看一个回滚日志模式的老库，不能把它顺手改成 WAL。
//
// 这条守的是一个很容易踩的坑：核对如果复用 store.Open，就会连同 _journal_mode=WAL 一起下发，
// 而设置 WAL 是对文件的持久变更——一个"只看不动"的核对动作不该改变被核对的对象。
func TestInspectDoesNotChangeJournalMode(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "legacy.db")

	db, err := sql.Open("sqlite", dbPath) // 裸 DSN：回滚日志模式，不加任何 PRAGMA
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	if err := Migrate(db); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	runID, err := EnsureRun(db, "url", "legacy-mode")
	if err != nil {
		db.Close()
		t.Fatalf("ensure run: %v", err)
	}
	if _, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec("/legacy-mode"), "inline"); err != nil {
		db.Close()
		t.Fatalf("insert request: %v", err)
	}
	var before string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&before); err != nil {
		db.Close()
		t.Fatalf("pragma journal_mode: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if strings.EqualFold(before, "wal") {
		t.Fatalf("fixture must not be WAL, got %q", before)
	}

	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if got := insp.Rows["request"]; got != 1 {
		t.Fatalf("inspect request = %d, want 1", got)
	}

	after, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer after.Close()
	var mode string
	if err := after.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("pragma journal_mode after inspect: %v", err)
	}
	if !strings.EqualFold(mode, before) {
		t.Fatalf("Inspect changed journal_mode %q -> %q", before, mode)
	}
	if _, statErr := os.Stat(dbPath + "-wal"); !os.IsNotExist(statErr) {
		t.Fatalf("Inspect left a -wal file behind (stat err = %v)", statErr)
	}
}

// TestInspectRefusesToCreateMissingDatabase 是"核对动作没有副作用"的证据：
// 打开一个不存在的 SQLite 路径会创建出空库，所以 Inspect 必须先拒绝，
// 并且事后文件仍然不存在（主库与 -wal 都不能凭空出现）。
func TestInspectRefusesToCreateMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vh.db")

	rep, err := Inspect(dbPath, dir, AllScope())
	if err == nil {
		t.Fatalf("Inspect on a missing database must fail, got %+v", rep)
	}
	if !strings.Contains(err.Error(), "no database at") {
		t.Fatalf("error should say the database is missing, got %v", err)
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("Inspect created %s (stat err = %v)", dbPath, statErr)
	}
	if _, statErr := os.Stat(dbPath + "-wal"); !os.IsNotExist(statErr) {
		t.Fatalf("Inspect created %s-wal (stat err = %v)", dbPath, statErr)
	}
}

// TestPurgeAllLeavesFilesItDoesNotOwn 是"绝不删自己不拥有的东西"的证据：
// 数据目录里放一个用户文件与一个 <data>/raw 目录（含两个文件），全清之后三者都必须还在，
// 而 Inspect 要把 raw 下的条目报成残留，供操作者自己决定怎么处理。
func TestPurgeAllLeavesFilesItDoesNotOwn(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "leave-files")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	seedRun(t, db, runID, "/leave")

	userFile := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(userFile, []byte("user data, not ours"), 0o644); err != nil {
		t.Fatalf("write user file: %v", err)
	}
	rawDir := filepath.Join(dir, "raw")
	if err := os.MkdirAll(rawDir, 0o755); err != nil {
		t.Fatalf("mkdir raw: %v", err)
	}
	for _, name := range []string{"packet-1.raw", "packet-2.raw"} {
		if err := os.WriteFile(filepath.Join(rawDir, name), []byte("raw bytes"), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	if _, err := PurgeScope(db, AllScope()); err != nil {
		t.Fatalf("purge all: %v", err)
	}

	if _, err := os.Stat(userFile); err != nil {
		t.Fatalf("user file was touched by purge: %v", err)
	}
	for _, name := range []string{"packet-1.raw", "packet-2.raw"} {
		if _, err := os.Stat(filepath.Join(rawDir, name)); err != nil {
			t.Fatalf("purge removed %s, which it does not own: %v", name, err)
		}
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	insp, err := Inspect(dbPath, dir, AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(insp.Leftovers) != 2 {
		t.Fatalf("Leftovers = %v, want the 2 files under <data>/raw", insp.Leftovers)
	}
	for _, want := range []string{"packet-1.raw", "packet-2.raw"} {
		found := false
		for _, got := range insp.Leftovers {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("Leftovers = %v, missing %s", insp.Leftovers, want)
		}
	}
}

// TestPurgeAllIsIdempotent 覆盖重复执行：第二次一切为 0，且不报错。
// 清理命令必须能被重跑——"再清一次"是操作者在怀疑没清干净时最自然的动作。
func TestPurgeAllIsIdempotent(t *testing.T) {
	dir := t.TempDir()
	db, _ := openTestDBIn(t, dir)

	runID, err := EnsureRun(db, "url", "twice")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	seedRun(t, db, runID, "/twice")

	if _, err := PurgeScope(db, AllScope()); err != nil {
		t.Fatalf("purge all #1: %v", err)
	}
	rep2, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("purge all #2: %v", err)
	}
	for table, n := range rep2.DeletedRows {
		if n != 0 {
			t.Fatalf("second purge deleted %d rows from %s, want 0 (%v)", n, table, rep2.DeletedRows)
		}
	}
	if !rep2.Compacted {
		t.Fatalf("second purge compaction failed: CompactErr=%q", rep2.CompactErr)
	}
}
