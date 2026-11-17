package main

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
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// assertLabelledCount 断言输出里有一行"表名 + 该表的行数"。
//
// 逐行比整行，而不是 strings.Contains(out, "3")：后者能匹配任何出现过的数字，
// 计划里少打一张表的行数、或者把 request 的数打到 run 那一行上，它都会照样通过。
func assertLabelledCount(t *testing.T, out, table string, want int64) {
	t.Helper()
	wantLine := fmt.Sprintf("%-14s %d", table, want)
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == wantLine {
			return
		}
	}
	t.Fatalf("output has no line %q (table %s = %d):\n%s", wantLine, table, want, out)
}

// withDataDir 把 purge 的数据目录指向临时目录。
//
// purge 走的是 serve 那条 resolveDataDir（exe 同级 data/，不可用时退到用户目录），
// 直接跑会把测试写进真实的用户数据目录——那既污染环境，也让"删了什么"变成不可控的事。
func withDataDir(t *testing.T, dir string) {
	t.Helper()
	orig := dataDirFn
	dataDirFn = func() (string, error) { return dir, nil }
	t.Cleanup(func() { dataDirFn = orig })
}

// rawText 把夹具里的字面字节包成证据：夹具本身就是"抓到的字节"（见 httpreq/evidence.go）。
func rawText(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// seedCLIDB 在 dir 里建一个"已经被 serve 用过"的库：runs 个 run，各带一条请求与一条 finding。
func seedCLIDB(t *testing.T, dir string, runs int) string {
	t.Helper()
	dbPath := filepath.Join(dir, "vh.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(db); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	for i := 0; i < runs; i++ {
		runID, err := store.EnsureRun(db, "url", fmt.Sprintf("seed-%d", i))
		if err != nil {
			db.Close()
			t.Fatalf("ensure run %d: %v", i, err)
		}
		rec := httpreq.Record{
			Method:  "GET",
			Scheme:  "http",
			HostKey: "example.com",
			Path:    fmt.Sprintf("/seed/%d", i),
			URLRaw:  rawText(fmt.Sprintf("http://example.com/seed/%d", i)),
			ReqBody: rawText(strings.Repeat("s", 2048)),
		}
		if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
			db.Close()
			t.Fatalf("insert request %d: %v", i, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return dbPath
}

// runPurgeCLI 跑一次 purge 子命令，返回退出码与两路输出。
func runPurgeCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	code = runPurge(args, &out, &errBuf)
	return code, out.String(), errBuf.String()
}

// inspectRows 用 store 的独立核对读一遍当前库，供断言"数据到底还在不在"。
//
// 范围用整库：这些用例断言的是"库里还剩几行"，那是整库的问题（范围只是核对的一个维度，
// 见 store.VerifyReport 的 ScopeEmpty）。
func inspectRows(t *testing.T, dir string) store.InspectReport {
	t.Helper()
	rep, err := store.Inspect(filepath.Join(dir, "vh.db"), dir, store.AllScope())
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	return rep
}

// TestPurgeScopeFlagsAreExclusive 覆盖范围参数的两条硬要求：
// 同时给 --run 与 --all、或者一个都不给，都是用法错误（退出码 2），必须在打开数据库之前失败。
func TestPurgeScopeFlagsAreExclusive(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 1)

	cases := []struct {
		name string
		args []string
		want string
	}{
		{"both", []string{"--run", "1", "--all"}, "mutually exclusive"},
		{"neither", []string{}, "one of"},
		{"zero run", []string{"--run", "0"}, "positive"},
		{"negative run", []string{"--run", "-3"}, "positive"},
	}
	for _, c := range cases {
		code, stdout, stderr := runPurgeCLI(t, c.args...)
		if code != 2 {
			t.Fatalf("%s: exit = %d, want 2 (stderr %q)", c.name, code, stderr)
		}
		if !strings.Contains(stderr, c.want) {
			t.Fatalf("%s: stderr = %q, want it to mention %q", c.name, stderr, c.want)
		}
		if stdout != "" {
			t.Fatalf("%s: usage errors must not print a plan on stdout, got %q", c.name, stdout)
		}
	}
	// 用法错误之后数据必须原封不动。
	if got := inspectRows(t, dir).Rows["request"]; got != 1 {
		t.Fatalf("after usage errors request = %d, want 1", got)
	}
}

// TestPurgeReportsAFailedCompactionAsAFailedDestruction 钉住 B3 的措辞。
//
// 实测的形状（另一个连接持着读快照）：删除只存在于 WAL 里，主库文件里那串抓到的标记字符串
// 还在，而工具打印的是 "deletions: committed (irreversible)" 加一句"空间没回收"。那两句话
// 加在一起会让操作者以为"数据已经不在了，只是磁盘没瘦"——而 spec §14 的删除契约要求
// "删除区域已被覆写"，这一条并没有做到。
//
// 所以这条测试要的不是"输出了某个词"，而是**两种结局被说成两句不同的话**：
// 压缩成功说"行没了、页已经还给文件系统"，压缩失败说"行没了，但字节可能还在文件里，
// 这是一次失败的销毁"。退出码也必须非零。
func TestPurgeReportsAFailedCompactionAsAFailedDestruction(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)

	orig := purgeFn
	purgeFn = func(db *sql.DB, scope store.Scope) (store.PurgeReport, error) {
		rep, err := store.PurgeScope(db, scope)
		if err != nil {
			return rep, err
		}
		// 真实的并发读快照就是这样：删除提交了，checkpoint 却 busy。这里直接注入它的形状，
		// store 层那条真实路径由 TestPurgeAllReportsCompactionFailure 守着。
		rep.Compacted = false
		rep.CompactErr = "wal checkpoint: database is busy (busy=1, log=4, checkpointed=0): " +
			"another connection is using it, so the WAL was not truncated"
		return rep, nil
	}
	t.Cleanup(func() { purgeFn = orig })

	code, stdout, _ := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("a failed compaction must exit non-zero (it is a failed destruction):\n%s", stdout)
	}
	for _, want := range []string{
		"FAILED destruction",
		"the rows are gone from the database, but the captured bytes may still be present in the database files",
		`the deletion contract ("the deleted area has been overwritten") is NOT met`,
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("the failed-compaction wording is missing %q:\n%s", want, stdout)
		}
	}
	// 它不能说成"行还在"（那是另一种谎），也不能把失败说成"只是空间没回收"。
	if strings.Contains(stdout, "compaction: ok") {
		t.Fatalf("a failed compaction was reported as ok:\n%s", stdout)
	}
	if !strings.Contains(stdout, "committed (irreversible)") {
		t.Fatalf("the committed deletion counts must still be reported:\n%s", stdout)
	}

	// 反向对照：同一个命令在压缩做得成的时候，说的是另一句话。
	purgeFn = orig
	okDir := t.TempDir()
	withDataDir(t, okDir)
	seedCLIDB(t, okDir, 2)
	code, okOut, _ := runPurgeCLI(t, "--all", "--yes")
	if code != 0 {
		t.Fatalf("purge --all --yes exit = %d (stdout %q)", code, okOut)
	}
	if !strings.Contains(okOut, "compaction: ok") {
		t.Fatalf("a successful compaction must say so:\n%s", okOut)
	}
	for _, mustNot := range []string{"FAILED destruction", "may still be present in the database file"} {
		if strings.Contains(okOut, mustNot) {
			t.Fatalf("a successful purge carries the failure wording %q:\n%s", mustNot, okOut)
		}
	}
}

// TestPurgeWithoutYesRefusesAndKeepsData 覆盖"没有 --yes 就什么都不删"：
// 退出码非零、数据一行不少，而且打印出来的计划必须点名每个表的行数与库文件路径——
// 操作者要在按下确认之前就知道自己将要失去什么。
func TestPurgeWithoutYesRefusesAndKeepsData(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := seedCLIDB(t, dir, 3)

	// 计划里的尺寸必须是**打开之前**的真实尺寸。测试先自己量一遍：如果 CLI 先 Open 再量，
	// 它会量到自己刚建出来的 -shm（32768 字节），而这行断言就会红。
	sizes, err := store.FileSizes(dbPath)
	if err != nil {
		t.Fatalf("sizes: %v", err)
	}
	if sizes.SHM != 0 || sizes.WAL != 0 {
		t.Fatalf("fixture should be cleanly closed (db only), got wal=%d shm=%d", sizes.WAL, sizes.SHM)
	}

	code, stdout, stderr := runPurgeCLI(t, "--all")
	if code == 0 {
		t.Fatalf("purge without --yes must exit non-zero, got 0 (stdout %q)", stdout)
	}
	if code == 2 {
		t.Fatalf("purge without --yes is a refusal (1), not a usage error (2); stderr %q", stderr)
	}
	for _, want := range []string{
		"data dir: " + dir,
		"database: " + dbPath,
		"--yes",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("plan output missing %q:\n%s", want, stdout)
		}
	}
	// 点名的行数必须逐表对上，而不是"输出里出现过 3 这个数字"。
	assertLabelledCount(t, stdout, "request", 3)
	assertLabelledCount(t, stdout, "run", 3)
	assertLabelledCount(t, stdout, "finding", 0)
	assertLabelledCount(t, stdout, "finding_event", 0)
	// 三个文件的尺寸行（纠正 2 要求计划里给出库文件大小与解析到的路径）。
	for _, want := range []string{
		fmt.Sprintf("  db  %12d  %s", sizes.DB, dbPath),
		fmt.Sprintf("  wal %12d  %s-wal", sizes.WAL, dbPath),
		fmt.Sprintf("  shm %12d  %s-shm", sizes.SHM, dbPath),
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("plan must print the real file sizes; missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stdout, "no rows were deleted") {
		t.Fatalf("plan output must say nothing was deleted:\n%s", stdout)
	}
	// 数据必须还在：三个 run、三条请求、meta 一行。
	insp := inspectRows(t, dir)
	if insp.Rows["request"] != 3 || insp.Rows["run"] != 3 || insp.Rows["meta"] != 1 {
		t.Fatalf("refused purge changed the data: %+v", insp.Rows)
	}
}

// TestPurgeAllWithYesDeletesAndVerifies 覆盖确认路径：数据真的没了、
// 输出里有自报数（删除行数、释放字节数）和独立核对（重开连接数的行、量的文件）。
func TestPurgeAllWithYesDeletesAndVerifies(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := seedCLIDB(t, dir, 3)

	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code != 0 {
		t.Fatalf("purge --all --yes exit = %d, want 0 (stdout %q, stderr %q)", code, stdout, stderr)
	}
	for _, want := range []string{
		"database: " + dbPath,
		"freed bytes",
		"independent read-back",
		"leftovers",
		"outside this program's control",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("result output missing %q:\n%s", want, stdout)
		}
	}

	insp := inspectRows(t, dir)
	for _, table := range []string{"request", "finding", "finding_event", "run"} {
		if got := insp.Rows[table]; got != 0 {
			t.Fatalf("after purge --all --yes, %s = %d, want 0", table, got)
		}
	}
	if got := insp.Rows["meta"]; got != 1 {
		t.Fatalf("meta = %d, want the schema_version row to survive", got)
	}
}

// TestPurgeRunScopeDeletesOnlyThatRun 说清 scoped 清空的边界：--run 只动那个 run。
func TestPurgeRunScopeDeletesOnlyThatRun(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)

	code, stdout, stderr := runPurgeCLI(t, "--run", "1", "--yes")
	if code != 0 {
		t.Fatalf("purge --run 1 --yes exit = %d, want 0 (stdout %q, stderr %q)", code, stdout, stderr)
	}
	insp := inspectRows(t, dir)
	if insp.Rows["run"] != 1 {
		t.Fatalf("after purging run 1, run = %d, want 1", insp.Rows["run"])
	}
	if insp.Rows["request"] != 1 {
		t.Fatalf("after purging run 1, request = %d, want 1 (the other run's)", insp.Rows["request"])
	}
}

// TestPurgeVerificationSeparatesScopeEmptyFromComplement 钉住"核对说了两件不同的事"。
//
// 一次正确的 --run 清空，两件都必须 agree：这个范围空了、范围之外的行数没变。
//
// 第二半是重点：注入一次**删错 run** 的清空（计划说 run 1、实际删了 run 2，两批行数相同，
// 所以"删了多少行"照样对得上），核对必须以两句话分别指出问题——而且退出码非零。一个只有
// "before - deleted == now" 的判据在这里会打出一份成功形状的输出。
func TestPurgeVerificationSeparatesScopeEmptyFromComplement(t *testing.T) {
	// 1) 正确的范围：两句话都 agree。
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)
	code, stdout, stderr := runPurgeCLI(t, "--run", "1", "--yes")
	if code != 0 {
		t.Fatalf("purge --run 1 --yes exit = %d (stdout %q, stderr %q)", code, stdout, stderr)
	}
	for _, want := range []string{
		"this scope is empty: agree",
		"the complement is unchanged: agree",
		"the deleted rows match the plan: agree",
		"schema_version survived: agree",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("the verification does not say %q:\n%s", want, stdout)
		}
	}

	// 2) 删错范围、行数却一样：两句都要 DISAGREEMENT，退出码非零。
	wrongDir := t.TempDir()
	withDataDir(t, wrongDir)
	seedCLIDB(t, wrongDir, 2)
	orig := purgeFn
	purgeFn = func(db *sql.DB, scope store.Scope) (store.PurgeReport, error) {
		// 注入：不管调用方说的是哪个范围，删另一个（行数相同的那一批）。
		return store.PurgeScope(db, store.RunScope(scope.RunID()+1))
	}
	t.Cleanup(func() { purgeFn = orig })

	code, wrongOut, _ := runPurgeCLI(t, "--run", "1", "--yes")
	if code == 0 {
		t.Fatalf("a purge of the wrong run was confirmed:\n%s", wrongOut)
	}
	for _, want := range []string{
		"this scope is empty: DISAGREEMENT",
		"the complement is unchanged: DISAGREEMENT",
	} {
		if !strings.Contains(wrongOut, want) {
			t.Fatalf("the verification does not say %q after the wrong run was purged:\n%s", want, wrongOut)
		}
	}
	// 计划里的行数没有被改写："删了 1 行"仍然成立，错的是那一行属于谁。
	if !strings.Contains(wrongOut, "the deleted rows match the plan: agree") {
		t.Fatalf("the injected purge deleted the same number of rows, so that criterion must still agree:\n%s", wrongOut)
	}
}

// TestPurgeOutputMakesNoUnrecoverabilityClaim 是措辞的机械守卫：
// 设计与全局约束都禁止"彻底/不可恢复/无残留"这类承诺——本产品没有能力为操作系统层面的
// 副本（卷影、USN、杀软隔离区、页面文件、SSD 磨损均衡）作任何保证。
// 这条测试把"不许说的话"钉成断言，免得后来某次改写把它偷偷加回输出里。
func TestPurgeOutputMakesNoUnrecoverabilityClaim(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 1)

	_, planOut, planErr := runPurgeCLI(t, "--all")
	_, yesOut, yesErr := runPurgeCLI(t, "--all", "--yes")

	forbidden := []string{
		"彻底", "不可恢复", "无残留", "无法恢复",
		"unrecoverable", "permanently deleted", "securely erased", "no traces left", "wiped clean",
	}
	for _, text := range []string{planOut, planErr, yesOut, yesErr, usageText} {
		for _, bad := range forbidden {
			if strings.Contains(text, bad) {
				t.Fatalf("purge output must not claim %q:\n%s", bad, text)
			}
		}
	}
	// 正面的边界声明必须出现：清空只对数据目录里自己拥有的行与文件负责。
	if !strings.Contains(yesOut, "outside this program's control") {
		t.Fatalf("result must state the boundary explicitly:\n%s", yesOut)
	}
	// 运行中的服务必须先停：purge 与服务端之间没有协调机制（M1 不做），
	// 服务器的会话 run 会变成悬空的 run_id。
	if !strings.Contains(strings.ToLower(usageText), "stop") || !strings.Contains(planOut, "vhk serve") {
		t.Fatalf("help and plan must tell the operator to stop the server first (usage %q, plan %q)", usageText, planOut)
	}
}

// TestPurgeRefusesWhenDatabaseIsMissing 保证 purge 不会凭空造出一个空库：
// 库不存在时报错退出，磁盘上仍然没有这个文件。
func TestPurgeRefusesWhenDatabaseIsMissing(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)

	code, _, stderr := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("purge on a missing database must fail, got exit 0")
	}
	if !strings.Contains(stderr, "no database") {
		t.Fatalf("stderr should say the database is missing, got %q", stderr)
	}
	if _, err := store.FileSizes(filepath.Join(dir, "vh.db")); err == nil {
		t.Fatalf("purge created %s", filepath.Join(dir, "vh.db"))
	}
}

// TestPurgePrintsCommittedCountsWhenPurgeFailsAfterCommit 覆盖本轮最重要的一条：
// 删除已经提交、随后量尺寸失败时，CLI **必须**把已提交的行数打出来。
//
// 之前的行为是"打印错误、丢掉报告"：行不可撤销地没了，而操作者只看到一个错误，
// 连"删了多少"都不知道——那份报告是清空命令唯一的价值，不能跟着错误一起被吞掉。
//
// 注入点：purgeFn 先做一次真实清空，然后把报告原样返回、附上一个"测量失败"的错误，
// 这正是 store 里 post-commit 失败时的形状（Committed=true + 真实计数 + 错误）。
func TestPurgePrintsCommittedCountsWhenPurgeFailsAfterCommit(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 3)

	orig := purgeFn
	purgeFn = func(db *sql.DB, scope store.Scope) (store.PurgeReport, error) {
		rep, err := store.PurgeScope(db, scope)
		if err != nil {
			return rep, err
		}
		rep.FreedBytes = 0 // 没量到尺寸
		return rep, errors.New("deletions are committed, but measuring them failed: injected")
	}
	t.Cleanup(func() { purgeFn = orig })

	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("a failed purge must exit non-zero even though the deletes committed (stdout %q)", stdout)
	}
	// 已提交的计数必须逐表出现，而且要说清"已提交、不可撤销"。
	assertLabelledCount(t, stdout, "request", 3)
	assertLabelledCount(t, stdout, "run", 3)
	if !strings.Contains(stdout, "committed (irreversible)") {
		t.Fatalf("output must say the deletions are committed and irreversible:\n%s", stdout)
	}
	if !strings.Contains(stdout, "freed bytes: not reported") {
		t.Fatalf("an unmeasured freed byte count must not be printed as a number:\n%s", stdout)
	}
	// 错误本身仍然要出现在 stderr 上（报告与错误并存，不是二选一）。
	if !strings.Contains(stderr, "injected") {
		t.Fatalf("the error must still be reported on stderr, got %q", stderr)
	}
	// 核对也照做：行确实没了，所以 read-back 会说 agree。
	if !strings.Contains(stdout, "independent read-back") {
		t.Fatalf("the read-back must still run after a post-commit error:\n%s", stdout)
	}
	insp := inspectRows(t, dir)
	if got := insp.Rows["request"]; got != 0 {
		t.Fatalf("the injected purge did delete for real: request = %d, want 0", got)
	}
}

// TestPurgeReportsNotCommittedWhenTheTransactionFails 是上一条的镜像，走的是真实 store 路径：
// 用一条 BEFORE DELETE 触发器把 run 的删除打成失败，整笔删除因此回滚。
// 此时 CLI 必须说"没有提交、一行都没删"，并且一个删除行数都不许报。
func TestPurgeReportsNotCommittedWhenTheTransactionFails(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := seedCLIDB(t, dir, 2)

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER t9_block_run_delete BEFORE DELETE ON run
		BEGIN SELECT RAISE(ABORT, 'injected: run delete blocked'); END`); err != nil {
		db.Close()
		t.Fatalf("create trigger: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("a rolled-back purge must exit non-zero (stdout %q)", stdout)
	}
	if !strings.Contains(stdout, "NOT committed") {
		t.Fatalf("output must say the deletions were not committed:\n%s", stdout)
	}
	if strings.Contains(stdout, "committed (irreversible)") {
		t.Fatalf("a rolled-back purge must not claim a commit:\n%s", stdout)
	}
	if !strings.Contains(stderr, "injected") {
		t.Fatalf("the error must be reported on stderr, got %q", stderr)
	}
	// 数据一行不少：这是"回滚真的发生了"的证据，也是"没报行数"的正当理由。
	if got := inspectRows(t, dir).Rows["request"]; got != 2 {
		t.Fatalf("after the failed purge request = %d, want 2 (rolled back)", got)
	}
}

// TestPurgeRefusesADatabaseWithoutSchemaVersion 钉住"meta 不许空"的更早一道闸门。
//
// 以前这条路径走的是清空后的独立核对（read-back 里 meta=0 → DISAGREEMENT）。现在它更早：
// RequireSchemaAt 在任何 store.Open 之前就拒绝一个没有 schema_version 的库，于是四张数据表
// 一行都没被碰过。这比事后发现好——事后发现时，删除已经提交、不可撤销了。
//
// read-back 那条分支本身仍然由 TestPurgeVerificationFailsWhenSchemaVersionDisappearsDuringThePurge
// 守着（那是唯一还能让它发生的形状：核对之前有人把 meta 删了）。
func TestPurgeRefusesADatabaseWithoutSchemaVersion(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := seedCLIDB(t, dir, 1)

	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := db.Exec(`DELETE FROM meta`); err != nil {
		db.Close()
		t.Fatalf("delete meta: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := fingerprint(t, dbPath)

	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("a database without schema_version must be refused (stdout %q)", stdout)
	}
	if !strings.Contains(stderr, "refusing to touch") {
		t.Fatalf("the refusal must say it refused, got %q", stderr)
	}
	if !strings.Contains(stdout, "nothing was deleted") {
		t.Fatalf("the output must say nothing was deleted:\n%s", stdout)
	}
	if strings.Contains(stdout, "committed (irreversible)") {
		t.Fatalf("a refused purge must not report a commit:\n%s", stdout)
	}
	// 拒绝一个库的同时不许改它。
	if after := fingerprint(t, dbPath); after != before {
		t.Fatalf("purge rewrote the database it refused: %s -> %s", before, after)
	}
	if insp := inspectRows(t, dir); insp.Rows["request"] != 1 {
		t.Fatalf("the refused purge deleted rows: %+v", insp.Rows)
	}
}

// TestPurgeVerificationFailsWhenSchemaVersionDisappearsDuringThePurge 走的是 read-back 那条分支：
// 删除已提交，但紧接着 schema_version 不见了（注入：真实清空之后再删 meta，模拟"核对之前
// 有人动过这个库"）。此时核对必须判失败并点名，而不是打一句 "(never purged)" 然后 exit 0。
//
// 最贵的一条约束（下次 serve 不能看到一个没有版本的库）不能只由测试守着。
func TestPurgeVerificationFailsWhenSchemaVersionDisappearsDuringThePurge(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 1)

	orig := purgeFn
	purgeFn = func(db *sql.DB, scope store.Scope) (store.PurgeReport, error) {
		rep, err := store.PurgeScope(db, scope)
		if err != nil {
			return rep, err
		}
		// 删除已经提交；在核对之前 meta 被清掉（这是注入，不是生产行为）。
		if _, err := db.Exec(`DELETE FROM meta`); err != nil {
			return rep, fmt.Errorf("inject deleting meta: %w", err)
		}
		return rep, nil
	}
	t.Cleanup(func() { purgeFn = orig })

	code, stdout, _ := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("a database whose schema_version vanished must fail verification (stdout %q)", stdout)
	}
	if !strings.Contains(stdout, "schema_version is gone") {
		t.Fatalf("the read-back must name the missing schema_version:\n%s", stdout)
	}
	if insp := inspectRows(t, dir); insp.Rows["meta"] != 0 {
		t.Fatalf("fixture wants an empty meta, got %+v", insp.Rows)
	}
}

// TestPurgeMissingRunIsRefused 钉住 B4：范围不存在是**错误的输入**，不是一次成功的空操作。
//
// 实测过的旧行为：`purge --run 999 --yes` → exit 0、`deletions: committed (irreversible)`、
// 一个 "freed bytes" 数字，零行被删。一个脚本没法把它与一次真正的清空区分开——而这正是
// "工具说了不真实的话"这一类缺陷里最危险的一种：它让自动化以为数据没了。
//
// 库层面的空操作行为**不变**（store.PurgeScope(db, store.RunScope(id)) 仍然四张表各删 0 行
// 且不报错，见 internal/store 的 TestPurgeRunOfAMissingRunIsAStoreLevelNoOp）；变的是呈现与
// 退出码。
func TestPurgeMissingRunIsRefused(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)

	for _, args := range [][]string{
		{"--run", "999", "--yes"},
		{"--run", "999"}, // 计划路径同样要说清"这个范围不存在"，否则 0 会被读成"范围是空的"
	} {
		code, stdout, _ := runPurgeCLI(t, args...)
		if code == 0 {
			t.Fatalf("%v: a missing run must exit non-zero, got 0 (stdout %q)", args, stdout)
		}
		if !strings.Contains(stdout, "no run with id 999 exists") {
			t.Fatalf("%v: the output must say the run does not exist:\n%s", args, stdout)
		}
		if !strings.Contains(stdout, "nothing was deleted") {
			t.Fatalf("%v: the output must say nothing was deleted:\n%s", args, stdout)
		}
		if strings.Contains(stdout, "committed (irreversible)") {
			t.Fatalf("%v: a missing run must not produce a success-shaped report:\n%s", args, stdout)
		}
		if strings.Contains(stdout, "freed bytes") {
			t.Fatalf("%v: a missing run has no freed-bytes figure:\n%s", args, stdout)
		}
	}
	// 别的 run 一行不少。
	insp := inspectRows(t, dir)
	if insp.Rows["request"] != 2 || insp.Rows["run"] != 2 {
		t.Fatalf("refusing a missing run touched other runs: %+v", insp.Rows)
	}
}

// 下面是 C-1 的夹具：三种"外来库"的形状。以前只造了回滚日志那一种，而真正会被探针改写的
// 是第三种——WAL 模式、且 -wal 里还有没 checkpoint 的帧（写者死了，例如另一个工具的取证库）。
//
// 关键在于**我们的进程不写原件**：probe 的两条路都不写它——没有伴生文件时用
// mode=ro&immutable=1 原地只读地读一遍，有伴生文件时把 db + -wal + (-shm) 复制进临时目录再
// 探测。这三条测试比较指纹（尺寸 + sha256）与伴生文件的存在性/内容。

// foreignDBShape 描述一种外来库的形状。
type foreignDBShape struct {
	name      string
	rollback  bool // true：回滚日志模式；false：WAL
	pendingWA bool // 仅 WAL 有意义：复制时 -wal 里还有未 checkpoint 的帧
}

// makeForeignDB 在 dir 里造出指定形状的外来库（没有 meta 表，不是我们的），返回库路径。
func makeForeignDB(t *testing.T, dir string, shape foreignDBShape) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "vh.db")
	db, err := sql.Open("sqlite", src) // 裸 DSN：与本产品的 DSN 无关
	if err != nil {
		t.Fatalf("open foreign db: %v", err)
	}
	db.SetMaxOpenConns(1)
	var mode string
	if shape.rollback {
		if err := db.QueryRow(`PRAGMA journal_mode=DELETE`).Scan(&mode); err != nil {
			db.Close()
			t.Fatalf("switch to rollback journal: %v", err)
		}
	} else {
		if err := db.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); err != nil {
			db.Close()
			t.Fatalf("switch to WAL: %v", err)
		}
	}
	if _, err := db.Exec(`CREATE TABLE theirs(x TEXT)`); err != nil {
		db.Close()
		t.Fatalf("create a foreign table: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO theirs(x) VALUES('another tool''s evidence')`); err != nil {
		db.Close()
		t.Fatalf("insert: %v", err)
	}

	dst := filepath.Join(dir, "vh.db")
	copyNow := func() {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			in, err := os.ReadFile(src + suffix)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				t.Fatalf("read %s: %v", src+suffix, err)
			}
			if err := os.WriteFile(dst+suffix, in, 0o600); err != nil {
				t.Fatalf("write %s: %v", dst+suffix, err)
			}
		}
	}
	if shape.pendingWA {
		// 连接还开着就复制：副本拿到的是一份"写者死了"的状态（-wal 里有帧）。
		copyNow()
	} else {
		if err := db.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
		copyNow()
	}
	if shape.pendingWA {
		if err := db.Close(); err != nil { // 原件只是夹具，关掉即可
			t.Fatalf("close: %v", err)
		}
	}
	return dst
}

// fileState 是一次指纹快照：主库与伴生文件的尺寸/哈希，以及哪些伴生文件根本不存在。
type fileState struct {
	db, wal, shm, journal string // 空串 = 文件不存在
}

// snapshot 记下三个文件的指纹（不存在记空串）。
func snapshot(t *testing.T, dbPath string) fileState {
	t.Helper()
	one := func(path string) string {
		if _, err := os.Stat(path); err != nil {
			if os.IsNotExist(err) {
				return ""
			}
			t.Fatalf("stat %s: %v", path, err)
		}
		return fingerprint(t, path)
	}
	return fileState{
		db:      one(dbPath),
		wal:     one(dbPath + "-wal"),
		shm:     one(dbPath + "-shm"),
		journal: one(dbPath + "-journal"),
	}
}

// assertUnchanged 断言两次快照逐项相同，并把每一项实际值打出来。
func assertUnchanged(t *testing.T, label string, before, after fileState) {
	t.Helper()
	for _, c := range []struct{ name, was, now string }{
		{"vh.db", before.db, after.db},
		{"vh.db-wal", before.wal, after.wal},
		{"vh.db-shm", before.shm, after.shm},
		{"vh.db-journal", before.journal, after.journal},
	} {
		if c.was != c.now {
			t.Fatalf("%s: %s changed (%q -> %q)", label, c.name, c.was, c.now)
		}
	}
}

// TestPurgeLeavesEveryForeignShapeUntouched 是 C-1 的核心用例：三种外来库都必须被拒绝，
// 而且**一个字节都不变**（含伴生文件）。
//
// 第三种形状是以前漏掉的那一种：WAL 模式、-wal 里还有未 checkpoint 的帧。探针只要打开原件，
// 关闭时就会把 WAL 折回主库并删掉 -wal/-shm——于是"拒绝它"与"没有动过它"不能同时为真。
// 现在探针在副本上做，这条用例把三件事一起断言：拒绝、主库不变、伴生文件还在且不变。
func TestPurgeLeavesEveryForeignShapeUntouched(t *testing.T) {
	shapes := []foreignDBShape{
		{name: "rollback journal"},
		{name: "wal, closed cleanly"},
		{name: "wal, pending -wal (writer died)", pendingWA: true},
	}
	for _, shape := range shapes {
		shape := shape
		t.Run(shape.name, func(t *testing.T) {
			dir := t.TempDir()
			withDataDir(t, dir)
			dbPath := makeForeignDB(t, dir, shape)
			if shape.pendingWA {
				if _, err := os.Stat(dbPath + "-wal"); err != nil {
					t.Fatalf("fixture: the pending -wal is missing (%v)", err)
				}
			}
			before := snapshot(t, dbPath)

			code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
			if code == 0 {
				t.Fatalf("a foreign database must be refused, got exit 0 (stdout %q)", stdout)
			}
			if !strings.Contains(stderr, "refusing to touch") {
				t.Fatalf("stderr must say the database was refused, got %q", stderr)
			}
			if !strings.Contains(stdout, "not modified") || !strings.Contains(stdout, "nothing was written") {
				t.Fatalf("stdout must say the database was not modified and that nothing was written:\n%s", stdout)
			}
			assertUnchanged(t, shape.name, before, snapshot(t, dbPath))

			// 计划路径同样不许留下脚印（它连 --yes 都没有）。
			codePlan, _, _ := runPurgeCLI(t, "--all")
			if codePlan == 0 {
				t.Fatalf("the plan path must also refuse a foreign database")
			}
			assertUnchanged(t, shape.name+" (plan path)", before, snapshot(t, dbPath))
		})
	}
}

// TestPurgeRefusesADatabaseItCannotProbe 是 C-1 的失败路径在 CLI 这一层的形状：探针读不动
// 这个"库"时，purge 必须**显式拒绝**，不得回退到"打开原件写一写看看"。
//
// 夹具：<data>/vh.db 是一个目录。快路（immutable）与慢路（复制）都动不了它，两条都不许
// 悄悄换成第三种做法。副本自身复制失败的**逐字**证据在 store 层：
// TestProbeSchemaCopyFailureIsExplicitAndLeavesTheFileAlone。
func TestPurgeRefusesADatabaseItCannotProbe(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := filepath.Join(dir, "vh.db")
	if err := os.Mkdir(dbPath, 0o755); err != nil {
		t.Fatalf("make vh.db a directory: %v", err)
	}

	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code == 0 {
		t.Fatalf("purge must fail when it cannot probe the database, got exit 0 (stdout %q)", stdout)
	}
	if !strings.Contains(stderr, "refusing to touch") || !strings.Contains(stderr, dbPath) {
		t.Fatalf("stderr must refuse and name the real database, got %q", stderr)
	}
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("the refused path changed on disk: %v", err)
	}
}

// TestPurgeRefusesAForeignDatabaseWithoutTouchingIt 是 B1 的回归点，也是本轮最锋利的一条。
//
// purgeDataDir 以前在发现"这个库不是我们的"之前就调了 store.Open——而 Open 的 DSN 带
// _journal_mode=WAL，那是文件头上的**持久变更**。实测：一个外来 journal_mode=delete 的库，
// `purge --all`（连 --yes 都不给）就 exit 1，同时文件 sha256 变了、journal_mode 读成 wal。
// 这与 4bafe1f 为 `vhk mcp` 修的是同一个缺陷，purge 当时漏了。
//
// 判据是文件指纹（尺寸 + sha256）与"没有留下 -wal/-shm"：一条"拒绝一个库"的路径不许留下
// 任何字节的改动。
func TestPurgeRefusesAForeignDatabaseWithoutTouchingIt(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	dbPath := filepath.Join(dir, "vh.db")

	foreign, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	var mode string
	if err := foreign.QueryRow(`PRAGMA journal_mode=DELETE`).Scan(&mode); err != nil {
		foreign.Close()
		t.Fatalf("switch to rollback journal: %v", err)
	}
	if _, err := foreign.Exec(`CREATE TABLE theirs(x)`); err != nil {
		foreign.Close()
		t.Fatalf("create a foreign table: %v", err)
	}
	if err := foreign.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if strings.EqualFold(mode, "wal") {
		t.Fatalf("the fixture is not in rollback-journal mode (journal_mode=%q)", mode)
	}
	before := fingerprint(t, dbPath)

	// 顺序是刻意的：先跑**带 --yes 的那条**——那是会真的调用 store.Open（DSN 带
	// _journal_mode=WAL）的路径，也是实测里把外来库改成 WAL 的那一条。计划路径排在最后，
	// 因为它现在走 store.OpenBare（不下发任何 PRAGMA），本身就不该改文件头。
	for _, args := range [][]string{{"--all", "--yes"}, {"--run", "1", "--yes"}, {"--all"}} {
		code, stdout, stderr := runPurgeCLI(t, args...)
		if code == 0 {
			t.Fatalf("%v on a foreign database must fail, got exit 0 (stdout %q)", args, stdout)
		}
		// 先断言"一个字节都没改"：这是 B1 的核心（拒绝一个库的同时不许改它），
		// 也是这条用例存在的理由——被拒绝的理由说得再清楚，改过文件就是缺陷。
		if after := fingerprint(t, dbPath); after != before {
			t.Fatalf("%v rewrote the database it refused: %s -> %s", args, before, after)
		}
		for _, suffix := range []string{"-wal", "-shm"} {
			if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
				t.Fatalf("%v left %s behind (stat error: %v)", args, dbPath+suffix, err)
			}
		}
		if !strings.Contains(stderr, "refusing to touch") {
			t.Fatalf("%v: stderr must say the database was refused, got %q", args, stderr)
		}
		if !strings.Contains(stdout, "not modified") {
			t.Fatalf("%v: stdout must say the database was not modified:\n%s", args, stdout)
		}
	}
}

// TestPurgeBoundaryNoteMatchesWhatHappened 钉住 B2：边界声明必须跟着**实际发生的事**走。
//
// 以前 purgeBoundaryNote 是一个常量，里面写着 "this command deleted rows from the database
// above"，三条路径（计划、回滚、提交）都原样打印。实测的计划输出因此自相矛盾：
//
//	no rows were deleted: this is the plan, and an irreversible command needs --yes.
//	boundary: this command deleted rows from the database above …
//
// 两行相邻、一句说没删、一句说删了，而这段输出是操作者事后唯一的凭据。
func TestPurgeBoundaryNoteMatchesWhatHappened(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)

	// 1) 计划路径：没删。
	_, planOut, _ := runPurgeCLI(t, "--all")
	if !strings.Contains(planOut, "deleted no rows and no files") {
		t.Fatalf("the plan path must say it deleted nothing:\n%s", planOut)
	}
	if strings.Contains(planOut, "deleted the rows reported above") {
		t.Fatalf("the plan path claims it deleted rows:\n%s", planOut)
	}

	// 2) 回滚路径：事务没提交，一行都没删。
	dbPath := filepath.Join(dir, "vh.db")
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := db.Exec(`CREATE TRIGGER t9_block_run_delete BEFORE DELETE ON run
		BEGIN SELECT RAISE(ABORT, 'injected: run delete blocked'); END`); err != nil {
		db.Close()
		t.Fatalf("create trigger: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	_, rollbackOut, _ := runPurgeCLI(t, "--all", "--yes")
	if !strings.Contains(rollbackOut, "NOT committed") {
		t.Fatalf("fixture: the purge should have rolled back:\n%s", rollbackOut)
	}
	if !strings.Contains(rollbackOut, "deleted no rows and no files") {
		t.Fatalf("the rolled-back path must say it deleted nothing:\n%s", rollbackOut)
	}
	if strings.Contains(rollbackOut, "deleted the rows reported above") {
		t.Fatalf("the rolled-back path claims it deleted rows:\n%s", rollbackOut)
	}

	// 3) 提交路径：删了。
	clean, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := clean.Exec(`DROP TRIGGER t9_block_run_delete`); err != nil {
		clean.Close()
		t.Fatalf("drop trigger: %v", err)
	}
	if err := clean.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	code, doneOut, _ := runPurgeCLI(t, "--all", "--yes")
	if code != 0 {
		t.Fatalf("purge --all --yes exit = %d (stdout %q)", code, doneOut)
	}
	if !strings.Contains(doneOut, "deleted the rows reported above") {
		t.Fatalf("the committed path must say it deleted the rows:\n%s", doneOut)
	}
	if strings.Contains(doneOut, "deleted no rows and no files") {
		t.Fatalf("the committed path claims it deleted nothing:\n%s", doneOut)
	}
}

// TestFreedVerdictNamesTheDifferenceItTolerates 钉住三件事：
//
//  1. 两个数完全相等 → "agree"（不多话）；
//  2. 两个数不相等但落在容差内 → 必须印出差值与容差，**不许只印 "agree"**。
//     这一条是真实观察到的缺陷：一次实测里清空自报 4152、独立测量 0，输出却是
//     "purge reported 4152, before-after sizes say 0: agree"——读者会以为两个数相等；
//  3. 超出容差 → 走 DISAGREEMENT，且措辞与其它判据一致。
//
// 判据本身仍只有两种，这里不引入"大概"这类第三种说法；改的只是"一致"要不要带上差值。
func TestFreedVerdictNamesTheDifferenceItTolerates(t *testing.T) {
	cases := []struct {
		name     string
		reported int64
		measured int64
		agrees   bool
		want     []string
		notWant  []string
	}{
		{
			name: "exactly equal", reported: 4096, measured: 4096, agrees: true,
			want:    []string{"agree"},
			notWant: []string{"tolerance"},
		},
		{
			name: "within tolerance but different (the observed case)", reported: 4152, measured: 0, agrees: true,
			want:    []string{"agree within tolerance", "differ by 4152", fmt.Sprintf("tolerance %d", store.FreedTolerance)},
			notWant: nil,
		},
		{
			name: "within tolerance, measured larger", reported: 0, measured: 1024, agrees: true,
			want:    []string{"differ by 1024"},
			notWant: nil,
		},
		{
			name: "beyond tolerance", reported: 100000, measured: 0, agrees: false,
			want:    []string{"DISAGREEMENT"},
			notWant: []string{"agree within tolerance"},
		},
	}
	for _, c := range cases {
		got := freedVerdict(c.reported, c.measured, c.agrees)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: freedVerdict(%d, %d, %v) = %q, want it to contain %q",
					c.name, c.reported, c.measured, c.agrees, got, w)
			}
		}
		for _, nw := range c.notWant {
			if strings.Contains(got, nw) {
				t.Errorf("%s: freedVerdict(%d, %d, %v) = %q, must NOT contain %q",
					c.name, c.reported, c.measured, c.agrees, got, nw)
			}
		}
	}
}
