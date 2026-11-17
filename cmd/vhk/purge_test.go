package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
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
func inspectRows(t *testing.T, dir string) store.InspectReport {
	t.Helper()
	rep, err := store.Inspect(filepath.Join(dir, "vh.db"), dir)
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
	purgeFn = func(db *sql.DB, scope purgeScope) (store.PurgeReport, error) {
		rep, err := scope.purge(db)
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

// TestPurgeVerificationFailsWhenSchemaVersionIsGone 把"meta 必须活下来"从测试约定变成
// 运行期的核对项：库里的 meta 已经被清空时，全清之后的 read-back 必须判失败。
//
// 之前这一行只会打印 "(never purged)" 并照常 exit 0——最贵的一条约束（下次 serve 不能
// 看到一个没有版本的库）只由测试守着，运行期假装没看见。
func TestPurgeVerificationFailsWhenSchemaVersionIsGone(t *testing.T) {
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

// TestPurgeMissingRunIsANoOp 钉住一个刻意的决定：--run 指向不存在的 run 时，
// 四张表都删 0 行、退出码 0（可重复执行优先于"手误保护"，因为计划已经先把 0 打给操作者看了）。
//
// 这不是"随便写写"的行为——它决定了一个 typo 是静默成功还是显式报错。钉住它，
// 将来谁要改成 error，就必须先改这条测试，而不是悄悄改掉线上语义。
func TestPurgeMissingRunIsANoOp(t *testing.T) {
	dir := t.TempDir()
	withDataDir(t, dir)
	seedCLIDB(t, dir, 2)

	code, stdout, stderr := runPurgeCLI(t, "--run", "999", "--yes")
	if code != 0 {
		t.Fatalf("purging a missing run is a documented no-op, exit = %d (stdout %q, stderr %q)", code, stdout, stderr)
	}
	assertLabelledCount(t, stdout, "request", 0)
	assertLabelledCount(t, stdout, "run", 0)
	if !strings.Contains(stdout, "committed (irreversible)") {
		t.Fatalf("an empty purge still commits an (empty) transaction:\n%s", stdout)
	}
	// 别的 run 一行不少。
	insp := inspectRows(t, dir)
	if insp.Rows["request"] != 2 || insp.Rows["run"] != 2 {
		t.Fatalf("purging a missing run touched other runs: %+v", insp.Rows)
	}
}
