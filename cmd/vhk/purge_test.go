package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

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
			URLRaw:  fmt.Sprintf("http://example.com/seed/%d", i),
			ReqBody: []byte(strings.Repeat("s", 2048)),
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

	code, stdout, stderr := runPurgeCLI(t, "--all")
	if code == 0 {
		t.Fatalf("purge without -yes must exit non-zero, got 0 (stdout %q)", stdout)
	}
	if code == 2 {
		t.Fatalf("purge without -yes is a refusal (1), not a usage error (2); stderr %q", stderr)
	}
	for _, want := range []string{
		"data dir: " + dir,
		"database: " + dbPath,
		"request",
		"3", // 计划里点名的行数
		"run",
		"--yes",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("plan output missing %q:\n%s", want, stdout)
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
