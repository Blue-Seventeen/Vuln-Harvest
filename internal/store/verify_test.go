package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件钉住"清空的验收策略"这件事本身，重点是那个一直混在一起的问题：
//
//	删了 3 行、总量少了 3 行 —— 这是"少了这么多行"，不是"少的是这几行"。
//
// 一个计数守恒检查对"删了同样行数的错误 run"无动于衷。VerifyReport 因此把两件事分开：
// 这个范围是不是空了（ScopeEmpty）、范围之外的行数有没有变（ComplementUnchanged）。
// 下面的用例用两批行数完全相同的 run 构造那个形状：删 A 与删 B 的计数一模一样。

// verifyFixture 是一个"两批等量数据"的库：每批一条请求、一条发现、一条判定事件。
type verifyFixture struct {
	dir    string
	path   string
	db     *sql.DB
	runs   []int64
	counts map[int64]map[string]int64
}

func newVerifyFixture(t *testing.T) *verifyFixture {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "vh.db")
	db, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	f := &verifyFixture{dir: dir, path: path, db: db, counts: map[int64]map[string]int64{}}
	for _, seed := range []string{"first", "second"} {
		runID, err := EnsureRun(db, "session", seed)
		if err != nil {
			t.Fatalf("run %s: %v", seed, err)
		}
		raw := []byte("http://example.com/" + seed)
		rec := httpreq.Record{
			Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/" + seed,
			URLRaw: httpreq.Slice(raw, 0, len(raw)),
		}
		reqID, _, err := InsertOrMergeRequest(db, runID, "import", rec, "inline")
		if err != nil {
			t.Fatalf("request %s: %v", seed, err)
		}
		res, err := db.Exec(
			`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?)`,
			runID, reqID, "secret", "title-"+seed, "suspected", 60, "High", "d", fixtureTS, fixtureTS)
		if err != nil {
			t.Fatalf("finding %s: %v", seed, err)
		}
		findingID, err := res.LastInsertId()
		if err != nil {
			t.Fatalf("finding id: %v", err)
		}
		if _, err := db.Exec(
			`INSERT INTO finding_event(finding_id, actor, from_verdict, to_verdict, note, at)
			 VALUES(?,?,?,?,?,?)`, findingID, "human", "suspected", "confirmed", "n", fixtureTS); err != nil {
			t.Fatalf("finding_event %s: %v", seed, err)
		}
		f.runs = append(f.runs, runID)
	}
	return f
}

// baseline 在删除**之前**取一次基线：范围内的行、整库的行、文件尺寸。
func (f *verifyFixture) baseline(t *testing.T, sc Scope) PurgeBaseline {
	t.Helper()
	scope, err := CountScope(f.db, sc)
	if err != nil {
		t.Fatalf("count scope: %v", err)
	}
	total, err := CountScope(f.db, AllScope())
	if err != nil {
		t.Fatalf("count all: %v", err)
	}
	sizes, err := FileSizes(f.path)
	if err != nil {
		t.Fatalf("sizes: %v", err)
	}
	// 字节对照在这几条用例里关掉：它们判的是行数语义，而"打开库写了一个 WAL 帧"的偏差
	// 由 TestPurgeAllReclaimsFileSpace 与 CLI 的 freed bytes cross-check 守着。
	return PurgeBaseline{Scope: scope, Total: total, Sizes: sizes, FreedMeasured: false}
}

// purge 真正删掉 sc 并关掉句柄（核对必须另开连接，CLI 也是先关再核对）。
func (f *verifyFixture) purge(t *testing.T, sc Scope) PurgeReport {
	t.Helper()
	rep, err := PurgeScope(f.db, sc)
	if err != nil {
		t.Fatalf("purge %+v: %v", sc, err)
	}
	if !rep.Committed {
		t.Fatalf("the purge did not commit: %+v", rep)
	}
	if err := f.db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return rep
}

// verify 用给定的范围与基线核对一次已经提交的清空。
func (f *verifyFixture) verify(t *testing.T, sc Scope, baseline PurgeBaseline, rep PurgeReport) VerifyReport {
	t.Helper()
	ver, err := VerifyPurge(f.path, f.dir, sc, baseline, rep)
	if err != nil {
		t.Fatalf("verify %+v: %v", sc, err)
	}
	return ver
}

// TestTheTwoRunsHaveTheSameCounts 是下面那条判据的夹具前提：两批的数据量必须完全一样，
// 否则"删谁都一样多"这句话就不成立，那条用例也就证明不了什么。
func TestTheTwoRunsHaveTheSameCounts(t *testing.T) {
	f := newVerifyFixture(t)
	for _, table := range purgeTableOrder {
		a, err := CountScope(f.db, RunScope(f.runs[0]))
		if err != nil {
			t.Fatalf("count run 1: %v", err)
		}
		b, err := CountScope(f.db, RunScope(f.runs[1]))
		if err != nil {
			t.Fatalf("count run 2: %v", err)
		}
		if a[table] != b[table] || a[table] == 0 {
			t.Fatalf("fixture: %s is %d in run 1 and %d in run 2; the two runs must be equal and non-empty",
				table, a[table], b[table])
		}
	}
}

// TestVerifyPurgeAcceptsTheRightScope 是正面对照：删对了范围，四条判据都成立。
func TestVerifyPurgeAcceptsTheRightScope(t *testing.T) {
	f := newVerifyFixture(t)
	sc := RunScope(f.runs[0])
	baseline := f.baseline(t, sc)
	ver := f.verify(t, sc, baseline, f.purge(t, sc))

	if !ver.OK() {
		t.Fatalf("a correct run-scoped purge was not confirmed: %+v", ver)
	}
	for _, want := range []struct {
		name string
		got  bool
	}{
		{"ScopeEmpty", ver.ScopeEmpty},
		{"ComplementUnchanged", ver.ComplementUnchanged},
		{"DeletedMatchesPlan", ver.DeletedMatchesPlan},
		{"MetaSurvived", ver.MetaSurvived},
	} {
		if !want.got {
			t.Errorf("%s = false on a correct purge", want.name)
		}
	}
	// 另一批一行不少：核对报告里那张表的"范围外的行"就是它（句柄已经关掉了，这里只能读报告）。
	for _, tv := range ver.Tables {
		if !tv.Purged {
			continue
		}
		if tv.ComplementBefore != 1 {
			t.Fatalf("%s: outside the scope before = %d, want 1 (the other run's row)", tv.Table, tv.ComplementBefore)
		}
		if tv.ComplementNow != tv.ComplementBefore {
			t.Fatalf("%s: outside the scope changed from %d to %d", tv.Table, tv.ComplementBefore, tv.ComplementNow)
		}
	}
}

// TestVerifyPurgeRejectsAWrongScopeOfTheSameCount 是本轮最锋利的一条。
//
// 两批行数完全相同。计划算的是 A 的范围，实际删的是 B。**计数守恒完全成立**：
// "删前 - 删除 == 删后"在整库上对得上，所以旧实现会 exit 0 并打出一份成功的核对。
//
// 判据是两件不同的事：A 的范围现在**仍然是满的**（ScopeEmpty=false），而 B 的行从"范围外"
// 消失了（ComplementUnchanged=false）。这条用例要证明的正是"DeletionMatchesPlan 会照样成立"：
// 它证明的是计数级判据不足以发现这个错误，而不是"我们多了一个没用的字段"。
func TestVerifyPurgeRejectsAWrongScopeOfTheSameCount(t *testing.T) {
	f := newVerifyFixture(t)
	planned := RunScope(f.runs[0])
	baseline := f.baseline(t, planned)     // 计划按 run A 算
	rep := f.purge(t, RunScope(f.runs[1])) // 实际删的是 run B
	ver := f.verify(t, planned, baseline, rep)

	if ver.OK() {
		t.Fatalf("a purge of the wrong run was confirmed: %+v", ver)
	}
	if !ver.DeletedMatchesPlan {
		t.Fatalf("this fixture is not the shape it claims: deleted counts differ from the plan, " +
			"so the test would pass for the wrong reason (it must fail *because* the counts agree)")
	}
	if ver.ScopeEmpty {
		t.Fatalf("ScopeEmpty = true, but run %d still holds rows (the purged run was %d)", planned.RunID(), f.runs[1])
	}
	if ver.ComplementUnchanged {
		t.Fatalf("ComplementUnchanged = true, but rows outside the planned scope disappeared")
	}
	// 被删的确实是数据：核对读回来的是真状态，不是崩溃留下的半成品。
	if got := ver.Tables; len(got) == 0 {
		t.Fatal("the verification report has no per-table verdicts")
	}
}

// TestVerifyPurgeRejectsAMissingSchemaVersion 钉住"meta 必须活下来"这一条：判据是
// schema_version 读回来等于本 build 写的版本，不是"meta 这一行还在"。
func TestVerifyPurgeRejectsAMissingSchemaVersion(t *testing.T) {
	f := newVerifyFixture(t)
	sc := AllScope()
	baseline := f.baseline(t, sc)
	rep, err := PurgeScope(f.db, sc)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	// 在核对之前把 meta 清掉：删除已经提交、不可撤销，而核对必须说出这件事。
	if _, err := f.db.Exec(`DELETE FROM meta`); err != nil {
		t.Fatalf("delete meta: %v", err)
	}
	if err := f.db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	ver, err := VerifyPurge(f.path, f.dir, sc, baseline, rep)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if ver.MetaSurvived {
		t.Fatal("MetaSurvived = true although schema_version is gone (a later serve would open an unversioned database)")
	}
	if ver.OK() {
		t.Fatal("a destroyed schema_version was confirmed")
	}
}

// TestVerifyPurgeRefusesAnUncommittedReport 没提交的事务什么都没删：对它做"删后核对"只会
// 得到一堆看起来像证据的数字。这必须是显式错误。
func TestVerifyPurgeRefusesAnUncommittedReport(t *testing.T) {
	f := newVerifyFixture(t)
	baseline := f.baseline(t, AllScope())
	_, err := VerifyPurge(f.path, f.dir, AllScope(), baseline, PurgeReport{Committed: false})
	if err == nil {
		t.Fatal("VerifyPurge accepted a rolled-back purge report")
	}
}

// TestInspectCountsScopeAndSchemaVersion 钉住核对读回来的三样基本事实：整库行数、范围内行数、
// schema_version。范围计数与删除共用 scopeWhere，所以"数的是不是删的那个范围"不需要再论证。
func TestInspectCountsScopeAndSchemaVersion(t *testing.T) {
	f := newVerifyFixture(t)
	if err := f.db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	insp, err := Inspect(f.path, f.dir, RunScope(f.runs[1]))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if insp.Rows["run"] != 2 || insp.Rows["request"] != 2 {
		t.Fatalf("whole-database rows = %v, want 2 runs and 2 requests", insp.Rows)
	}
	if insp.ScopeRows["run"] != 1 || insp.ScopeRows["request"] != 1 {
		t.Fatalf("scoped rows = %v, want 1 run and 1 request (the scope is run %d)", insp.ScopeRows, f.runs[1])
	}
	if insp.SchemaVersion != schemaVersion {
		t.Fatalf("SchemaVersion = %q, want the version this build writes (%q)", insp.SchemaVersion, schemaVersion)
	}
	if insp.Rows["meta"] != 1 {
		t.Fatalf("meta rows = %d, want 1", insp.Rows["meta"])
	}
}
