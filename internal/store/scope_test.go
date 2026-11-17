package store

import (
	"strings"
	"testing"
)

// 本文件钉住 store.Scope 的**构造面**：谁能造出"整库"。
//
// 实测过的旧形状：RunScope(0).IsAll() == true，PurgeScope(RunScope(0)) 删掉了 request:3、
// run:2 并返回 nil 错误，而 RunScope 的文档写着"id 必须为正"。同一个包的读侧约定恰好相反
// （LoadRequests(db, 0) 过滤 run_id=0、返回空页），于是同一个数字在同一个包里有两个意思，
// 其中一个是"删光"。这里的两条用例把危险的那个方向关死，并把另一条约定钉住。

// TestScopeZeroValueIsNotTheWholeDatabase 是"零值不许等于整库"的判据。
//
// 变异（把 Scope 改回 struct{ RunID int64 } 那套，或让 validate/scopeWhere 接受 0）：
// 下面每一个拒绝都会变成成功，而最后那几条"一行都没少"会立刻红——这条用例存在的唯一理由
// 就是那个方向。
func TestScopeZeroValueIsNotTheWholeDatabase(t *testing.T) {
	dir := t.TempDir()
	db, dbPath := openTestDBIn(t, dir)
	runID, err := EnsureRun(db, "url", "keep-me")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	seedRun(t, db, runID, "/keep")

	// 三种"不是一个范围"的值：RunScope 的非正 id（含 0）与零值。它们都不许是"整库"。
	invalid := []struct {
		name string
		sc   Scope
	}{
		{"RunScope(0)", RunScope(0)},
		{"RunScope(-7)", RunScope(-7)},
		{"the zero value", Scope{}},
	}
	for _, c := range invalid {
		if c.sc.IsAll() {
			t.Fatalf("%s reports IsAll(): a value that was never built as the whole-database range "+
				"must not mean \"everything\"", c.name)
		}
		if _, err := CountScope(db, c.sc); err == nil {
			t.Fatalf("CountScope(%s) accepted a value that is not a range", c.name)
		}
		rep, err := PurgeScope(db, c.sc)
		if err == nil {
			t.Fatalf("PurgeScope(%s) returned no error: %+v", c.name, rep)
		}
		if rep.Committed || len(rep.DeletedRows) != 0 {
			t.Fatalf("PurgeScope(%s) returned a report for a refused purge: %+v", c.name, rep)
		}
		if !strings.Contains(err.Error(), "not a range") {
			t.Fatalf("PurgeScope(%s) error = %v, want it to say the value is not a range", c.name, err)
		}
		// 核对与探测也走同一份判定：一个"数不清范围"的值不该在那里被悄悄当成整库。
		if _, err := Inspect(dbPath, dir, c.sc); err == nil {
			t.Fatalf("Inspect(%s) accepted a value that is not a range", c.name)
		}
		if _, err := VerifyPurge(dbPath, dir, c.sc, PurgeBaseline{}, PurgeReport{Committed: true}); err == nil {
			t.Fatalf("VerifyPurge(%s) accepted a value that is not a range", c.name)
		}
	}

	// 一行都没少：这是这条用例真正要保护的东西。
	if n := countRows(t, db, "request"); n != 1 {
		t.Fatalf("request rows = %d, want 1: a refused scope must delete nothing", n)
	}
	if n := countRows(t, db, "run"); n != 1 {
		t.Fatalf("run rows = %d, want 1: a refused scope must delete nothing", n)
	}
	if n := countRows(t, db, "finding"); n != 1 {
		t.Fatalf("finding rows = %d, want 1: a refused scope must delete nothing", n)
	}
}

// TestAllScopeIsTheOnlyWayToSayEverything 钉住另一半：整库只有一个显式入口，而它的名字里
// 写着"all"，grep 得到。
//
// 变异（让 RunScope(0) 也返回整库）：第一条断言不会红，但上一条用例里的 IsAll 会红；两条
// 合起来才是完整的判据——一条证明"整库能删"，一条证明"别的东西不能"。
func TestAllScopeIsTheOnlyWayToSayEverything(t *testing.T) {
	all := AllScope()
	if !all.IsAll() {
		t.Fatal("AllScope().IsAll() = false: the explicit whole-database range must report itself")
	}
	if got := all.String(); !strings.Contains(got, "whole database") {
		t.Fatalf("AllScope().String() = %q, want it to say \"whole database\" (it ends up in error messages)", got)
	}
	if got := all.RunID(); got != 0 {
		t.Fatalf("AllScope().RunID() = %d, want 0", got)
	}

	run := RunScope(7)
	if run.IsAll() {
		t.Fatal("RunScope(7).IsAll() = true: a single run is not the whole database")
	}
	if got := run.RunID(); got != 7 {
		t.Fatalf("RunScope(7).RunID() = %d, want 7", got)
	}
	if got := run.String(); got != "run 7" {
		t.Fatalf("RunScope(7).String() = %q, want \"run 7\"", got)
	}

	// 整库范围真的会删（正的对照）：没有它，上面那条"别的东西不能删"可能只是因为什么都删不掉。
	dir := t.TempDir()
	db, _ := openTestDBIn(t, dir)
	runID, err := EnsureRun(db, "url", "sweep")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	seedRun(t, db, runID, "/sweep")
	rep, err := PurgeScope(db, AllScope())
	if err != nil {
		t.Fatalf("PurgeScope(AllScope()): %v", err)
	}
	if !rep.Committed || rep.DeletedRows["request"] != 1 || rep.DeletedRows["run"] != 1 {
		t.Fatalf("the whole-database purge did not delete the seeded rows: %+v", rep)
	}
}
