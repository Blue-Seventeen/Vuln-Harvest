package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件钉住读侧的三个不变量：严重度只有一套词汇表、截断必须报出真正的总数、请求列表按
// 批次过滤。它们以前分别住在 report（排序与显示）、httpapi（自己的 SELECT 与 LIMIT）里，
// 也就是"同一批数据有三个说法"的来源。

// newReadFixture 开一个已迁移的临时库，并提供两个最小的种子方法。
func newReadFixture(t *testing.T) *readFixture {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return &readFixture{db: db, t: t}
}

type readFixture struct {
	db *sql.DB
	t  *testing.T
}

func (f *readFixture) request(runID int64, host, path string) int64 {
	f.t.Helper()
	raw := httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path))
	rec := httpreq.Record{Method: "GET", Scheme: "http", HostKey: host, Path: path, URLRaw: raw}
	id, _, err := InsertOrMergeRequest(f.db, runID, "import", rec, "inline")
	if err != nil {
		f.t.Fatalf("insert request %s%s: %v", host, path, err)
	}
	return id
}

func (f *readFixture) finding(runID, requestID int64, severity, title string) int64 {
	f.t.Helper()
	res, err := f.db.Exec(
		`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		runID, requestID, "secret", title, "suspected", 60, severity, "d", fixtureTS, fixtureTS)
	if err != nil {
		f.t.Fatalf("insert finding %q: %v", title, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		f.t.Fatalf("finding id: %v", err)
	}
	return id
}

// fixtureTS 与库里其它时间列的写法一致（UTC RFC3339 秒级）。
const fixtureTS = "2026-11-16T00:00:00Z"

// TestSeverityVocabularyIsOneFunction 钉住那个词汇表本身：显示形态与排序权重来自同一张表。
func TestSeverityVocabularyIsOneFunction(t *testing.T) {
	cases := []struct{ in, text string }{
		{"", SeverityUnknown},
		{"   ", SeverityUnknown},
		{"High", "High"},
		{"  critical ", "critical"},
		{"Severe", "Severe"}, // 认不出的写法原样显示，但排在 Unknown 那一档
	}
	for _, c := range cases {
		if got := SeverityText(c.in); got != c.text {
			t.Errorf("SeverityText(%q) = %q, want %q", c.in, got, c.text)
		}
	}
	if SeverityRank("Critical") != 5 || SeverityRank("  CRITICAL ") != 5 {
		t.Errorf("Critical must rank highest regardless of case/blank: %d", SeverityRank(" Critical "))
	}
	if SeverityRank("High") <= SeverityRank("Medium") {
		t.Error("High must rank above Medium")
	}
	// 认不出的与空的、与显式 Unknown 同档：档位不同会让报告里的顺序取决于写法。
	for _, s := range []string{"", "unknown", "UNKNOWN", "Severe"} {
		if SeverityRank(s) != rankUnknown {
			t.Errorf("SeverityRank(%q) = %d, want %d", s, SeverityRank(s), rankUnknown)
		}
	}
}

// TestLoadFindingsFoldsSeverityAndOrdersByRankAndID 钉住 loader 的两件事：
// 空严重度折成显示形态 Unknown；顺序是"严重度降序，再按 id 升序"。
func TestLoadFindingsFoldsSeverityAndOrdersByRankAndID(t *testing.T) {
	f := newReadFixture(t)
	run, err := EnsureRun(f.db, "session", "seed")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	req := f.request(run, "a.example", "/x")
	f.finding(run, req, "", "first (no severity)")
	f.finding(run, req, "Low", "second (low)")
	f.finding(run, req, "High", "third (high)")
	critical := f.finding(run, req, "Critical", "fourth (critical)")
	f.finding(run, req, "Severe", "fifth (unrecognised)")

	rows, err := LoadFindings(f.db, run)
	if err != nil {
		t.Fatalf("LoadFindings: %v", err)
	}
	want := []string{
		"fourth (critical)", "third (high)", "second (low)",
		"first (no severity)", "fifth (unrecognised)",
	}
	got := make([]string, 0, len(rows))
	for _, r := range rows {
		got = append(got, r.Title)
	}
	if len(got) != len(want) {
		t.Fatalf("LoadFindings returned %d rows, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	if rows[0].ID != critical {
		t.Fatalf("the critical finding is %d, got %d", critical, rows[0].ID)
	}
	// 空严重度的显示形态：不是界面上的空白格，而是与报告、MCP 同一个字符串。
	if rows[3].Severity != SeverityUnknown {
		t.Fatalf("an empty severity is displayed as %q, want %q", rows[3].Severity, SeverityUnknown)
	}
	// 认不出的写法原样显示（它可能是一个我们还不认识的等级），只是排在 Unknown 那一档。
	if rows[4].Severity != "Severe" {
		t.Fatalf("an unrecognised severity is displayed as %q, want it verbatim", rows[4].Severity)
	}
}

// TestNewListPageReportsTheUncappedTotal 是"truncated 必须诚实"的单元级判据。
//
// 变异：把 total 改成 len(items) —— 这条用例立刻红（200 != 257），而页面会重新开始把
// "显示出来的那 N 条"当成整批。
func TestNewListPageReportsTheUncappedTotal(t *testing.T) {
	rows := make([]int, 257)
	for i := range rows {
		rows[i] = i
	}
	page := NewListPage(7, rows, ListLimit)
	if page.Total != 257 {
		t.Fatalf("total = %d, want 257 (the whole run, not the shown slice)", page.Total)
	}
	if len(page.Items) != ListLimit {
		t.Fatalf("items = %d, want the cap %d", len(page.Items), ListLimit)
	}
	if !page.Truncated {
		t.Fatal("truncated = false, but 57 rows are not shown")
	}
	if page.RunID != 7 {
		t.Fatalf("run_id = %d, want 7", page.RunID)
	}

	// 没到上限：一条也不少，truncated 必须是 false（否则页面会说一句凭空的"已截断"）。
	small := NewListPage(7, rows[:3], ListLimit)
	if small.Total != 3 || len(small.Items) != 3 || small.Truncated {
		t.Fatalf("small page = %+v, want 3 of 3 and not truncated", small)
	}

	// 空集合：Items 是 []，不是 nil（JSON 里 [] 与 null 是两件事）。
	empty := NewListPage[int](7, nil, ListLimit)
	if empty.Items == nil || empty.Total != 0 || empty.Truncated {
		t.Fatalf("empty page = %+v, want an empty non-nil slice, total 0, not truncated", empty)
	}
}

// TestLoadRequestsIsScopedToTheRun 钉住列表的范围。
//
// 变异：去掉 WHERE run_id=? —— 两批的请求会一起出现，这条用例红。
func TestLoadRequestsIsScopedToTheRun(t *testing.T) {
	f := newReadFixture(t)
	older, err := EnsureRun(f.db, "session", "older")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	newer, err := EnsureRun(f.db, "session", "newer")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	f.request(older, "older.example", "/a")
	first := f.request(newer, "newer.example", "/a")
	second := f.request(newer, "newer.example", "/b")

	rows, err := LoadRequests(f.db, newer)
	if err != nil {
		t.Fatalf("LoadRequests: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("LoadRequests(run %d) = %d rows, want 2: %+v", newer, len(rows), rows)
	}
	// 最近落库的在前。
	if rows[0].ID != second || rows[1].ID != first {
		t.Fatalf("order = %d,%d; want %d,%d (id descending)", rows[0].ID, rows[1].ID, second, first)
	}
	for _, r := range rows {
		if r.Host != "newer.example" {
			t.Fatalf("LoadRequests(run %d) returned a row of another run: %+v", newer, r)
		}
	}

	// 一批都没有（runID 0）时是空集合，不是错误：空库在界面上是"还没有导入"。
	none, err := LoadRequests(f.db, 0)
	if err != nil {
		t.Fatalf("LoadRequests(0): %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("LoadRequests(0) = %+v, want no rows", none)
	}
}

// TestLoadRequestsTreatsZeroAsNoRunNotAsEverything 把读侧与删除侧**相反**的 0 约定钉在一起。
//
// 两个约定都在这个包里，所以必须说清它们不是同一个东西：
//   - 读侧：runID 是裸 int64，0 表示"库里没有这一批"（空库上 store.LatestRunID 返回 0，
//     HTTP 列表端点把它原样交给 LoadRequests）。过滤 run_id=0 的结果是空页——一个只读的
//     "没有"，从来不表示"全部"。
//   - 删除侧：范围是 store.Scope，它的零值是**无效**，而"整库"只能由 store.AllScope() 造。
//
// 这条用例在**库里有行**的前提下断言 LoadRequests(db, 0) 是空页：哪天有人把 0 也解释成
// "全部"，这条会红，而那一刻一个空库的列表会突然显示整个库的行（而"空库"正是 0 唯一
// 该表示的东西）。
func TestLoadRequestsTreatsZeroAsNoRunNotAsEverything(t *testing.T) {
	f := newReadFixture(t)
	run, err := EnsureRun(f.db, "session", "seed")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	f.request(run, "a.example", "/x")
	f.request(run, "a.example", "/y")

	all, err := LoadRequests(f.db, run)
	if err != nil {
		t.Fatalf("LoadRequests(%d): %v", run, err)
	}
	if len(all) != 2 {
		t.Fatalf("LoadRequests(%d) = %d rows, want the 2 seeded ones", run, len(all))
	}

	none, err := LoadRequests(f.db, 0)
	if err != nil {
		t.Fatalf("LoadRequests(0): %v", err)
	}
	if len(none) != 0 {
		t.Fatalf("LoadRequests(0) returned %d rows; in the read layer 0 means \"no run\", never "+
			"\"every run\" (the delete layer's 0 is an invalid scope, see store.Scope)", len(none))
	}
}

// TestLoadHostsIsSortedByHostKey 钉住资产表的全序：host_key 升序（BINARY collation）。
func TestLoadHostsIsSortedByHostKey(t *testing.T) {
	f := newReadFixture(t)
	run, err := EnsureRun(f.db, "session", "seed")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	f.request(run, "b.example", "/1")
	f.request(run, "Example.COM", "/1") // 大写排在前面：host_key 保留落库时的写法
	f.request(run, "a.example", "/1")
	f.request(run, "a.example", "/2")

	hosts, err := LoadHosts(f.db, run)
	if err != nil {
		t.Fatalf("LoadHosts: %v", err)
	}
	if len(hosts) != 3 {
		t.Fatalf("hosts = %+v, want 3 groups", hosts)
	}
	want := []string{"Example.COM", "a.example", "b.example"}
	for i, h := range hosts {
		if h.HostKey != want[i] {
			t.Fatalf("host order = %+v, want %v", hosts, want)
		}
	}
	if hosts[1].Requests != 2 {
		t.Fatalf("a.example requests = %d, want 2", hosts[1].Requests)
	}
}
