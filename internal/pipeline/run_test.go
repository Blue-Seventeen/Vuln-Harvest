package pipeline

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// openTestDB 用一个临时库跑一次 Migrate：pipeline 的测试要的是真实的表、
// 真实的唯一索引 ux_finding_dedup，而不是内存里的假 SQL。
func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// rawText 把夹具里的字面字节包成证据：夹具本身就是"抓到的字节"（见 httpreq/evidence.go）。
func rawText(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// cleanRecord 是一条干净（不含任何凭据）的响应记录。
func cleanRecord() httpreq.Record {
	return httpreq.Record{
		Method: "GET", Scheme: "https", HostKey: "example.com", Path: "/a",
		URLRaw:      rawText("https://example.com/a"),
		ReqHeaders:  rawText("Host: example.com\n"),
		RespStatus:  200,
		RespHeaders: rawText("Content-Type: text/html\n"),
		RespBody:    rawText("<html>hello</html>"),
	}
}

// seedRequest 走真实的 store 入口落一条 request，返回 (runID, requestID)。
// 不直接拼 INSERT：RunOne 依赖的 run_id/request_id 关系应当与生产路径一致。
func seedRequest(t *testing.T, db *sql.DB, rec httpreq.Record) (int64, int64) {
	t.Helper()
	runID, err := store.EnsureRun(db, "url", rec.URLRaw.String())
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	id, merged, err := store.InsertOrMergeRequest(db, runID, "import", rec, "raw/seed.txt")
	if err != nil {
		t.Fatalf("insert request: %v", err)
	}
	if merged {
		t.Fatalf("seed request merged into an existing row (id %d); tests expect a fresh database", id)
	}
	return runID, id
}

// findingRow 是一条从库里读回来的 finding。
type findingRow struct {
	ID         int64
	RunID      int64
	RequestID  int64
	Analyzer   string
	Title      string
	Verdict    string
	Confidence int
	Severity   string
	Detail     string
	CreatedAt  string
	UpdatedAt  string
}

// readFinding 读回一条请求下唯一的 finding；多行或少行都让测试失败。
func readFinding(t *testing.T, db *sql.DB, requestID int64) findingRow {
	t.Helper()
	var f findingRow
	err := db.QueryRow(
		`SELECT id, run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at
		 FROM finding WHERE request_id=?`, requestID,
	).Scan(&f.ID, &f.RunID, &f.RequestID, &f.Analyzer, &f.Title, &f.Verdict, &f.Confidence,
		&f.Severity, &f.Detail, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		t.Fatalf("read finding for request %d: %v", requestID, err)
	}
	return f
}

// countFindings 数一条请求下的 finding 行数。
func countFindings(t *testing.T, db *sql.DB, requestID int64) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM finding WHERE request_id=?`, requestID).Scan(&n); err != nil {
		t.Fatalf("count findings: %v", err)
	}
	return n
}

// countFindingsByTitle 数某个标题的 finding 行数（用来证明"没有把故障写成结论"）。
func countFindingsByTitle(t *testing.T, db *sql.DB, title string) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM finding WHERE title=?`, title).Scan(&n); err != nil {
		t.Fatalf("count findings by title: %v", err)
	}
	return n
}

// panicAnalyzer 的分析永远 panic，用来验证进程隔离。
type panicAnalyzer struct{}

func (panicAnalyzer) Name() string { return "boom" }
func (panicAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	panic("kaboom")
}

// mislabelledAnalyzer 把自己的名字写进结论里写错了（这里写成另一个名字），
// 用来钉住 RunOne 对"结论归属与执行者不一致"的显式失败。
type mislabelledAnalyzer struct{}

func (mislabelledAnalyzer) Name() string { return "liar" }
func (mislabelledAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	return []analyzer.Result{{Analyzer: "secret", Title: "冒名结论", Severity: "High", Confidence: 50, Detail: "d"}}
}

// halfLiarAnalyzer 第一条结论合法、第二条冒名：用来钉住"整份结果集先校验、再落库"，
// 即第二条坏结果不许让第一条被写进库（哪怕随后回滚）。
type halfLiarAnalyzer struct{}

func (halfLiarAnalyzer) Name() string { return "half" }
func (halfLiarAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	return []analyzer.Result{
		{Analyzer: "half", Title: "合法结论", Severity: "Low", Confidence: 20, Detail: "d1"},
		{Analyzer: "someone-else", Title: "冒名结论", Severity: "High", Confidence: 80, Detail: "d2"},
	}
}

// duplicateTitleAnalyzer 返回两条同标题的结论：它们的 (analyzer, title) 相同，
// 落库只会剩一行，而 RunOne 会返回两条——必须显式报错，不许静默合并。
type duplicateTitleAnalyzer struct{}

func (duplicateTitleAnalyzer) Name() string { return "duptitle" }
func (duplicateTitleAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	return []analyzer.Result{
		{Analyzer: "duptitle", Title: "重复标题", Severity: "Low", Confidence: 10, Detail: "d1"},
		{Analyzer: "duptitle", Title: "重复标题", Severity: "High", Confidence: 90, Detail: "d2"},
	}
}

// scriptedAnalyzer 的结论由测试在两次运行之间改写，用来证明重跑会刷新
// confidence/detail/updated_at，同时不动 verdict。
type scriptedAnalyzer struct {
	confidence int
	detail     string
}

func (*scriptedAnalyzer) Name() string { return "scripted" }

func (s *scriptedAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	return []analyzer.Result{{
		Analyzer:   "scripted",
		Title:      "同一条结论",
		Severity:   "Medium",
		Confidence: s.confidence,
		Detail:     s.detail,
	}}
}

// twoResultAnalyzer 返回两条结论，用来钉住"按分析器返回顺序插入"。
type twoResultAnalyzer struct{}

func (twoResultAnalyzer) Name() string { return "two" }
func (twoResultAnalyzer) Analyze(httpreq.Record) []analyzer.Result {
	return []analyzer.Result{
		{Analyzer: "two", Title: "第一条", Severity: "Low", Confidence: 10, Detail: "d1"},
		{Analyzer: "two", Title: "第二条", Severity: "High", Confidence: 90, Detail: "d2"},
	}
}

// TestRunOneIsolatesPanicWithoutWritingFinding 是修复项 1 的核心测试：
// 分析器 panic 必须变成一个显式错误，且一行 finding 都不许写。
//
// 断言"没有写成 finding"必须真的落到行数上：旧实现会恢复 panic 并把它写成一条
// 标题为"分析器内部错误"、severity=Info 的 finding——基础设施故障进漏洞报告，
// 报告里就此多出一条不是漏洞的"漏洞"。所以这里既数总行数，也专门数那个标题。
func TestRunOneIsolatesPanicWithoutWritingFinding(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())
	reg := analyzer.NewRegistry(panicAnalyzer{})

	before := countFindings(t, db, requestID)

	got, err := RunOne(db, reg, requestID, "boom")
	if err == nil {
		t.Fatalf("RunOne returned nil error for a panicking analyzer (results %+v); a panic must be an explicit error", got)
	}
	if !strings.Contains(err.Error(), "boom") {
		t.Fatalf("error %q does not name the analyzer", err)
	}
	if !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("error %q does not say the analyzer panicked", err)
	}
	if got != nil {
		t.Fatalf("RunOne returned results %+v alongside the panic error; the caller must not mistake them for findings", got)
	}

	after := countFindings(t, db, requestID)
	if after != before {
		t.Fatalf("finding rows went from %d to %d: a panic must not be written as a finding", before, after)
	}
	if n := countFindingsByTitle(t, db, "分析器内部错误"); n != 0 {
		t.Fatalf("%d finding(s) titled 分析器内部错误: a panic is an infrastructure failure, not a vulnerability finding", n)
	}
}

// TestRunOneIsIdempotentAndKeepsHumanVerdict 是修复项 2 的核心测试。
// 三次运行同一个分析器同一条请求：
//   - 第 1、2 次参数相同 → 只有一行 finding（重复点"分析"不复制结论）；
//   - 第 3 次之前人工把 verdict 改成 confirmed，并让分析器给出不同的 confidence/detail
//     → 仍然只有一行，verdict 保持 confirmed，而 confidence/detail/updated_at 被刷新，
//     id/created_at 不动。
//
// 时间戳是秒级（与 store 同一格式），而三次运行都发生在同一个测试的几十毫秒内，
// 所以 created_at/updated_at 都会被回拨到 2019/2020 再跑第三轮：只有这样，
// "updated_at 真的被刷新"与"created_at/verdict 原样没动"才是可判定的断言。
// 不回拨 created_at 的话，`created_at = excluded.created_at` 这种改写会因为
// 两次写入落在同一秒而看起来"没变"——断言形同虚设。
func TestRunOneIsIdempotentAndKeepsHumanVerdict(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())
	sa := &scriptedAnalyzer{confidence: 60, detail: "第一轮"}
	reg := analyzer.NewRegistry(sa)

	if _, err := RunOne(db, reg, requestID, "scripted"); err != nil {
		t.Fatalf("run #1: %v", err)
	}
	first := readFinding(t, db, requestID)
	if first.Verdict != "suspected" {
		t.Fatalf("new finding verdict = %q, want the default \"suspected\"", first.Verdict)
	}

	if _, err := RunOne(db, reg, requestID, "scripted"); err != nil {
		t.Fatalf("run #2: %v", err)
	}
	if n := countFindings(t, db, requestID); n != 1 {
		t.Fatalf("%d finding rows after running the same analyzer twice, want 1 (the upsert target is (request_id, analyzer, title))", n)
	}

	const (
		backdatedCreatedAt = "2019-01-01T00:00:00Z"
		backdatedUpdatedAt = "2020-01-01T00:00:00Z"
	)
	if _, err := db.Exec(`UPDATE finding SET verdict='confirmed', created_at=?, updated_at=? WHERE id=?`,
		backdatedCreatedAt, backdatedUpdatedAt, first.ID); err != nil {
		t.Fatalf("set verdict and backdate: %v", err)
	}

	sa.confidence = 90
	sa.detail = "第二轮"
	if _, err := RunOne(db, reg, requestID, "scripted"); err != nil {
		t.Fatalf("run #3: %v", err)
	}
	if n := countFindings(t, db, requestID); n != 1 {
		t.Fatalf("%d finding rows after the third run, want 1", n)
	}

	third := readFinding(t, db, requestID)
	if third.ID != first.ID {
		t.Fatalf("finding id changed on re-run: %d -> %d (a re-run must update the same row)", first.ID, third.ID)
	}
	if third.Verdict != "confirmed" {
		t.Fatalf("verdict = %q after a re-run, want \"confirmed\": a re-run must not reset a human/AI verdict", third.Verdict)
	}
	if third.CreatedAt != backdatedCreatedAt {
		t.Fatalf("created_at = %q after a re-run, want the backdated %q: created_at is when the finding first appeared and must never be rewritten", third.CreatedAt, backdatedCreatedAt)
	}
	if third.Confidence != 90 || third.Detail != "第二轮" {
		t.Fatalf("re-run did not refresh the analyzer output: confidence=%d detail=%q, want 90 / \"第二轮\"", third.Confidence, third.Detail)
	}
	if third.UpdatedAt <= backdatedUpdatedAt {
		t.Fatalf("updated_at = %q did not move; a re-run must refresh it", third.UpdatedAt)
	}
}

// TestRunOneUnknownAnalyzerWritesNothing：未注册的分析器名是显式错误，不写任何 finding。
// 名字来自 Task 7 的 HTTP 参数，所以这条是入口路径的守卫。
func TestRunOneUnknownAnalyzerWritesNothing(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	got, err := RunOne(db, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()), requestID, "nope")
	if err == nil {
		t.Fatalf("RunOne accepted an unknown analyzer name (results %+v)", got)
	}
	if !strings.Contains(err.Error(), "nope") {
		t.Fatalf("error %q does not name the unknown analyzer", err)
	}
	if got != nil {
		t.Fatalf("RunOne returned results %+v for an unknown analyzer", got)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written for an unknown analyzer, want 0", n)
	}
}

// TestRunOneLoadsStoredRecord 钉住 RunOne 真的从库里取记录：请求体里带私钥的响应落库后，
// 跑 secret 分析器必须写出 severity=High 的 finding，且挂在正确的 run_id/request_id 上。
// 若 RunOne 用零值 Record 或漏扫响应体（例如只扫了请求、没有响应），这里会变红。
func TestRunOneLoadsStoredRecord(t *testing.T) {
	db := openTestDB(t)
	rec := cleanRecord()
	rec.RespBody = rawText("-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\n")
	rec.RespHeaders = rawText("Content-Type: text/plain\n")
	runID, requestID := seedRequest(t, db, rec)

	results, err := RunOne(db, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()), requestID, "secret")
	if err != nil {
		t.Fatalf("RunOne: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("want 1 result from the stored private key, got %d: %+v", len(results), results)
	}

	f := readFinding(t, db, requestID)
	if f.Analyzer != "secret" {
		t.Fatalf("finding.analyzer = %q, want \"secret\"", f.Analyzer)
	}
	if f.Severity != "High" {
		t.Fatalf("finding.severity = %q, want \"High\"", f.Severity)
	}
	if f.Title != results[0].Title {
		t.Fatalf("stored title %q != returned title %q", f.Title, results[0].Title)
	}
	if f.RunID != runID || f.RequestID != requestID {
		t.Fatalf("finding is attached to (run %d, request %d), want (run %d, request %d)", f.RunID, f.RequestID, runID, requestID)
	}
	if f.Detail == "" {
		t.Fatal("stored detail is empty; the finding must say which rule fired")
	}
}

// TestRunOneWritesResultsInAnalyzerOrder 钉住确定性：结论按分析器返回顺序落库
// （id 单调递增地与返回顺序对齐），报告才能干净地 diff。
func TestRunOneWritesResultsInAnalyzerOrder(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	results, err := RunOne(db, analyzer.NewRegistry(twoResultAnalyzer{}), requestID, "two")
	if err != nil {
		t.Fatalf("RunOne: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %d", len(results))
	}
	rows, err := db.Query(`SELECT id, title FROM finding WHERE request_id=? ORDER BY id`, requestID)
	if err != nil {
		t.Fatalf("query findings: %v", err)
	}
	defer rows.Close()
	var got []string
	var prevID int64
	for rows.Next() {
		var id int64
		var title string
		if err := rows.Scan(&id, &title); err != nil {
			t.Fatalf("scan: %v", err)
		}
		if id <= prevID {
			t.Fatalf("finding ids are not increasing (%d after %d)", id, prevID)
		}
		prevID = id
		got = append(got, title)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("rows: %v", err)
	}
	if len(got) != 2 || got[0] != "第一条" || got[1] != "第二条" {
		t.Fatalf("stored titles in id order = %v, want [第一条 第二条] (the analyzer's result order)", got)
	}
}

// TestRunOneWritesNothingWhenAnalyzerFindsNothing：没有结论时不写行，也不报错。
func TestRunOneWritesNothingWhenAnalyzerFindsNothing(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	results, err := RunOne(db, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()), requestID, "secret")
	if err != nil {
		t.Fatalf("RunOne: %v", err)
	}
	if len(results) != 0 {
		t.Fatalf("want no results for a clean response, got %+v", results)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written for a clean response, want 0", n)
	}
}

// TestRunOneMissingRequestIsAnError：请求不存在必须报错，且不写 finding。
func TestRunOneMissingRequestIsAnError(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	_, err := RunOne(db, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()), requestID+1000, "secret")
	if err == nil {
		t.Fatal("RunOne accepted a request id that does not exist")
	}
	if !strings.Contains(err.Error(), "load request") {
		t.Fatalf("error %q does not say the record could not be loaded", err)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written for a missing request, want 0", n)
	}
}

// TestRunOneRejectsResultWithForeignAnalyzerName 钉住 RunOne 的归属校验：
// 结论自报的分析器名必须等于被执行的那个分析器。写错（空串、别人的名字）会让
// finding.analyzer 与执行者不一致——去重键被劈成两半，报告里的归属也是错的。
// 这是显式失败，不是静默改正，也不是写进去再说。
func TestRunOneRejectsResultWithForeignAnalyzerName(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	got, err := RunOne(db, analyzer.NewRegistry(mislabelledAnalyzer{}), requestID, "liar")
	if err == nil {
		t.Fatalf("RunOne accepted a result stamped with analyzer \"secret\" from analyzer \"liar\" (results %+v)", got)
	}
	if !strings.Contains(err.Error(), "liar") || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("error %q must name both the executor and the stamp", err)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written for a mislabelled result, want 0", n)
	}
}

// TestFindingDedupIndexExistsAndRejectsDuplicates 钉住 schema 侧的前提（修复项 2）：
// upsert 的冲突目标必须在库里真的存在一个唯一索引。索引缺失时 upsert 本身会直接报错
// （"ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint"），
// 但这里分开断言两件事——索引在、且直接插重复行会被拒——这样"索引被谁删了"
// 与"upsert 写错了"是两条能分辨的失败。
func TestFindingDedupIndexExistsAndRejectsDuplicates(t *testing.T) {
	db := openTestDB(t)
	var name string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name='ux_finding_dedup'`).Scan(&name); err != nil {
		t.Fatalf("unique index ux_finding_dedup is missing from the migrated schema: %v", err)
	}

	runID, requestID := seedRequest(t, db, cleanRecord())
	const insert = `INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence,
	        severity, detail, created_at, updated_at)
	    VALUES(?,?,'secret','同一条结论','suspected',60,'High','d','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`
	if _, err := db.Exec(insert, runID, requestID); err != nil {
		t.Fatalf("seed finding: %v", err)
	}
	if _, err := db.Exec(insert, runID, requestID); err == nil {
		t.Fatal("a second row with the same (request_id, analyzer, title) was accepted; the unique index is not doing its job")
	} else if !strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
		t.Fatalf("want a UNIQUE constraint error for the duplicate, got %v", err)
	}
	if n := countFindings(t, db, requestID); n != 1 {
		t.Fatalf("%d finding rows after the rejected duplicate, want 1", n)
	}
}

// TestRunOneRejectsDuplicateTitlesWithinOneRun 钉住"一次运行内的重复结论"（修复项 2）。
// 两条同 (analyzer, title) 的结论写下去只会剩一行（upsert 把它们叠在一起），而 RunOne
// 会返回两条——调用方看到的数与库里的数对不上，且第二条在数据里彻底消失。静默合并就是
// 悄悄丢数据，所以必须显式报错，并点名重复的标题。
func TestRunOneRejectsDuplicateTitlesWithinOneRun(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	got, err := RunOne(db, analyzer.NewRegistry(duplicateTitleAnalyzer{}), requestID, "duptitle")
	if err == nil {
		t.Fatalf("RunOne accepted two results sharing one (analyzer, title) and returned %d of them from a table that can only hold one row", len(got))
	}
	if !strings.Contains(err.Error(), "duplicate title") || !strings.Contains(err.Error(), "重复标题") {
		t.Fatalf("error %q must say the title is duplicated and name it", err)
	}
	if got != nil {
		t.Fatalf("RunOne returned results %+v alongside the validation error", got)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written for a rejected result set, want 0 (validation runs before any write)", n)
	}
}

// TestRunOneValidatesWholeResultSetBeforeWriting 钉住"先校验、后落库"（修复项 3）：
// 第一条结论合法、第二条冒名时，第一条也不许被写进库。校验必须在 db.Begin 之前跑完整份
// 结果集，而不是在写入循环里遇到坏结果才停下——后者靠 defer 回滚兜住正确性，
// 但"校验发生在变更之后"这件事在代码里是看得见的，也不该依赖回滚来保证没有副作用。
func TestRunOneValidatesWholeResultSetBeforeWriting(t *testing.T) {
	db := openTestDB(t)
	_, requestID := seedRequest(t, db, cleanRecord())

	got, err := RunOne(db, analyzer.NewRegistry(halfLiarAnalyzer{}), requestID, "half")
	if err == nil {
		t.Fatalf("RunOne accepted a result set whose second result is mislabelled (results %+v)", got)
	}
	if !strings.Contains(err.Error(), "someone-else") {
		t.Fatalf("error %q does not name the foreign stamp", err)
	}
	if got != nil {
		t.Fatalf("RunOne returned results %+v alongside the validation error", got)
	}
	if n := countFindings(t, db, requestID); n != 0 {
		t.Fatalf("%d finding rows written although the result set was rejected; the first (valid) result must not be stored", n)
	}
	if n := countFindingsByTitle(t, db, "合法结论"); n != 0 {
		t.Fatalf("%d rows titled 合法结论: a rejected result set must write nothing at all", n)
	}
}
