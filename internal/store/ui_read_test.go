package store

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// 本文件钉住"界面读模型"的三条判据：状态 0 不是状态码、授权剩 N 天只在有数据时存在、
// 请求详情把六列证据原样交出来（NULL 与空体分开）。它们都是纯函数或只读 loader，
// 所以不需要浏览器就能红。

// TestStatusTextMarksTheAbsentResponse 是"0 显示成 —"这条修复的机械守卫。
//
// 0 在 schema 里是"这次观测没抓到响应"的哨兵（HTTP 没有 0 号状态码），列表与抽屉都必须把它
// 显示成 "—"。让它退回去显示 "0" 的变异会让这条用例第一时间红：那是一句会被人读成
// "服务器回了 0" 的假陈述。
func TestStatusTextMarksTheAbsentResponse(t *testing.T) {
	cases := []struct {
		in   int64
		want string
	}{
		{0, "—"}, // 没抓到响应
		{200, "200"},
		{204, "204"},
		{418, "418"},
		{999, "999"}, // schema 允许的上界（0..999）
	}
	for _, c := range cases {
		if got := StatusText(c.in); got != c.want {
			t.Errorf("StatusText(%d) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRequestRowsCarryTheDisplayStatus 确认列表 loader 真的把显示形态带出来了：只测 StatusText
// 不够——页面读的是 JSON 里的 status_text，如果有人只改了函数没接上，那条用例仍然是绿的。
func TestRequestRowsCarryTheDisplayStatus(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	// 一条有响应、一条没有（RespStatus 的零值就是"没抓到"）。
	if _, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec("/with"), RawRefInline); err != nil {
		t.Fatalf("insert request with a response: %v", err)
	}
	noResp := sampleRec("/without")
	noResp.RespStatus = 0
	if _, _, err := InsertOrMergeRequest(db, runID, "import", noResp, RawRefInline); err != nil {
		t.Fatalf("insert request without a response: %v", err)
	}

	rows, err := LoadRequests(db, runID)
	if err != nil {
		t.Fatalf("LoadRequests: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("LoadRequests returned %d rows, want 2", len(rows))
	}
	byPath := map[string]RequestRow{}
	for _, r := range rows {
		byPath[r.Path] = r
	}
	if got := byPath["/without"]; got.StatusText != "—" || got.Status != 0 {
		t.Fatalf("the request with no response renders as status=%d text=%q, want 0 and \"—\"", got.Status, got.StatusText)
	}
	if got := byPath["/with"]; got.StatusText != StatusText(got.Status) {
		t.Fatalf("status_text %q does not match StatusText(%d)", got.StatusText, got.Status)
	}
}

// TestReadAuthorizationOnlyExistsWhenTheProjectSaysSo 钉住"没有数据就不显示"这条：
//
//	{}（或者根本没有 authorized_until）→ nil：界面**不显示**"授权剩 N 天"；
//	有日期 → 从今天数到那一天（过期是负数）。
//
// 让它退化成"0 天"的变异会在这里红：0 天是一句断言（"今天到期"），而 nil 是"不知道"。
func TestReadAuthorizationOnlyExistsWhenTheProjectSaysSo(t *testing.T) {
	now := time.Date(2026, 11, 17, 16, 38, 0, 0, time.Local)

	absent := []string{"", "{}", `{"other":"x"}`, "  {}  "}
	for _, scope := range absent {
		got, err := ReadAuthorization(scope, now)
		if err != nil {
			t.Fatalf("ReadAuthorization(%q) returned an error: %v", scope, err)
		}
		if got != nil {
			t.Fatalf("ReadAuthorization(%q) = %+v, want nil (no authorization data must render as nothing, "+
				"not as 0 days left)", scope, got)
		}
	}

	got, err := ReadAuthorization(`{"authorized_until":"2026-12-31"}`, now)
	if err != nil {
		t.Fatalf("ReadAuthorization: %v", err)
	}
	if got == nil {
		t.Fatal("ReadAuthorization returned nil for a project that does have authorized_until")
	}
	if got.Until != "2026-12-31" {
		t.Fatalf("Until = %q, want 2026-12-31", got.Until)
	}
	if got.DaysLeft != 44 {
		t.Fatalf("DaysLeft = %d, want 44 (2026-11-17 → 2026-12-31)", got.DaysLeft)
	}

	// 今天到期是 0（这是"剩 0 天"唯一合法的来源），过期是负数而不是"0"。
	if got, err := ReadAuthorization(`{"authorized_until":"2026-11-17"}`, now); err != nil || got == nil || got.DaysLeft != 0 {
		t.Fatalf("same-day authorization = %+v (err %v), want DaysLeft 0", got, err)
	}
	if got, err := ReadAuthorization(`{"authorized_until":"2026-11-10"}`, now); err != nil || got == nil || got.DaysLeft != -7 {
		t.Fatalf("expired authorization = %+v (err %v), want DaysLeft -7", got, err)
	}

	// 坏数据必须显式失败，不许被折成"没有授权信息"——那会把一个数据问题伪装成"还没填"。
	for _, bad := range []string{
		`{"authorized_until":"31/12/2026"}`,
		`{"authorized_until":""}`,
		`{"authorized_until":42}`,
		`not json`,
	} {
		if _, err := ReadAuthorization(bad, now); err == nil {
			t.Errorf("ReadAuthorization(%q) accepted malformed scope_json", bad)
		}
	}
}

// TestLoadBatchesNumbersThemInsideTheProject 钉住范围条的两件事：批次按项目过滤、序号是
// **项目内**的第几批（不是 run.id），以及每个批次有多少条请求。
func TestLoadBatchesNumbersThemInsideTheProject(t *testing.T) {
	db := openTestDB(t)
	// 两个项目：批次序号必须各自从 1 开始，说明它不是全局 id。
	if _, err := db.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
		VALUES(2, '第二个项目', 'active', '{}', '2026-01-01T00:00:00Z', '')`); err != nil {
		t.Fatalf("insert the second project: %v", err)
	}
	insertRun := func(projectID int64, startedAt string) int64 {
		t.Helper()
		res, err := db.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at) VALUES(?, 'url', 'x', ?)`,
			projectID, startedAt)
		if err != nil {
			t.Fatalf("insert run: %v", err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatalf("run id: %v", err)
		}
		return id
	}
	early := insertRun(1, "2026-11-01T01:00:00Z")
	late := insertRun(1, "2026-11-02T02:00:00Z")
	other := insertRun(2, "2026-11-03T03:00:00Z")
	for _, path := range []string{"/a", "/b", "/c"} {
		if _, _, err := InsertOrMergeRequest(db, early, "import", sampleRec(path), RawRefInline); err != nil {
			t.Fatalf("insert request %s: %v", path, err)
		}
	}

	batches, err := LoadBatches(db, 1)
	if err != nil {
		t.Fatalf("LoadBatches: %v", err)
	}
	if len(batches) != 2 {
		t.Fatalf("project 1 has %d batches, want 2: %+v", len(batches), batches)
	}
	if batches[0].RunID != early || batches[0].Seq != 1 || batches[0].Requests != 3 {
		t.Fatalf("first batch = %+v, want run %d as batch 1 with 3 requests", batches[0], early)
	}
	if batches[1].RunID != late || batches[1].Seq != 2 || batches[1].Requests != 0 {
		t.Fatalf("second batch = %+v, want run %d as batch 2 with 0 requests", batches[1], late)
	}
	if batches[0].Label == "" || batches[1].Label == batches[0].Label {
		t.Fatalf("batch labels must be non-empty and distinct, got %q and %q", batches[0].Label, batches[1].Label)
	}

	otherBatches, err := LoadBatches(db, 2)
	if err != nil {
		t.Fatalf("LoadBatches(project 2): %v", err)
	}
	if len(otherBatches) != 1 || otherBatches[0].RunID != other || otherBatches[0].Seq != 1 {
		t.Fatalf("project 2 batches = %+v, want one batch numbered 1 (run %d)", otherBatches, other)
	}

	// 最近一批：按 id 取最大，与 LatestRunID 的规则一致，但只在项目内。
	if got, err := LatestRunOfProject(db, 1); err != nil || got != late {
		t.Fatalf("LatestRunOfProject(1) = %d (err %v), want %d", got, err, late)
	}
	if got, err := LatestRunOfProject(db, 999); err != nil || got != 0 {
		t.Fatalf("LatestRunOfProject(999) = %d (err %v), want 0 (a project with no batches is not an error)", got, err)
	}
}

// TestLoadRequestDetailKeepsEveryEvidenceColumn 是详情抽屉的数据契约：六列证据原样交回，
// 而且"没抓到体"（NULL）与"抓到了空体"（零长）分得开。
//
// 判据是**逐列点名**：少一列（哪怕只是 JSON 标签少一个）这条用例就会红——抽屉里那一格会
// 变成一个空的段落，而页面没有任何东西会因此报错。
func TestLoadRequestDetailKeepsEveryEvidenceColumn(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}

	withBody := sampleRec("/login")
	withBody.Method = "POST"
	withBody.ReqHeaders = rawText("Host: detail.example\r\nContent-Type: application/json\r\n")
	withBody.ReqBody = rawText(`{"user":"admin","password":"hunter2"}`)
	withBody.RespStatus = 302
	withBody.RespHeaders = rawText("Location: /home\r\n")
	withBody.RespBody = rawText(`{"ok":true}`)
	id, _, err := InsertOrMergeRequest(db, runID, "import", withBody, RawRefInline)
	if err != nil {
		t.Fatalf("insert the request with bodies: %v", err)
	}

	detail, err := LoadRequestDetail(db, id)
	if err != nil {
		t.Fatalf("LoadRequestDetail: %v", err)
	}
	if detail.ID != id || detail.Method != "POST" || detail.HostKey != "example.com" {
		t.Fatalf("detail identity is wrong: %+v", detail)
	}
	for _, c := range []struct {
		name string
		got  string
		want string
	}{
		{"url_raw", detail.URLRaw, "http://example.com/login"},
		{"request_line", detail.RequestLine, ""}, // 由解析器决定，这里只要求它是字符串而不是 panic
		{"req_headers", detail.ReqHeaders, "Host: detail.example\r\nContent-Type: application/json\r\n"},
		{"req_body", derefString(t, detail.ReqBody), `{"user":"admin","password":"hunter2"}`},
		{"resp_headers", detail.RespHeaders, "Location: /home\r\n"},
		{"resp_body", derefString(t, detail.RespBody), `{"ok":true}`},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if detail.RespStatus != 302 || detail.RespStatusText != "302" {
		t.Fatalf("response status = %d (%q), want 302 (\"302\")", detail.RespStatus, detail.RespStatusText)
	}
	if detail.ReqBodyBytes != int64(len(derefString(t, detail.ReqBody))) || !detail.ReqBodyIsUTF8 {
		t.Fatalf("req_body metadata is wrong: bytes=%d utf8=%v", detail.ReqBodyBytes, detail.ReqBodyIsUTF8)
	}

	// 没抓到响应：状态是 0 → 显示 "—"，两个体部是 nil（JSON null），不是空串。
	bare, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec("/bare"), RawRefInline)
	if err != nil {
		t.Fatalf("insert the bare request: %v", err)
	}
	bareDetail, err := LoadRequestDetail(db, bare)
	if err != nil {
		t.Fatalf("LoadRequestDetail(bare): %v", err)
	}
	if bareDetail.RespBody != nil || bareDetail.ReqBody != nil {
		t.Fatalf("a request with no captured bodies must report null, got req=%v resp=%v",
			bareDetail.ReqBody, bareDetail.RespBody)
	}
	if bareDetail.RespStatusText != "—" {
		t.Fatalf(`the absent response renders as %q, want "—"`, bareDetail.RespStatusText)
	}

	// 抓到了空体：非 nil 的 ""，与"没抓到"分得开。
	empty := sampleRec("/empty-body")
	empty.RespBody = rawText("")
	emptyID, _, err := InsertOrMergeRequest(db, runID, "import", empty, RawRefInline)
	if err != nil {
		t.Fatalf("insert the empty-body request: %v", err)
	}
	emptyDetail, err := LoadRequestDetail(db, emptyID)
	if err != nil {
		t.Fatalf("LoadRequestDetail(empty): %v", err)
	}
	if emptyDetail.RespBody == nil || *emptyDetail.RespBody != "" {
		t.Fatalf("an explicitly empty response body must come back as \"\", got %v", emptyDetail.RespBody)
	}
	if emptyDetail.RespBodyBytes != 0 {
		t.Fatalf("empty body length = %d, want 0", emptyDetail.RespBodyBytes)
	}

	// 不存在的 id：sql.ErrNoRows，由 HTTP 层折成 404。
	if _, err := LoadRequestDetail(db, id+999); err == nil {
		t.Fatal("LoadRequestDetail returned no error for a request id that does not exist")
	} else if err != sql.ErrNoRows && !strings.Contains(err.Error(), "no rows") {
		t.Fatalf("unexpected error for a missing request: %v", err)
	}
}

// TestLoadFindingsOfRequestIsTheSameRowsAsTheBatchList 确认抽屉里的结论与发现页的清单是同一份行
// （同一排序）：同一份数据在两处显示成两种顺序，是"两段 SQL 各自演化"的开头。
func TestLoadFindingsOfRequestIsTheSameRowsAsTheBatchList(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	requestID, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec("/f"), RawRefInline)
	if err != nil {
		t.Fatalf("insert request: %v", err)
	}
	for _, sev := range []string{"Low", "Critical", "", "High"} {
		if _, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, severity, created_at, updated_at)
			VALUES(?,?,?,?,?, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')`,
			runID, requestID, "secret", "t-"+sev, sev); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
	}

	ofRequest, err := LoadFindingsOfRequest(db, requestID)
	if err != nil {
		t.Fatalf("LoadFindingsOfRequest: %v", err)
	}
	ofBatch, err := LoadFindings(db, runID)
	if err != nil {
		t.Fatalf("LoadFindings: %v", err)
	}
	if len(ofRequest) != 4 || len(ofBatch) != 4 {
		t.Fatalf("row counts differ: request=%d batch=%d", len(ofRequest), len(ofBatch))
	}
	for i := range ofRequest {
		if ofRequest[i].ID != ofBatch[i].ID || ofRequest[i].Severity != ofBatch[i].Severity {
			t.Fatalf("row %d differs between the drawer and the list: %+v vs %+v", i, ofRequest[i], ofBatch[i])
		}
	}
	if ofRequest[0].Severity != "Critical" || ofRequest[0].HostKey == "" {
		t.Fatalf("the drawer's first row = %+v, want the Critical one with its host", ofRequest[0])
	}

	// 另一个请求上的结论不该混进来。
	otherID, _, err := InsertOrMergeRequest(db, runID, "import", sampleRec("/other"), RawRefInline)
	if err != nil {
		t.Fatalf("insert the other request: %v", err)
	}
	if rows, err := LoadFindingsOfRequest(db, otherID); err != nil || len(rows) != 0 {
		t.Fatalf("LoadFindingsOfRequest(other) = %d rows (err %v), want 0", len(rows), err)
	}
}

// derefString 取出详情里的 *string，nil 时把测试结束掉（nil 本身就是另一条断言的对象）。
func derefString(t *testing.T, p *string) string {
	t.Helper()
	if p == nil {
		return "<nil>"
	}
	return *p
}

// 本地时间那一格是显示形态：库里的 UTC 时间戳必须原样留着，界面拿到的是折成本地的文本。
// 这条用固定时间戳断言格式，于是"把 UTC 原样显示"的变异会在格式上立刻红。
func TestLocalTimeTextFoldsUTCIntoLocalTime(t *testing.T) {
	const utc = "2026-11-17T08:06:00Z"
	want := time.Date(2026, 11, 17, 8, 6, 0, 0, time.UTC).In(time.Local).Format("2006-01-02 15:04")
	if got := LocalTimeText(utc); got != want {
		t.Fatalf("LocalTimeText(%q) = %q, want %q (local time, on the minute)", utc, got, want)
	}
	if got := LocalDateText(utc); got != want[:10] {
		t.Fatalf("LocalDateText(%q) = %q, want %q", utc, got, want[:10])
	}
	// 认不出的时间戳原样返回：不编一个"看起来正常"的时刻，也不显示成空。
	if got := LocalTimeText("not-a-timestamp"); got != "not-a-timestamp" {
		t.Fatalf("LocalTimeText kept %q instead of returning the unparseable value", got)
	}
}

// TestSeverityAndVerdictLabelsAreTheDisplayForm 钉住**唯一一份**中英映射。
//
// 库里的枚举是 High / suspected：MCP 的 JSON、severityRank 的排序权重、既有数据都靠它，所以它
// 不动。变的是给人看的那一层——报告、发现列表、抽屉都读 SeverityLabel/VerdictLabel 算出来的
// 字段。这条用例红了，说明"三处各写一份映射"那种分叉又回来了。
func TestSeverityAndVerdictLabelsAreTheDisplayForm(t *testing.T) {
	severities := []struct{ in, want string }{
		{"Critical", "严重"},
		{"High", "高危"},
		{"Medium", "中危"},
		{"Low", "低危"},
		{"Info", "信息"},
		{"high", "高危"},   // 大小写不影响
		{" High ", "高危"}, // 首尾空白不影响
		{"", "未知"},       // 空值不是"信息"
		{"weird", "未知"},  // 认不出的档与 Unknown 同档
		{"unknown", "未知"},
	}
	for _, c := range severities {
		if got := SeverityLabel(c.in); got != c.want {
			t.Errorf("SeverityLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	verdicts := []struct{ in, want string }{
		{"suspected", "疑似"},
		{"confirmed", "已确认"},
		{"false_positive", "误报"},
		{"Suspected", "疑似"},
		{"", "未知"},
		// 判定值是一个开放集合：认不出的写法原样返回（不折成"未知"把它藏起来）。
		{"deferred", "deferred"},
	}
	for _, c := range verdicts {
		if got := VerdictLabel(c.in); got != c.want {
			t.Errorf("VerdictLabel(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestFindingsCarryBothTheEnumAndTheLabel 确认两个 loader 真的把标签带出来了（只测纯函数不够：
// 页面与报告读的是 JSON 里的 severity_label / verdict_label）。
//
// 两条路径各测一次：整批清单（LoadFindings）与单条请求（LoadFindingsOfRequest）——它们共用
// decorateFinding，这条用例钉住"共用"这件事仍然成立。
func TestFindingsCarryBothTheEnumAndTheLabel(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	reqID := insertOn(t, db, runID, "h.example", "/a")
	if _, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, runID, reqID, "secret", "标题", "suspected", 60, "High", "命中规则：私钥块",
		"2026-11-17T09:00:00Z", "2026-11-17T09:00:00Z"); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	batch, err := LoadFindings(db, runID)
	if err != nil {
		t.Fatalf("LoadFindings: %v", err)
	}
	if len(batch) != 1 {
		t.Fatalf("LoadFindings returned %d rows, want 1", len(batch))
	}
	if batch[0].Severity != "High" || batch[0].SeverityLabel != "高危" {
		t.Errorf("batch row = severity %q / label %q, want High / 高危", batch[0].Severity, batch[0].SeverityLabel)
	}
	if batch[0].Verdict != "suspected" || batch[0].VerdictLabel != "疑似" {
		t.Errorf("batch row = verdict %q / label %q, want suspected / 疑似", batch[0].Verdict, batch[0].VerdictLabel)
	}

	single, err := LoadFindingsOfRequest(db, reqID)
	if err != nil {
		t.Fatalf("LoadFindingsOfRequest: %v", err)
	}
	if len(single) != 1 || single[0].SeverityLabel != "高危" || single[0].VerdictLabel != "疑似" {
		t.Fatalf("the drawer path disagrees with the batch path: %+v", single)
	}
}

// TestLoadRunStatsCountsTheBatch 是报告头那五个数字的数据契约。
//
// 报告头不再印 run 上的 seed_kind/seed_value/status（那三列没有写入者），改成算出来的事实。
// 这条用例逐项钉住"算什么"：请求数、主机数、发现数、时间范围（库里 UTC + 本地显示）、
// 严重度分布（降序、带中文标签）。
func TestLoadRunStatsCountsTheBatch(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("ensure run: %v", err)
	}
	first := insertOn(t, db, runID, "a.example", "/x")
	second := insertOn(t, db, runID, "b.example", "/y")
	if _, err := db.Exec(`UPDATE request SET first_seen=?, last_seen=? WHERE id=?`,
		"2026-11-17T09:22:15Z", "2026-11-17T09:22:40Z", first); err != nil {
		t.Fatalf("set times: %v", err)
	}
	if _, err := db.Exec(`UPDATE request SET first_seen=?, last_seen=? WHERE id=?`,
		"2026-11-17T09:22:40Z", "2026-11-17T10:05:00Z", second); err != nil {
		t.Fatalf("set times: %v", err)
	}

	for _, f := range []struct{ sev, title string }{{"High", "a"}, {"High", "b"}, {"Low", "c"}} {
		if _, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, runID, first, "secret", f.title, "suspected", 60, f.sev, "",
			"2026-11-17T09:00:00Z", "2026-11-17T09:00:00Z"); err != nil {
			t.Fatalf("insert finding: %v", err)
		}
	}

	stats, err := LoadRunStats(db, runID)
	if err != nil {
		t.Fatalf("LoadRunStats: %v", err)
	}
	if stats.Requests != 2 || stats.Hosts != 2 || stats.Findings != 3 {
		t.Fatalf("stats = %d requests / %d hosts / %d findings, want 2/2/3",
			stats.Requests, stats.Hosts, stats.Findings)
	}
	if stats.FirstSeen != "2026-11-17T09:22:15Z" || stats.LastSeen != "2026-11-17T10:05:00Z" {
		t.Fatalf("time range = %q ~ %q, want the earliest first_seen and the latest last_seen",
			stats.FirstSeen, stats.LastSeen)
	}
	if stats.FirstSeenText != LocalTimeText("2026-11-17T09:22:15Z") {
		t.Fatalf("FirstSeenText = %q, want the local form of the stored instant", stats.FirstSeenText)
	}
	if len(stats.Severities) != 2 {
		t.Fatalf("severity distribution has %d buckets, want 2 (High, Low): %+v", len(stats.Severities), stats.Severities)
	}
	if stats.Severities[0].Severity != "High" || stats.Severities[0].Label != "高危" || stats.Severities[0].Count != 2 {
		t.Fatalf("first bucket = %+v, want High/高危/2 (descending severity)", stats.Severities[0])
	}
	if stats.Severities[1].Severity != "Low" || stats.Severities[1].Count != 1 {
		t.Fatalf("second bucket = %+v, want Low/1", stats.Severities[1])
	}

	// 空批次：三个 0 + 空时间 + 空分布（报告据此写"无"，不写 0）。
	emptyRun, err := EnsureRun(db, "session", "second")
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	empty, err := LoadRunStats(db, emptyRun)
	if err != nil {
		t.Fatalf("LoadRunStats(empty): %v", err)
	}
	if empty.Requests != 0 || empty.Hosts != 0 || empty.Findings != 0 {
		t.Fatalf("empty stats = %+v, want zeros", empty)
	}
	if empty.FirstSeen != "" || empty.FirstSeenText != "" || len(empty.Severities) != 0 {
		t.Fatalf("empty stats = %+v, want empty range and no buckets", empty)
	}
}

// insertOn 走生产写路径落一条请求，返回它的 id（host 可指定：资产统计要两台主机）。
func insertOn(t *testing.T, db *sql.DB, runID int64, host, path string) int64 {
	t.Helper()
	rec := sampleRec(path)
	rec.HostKey = host
	rec.URLRaw = rawText("http://" + host + path)
	id, _, err := InsertOrMergeRequest(db, runID, "import", rec, RawRefInline)
	if err != nil {
		t.Fatalf("insert request %s%s: %v", host, path, err)
	}
	return id
}
