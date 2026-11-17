package store

import (
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// rawText 把测试夹具里的字面字节包成证据：夹具本身就是"抓到的字节"，没有更大的输入可切。
// 生产代码没有这个便利函数——解析器必须交出**输入缓冲区上的切片**（见 httpreq/evidence.go），
// 正因为如此"重新渲染出来的值"才写不成证据。
func rawText(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// TestEnsureRunStoresSeedAndReturnsDistinctIDs 钉住 EnsureRun 的另一半契约：
// 每次调用都是新批次（ID 互不相同），种子字段与 RFC3339 UTC 起始时间真的落库。
// 这一条不依赖 InsertOrMergeRequest，避免 EnsureRun 的错误被合并测试顺带掩盖。
func TestEnsureRunStoresSeedAndReturnsDistinctIDs(t *testing.T) {
	db := openTestDB(t)
	id1, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run #1: %v", err)
	}
	id2, err := EnsureRun(db, "cidr", "10.0.0.0/30")
	if err != nil {
		t.Fatalf("run #2: %v", err)
	}
	if id1 == id2 {
		t.Fatalf("both runs got id %d; each call must create a new run", id1)
	}
	var kind, value, startedAt string
	if err := db.QueryRow(`SELECT seed_kind, seed_value, started_at FROM run WHERE id=?`, id2).
		Scan(&kind, &value, &startedAt); err != nil {
		t.Fatalf("query run: %v", err)
	}
	if kind != "cidr" || value != "10.0.0.0/30" {
		t.Fatalf("seed stored as (%q, %q), want (\"cidr\", \"10.0.0.0/30\")", kind, value)
	}
	ts, err := time.Parse(time.RFC3339, startedAt)
	if err != nil {
		t.Fatalf("started_at = %q is not RFC3339: %v", startedAt, err)
	}
	if ts.Location() != time.UTC {
		t.Fatalf("started_at = %q is not UTC", startedAt)
	}
}

// TestInsertOrMergeRequestMergesDuplicates 是计划里的合并测试。
// 除 hit_count == 2 之外，这里追加了两条合并语义的断言：first_seen 保持首次观测值，
// last_seen 不早于 first_seen（两次插入可能落在同一秒，所以用 >=）。
func TestInsertOrMergeRequestMergesDuplicates(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := httpreq.Record{Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a", URLRaw: rawText("http://example.com/a")}
	firstID, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/1.txt")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	firstSeen := readSmallText(t, db, "SELECT first_seen FROM request WHERE id=?", firstID)

	secondID, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/2.txt")
	if err != nil {
		t.Fatalf("insert2: %v", err)
	}
	if !merged {
		t.Fatal("second insert must merge")
	}
	if firstID != secondID {
		t.Fatalf("ids differ: %d vs %d", firstID, secondID)
	}
	var hits int
	if err := db.QueryRow(`SELECT hit_count FROM request WHERE id=?`, firstID).Scan(&hits); err != nil {
		t.Fatalf("query: %v", err)
	}
	if hits != 2 {
		t.Fatalf("hit_count = %d, want 2", hits)
	}
	if got := readSmallText(t, db, "SELECT first_seen FROM request WHERE id=?", firstID); got != firstSeen {
		t.Fatalf("first_seen changed on merge: %q -> %q (the first observation must stand)", firstSeen, got)
	}
	lastSeen := readSmallText(t, db, "SELECT last_seen FROM request WHERE id=?", firstID)
	if lastSeen < firstSeen {
		t.Fatalf("last_seen = %q is older than first_seen = %q", lastSeen, firstSeen)
	}
}

// TestInsertOrMergeRequestKeepsDistinctQueries 是 T3 规范化工作的落库侧守卫：
// 只差 query 的两条请求必须各自成行。用 Scheme+HostKey+Path 拼规范 URL 会让
// ?x=1 与 ?y=2 撞成同一个 dedup_key，两条目标被静默合并成一条。
func TestInsertOrMergeRequestKeepsDistinctQueries(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	recX := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		QueryKeys: "x", URLRaw: rawText("http://example.com/a?x=1"),
	}
	recY := recX
	recY.QueryKeys = "y"
	recY.URLRaw = rawText("http://example.com/a?y=2")

	idX, merged, err := InsertOrMergeRequest(db, runID, "import", recX, "raw/x.txt")
	if err != nil {
		t.Fatalf("insert ?x=1: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	idY, merged, err := InsertOrMergeRequest(db, runID, "import", recY, "raw/y.txt")
	if err != nil {
		t.Fatalf("insert ?y=2: %v", err)
	}
	if merged {
		t.Fatalf("?x=1 and ?y=2 merged into one record (id %d): the query was dropped from the dedup key", idY)
	}
	if idX == idY {
		t.Fatalf("both queries got id %d; a different query must be a different request", idX)
	}
	if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 2 {
		t.Fatalf("rows for run = %d, want 2 (one per distinct query)", n)
	}
}

// TestInsertOrMergeRequestKeepsDistinctBodies 覆盖 dedup 的第三个分量：
// 同一个 URL 同一个方法，请求体不同就是两个不同的请求（POST /login 的两种凭据）。
func TestInsertOrMergeRequestKeepsDistinctBodies(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	recA := httpreq.Record{
		Method: "POST", Scheme: "http", HostKey: "example.com", Path: "/login",
		URLRaw: rawText("http://example.com/login"), ReqHeaders: rawText("Host: example.com\n"), ReqBody: rawText("user=alice"),
	}
	recB := recA
	recB.ReqBody = rawText("user=bob")

	idA, _, err := InsertOrMergeRequest(db, runID, "import", recA, "raw/a.txt")
	if err != nil {
		t.Fatalf("insert body a: %v", err)
	}
	idB, merged, err := InsertOrMergeRequest(db, runID, "import", recB, "raw/b.txt")
	if err != nil {
		t.Fatalf("insert body b: %v", err)
	}
	if merged {
		t.Fatalf("different bodies merged into one record (id %d): the body was dropped from the dedup key", idB)
	}
	if idA == idB {
		t.Fatalf("both bodies got id %d; a different body must be a different request", idA)
	}
	if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 2 {
		t.Fatalf("rows for run = %d, want 2 (one per distinct body)", n)
	}
}

// TestInsertOrMergeRequestMergesReorderedQuery 钉住"去重键吃的是 CanonicalURL，
// 不是 URLRaw 原文"：参数顺序不同的同一个请求必须合并成一条。
// 只证明"query 没被丢掉"是不够的——直接把 rec.URLRaw 传给 DedupKey 也能过那些断言，
// 却把 T3 的"query 顺序无关"整条性质丢在了库外。
func TestInsertOrMergeRequestMergesReorderedQuery(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	recAB := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		QueryKeys: "a,b", URLRaw: rawText("http://example.com/a?a=1&b=2"),
	}
	recBA := recAB
	recBA.URLRaw = rawText("http://example.com/a?b=2&a=1")

	idAB, merged, err := InsertOrMergeRequest(db, runID, "import", recAB, "raw/ab.txt")
	if err != nil {
		t.Fatalf("insert ?a=1&b=2: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	idBA, merged, err := InsertOrMergeRequest(db, runID, "import", recBA, "raw/ba.txt")
	if err != nil {
		t.Fatalf("insert ?b=2&a=1: %v", err)
	}
	if !merged {
		t.Fatalf("?a=1&b=2 and ?b=2&a=1 got ids %d and %d; query order must not matter, so the dedup key must come from CanonicalURL, not URLRaw", idAB, idBA)
	}
	if idAB != idBA {
		t.Fatalf("ids differ: %d vs %d", idAB, idBA)
	}
	if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 1 {
		t.Fatalf("rows for run = %d, want 1 (same request, query order only)", n)
	}
}

// TestInsertOrMergeRequestKeepsResponseEvidenceWhenObservationHasNone 是响应证据的
// 保命测试：一条只抓到请求、没抓到响应的观测（RespStatus 0、无响应头、nil 响应体）
// 合并时只许累加 hit_count 与刷新 last_seen，绝不能把已有的响应覆盖成 0/NULL，
// 更不能把 raw_ref 指向那个没有响应的包。
//
// 时间戳先回拨到 2020：now() 是秒级精度，同一秒内的两次插入拿到的字符串相同，
// 只有回拨才能把"last_seen 真的被刷新"与"原样没动"区分成两个可判定的断言。
func TestInsertOrMergeRequestKeepsResponseEvidenceWhenObservationHasNone(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	withResp := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		URLRaw:     rawText("http://example.com/a"),
		ReqHeaders: rawText("Host: example.com\n"),
		RespStatus: 200, RespHeaders: rawText("Content-Type: text/plain\n"), RespBody: rawText("ok"),
	}
	id, merged, err := InsertOrMergeRequest(db, runID, "import", withResp, "raw/1")
	if err != nil {
		t.Fatalf("insert with response: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	const backdated = "2020-01-01T00:00:00Z"
	if _, err := db.Exec(`UPDATE request SET first_seen=?, last_seen=? WHERE id=?`, backdated, backdated, id); err != nil {
		t.Fatalf("backdate: %v", err)
	}

	noResp := withResp
	noResp.RespStatus = 0
	noResp.RespHeaders = httpreq.Raw{}
	noResp.RespBody = httpreq.Raw{}
	id2, merged, err := InsertOrMergeRequest(db, runID, "import", noResp, "raw/2")
	if err != nil {
		t.Fatalf("insert without response: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("same request must merge into id %d, got id %d (merged=%v)", id, id2, merged)
	}

	var status, hits int
	var respHeaders, rawRef, firstSeen, lastSeen string
	var respBody sql.NullString
	if err := db.QueryRow(`SELECT resp_status, resp_headers, resp_body, raw_ref, hit_count,
		        first_seen, last_seen FROM request WHERE id=?`, id).
		Scan(&status, &respHeaders, &respBody, &rawRef, &hits, &firstSeen, &lastSeen); err != nil {
		t.Fatalf("query merged row: %v", err)
	}
	if status != 200 {
		t.Fatalf("resp_status = %d, want 200 (a response-less observation must not blank captured evidence)", status)
	}
	if respHeaders != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the captured block", respHeaders)
	}
	if !respBody.Valid || respBody.String != "ok" {
		t.Fatalf("resp_body = %v, want \"ok\" (a response-less observation must not blank captured evidence)", respBody)
	}
	if rawRef != "raw/1" {
		t.Fatalf("raw_ref = %q, want \"raw/1\": raw_ref must keep pointing at the packet that carries the response", rawRef)
	}
	if hits != 2 {
		t.Fatalf("hit_count = %d, want 2 (a response-less observation still counts as a hit)", hits)
	}
	if firstSeen != backdated {
		t.Fatalf("first_seen = %q, want the original %q", firstSeen, backdated)
	}
	if lastSeen <= backdated {
		t.Fatalf("last_seen = %q did not move; a merge must always refresh last_seen", lastSeen)
	}
}

// responseFixture 造一对记录：第一次观测带完整响应证据，第二次观测只带 tc 指定的那一列。
// 三个"只带一列"的测试共用它，于是"哪一列没被守住"在断言里一眼能看出来。
func responseFixture(t *testing.T) (first httpreq.Record) {
	t.Helper()
	return httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		URLRaw:     rawText("http://example.com/a"),
		RespStatus: 200, RespHeaders: rawText("Content-Type: text/plain\n"), RespBody: rawText("ok"),
	}
}

// TestInsertOrMergeRequestStatusOnlyRefreshesStatusOnly 是 Finding 3 的第一个"每列各测一次"：
// 后到的观测只带了状态（500），没有响应头、没有响应体。它必须**只**刷新状态，把已抓到的
// 响应头与响应体原样留着。
//
// 这一条与 HeadersOnly / BodyOnly 两条互为反面：判据只要退化成"三选一成立就四列一起换"
// （也就是原来那种组谓词），去掉这里任何一个守卫都会有一条红。
func TestInsertOrMergeRequestStatusOnlyRefreshesStatusOnly(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t)
	second := first
	second.RespStatus = 500
	second.RespHeaders = httpreq.Raw{}
	second.RespBody = httpreq.Raw{}

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	id2, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2")
	if err != nil {
		t.Fatalf("insert status-only: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("same request must merge into id %d, got id %d (merged=%v)", id, id2, merged)
	}

	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if status != 500 {
		t.Fatalf("resp_status = %d, want 500 (this observation did carry a status)", status)
	}
	if headers != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the captured block: a status-only observation must not blank it", headers)
	}
	if !body.Valid || body.String != "ok" {
		t.Fatalf("resp_body = %v, want \"ok\": a status-only observation must not blank it", body)
	}
	if rawRef != "raw/2" {
		t.Fatalf("raw_ref = %q, want \"raw/2\" (the packet that contributed the newest response evidence)", rawRef)
	}
}

// TestInsertOrMergeRequestHeadersOnlyRefreshesHeadersOnly 是 Finding 3 的第二个"每列各测一次"：
// 后到的观测只带了响应头。状态与响应体必须原样保留。
func TestInsertOrMergeRequestHeadersOnlyRefreshesHeadersOnly(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t)
	second := first
	second.RespStatus = 0
	second.RespHeaders = rawText("X-Debug: 1\n")
	second.RespBody = httpreq.Raw{}

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	id2, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/3")
	if err != nil {
		t.Fatalf("insert headers-only: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("same request must merge into id %d, got id %d (merged=%v)", id, id2, merged)
	}

	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if headers != "X-Debug: 1\n" {
		t.Fatalf("resp_headers = %q, want \"X-Debug: 1\\n\" (this observation did carry headers)", headers)
	}
	if status != 200 {
		t.Fatalf("resp_status = %d, want 200: a headers-only observation must not zero the captured status", status)
	}
	if !body.Valid || body.String != "ok" {
		t.Fatalf("resp_body = %v, want \"ok\": a headers-only observation must not blank it", body)
	}
	if rawRef != "raw/3" {
		t.Fatalf("raw_ref = %q, want \"raw/3\"", rawRef)
	}
}

// TestInsertOrMergeRequestBodyOnlyRefreshesBodyOnly 是 Finding 3 的第三个"每列各测一次"：
// 后到的观测只带了响应体。状态与响应头必须原样保留。
//
// 体部的"有东西要说"判据是 IS NOT NULL，所以它同时覆盖了第三种判据：抓到一个**空**体部
// （零长 BLOB）也算"有"，也允许把旧的体部换成空——那是"抓到了，就是空的"。
func TestInsertOrMergeRequestBodyOnlyRefreshesBodyOnly(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t)
	second := first
	second.RespStatus = 0
	second.RespHeaders = httpreq.Raw{}
	second.RespBody = rawText("")

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	id2, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/4")
	if err != nil {
		t.Fatalf("insert body-only: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("same request must merge into id %d, got id %d (merged=%v)", id, id2, merged)
	}

	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if !body.Valid || body.String != "" {
		t.Fatalf("resp_body = %v, want an empty (captured) body", body)
	}
	if status != 200 {
		t.Fatalf("resp_status = %d, want 200: a body-only observation must not zero it", status)
	}
	if headers != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the captured block: a body-only observation must not blank it", headers)
	}
	if rawRef != "raw/4" {
		t.Fatalf("raw_ref = %q, want \"raw/4\"", rawRef)
	}
}

// TestInsertOrMergeRequestEmptyBodyReplacesWhileAbsentBodyDoesNot 钉住 M1 的规则：
//
// 一条观测"明确报告体是空的"（捕获到的空切片 ≠ 零值 Raw）**算一次替换**——库里已有的体被换成
// 零长 BLOB，raw_ref 也指过来。理由：NULL 与零长 BLOB 的区分是承重的，如果"抓到了一个空体"
// 不能覆盖旧值，这个区分在合并路径上就等于不存在；而"没抓到体"（零值 Raw / NULL）那条路已经
// 由上一个测试守住（保留旧值）。两端都可表达，规则才是完备的。
//
// 代价要说清：一个总是把 resp_body 写成 "" 的调用方会把库里的体换成空——所以导入端点的契约
// 明写"要表达没抓到就必须省略字段"（见 internal/httpapi/server.go 的 importInput 注释）。
func TestInsertOrMergeRequestEmptyBodyReplacesWhileAbsentBodyDoesNot(t *testing.T) {
	t.Run("a captured empty body replaces the stored one", func(t *testing.T) {
		db := openTestDB(t)
		runID, err := EnsureRun(db, "url", "http://example.com")
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		first := responseFixture(t)
		second := first
		second.RespStatus = 0
		second.RespHeaders = httpreq.Raw{}
		second.RespBody = rawText("") // 抓到了、就是空的

		id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
		if err != nil {
			t.Fatalf("insert first: %v", err)
		}
		if _, _, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2"); err != nil {
			t.Fatalf("merge an empty body: %v", err)
		}
		status, headers, body, rawRef := readResponseEvidence(t, db, id)
		if !body.Valid || body.String != "" {
			t.Fatalf("resp_body = %v, want a captured (zero-length) body: an explicit empty body is a replacement", body)
		}
		if status != 200 || headers != "Content-Type: text/plain\n" {
			t.Fatalf("other columns moved: status=%d headers=%q", status, headers)
		}
		if rawRef != "raw/2" {
			t.Fatalf("raw_ref = %q, want \"raw/2\" (this observation contributed the body)", rawRef)
		}
	})

	t.Run("an absent body leaves the stored one alone", func(t *testing.T) {
		db := openTestDB(t)
		runID, err := EnsureRun(db, "url", "http://example.com")
		if err != nil {
			t.Fatalf("run: %v", err)
		}
		first := responseFixture(t)
		second := first
		second.RespStatus = 0
		second.RespHeaders = httpreq.Raw{}
		second.RespBody = httpreq.Raw{} // 没抓到体

		id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
		if err != nil {
			t.Fatalf("insert first: %v", err)
		}
		if _, _, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2"); err != nil {
			t.Fatalf("merge without a body: %v", err)
		}
		status, headers, body, rawRef := readResponseEvidence(t, db, id)
		if !body.Valid || body.String != "ok" {
			t.Fatalf("resp_body = %v, want the earlier body (an absent body is not a replacement)", body)
		}
		if status != 200 || headers != "Content-Type: text/plain\n" {
			t.Fatalf("other columns moved: status=%d headers=%q", status, headers)
		}
		if rawRef != "raw/1" {
			t.Fatalf("raw_ref = %q, want \"raw/1\" (nothing refreshed)", rawRef)
		}
	})
}

// TestHeaderlessObservationInheritsTheStoredHeaderBlock 钉住 M2 的**已知不对称**，写得这么显眼
// 是为了让下次有人"顺手改成对称"时先看到它。
//
// resp_body 有 NULL 与零长 BLOB 两个空值，resp_headers 只有 ”：于是"这次没抓到头部"与"抓到了
// 一个空头部块"不可区分，合并只能把 ” 当成"没东西要说"。后果：一条只带状态、不带头部的观测
// 刷新了状态，却让库里的头部块**保持在上一包的值**——同一行的状态与头部可能来自不同的包
// （与 raw_ref 的说明一致）。要消除它得把该列改成可空（重建表），M1 不做。
func TestHeaderlessObservationInheritsTheStoredHeaderBlock(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t) // 200 + Content-Type + "ok"
	second := first
	second.RespStatus = 500
	second.RespHeaders = httpreq.Raw{} // 没抓到头部（'抓到一个空块'在这里不可表达）
	second.RespBody = httpreq.Raw{}

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if _, _, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2"); err != nil {
		t.Fatalf("merge: %v", err)
	}
	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if status != 500 {
		t.Fatalf("resp_status = %d, want 500 (the observation did carry a status)", status)
	}
	if headers != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the block inherited from the earlier packet (documented asymmetry)", headers)
	}
	if !body.Valid || body.String != "ok" {
		t.Fatalf("resp_body = %v, want the earlier body", body)
	}
	if rawRef != "raw/2" {
		t.Fatalf("raw_ref = %q, want \"raw/2\" (it follows the newest contributing observation)", rawRef)
	}
}

// TestRawRefMovesEvenWhenTheNewValueEqualsTheOld 钉住 raw_ref 的真正规则（C1.7）。
//
// 判据是"这一列有没有话要说"，**不是"值有没有变"**：一条再次报出同一个状态 200 的观测照样把
// raw_ref 指过来，尽管库里那一格一个字节都没变。所以 raw_ref 记的是"最后一位发言人"，而不是
// "最后一位改变了什么的人"——把它读成"当前值的主人"会得出错的结论（这个包可能只贡献了一个
// 与旧值相同的状态）。
//
// 这个用例存在的理由：那条规则以前被写成"三列里有任何一列**真的刷新了**，raw_ref 才换成这次
// 观测的包引用"，而"刷新"在实现里指的是"有话要说"。一行值不变的观测把这句话证伪了。
func TestRawRefMovesEvenWhenTheNewValueEqualsTheOld(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := responseFixture(t) // 200 + Content-Type + "ok"
	second := first             // 一字不改：状态、头部、体全部与第一次相同

	id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if _, _, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2"); err != nil {
		t.Fatalf("merge: %v", err)
	}

	status, headers, body, rawRef := readResponseEvidence(t, db, id)
	if status != 200 || headers != "Content-Type: text/plain\n" || !body.Valid || body.String != "ok" {
		t.Fatalf("the stored evidence changed although the observation carried the same values: %d %q %v",
			status, headers, body)
	}
	if rawRef != "raw/2" {
		t.Fatalf("raw_ref = %q, want \"raw/2\": it follows \"this observation said something\", "+
			"not \"this observation changed something\"", rawRef)
	}
}

// readResponseEvidence 读回一行的响应证据四列，压缩掉每个用例里重复的 Scan。
func readResponseEvidence(t *testing.T, db *sql.DB, id int64) (status int, headers string, body sql.NullString, rawRef string) {
	t.Helper()
	if err := db.QueryRow(`SELECT resp_status, resp_headers, resp_body, raw_ref FROM request WHERE id=?`, id).
		Scan(&status, &headers, &body, &rawRef); err != nil {
		t.Fatalf("query response evidence: %v", err)
	}
	return status, headers, body, rawRef
}

// capturedRecord 返回一条真实的抓包记录作为各坏证据用例的基底：用例只改一处，
// 于是"是这个守卫拦住的"不会与别的字段有关。
func capturedRecord(t *testing.T) httpreq.Record {
	t.Helper()
	rec, err := httpreq.ParseRaw("GET https://example.com/a HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	return rec
}

// TestInsertOrMergeRequestRejectsBadEvidence 逐个钉住写路径的守卫。
//
// 类型（httpreq.Raw）让"重新渲染的值"写不成证据，但类型管不了三件事：越界的边界、
// 空派生字段（空 scheme/host 会让规范 URL 退化成 "://?"，所有记录共用一个 dedup 键）、
// 以及不像 target 的 url_raw。这三件都在这里显式失败，且一行都不许写进去。
func TestInsertOrMergeRequestRejectsBadEvidence(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(rec *httpreq.Record)
		want   string
	}{
		{
			name:   "empty url_raw",
			mutate: func(rec *httpreq.Record) { rec.URLRaw = httpreq.Raw{} },
			want:   "neither an origin-form request-target nor an absolute URL",
		},
		{
			name:   "relative url_raw",
			mutate: func(rec *httpreq.Record) { rec.URLRaw = rawText("a/b?x=1") },
			want:   "neither an origin-form request-target nor an absolute URL",
		},
		{
			name:   "scheme not derived",
			mutate: func(rec *httpreq.Record) { rec.Scheme = "" },
			want:   "needs a derived scheme and host_key",
		},
		{
			name:   "host_key not derived",
			mutate: func(rec *httpreq.Record) { rec.HostKey = "" },
			want:   "needs a derived scheme and host_key",
		},
		{
			name: "request body is not a slice of its input",
			mutate: func(rec *httpreq.Record) {
				rec.ReqBody = httpreq.Slice([]byte("ab"), 0, 3) // 越界：不可能来自任何输入
			},
			want: "store: req_body is not a slice of the input it was parsed from",
		},
		{
			name: "response body is not a slice of its input",
			mutate: func(rec *httpreq.Record) {
				rec.RespBody = httpreq.Slice([]byte("ab"), 2, 1) // 颠倒的边界
			},
			want: "store: resp_body is not a slice of the input it was parsed from",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := openTestDB(t)
			runID, err := EnsureRun(db, "url", "http://example.com")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			rec := capturedRecord(t)
			tc.mutate(&rec)
			_, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/x")
			if err == nil {
				t.Fatalf("the record was accepted; this must be an explicit error, not a stored row")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q must contain %q", err, tc.want)
			}
			if merged {
				t.Fatalf("rejected insert must not report a merge, got merged=true")
			}
			if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 0 {
				t.Fatalf("rows for run = %d, want 0 (nothing may be stored for a rejected record)", n)
			}
		})
	}
}

// TestInsertOrMergeRequestRefusesARerenderedURLRaw 是 Finding 6.2：写路径的拒绝**真的会响**。
//
// 这里重建的正是原来的缺陷：把 url_raw 换成 `"http://" + Host + RequestURI()`（旧 site，
// internal/httpreq/parse.go 曾用它）——内容"看起来对"、scheme 却与抓到的不同。它落在
// request_line 之外，所以落库口直接拒绝，而不是等对比证据的人发现。
//
// 这一条与 TestEvidenceRoundTrip 是两层：类型让重渲染写不出来，这一层让"绕过类型造一个
// 缓冲区"也落不了库，round-trip 属性测试则保证真写进去的字节与输入一致。
func TestInsertOrMergeRequestRefusesARerenderedURLRaw(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := capturedRecord(t)
	if rec.URLRaw.String() != "https://example.com/a" {
		t.Fatalf("fixture url_raw = %q, want the captured target", rec.URLRaw.String())
	}
	rec.URLRaw = rawText("http://example.com/a") // 旧 site 的重建值：scheme 被常量覆盖

	_, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/rerendered")
	if err == nil {
		t.Fatal("a re-rendered url_raw was accepted: write-path validation is not firing")
	}
	if !strings.Contains(err.Error(), "store: url_raw") || !strings.Contains(err.Error(), "is not a slice of request_line") {
		t.Fatalf("the refusal must name url_raw and the request line, got: %v", err)
	}
	if merged {
		t.Fatal("rejected insert must not report a merge")
	}
	if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 0 {
		t.Fatalf("rows for run = %d, want 0", n)
	}
}

// TestInsertOrMergeRequestRefreshesResponseOnMerge 钉住合并时的刷新语义：
// last_seen / raw_ref / resp_* 换成最新一次观测，first_seen 与 req_* 保持首次观测。
// 第二条观测**真的带响应**（500 + text/plain + "v2"），所以它是"带响应的后到观测仍然
// 赢"的那一侧；"不带响应的后到观测不许覆盖"由
// TestInsertOrMergeRequestKeepsResponseEvidenceWhenObservationHasNone 覆盖。
// 第二次观测刻意换掉请求头：dedup 键不含请求头，所以这仍是"同一个请求"（例如同一
// POST 带着不同的 Cookie），落库后保留的应是首次那份请求证据。
func TestInsertOrMergeRequestRefreshesResponseOnMerge(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	first := httpreq.Record{
		Method: "POST", Scheme: "http", HostKey: "example.com", Path: "/login",
		URLRaw:     rawText("http://example.com/login"),
		ReqHeaders: rawText("Host: example.com\nCookie: sid=1\n"),
		ReqBody:    rawText("user=alice"), RespStatus: 200,
		RespHeaders: rawText("Content-Type: text/html\n"), RespBody: rawText("v1"),
	}
	second := first
	second.ReqHeaders = rawText("Host: example.com\nCookie: sid=2\n")
	second.RespStatus = 500
	second.RespHeaders = rawText("Content-Type: text/plain\n")
	second.RespBody = rawText("v2")

	id, merged, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1.txt")
	if err != nil {
		t.Fatalf("insert first: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	firstSeen := readSmallText(t, db, "SELECT first_seen FROM request WHERE id=?", id)

	id2, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2.txt")
	if err != nil {
		t.Fatalf("insert second: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("same request must merge into id %d, got id %d (merged=%v)", id, id2, merged)
	}

	var status int
	var respHeaders, respBody, rawRef, reqHeaders, reqBody, urlRaw, lastSeen string
	var firstSeenNow string
	err = db.QueryRow(`SELECT resp_status, resp_headers, resp_body, raw_ref, req_headers, req_body,
		        url_raw, first_seen, last_seen FROM request WHERE id=?`, id).
		Scan(&status, &respHeaders, &respBody, &rawRef, &reqHeaders, &reqBody, &urlRaw, &firstSeenNow, &lastSeen)
	if err != nil {
		t.Fatalf("query merged row: %v", err)
	}
	if status != 500 {
		t.Fatalf("resp_status = %d, want 500 (the newest response is the current truth)", status)
	}
	if respHeaders != "Content-Type: text/plain\n" {
		t.Fatalf("resp_headers = %q, want the newest block", respHeaders)
	}
	if respBody != "v2" {
		t.Fatalf("resp_body = %q, want \"v2\"", respBody)
	}
	if rawRef != "raw/2.txt" {
		t.Fatalf("raw_ref = %q, want \"raw/2.txt\"", rawRef)
	}
	if reqHeaders != first.ReqHeaders.String() {
		t.Fatalf("req_headers = %q, want the first observation %q", reqHeaders, first.ReqHeaders.String())
	}
	if reqBody != first.ReqBody.String() {
		t.Fatalf("req_body = %q, want the first observation %q", reqBody, first.ReqBody.String())
	}
	if urlRaw != first.URLRaw.String() {
		t.Fatalf("url_raw = %q, want the first observation %q", urlRaw, first.URLRaw.String())
	}
	if firstSeenNow != firstSeen {
		t.Fatalf("first_seen changed on merge: %q -> %q", firstSeen, firstSeenNow)
	}
	if lastSeen < firstSeen {
		t.Fatalf("last_seen = %q is older than first_seen = %q", lastSeen, firstSeen)
	}
}

// readSmallText 读一个 TEXT 列，值缺失或出错都让测试直接失败。
// TestLatestRunIDAndRunExists 钉住读侧的两条查询：默认批次（最近一个）与存在性。
//
// "0 个批次"必须回 0 而不是错误：HTTP 界面会顺手建一个批次，MCP 必须说"先导入点什么"——
// 怎么解释"没有"是调用方的事，这里只回答有没有、是哪一批。
func TestLatestRunIDAndRunExists(t *testing.T) {
	db := openTestDB(t)

	if id, err := LatestRunID(db); err != nil || id != 0 {
		t.Fatalf("LatestRunID on an empty database = %d, %v; want 0 and no error", id, err)
	}
	older, err := EnsureRun(db, "url", "http://older.example")
	if err != nil {
		t.Fatalf("run #1: %v", err)
	}
	newer, err := EnsureRun(db, "url", "http://newer.example")
	if err != nil {
		t.Fatalf("run #2: %v", err)
	}
	if id, err := LatestRunID(db); err != nil || id != newer {
		t.Fatalf("LatestRunID = %d, %v; want the newest run %d", id, err, newer)
	}
	for _, c := range []struct {
		id   int64
		want bool
	}{{older, true}, {newer, true}, {newer + 1000, false}} {
		got, err := RunExists(db, c.id)
		if err != nil {
			t.Fatalf("RunExists(%d): %v", c.id, err)
		}
		if got != c.want {
			t.Errorf("RunExists(%d) = %v, want %v", c.id, got, c.want)
		}
	}
}

func readSmallText(t *testing.T, db *sql.DB, query string, args ...any) string {
	t.Helper()
	var s string
	if err := db.QueryRow(query, args...).Scan(&s); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return s
}

// readCount 读一个 COUNT(*)。
func readCount(t *testing.T, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := db.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	return n
}
