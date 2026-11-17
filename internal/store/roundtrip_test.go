package store

import (
	"bytes"
	"database/sql"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// 本文件是 Finding 6 的第一层机械守卫：**在库的接缝上**做输入 → 解析 → 落库 → 读回的属性测试。
//
// 为什么放在 store 而不是解析器旁边：Raw 类型能保证"证据只能是输入的一段"，但它保证不了边界
// 算对。真正要验的是**存进库、再读出来的字节**与**输入本身的字节**一致——那只有跨过落库才
// 能测。oracle 从**输入**算期望值，绝不从 Record 算：从 Record 算出来的期望值会与缺陷一起错，
// 那样 re-render 的 url_raw（u.String()）照样"自洽"地通过。

// evidenceSeeds 是评审实测出来的那几类输入，外加体部/CRLF/absolute-form 等形态。
// 它们同时喂给普通测试与 fuzz 语料（fuzz 的种子在 go test 里也会被跑一遍）。
var evidenceSeeds = []string{
	"GET https://example.com:443/p HTTP/1.1\r\nHost: example.com\r\n\r\n",                              // scheme 曾被覆盖
	"GET http://u:p@example.com/p HTTP/1.1\r\nHost: example.com\r\n\r\n",                               // 凭据曾消失
	"GET /p#frag HTTP/1.1\r\nHost: h.example\r\n\r\n",                                                  // # 曾被转成 %23
	"GET /\\\" HTTP/1.1\r\nHost: h.example\r\n\r\n",                                                    // " 曾被转成 %22
	"POST /a%2Fb?b=2&a=1 HTTP/1.1\r\nHost: h.example\r\n\r\nuser=alice&pass=1",                         // 编码路径 + 体部
	"POST /x HTTP/1.1\nHost: h.example\n\nfield=value",                                                 // 只有 LF
	"POST /u HTTP/1.1\r\nHost: h.example\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", // chunk 框架
	"GET http://other.example/p HTTP/1.1\r\n\r\n",                                                      // absolute-form 且没有 Host 行
	"GET /p HTTP/1.1\r\nHost: h.example",                                                               // 末尾空行被粘贴丢掉
	"GET / HTTP/1.1\r\nHost: example.com\r\nX-Zeta: z\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n",
}

// evidenceOracle 是从**输入**直接算出的期望证据。
//
// 它只看输入字节的形状（请求行 = 第一行的三个空格分隔段，头部块 = 请求行之后到空行之前，
// 体部 = 空行之后的全部字节），不调用 ParseRaw，也不经过任何 URL 解析——这正是它作为 oracle
// 的意义：解析器被改坏（重渲染、重编码、边界算错）时它不会跟着错。
type evidenceOracle struct {
	requestLine string
	target      string
	headers     string
	body        string
}

func oracleFromInput(in string) evidenceOracle {
	var o evidenceOracle

	// 空行分隔：先找 "\r\n\r\n"，再找 "\n\n"，取更早出现的那个。这是粘贴文本的两种形态，
	// 属于输入格式的定义，不是"要不要保真"的选择。
	headEnd, terminator := len(in), ""
	if i := strings.Index(in, "\r\n\r\n"); i >= 0 {
		headEnd, terminator = i, "\r\n"
	}
	if i := strings.Index(in, "\n\n"); i >= 0 && (terminator == "" || i < headEnd) {
		headEnd, terminator = i, "\n"
	}

	// 请求行的行终止符要连空行那一行也算进来再找：混搭行尾（`…\r\n\n`）时，请求行的 "\n"
	// 落在空行起始的下标上，只看 in[:headEnd] 会把结尾的 "\r" 当成请求行的一部分。
	// 这一条是 fuzz 抓出来的——错的是这份 oracle，不是产品代码。
	lineEnd := headEnd + len(terminator)
	nl := strings.IndexByte(in[:lineEnd], '\n')
	switch {
	case nl < 0:
		o.requestLine = in[:headEnd]
	case nl > 0 && in[nl-1] == '\r':
		o.requestLine = in[:nl-1]
	default:
		o.requestLine = in[:nl]
	}

	if nl >= 0 {
		if terminator == "" {
			o.headers = in[nl+1:] // 没有空行：请求行之后全是头部
		} else {
			// 头部块保留最后一行自己的行终止符，但不含结尾空行。
			o.headers = in[nl+1 : headEnd+len(terminator)]
		}
	}
	if terminator != "" {
		o.body = in[headEnd+2*len(terminator):]
	}
	if parts := strings.SplitN(o.requestLine, " ", 3); len(parts) == 3 {
		o.target = parts[1]
	}
	return o
}

// TestEvidenceRoundTrip 把种子逐条过一遍 store，并断言读回来的证据与输入的字节一致。
func TestEvidenceRoundTrip(t *testing.T) {
	for _, seed := range evidenceSeeds {
		seed := seed
		t.Run(shortName(seed), func(t *testing.T) {
			assertEvidenceRoundTrip(t, seed, openTestDB(t))
		})
	}
}

// TestSeedCorpusMustParse 是 fuzz 守卫的**下限**，补的是"解析错误被跳过"这个盲区。
//
// fuzz 目标里，一条解析失败的输入会被 t.Skip 掉——那是对的（错误路径不产生证据），但它意味着
// "把 ParseRaw 改成拒绝一切"能让 fuzz 与 TestEvidenceRoundTrip **同时变绿**：跳过不是失败。
// 本轮 fuzz 抓到的三个缺陷又恰好都是靠"多拒绝一点"修的，所以这条盲区必须由一条显式的
// 断言堵住：语料里的每一条**必须**仍然能解析，且语料条数不得减少。
//
// 如果你确实要让某条种子变成"应当被拒绝"的输入，那就把它从语料里删掉、在
// TestParseRawRejectsTargetsItCannotExpress 里加一行——而不是让它在这里被跳过。
func TestSeedCorpusMustParse(t *testing.T) {
	const minSeeds = 10
	if len(evidenceSeeds) < minSeeds {
		t.Fatalf("the fuzz seed corpus shrank to %d entries (want at least %d): coverage would silently drop",
			len(evidenceSeeds), minSeeds)
	}
	for _, seed := range evidenceSeeds {
		if _, err := httpreq.ParseRaw(seed); err != nil {
			t.Errorf("seed %q must still parse: %v\n"+
				"(the fuzz target skips unparseable inputs, so a regression that refuses more would otherwise be invisible)",
				shortName(seed), err)
		}
	}
}

// TestMergePropertyNeverLosesCapturedEvidence 把**合并路径**（发现 3 本身）变成一条属性（I6.2）。
//
// 以前合并只有一个"带响应 / 不带响应"的用例对，而发现 3 的缺陷恰好活在两者之间：一条只带了
// 一部分响应的观测。这里对每一种"第二部分"形状断言同一组属性，逐列独立：
//
//	这一列这次没东西要说  => 一个字节都不许变（包括 NULL 与空 BLOB 的区别）
//	这一列这次有东西要说  => 存下来的必须就是它
//	raw_ref              => 有任何一列"有东西要说"就算贡献，否则不许动
//
// 最后一条判据是"有没有话要说"，**不是"值有没有变"**：一条再次报出同一个状态的观测也算
// 贡献，raw_ref 照样换成它的引用（见 TestRawRefMovesEvenWhenTheNewValueEqualsTheOld）。
// 以前这里写的是"真的刷新了"，而实现与测试判的都是"有东西要说"——那两个说法在"值相同"
// 这一格上正好相反。
//
// 属性比"期望值表"更耐改：加一种观测形状只需要加一行，规则不用重写。
func TestMergePropertyNeverLosesCapturedEvidence(t *testing.T) {
	cases := []struct {
		name    string
		status  int         // 0 = 没抓到状态
		headers string      // "" = 没抓到头部
		body    httpreq.Raw // 零值 = 没抓到体
	}{
		{"nothing at all", 0, "", httpreq.Raw{}},
		{"status only", 500, "", httpreq.Raw{}},
		{"headers only", 0, "X-Debug: 1\n", httpreq.Raw{}},
		{"body only", 0, "", rawText("v2")},
		{"captured empty body", 0, "", rawText("")},
		{"status and headers", 204, "Content-Length: 0\n", httpreq.Raw{}},
		{"everything", 404, "X-Err: e\n", rawText("nope")},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			db := openTestDB(t)
			runID, err := EnsureRun(db, "url", "http://example.com")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			first := responseFixture(t)
			id, _, err := InsertOrMergeRequest(db, runID, "import", first, "raw/1")
			if err != nil {
				t.Fatalf("insert first: %v", err)
			}
			beforeStatus, beforeHeaders, beforeBody, beforeRef := readResponseEvidence(t, db, id)

			second := first
			second.RespStatus = c.status
			if c.headers == "" {
				second.RespHeaders = httpreq.Raw{}
			} else {
				second.RespHeaders = rawText(c.headers)
			}
			second.RespBody = c.body

			id2, merged, err := InsertOrMergeRequest(db, runID, "import", second, "raw/2")
			if err != nil {
				t.Fatalf("merge: %v", err)
			}
			if !merged || id2 != id {
				t.Fatalf("the observation must merge into id %d (got %d, merged=%v)", id, id2, merged)
			}
			afterStatus, afterHeaders, afterBody, afterRef := readResponseEvidence(t, db, id)
			contributed := 0

			if c.status != 0 {
				contributed++
				if afterStatus != c.status {
					t.Errorf("status: observation carried %d, stored %d", c.status, afterStatus)
				}
			} else if afterStatus != beforeStatus {
				t.Errorf("status: the observation said nothing but the stored value changed %d -> %d", beforeStatus, afterStatus)
			}

			if c.headers != "" {
				contributed++
				if afterHeaders != c.headers {
					t.Errorf("headers: observation carried %q, stored %q", c.headers, afterHeaders)
				}
			} else if afterHeaders != beforeHeaders {
				t.Errorf("headers: the observation said nothing but the stored block changed %q -> %q", beforeHeaders, afterHeaders)
			}

			if !c.body.IsAbsent() {
				contributed++
				if !afterBody.Valid || afterBody.String != c.body.String() {
					t.Errorf("body: observation carried %q (absent=%v), stored %v",
						c.body.String(), c.body.IsAbsent(), afterBody)
				}
			} else if afterBody.Valid != beforeBody.Valid || afterBody.String != beforeBody.String {
				t.Errorf("body: the observation said nothing but the stored value changed %v -> %v", beforeBody, afterBody)
			}

			wantRef := beforeRef
			if contributed > 0 {
				wantRef = "raw/2"
			}
			if afterRef != wantRef {
				t.Errorf("raw_ref = %q, want %q (contributed columns: %d)", afterRef, wantRef, contributed)
			}
			if hits := readCount(t, db, `SELECT hit_count FROM request WHERE id=?`, id); hits != 2 {
				t.Errorf("hit_count = %d, want 2", hits)
			}
			if n := readCount(t, db, `SELECT COUNT(*) FROM request WHERE run_id=?`, runID); n != 1 {
				t.Errorf("rows = %d, want 1 (a merge must not add a row)", n)
			}
		})
	}
}

// TestResponseEvidenceRoundTrip 补上"resp_* 从来没有被比对过"这个缺口（I6.4）。
//
// 请求侧的往返由 TestEvidenceRoundTrip 管；响应侧以前只有"列值对不对"的断言，没有任何东西
// 证明**存进去的字节与交进去的字节相同**。这里拿一段带 CRLF 的头部块和一段**非 UTF-8** 的
// 体部（0xff 0xfe 0x00）过一遍写路径，再逐字节读回来：store 对证据是字节透明的，任何一次
// 编码转换都会在这里露馅（对比 internal/httpapi 的 JSON 解码路径，见 httpreq/evidence.go 的说明）。
func TestResponseEvidenceRoundTrip(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	headers := []byte("Set-Cookie: a=1\r\nContent-Type: text/plain\r\n")
	body := []byte{0xff, 0xfe, 0x00, 'A', '\r', '\n', 0x80}

	rec := rawRequest(t, "/resp")
	rec.RespStatus = 418
	rec.RespHeaders = httpreq.Slice(headers, 0, len(headers))
	rec.RespBody = httpreq.Slice(body, 0, len(body))

	id, _, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/1")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	var gotHeaders string
	var gotBody []byte
	var status int
	if err := db.QueryRow(`SELECT resp_status, resp_headers, resp_body FROM request WHERE id=?`, id).
		Scan(&status, &gotHeaders, &gotBody); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if status != 418 {
		t.Errorf("resp_status = %d, want 418", status)
	}
	if gotHeaders != string(headers) {
		t.Errorf("resp_headers = %q, want the captured bytes %q", gotHeaders, string(headers))
	}
	if !bytes.Equal(gotBody, body) {
		t.Errorf("resp_body = %v, want the captured bytes %v", gotBody, body)
	}

	// 另一端：没抓到响应体时列必须是 NULL，而不是空 BLOB。
	bare := rawRequest(t, "/bare")
	idBare, _, err := InsertOrMergeRequest(db, runID, "import", bare, "raw/2")
	if err != nil {
		t.Fatalf("insert bare: %v", err)
	}
	_, _, gotNullBody, _ := readResponseEvidence(t, db, idBare)
	if gotNullBody.Valid {
		t.Errorf("resp_body = %q, want NULL for an observation that captured no body", gotNullBody.String)
	}
}

// FuzzEvidenceRoundTrip 是同一性质的模糊版本：任意输入字节 → ParseRaw → InsertOrMergeRequest
// → 读回 → 与**从输入算出的** oracle 比对。解析失败的输入直接跳过（那是显式的错误路径，
// 不是证据）。
//
// 它抓的是类型抓不到的第二类缺陷：边界算错（头部块多切/少切一个行终止符、体部起点偏一位、
// 请求行切错……）。种子在普通 `go test` 里会被跑一遍，所以不需要开 -fuzz 也有基线保护。
func FuzzEvidenceRoundTrip(f *testing.F) {
	for _, seed := range evidenceSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, in string) {
		if strings.TrimSpace(in) == "" {
			t.Skip("empty input is an explicit parse error")
		}
		if _, err := httpreq.ParseRaw(in); err != nil {
			// 解析器拒绝的输入不产生记录，也就没有证据可验；错误路径由 parse_test 覆盖。
			// 但"拒绝"不能是静默的：这里明确记下这是跳过，而不是通过。
			t.Skip("not a parseable raw request")
		}
		assertEvidenceRoundTrip(t, in, openFuzzDB(t))
	})
}

// fuzzDBSeq 给每个内存库一个不同的名字（同一次进程里多个 fuzz 迭代并发）。
var fuzzDBSeq uint64

// openFuzzDB 给 fuzz 迭代开一个私有内存库。
//
// 不用 openTestDB 的理由是吞吐：fuzz 每秒要跑成百上千次，每次建/删临时目录 + 建库 + 迁移
// 在 Windows 上是毫秒级开销（还叠着 Defender 的实时扫描），实测吞吐掉到 ~200 次/秒并出现
// 长时间的 0 次/秒停顿——那样的 fuzzer 找不到低频缺陷。内存库把这条路径压到无 I/O。
//
// 库名唯一 + cache=private + 单连接：每个迭代拿到一个互不干扰的库，迁移与插入语义与生产完全
// 相同（同一个 Migrate、同一个 InsertOrMergeRequest）。
func openFuzzDB(t *testing.T) *sql.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:vhfuzz%d?mode=memory&cache=private&_busy_timeout=5000&_foreign_keys=1&_pragma=secure_delete(1)",
		atomic.AddUint64(&fuzzDBSeq, 1))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatalf("open the in-memory fuzz database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	db.SetMaxOpenConns(1)
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate the in-memory fuzz database: %v", err)
	}
	return db
}

// assertEvidenceRoundTrip 是一次完整的往返：解析 → 落库 → 读回 → 与输入比对。
//
// 它在普通测试与 fuzz 里共用（只有库不同），所以任何一条断言变红都同时说明"这条输入会写坏
// 证据"。
func assertEvidenceRoundTrip(t *testing.T, in string, db *sql.DB) {
	t.Helper()
	want := oracleFromInput(in)

	rec, err := httpreq.ParseRaw(in)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	runID, err := EnsureRun(db, "url", "http://roundtrip.example")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	id, _, err := InsertOrMergeRequest(db, runID, "roundtrip", rec, "raw/roundtrip")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}

	var gotLine, gotURLRaw, gotHeaders string
	var gotBody []byte
	if err := db.QueryRow(
		`SELECT request_line, url_raw, req_headers, req_body FROM request WHERE id=?`, id,
	).Scan(&gotLine, &gotURLRaw, &gotHeaders, &gotBody); err != nil {
		t.Fatalf("read back: %v", err)
	}

	if gotURLRaw != want.target {
		t.Errorf("url_raw = %q, want the captured target %q", gotURLRaw, want.target)
	}
	if gotLine != want.requestLine {
		t.Errorf("request_line = %q, want %q", gotLine, want.requestLine)
	}
	if gotHeaders != want.headers {
		t.Errorf("req_headers = %q, want %q", gotHeaders, want.headers)
	}
	if string(gotBody) != want.body {
		t.Errorf("req_body = %q, want %q", string(gotBody), want.body)
	}
	// 证据必须落在请求行之内：这是"它就是抓到的 target"的可机械检查的版本。
	if want.requestLine != "" && !strings.Contains(want.requestLine, gotURLRaw) {
		t.Errorf("url_raw %q is not inside the request line %q", gotURLRaw, want.requestLine)
	}
}

// shortName 把一条种子压成一个可读的子测试名（换行会把名字里的层级撑开）。
func shortName(in string) string {
	name := strings.SplitN(in, "\r\n", 2)[0]
	name = strings.ReplaceAll(name, "\n", " ")
	if len(name) > 60 {
		name = name[:60]
	}
	if strings.TrimSpace(name) == "" {
		return "empty_first_line"
	}
	return name
}
