package store

import (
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
