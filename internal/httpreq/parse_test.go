package httpreq

import (
	"strings"
	"testing"
)

const rawSample = "POST /login?b=2&a=1 HTTP/1.1\r\n" +
	"Host: Example.com\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\n" +
	"\r\n" +
	"user=admin&pass=123456"

func TestParseRawBuildsRecord(t *testing.T) {
	r, err := ParseRaw(rawSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "POST" {
		t.Errorf("method = %s", r.Method)
	}
	if r.HostKey != "example.com" {
		t.Errorf("hostkey = %s", r.HostKey)
	}
	if r.Path != "/login" {
		t.Errorf("path = %s", r.Path)
	}
	if r.QueryKeys != "a,b" {
		t.Errorf("querykeys = %s", r.QueryKeys)
	}
	if r.ReqBody.String() != "user=admin&pass=123456" {
		t.Errorf("body = %q", r.ReqBody.String())
	}
	// origin-form 的 target 里没有 scheme：补 defaultScheme 是允许的，声称"抓到的"不允许。
	if r.Scheme != "http" || r.SchemeCaptured {
		t.Errorf("scheme = %q captured=%v, want the defaulted http (origin-form has no scheme to capture)",
			r.Scheme, r.SchemeCaptured)
	}
}

// TestParseRawStoresTheCapturedTargetVerbatim 是 Finding 1 的回归测试：url_raw 存的是
// request-target 的**原始字节**，不是任何重建值。
//
// 四个用例都来自评审实测：scheme 被常量覆盖（HTTPS 资产被记成非标准端口的 http 主机）、
// 凭据整段消失、`#`/`"` 被转义成 %23/%22。根因是 `"http://" + Host + RequestURI()` 与
// `u.String()` 这两处重渲染——它们"看起来对"，所以四次单点修复都没拦住。
func TestParseRawStoresTheCapturedTargetVerbatim(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantURLRaw string
		wantScheme string
		wantCapt   bool
		wantHost   string
		wantLine   string
	}{
		{
			name:       "absolute-form https with the default port",
			raw:        "GET https://example.com:443/p HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantURLRaw: "https://example.com:443/p",
			wantScheme: "https", wantCapt: true, wantHost: "example.com", // 443 在 https 下折叠
			wantLine: "GET https://example.com:443/p HTTP/1.1",
		},
		{
			name:       "absolute-form with userinfo",
			raw:        "GET http://u:p@example.com/p HTTP/1.1\r\nHost: example.com\r\n\r\n",
			wantURLRaw: "http://u:p@example.com/p", // 凭据必须留在证据里
			wantScheme: "http", wantCapt: true, wantHost: "example.com",
			wantLine: "GET http://u:p@example.com/p HTTP/1.1",
		},
		{
			name:       "origin-form with a fragment-like #",
			raw:        "GET /p#frag HTTP/1.1\r\nHost: h.example\r\n\r\n",
			wantURLRaw: "/p#frag",
			wantScheme: "http", wantCapt: false, wantHost: "h.example",
			wantLine: "GET /p#frag HTTP/1.1",
		},
		{
			name:       "origin-form with a quote and a backslash",
			raw:        "GET /\\\" HTTP/1.1\r\nHost: h.example\r\n\r\n",
			wantURLRaw: "/\\\"",
			wantScheme: "http", wantCapt: false, wantHost: "h.example",
			wantLine: "GET /\\\" HTTP/1.1",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseRaw(c.raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := r.URLRaw.String(); got != c.wantURLRaw {
				t.Errorf("url_raw = %q, want the captured target %q", got, c.wantURLRaw)
			}
			if r.Scheme != c.wantScheme || r.SchemeCaptured != c.wantCapt {
				t.Errorf("scheme = %q captured=%v, want %q captured=%v", r.Scheme, r.SchemeCaptured, c.wantScheme, c.wantCapt)
			}
			if r.HostKey != c.wantHost {
				t.Errorf("host_key = %q, want %q", r.HostKey, c.wantHost)
			}
			if got := r.RequestLine.String(); got != c.wantLine {
				t.Errorf("request_line = %q, want %q (the request line used to be stored nowhere)", got, c.wantLine)
			}
			// 证据必须是输入的一段连续切片：重渲染出来的值不可能同时满足这两条。
			if !strings.Contains(c.raw, r.URLRaw.String()) || !strings.Contains(c.raw, r.RequestLine.String()) {
				t.Errorf("url_raw %q / request_line %q are not contiguous slices of the input", r.URLRaw.String(), r.RequestLine.String())
			}
		})
	}
}

// TestParseRawEvidenceIsASliceOfTheInput 把"证据 = 输入的一段"逐字段钉住（含头部块与体部）。
// 字节相等是必要条件，连续性才是 Raw 承诺的那件事：它排除了"另造一个内容相同的缓冲区"。
func TestParseRawEvidenceIsASliceOfTheInput(t *testing.T) {
	r, err := ParseRaw(rawSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	for _, f := range []struct {
		column string
		raw    Raw
	}{
		{"url_raw", r.URLRaw},
		{"request_line", r.RequestLine},
		{"req_headers", r.ReqHeaders},
		{"req_body", r.ReqBody},
	} {
		if !f.raw.Valid() {
			t.Fatalf("%s is not a valid slice", f.column)
		}
		if !strings.Contains(rawSample, f.raw.String()) {
			t.Errorf("%s = %q is not a contiguous slice of the input", f.column, f.raw.String())
		}
	}
	// 头部块是逐字节的：原始输入用的是 CRLF，存下来的也必须还是 CRLF。
	const wantHeaders = "Host: Example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	if got := r.ReqHeaders.String(); got != wantHeaders {
		t.Errorf("req_headers = %q, want the captured bytes %q", got, wantHeaders)
	}
}

func TestParseRawRejectsGarbage(t *testing.T) {
	if _, err := ParseRaw("not a http request"); err == nil {
		t.Fatal("want error for garbage input")
	}
}

// TestParseRawRejectsAsteriskRequestTarget：`OPTIONS * HTTP/1.1` 的 request-target 无法用 Record 表达，
// 硬拼成 URL 会得到主机键 "h*" 这种假目标。显式报错，不落一条聚合键是垃圾的记录。
func TestParseRawRejectsAsteriskRequestTarget(t *testing.T) {
	if _, err := ParseRaw("OPTIONS * HTTP/1.1\r\nHost: h.example\r\n\r\n"); err == nil {
		t.Fatal(`want error for the "*" request-target`)
	}
}

func TestParseCurl(t *testing.T) {
	r, err := ParseCurl(`curl -X POST 'https://example.com/api?x=1' -H 'Content-Type: application/json' -d '{"a":1}'`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "POST" || r.HostKey != "example.com" || r.Path != "/api" {
		t.Fatalf("unexpected record: %+v", r)
	}
	// curl 记录里 url_raw 是那条 URL 参数的原文（不是 u.String()），没有请求行可存。
	if got := r.URLRaw.String(); got != "https://example.com/api?x=1" {
		t.Errorf("url_raw = %q, want the URL argument as written", got)
	}
	if !r.RequestLine.IsAbsent() {
		t.Errorf("curl record must have no request line, got %q", r.RequestLine.String())
	}
	if !r.SchemeCaptured || r.Scheme != "https" {
		t.Errorf("scheme = %q captured=%v, want the captured https", r.Scheme, r.SchemeCaptured)
	}
}

// TestParseRawKeepsBodyWithoutContentLength 钉住"体部即第一个空行之后的字面字节"这条规则。
//
// http.ReadRequest 只在有可用 Content-Length（或 chunked）时才交出体部，粘贴流量常常两者都没有，
// 于是读出来的体部是空——证据就丢了。第二行用例更狠：Content-Length 写小了，按协议只能读到 3 字节
// "abc"，而实际发出去的 6 字节才是证据。所以本实现不读 ReadRequest 的体部，只按空行切。
func TestParseRawKeepsBodyWithoutContentLength(t *testing.T) {
	cases := []struct{ name, raw, wantBody string }{
		{
			name:     "no content-length",
			raw:      "PUT /x HTTP/1.1\r\nHost: h.example\r\n\r\nbody-without-cl",
			wantBody: "body-without-cl",
		},
		{
			name:     "content-length smaller than body",
			raw:      "POST /x HTTP/1.1\r\nHost: h.example\r\nContent-Length: 3\r\n\r\nabcdef",
			wantBody: "abcdef",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := ParseRaw(c.raw)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := r.ReqBody.String(); got != c.wantBody {
				t.Errorf("body = %q, want %q (literal bytes after the blank line)", got, c.wantBody)
			}
		})
	}
}

// TestParseRawKeepsChunkedHeadersAndBodyTogether 是证据保真保证的完整形态：chunk 框架的体部与
// "这是 chunked"的声明必须同时幸存。只断言其中一个都会漏掉真正的缺陷：体部保留了框架、头部却丢了
// Transfer-Encoding 行，记录自相矛盾（有 chunk 字节、没有 chunked 声明），既不能复现也不是证据。
func TestParseRawKeepsChunkedHeadersAndBodyTogether(t *testing.T) {
	const body = "5\r\nhello\r\n0\r\n\r\n"
	const raw = "POST /u HTTP/1.1\r\n" +
		"Host: h.example\r\n" +
		"Transfer-Encoding: chunked\r\n" +
		"\r\n" +
		body
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	const wantHeaders = "Host: h.example\r\nTransfer-Encoding: chunked\r\n"
	if got := r.ReqHeaders.String(); got != wantHeaders {
		t.Errorf("ReqHeaders = %q, want %q (the chunked declaration must survive next to the body)", got, wantHeaders)
	}
	if got := r.ReqBody.String(); got != body {
		t.Errorf("body = %q, want %q (evidence bytes: chunk framing and CRLF intact)", got, body)
	}
}

// TestParseRawKeepsMultipartBodyByteExact：multipart 体部里的 CRLF 是语法的一部分（边界分隔符要求
// CRLF），必须逐字节 round-trip。归一成 LF 会把体部改坏，而记录看起来仍然"正常"——这正是
// 比缺证据更糟的那类证据。体部里还含有一个内嵌的 "\r\n\r\n"，顺带钉住边界必须取最早的那个分隔符。
func TestParseRawKeepsMultipartBodyByteExact(t *testing.T) {
	const body = "--BOUNDARY\r\n" +
		"Content-Disposition: form-data; name=\"a\"\r\n" +
		"\r\n" +
		"1\r\n" +
		"--BOUNDARY\r\n" +
		"Content-Disposition: form-data; name=\"b\"\r\n" +
		"\r\n" +
		"2\r\n" +
		"--BOUNDARY--\r\n"
	const raw = "POST /upload HTTP/1.1\r\n" +
		"Host: h.example\r\n" +
		"Content-Type: multipart/form-data; boundary=BOUNDARY\r\n" +
		"\r\n" +
		body
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := r.ReqBody.String(); got != body {
		t.Errorf("body = %q, want %q (multipart CRLF must survive byte-exact)", got, body)
	}
}

// TestParseRawLFOnlyBodyParses：对照组。整段粘贴只有 LF（没有任何 CRLF）时，边界走 "\n\n" 回退，
// 体部仍然逐字节保留，头部块也逐字节保留（这次它本来就全是 LF）。
func TestParseRawLFOnlyBodyParses(t *testing.T) {
	const body = "field=value&other=2"
	const raw = "POST /x HTTP/1.1\n" +
		"Host: h.example\n" +
		"Content-Type: application/x-www-form-urlencoded\n" +
		"\n" +
		body
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := r.ReqBody.String(); got != body {
		t.Errorf("body = %q, want %q", got, body)
	}
	if r.Method != "POST" || r.HostKey != "h.example" || r.Path != "/x" {
		t.Fatalf("unexpected record: %+v", r)
	}
	const wantHeaders = "Host: h.example\nContent-Type: application/x-www-form-urlencoded\n"
	if got := r.ReqHeaders.String(); got != wantHeaders {
		t.Errorf("req_headers = %q, want %q", got, wantHeaders)
	}
}

// TestParseRawLFHeadKeepsCRLFBody：头部用 LF、体部用 CRLF 的混搭粘贴（从终端里拼出来的常见形态）。
// 边界必须取头部那个更早的空行，体部里更靠后的 "\r\n\r\n" 不能被误当成边界。
func TestParseRawLFHeadKeepsCRLFBody(t *testing.T) {
	const body = "part\r\n\r\nstill-body"
	const raw = "POST /m HTTP/1.1\nHost: h.example\n\n" + body
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := r.ReqBody.String(); got != body {
		t.Errorf("body = %q, want %q", got, body)
	}
}

// TestParseRawKeepsSemicolonQueryText 钉住无法解析的 query 不被丢掉的后果链：
// QueryKeyList 保留原文（与 CanonicalURL 的 fail-open 规则一致），且该记录不会与"无 query"的
// 同一路径共享去重键——否则一个目标连同它的证据会被静默合并掉。
func TestParseRawKeepsSemicolonQueryText(t *testing.T) {
	r, err := ParseRaw("GET /p?a=1;b=2 HTTP/1.1\r\nHost: h.example\r\n\r\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.QueryKeys != "a=1;b=2" {
		t.Errorf("QueryKeys = %q, want %q (raw text kept on parse failure)", r.QueryKeys, "a=1;b=2")
	}
	plain, err := ParseRaw("GET /p HTTP/1.1\r\nHost: h.example\r\n\r\n")
	if err != nil {
		t.Fatalf("parse plain: %v", err)
	}
	if plain.QueryKeys != "" {
		t.Fatalf("plain QueryKeys = %q, want empty", plain.QueryKeys)
	}
	// 去重键吃的是派生出来的规范 URL（URLNormalized），不是 url_raw 原文。
	withQuery := DedupKey(r.Method, r.URLNormalized(), r.ReqBody.Bytes())
	withoutQuery := DedupKey(plain.Method, plain.URLNormalized(), plain.ReqBody.Bytes())
	if withQuery == withoutQuery {
		t.Fatal("semicolon query must not dedup onto the same path with no query")
	}
}

// TestParseRawHeaderOrderAsWritten 钉住头部块的取法：逐字节照抄原文，按书写顺序，不排序。
// 排序是"确定性"的廉价替代品；而输入本身就是固定的，照抄原文同样确定，且它是证据。
func TestParseRawHeaderOrderAsWritten(t *testing.T) {
	const raw = "GET / HTTP/1.1\r\n" +
		"Host: example.com\r\n" +
		"X-Zeta: z\r\n" +
		"User-Agent: ua\r\n" +
		"X-Alpha: a\r\n" +
		"Accept: */*\r\n" +
		"\r\n"
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := "Host: example.com\r\nX-Zeta: z\r\nUser-Agent: ua\r\nX-Alpha: a\r\nAccept: */*\r\n"
	if got := r.ReqHeaders.String(); got != want {
		t.Errorf("ReqHeaders =\n%q\nwant (written order, byte for byte)\n%q", got, want)
	}
}

// TestParseRawKeepsDuplicateHeaderLines：重复的头部行必须都活着（两条 Set-Cookie 就是两个 cookie），
// 且保持与别的头部交错的原始位置。由 http.Header 反渲染会按名字把同名值聚成相邻两行、并按名字重排，
// 于是 "a=1 … X-Mid … b=2" 这种原始顺序就丢了。
func TestParseRawKeepsDuplicateHeaderLines(t *testing.T) {
	const raw = "GET / HTTP/1.1\r\n" +
		"Host: h.example\r\n" +
		"Set-Cookie: a=1\r\n" +
		"X-Mid: m\r\n" +
		"Set-Cookie: b=2\r\n" +
		"\r\n"
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	const want = "Host: h.example\r\nSet-Cookie: a=1\r\nX-Mid: m\r\nSet-Cookie: b=2\r\n"
	if got := r.ReqHeaders.String(); got != want {
		t.Errorf("ReqHeaders = %q, want %q (both Set-Cookie lines, in written order)", got, want)
	}
}

// TestParseRawKeepsHeaderNameCaseAndSpacing：名字大小写与冒号后的空格都按原文保留。
// net/http 会把名字规范化成 MIME 形式（x-zeta -> X-Zeta），那是解析视图，不是发出去的字节。
func TestParseRawKeepsHeaderNameCaseAndSpacing(t *testing.T) {
	const raw = "GET / HTTP/1.1\r\nHost: h.example\r\nx-zeta:   1\r\n\r\n"
	r, err := ParseRaw(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	const want = "Host: h.example\r\nx-zeta:   1\r\n"
	if got := r.ReqHeaders.String(); got != want {
		t.Errorf("ReqHeaders = %q, want %q (case and spacing as written)", got, want)
	}
}

// TestParseRawAbsoluteFormAuthority：absolute-form 的粘贴。
//   - 头部块就是粘贴里写过的那几行，绝不为了让记录"看起来完整"而补一行 Host；
//   - URL 与 HostKey 的 authority 来自 absolute-form 的 request-target（Host 头与之不同也不影响）。
func TestParseRawAbsoluteFormAuthority(t *testing.T) {
	r, err := ParseRaw("GET http://other.example/p HTTP/1.1\r\nHost: pasted.example\r\n\r\n")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	const wantHeaders = "Host: pasted.example\r\n"
	if got := r.ReqHeaders.String(); got != wantHeaders {
		t.Errorf("ReqHeaders = %q, want %q (as written, nothing added)", got, wantHeaders)
	}
	if r.HostKey != "other.example" || r.Path != "/p" {
		t.Errorf("authority must come from the request-target: hostkey=%q path=%q", r.HostKey, r.Path)
	}
	if got := r.URLRaw.String(); got != "http://other.example/p" {
		t.Errorf("url_raw = %q, want the absolute-form target as written", got)
	}

	// 完全没有 Host 行的粘贴：不得伪造一行。
	noHost, err := ParseRaw("GET http://other.example/p HTTP/1.1\r\n\r\n")
	if err != nil {
		t.Fatalf("parse without Host line: %v", err)
	}
	if got := noHost.ReqHeaders.String(); got != "" {
		t.Errorf("ReqHeaders = %q, want empty (no Host line was sent)", got)
	}
	if noHost.HostKey != "other.example" {
		t.Errorf("hostkey = %q, want other.example", noHost.HostKey)
	}
}

// TestParseRawRejectsOriginFormWithoutHost：origin-form 的 authority 只能来自 Host 头；
// 没有它就没有可派生的主机键。伪造一行 Host 会让记录看起来完整，但那是编的。
func TestParseRawRejectsOriginFormWithoutHost(t *testing.T) {
	if _, err := ParseRaw("GET /p HTTP/1.1\r\n\r\n"); err == nil {
		t.Fatal("want error for an origin-form target with no Host header")
	}
}

// TestParseRawAcceptsMissingTrailingBlankLine：粘贴常丢掉末尾空行，头部本身是完整的，
// 就不该报 EOF。体部为空。
func TestParseRawAcceptsMissingTrailingBlankLine(t *testing.T) {
	r, err := ParseRaw("GET /p HTTP/1.1\r\nHost: h.example")
	if err != nil {
		t.Fatalf("paste without the trailing blank line must still parse: %v", err)
	}
	if r.ReqBody.Len() != 0 {
		t.Errorf("body = %q, want empty", r.ReqBody.String())
	}
	if r.HostKey != "h.example" || r.Path != "/p" {
		t.Fatalf("unexpected record: %+v", r)
	}
}

// TestParseRawRejectsTargetsItCannotExpress 钉住"解析器只产出落库口接受的东西"这条契约。
//
// 三条输入都是 fuzz（internal/store 的 FuzzEvidenceRoundTrip）实测抓出来的：解析成功了，
// 但记录走到落库口才被拒——错误离原因很远，而且中间那条记录的形状本身就不成立。
//   - `A:` 是 authority-form（CONNECT 的写法），没有 path 可派生；
//   - `//0://` 不是 absolute-form：`://` 前面的 `//0` 不是合法 scheme（url.Parse 会把它读成
//     protocol-relative 的 host="0:"、scheme=""，于是一条空 scheme 的记录被造出来）；
//   - `Host: .` 只有根点，HostKey 归一后是空串，聚合键不成立。
//
// 现在三种都在解析处显式失败。这三条也作为 fuzz 语料留在 internal/store/testdata/fuzz 里。
func TestParseRawRejectsTargetsItCannotExpress(t *testing.T) {
	cases := []struct{ name, raw, want string }{
		{
			name: "authority-form target",
			raw:  "CONNECT A: HTTP/1.1\r\nHost: h.example\r\n\r\n",
			want: "neither origin-form nor absolute-form",
		},
		{
			name: "protocol-relative target is not absolute-form",
			raw:  "0 //0:// HTTP/0.0",
			want: "no Host header was captured",
		},
		{
			name: "root-dot host yields no host key",
			raw:  "0 / HTTP/0.0\r\nHost:.",
			want: "cannot derive a host key",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseRaw(c.raw)
			if err == nil {
				t.Fatalf("input %q was accepted; it must fail explicitly at parse time", c.raw)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %q must contain %q", err, c.want)
			}
		})
	}
}

// TestValidScheme 钉住 absolute-form 判据的一半：`://` 前面必须是 RFC 3986 的 scheme。
func TestValidScheme(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"http", true}, {"HTTPS", true}, {"h+1-2.3", true}, {"a", true},
		{"", false}, {"1http", false}, {"h_ttp", false}, {"//0", false}, {"ht tp", false},
	}
	for _, c := range cases {
		if got := validScheme(c.in); got != c.want {
			t.Errorf("validScheme(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestParseCurlEvidenceObeysTheStatedFraming 是 curl 这条缓冲合成路径的 oracle（I6.3 + M4）。
//
// 一条 curl 命令里没有"报文"可切片：url_raw 是那条 URL 参数原文，头部块只能是 -H 的值拼起来
// 的。所以这里的期望值**不是**"抓到的一段字节"，而是"证据 + 明写的框架规则"：
//
//	url_raw    == URL 参数原文（逐字节）
//	req_headers == strings.Join(各 -H 的值, "\n") + "\n"
//
// 其中两个 "\n" 是本包自己加的框架（行分隔符、末尾换行），命令里没有它们——规则写在
// headerBlock 的文档里，两边必须一致。下面同时断言每个 -H 的值**原样**出现在命令里，所以
// "框架对、证据被改过"也会红。
func TestParseCurlEvidenceObeysTheStatedFraming(t *testing.T) {
	cases := []struct {
		name      string
		cmd       string
		wantURL   string
		wantLines []string // -H 的值，按书写顺序，原样
	}{
		{
			name:    "no headers",
			cmd:     `curl 'https://h.example/a?b=1'`,
			wantURL: "https://h.example/a?b=1",
		},
		{
			name:      "written order, spacing preserved",
			cmd:       `curl 'https://h.example/a' -H 'X-Beta: b' -H 'X-Alpha:   1'`,
			wantURL:   "https://h.example/a",
			wantLines: []string{"X-Beta: b", "X-Alpha:   1"},
		},
		{
			name:      "a colon inside the value is not a separator",
			cmd:       `curl 'https://h.example/a' -H 'X-Url: http://x/y'`,
			wantURL:   "https://h.example/a",
			wantLines: []string{"X-Url: http://x/y"},
		},
		{
			name:      "a URL whose u.String() would re-encode it",
			cmd:       `curl 'https://h.example/a b?q=1 2'`,
			wantURL:   "https://h.example/a b?q=1 2",
			wantLines: nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec, err := ParseCurl(c.cmd)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := rec.URLRaw.String(); got != c.wantURL {
				t.Errorf("url_raw = %q, want the URL argument as written %q", got, c.wantURL)
			}
			wantHeaders := ""
			if len(c.wantLines) > 0 {
				wantHeaders = strings.Join(c.wantLines, "\n") + "\n" // 框架：行分隔 + 末尾换行
			}
			if got := rec.ReqHeaders.String(); got != wantHeaders {
				t.Errorf("req_headers = %q, want %q (evidence = the -H values, framing = the newlines)", got, wantHeaders)
			}
			// 证据本身：每个 -H 的值都逐字节出现在命令里，没被冲洗、没被重排。
			for _, line := range c.wantLines {
				if !strings.Contains(c.cmd, line) {
					t.Errorf("%q is not in the command verbatim", line)
				}
			}
		})
	}
}

func TestParseCurlRejectsUserAgentFlag(t *testing.T) {
	_, err := ParseCurl(`curl -A 'Mozilla/5.0 (X11; Linux x86_64)' https://example.com/`)
	if err == nil {
		t.Fatal("want error for -A: silently dropping a User-Agent sends a different request")
	}
	if !strings.Contains(err.Error(), "-A") {
		t.Errorf("error must name the flag -A: %v", err)
	}
	if !strings.Contains(err.Error(), "User-Agent") || !strings.Contains(err.Error(), "-H") {
		t.Errorf("error must suggest the -H 'User-Agent: ...' equivalent: %v", err)
	}
}

// TestParseCurlRejectsOtherUnsupportedFlags：会改变请求但不支持的开关必须失败并点名，
// 未知开关同样失败（无法判断它是否带值，静默忽略等于替用户改请求）。
func TestParseCurlRejectsOtherUnsupportedFlags(t *testing.T) {
	cases := []struct {
		name, cmd string
		want      []string
	}{
		{"referer", `curl -e 'https://r.example/' https://example.com/`, []string{"-e", "-H", "Referer"}},
		{"cookie", `curl -b 'sid=1' https://example.com/`, []string{"-b", "-H", "Cookie"}},
		{"user", `curl -u 'admin:pass' https://example.com/`, []string{"-u", "-H", "Authorization"}},
		{"data-urlencode", `curl --data-urlencode 'a=1 2' https://example.com/`, []string{"--data-urlencode", "-d"}},
		{"form", `curl -F 'f=@/tmp/x' https://example.com/`, []string{"-F", "multipart"}},
		{"upload-file", `curl -T /tmp/x https://example.com/`, []string{"-T", "upload"}},
		{"data from file", `curl -d @/tmp/x https://example.com/`, []string{"@", "file"}},
		{"unknown flag", `curl --proxy http://127.0.0.1:8080 https://example.com/`, []string{"--proxy"}},
		{"unbalanced quotes", `curl 'https://example.com/`, []string{"quote"}},
		{"no url", `curl -X POST`, []string{"url"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseCurl(c.cmd)
			if err == nil {
				t.Fatalf("want error for %s", c.cmd)
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q must mention %q", err, want)
				}
			}
		})
	}
}

// TestParseCurlIgnoresNoopFlags：不改变请求语义的开关静默忽略，且不得引入头部。
func TestParseCurlIgnoresNoopFlags(t *testing.T) {
	r, err := ParseCurl(`curl -s -k -v -L -i --compressed --insecure 'https://example.com/p'`)
	if err != nil {
		t.Fatalf("no-op flags must be ignored silently: %v", err)
	}
	if r.Method != "GET" || r.HostKey != "example.com" || r.Path != "/p" {
		t.Fatalf("unexpected record: %+v", r)
	}
	if got := r.ReqHeaders.String(); got != "" {
		t.Errorf("no-op flags must not produce headers: %q", got)
	}
	if !r.ReqBody.IsAbsent() {
		t.Errorf("no -d means no body evidence, got %q", r.ReqBody.String())
	}
}

// TestParseCurlHeadersInWrittenOrder：-H 参数值按**书写顺序**原样成为头部块。
//
// 以前这里按名字排序渲染：那是对解析结构（http.Header）的重排，同名值会被聚到一起，
// 与用户写下的顺序（也就是 curl 实际发出去的顺序）不一致。证据里没有"排序"这个动作。
func TestParseCurlHeadersInWrittenOrder(t *testing.T) {
	r, err := ParseCurl(`curl https://example.com/ -H 'X-Beta: b' -H 'X-Alpha: a1' -H 'X-Alpha: a2'`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := "X-Beta: b\nX-Alpha: a1\nX-Alpha: a2\n"
	if got := r.ReqHeaders.String(); got != want {
		t.Errorf("ReqHeaders =\n%q\nwant (written order, not sorted)\n%q", got, want)
	}
}

// TestParseCurlKeepsHeaderSpacing：冒号后的空格属于用户写下的字节，不 TrimSpace。
func TestParseCurlKeepsHeaderSpacing(t *testing.T) {
	r, err := ParseCurl(`curl https://example.com/ -H 'X-Zeta:   1'`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := r.ReqHeaders.String(); got != "X-Zeta:   1\n" {
		t.Errorf("ReqHeaders = %q, want the value as written", got)
	}
}

// TestParseCurlRejectsDuplicateURL：一条 curl 两条 URL 是"两个请求"，静默只留后一个等于替用户丢掉
// 一个目标。报错并点名两个值。
func TestParseCurlRejectsDuplicateURL(t *testing.T) {
	_, err := ParseCurl(`curl https://a.example/x https://b.example/y`)
	if err == nil {
		t.Fatal("want error for two urls; silently keeping the last one drops a target")
	}
	for _, want := range []string{"a.example", "b.example"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must name %q", err, want)
		}
	}
}

// TestParseCurlRejectsRepeatedX：重复的 -X 同样是静默覆盖，报错并点名两个方法。
func TestParseCurlRejectsRepeatedX(t *testing.T) {
	_, err := ParseCurl(`curl -X POST -X GET https://example.com/`)
	if err == nil {
		t.Fatal("want error for a repeated -X; the first method would be lost silently")
	}
	for _, want := range []string{"POST", "GET"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must name %q", err, want)
		}
	}
}

// TestParseCurlAcceptsCurlExe：Windows 上最常粘出来的是 "curl.exe …" 或带完整路径的
// "C:\…\curl.exe …"，都要能当命令名剥掉；其他命令名仍然是错误。
func TestParseCurlAcceptsCurlExe(t *testing.T) {
	for _, cmd := range []string{
		`curl.exe -X POST 'https://example.com/api' -d 'a=1'`,
		`"C:\Tools\curl.exe" -X POST 'https://example.com/api' -d 'a=1'`,
		`C:/Tools/CURL.EXE -X POST 'https://example.com/api' -d 'a=1'`,
	} {
		r, err := ParseCurl(cmd)
		if err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		if r.Method != "POST" || r.HostKey != "example.com" || r.Path != "/api" {
			t.Errorf("%s: unexpected record: %+v", cmd, r)
		}
	}
	if _, err := ParseCurl(`wget https://example.com/`); err == nil {
		t.Fatal("a non-curl program name must still be an error")
	}
}

// TestParseCurlDataImpliesPostOnlyWithoutX：-d 只在没给 -X 时隐含 POST；
// 显式 -X GET 加 -d（curl 允许）不能被改写成 POST。多个 -d 按 curl 语义用 & 拼接。
func TestParseCurlDataImpliesPostOnlyWithoutX(t *testing.T) {
	implicit, err := ParseCurl(`curl https://example.com/p -d 'a=1'`)
	if err != nil {
		t.Fatalf("parse implicit: %v", err)
	}
	if implicit.Method != "POST" {
		t.Errorf("method = %s, want POST when -d is given without -X", implicit.Method)
	}
	if got := implicit.ReqBody.String(); got != "a=1" {
		t.Errorf("body = %q, want %q", got, "a=1")
	}
	if implicit.Scheme != "https" || !implicit.SchemeCaptured {
		t.Errorf("scheme = %q captured=%v, want https captured from the URL", implicit.Scheme, implicit.SchemeCaptured)
	}

	explicit, err := ParseCurl(`curl -X GET https://example.com/p -d 'a=1'`)
	if err != nil {
		t.Fatalf("parse explicit: %v", err)
	}
	if explicit.Method != "GET" {
		t.Errorf("method = %s, want GET (explicit -X wins over -d)", explicit.Method)
	}

	joined, err := ParseCurl(`curl https://example.com/p -d 'a=1' -d 'b=2'`)
	if err != nil {
		t.Fatalf("parse joined: %v", err)
	}
	if got := joined.ReqBody.String(); got != "a=1&b=2" {
		t.Errorf("body = %q, want %q (curl merges repeated -d with &)", got, "a=1&b=2")
	}
}

// TestParseBodySizeLimitIsAnError：8 MiB 上限必须是显式错误，不能静默截断；
// 刚好 8 MiB 仍然接受。
func TestParseBodySizeLimitIsAnError(t *testing.T) {
	tooBig := strings.Repeat("A", 8<<20+1)
	if _, err := ParseRaw("POST /x HTTP/1.1\r\nHost: h.example\r\n\r\n" + tooBig); err == nil {
		t.Fatal("oversized raw body must be an explicit error, not a truncation")
	} else if !strings.Contains(err.Error(), "8388608") {
		t.Errorf("error should state the limit: %v", err)
	}
	if _, err := ParseCurl(`curl https://example.com/ -d '` + tooBig + `'`); err == nil {
		t.Fatal("oversized curl body must be an explicit error, not a truncation")
	}

	exact := strings.Repeat("A", 8<<20)
	r, err := ParseRaw("POST /x HTTP/1.1\r\nHost: h.example\r\n\r\n" + exact)
	if err != nil {
		t.Fatalf("8 MiB body must be accepted: %v", err)
	}
	if r.ReqBody.Len() != len(exact) {
		t.Errorf("body length = %d, want %d", r.ReqBody.Len(), len(exact))
	}
}
