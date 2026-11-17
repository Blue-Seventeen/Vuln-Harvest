package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 本文件钉住导入端点的**证据保真度**与**输入形态**：
//
//   - A1：响应证据有一条逐字节的 base64 通道；文本通道是有损的（而且那条通道的有损性在
//     端点契约里写明）；
//   - A3：curl 命令能导入，两条解析路径都失败时错误不回显粘贴进来的字节。
//
// 夹具刻意用**原始 JSON 字节**而不是 json.Marshal：A1 要证明的正是"文本通道会改写非 UTF-8
// 的字节"，先让 encoder 替我们替换一遍，这段测试就什么都证明不了了。

// postRawImport 发一个逐字节写死的 JSON 负载，非 200 时把响应体带进失败信息。
func postRawImport(t *testing.T, srv *Server, payload []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(string(payload)))
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// importOK 走一遍成功的导入，返回解出来的响应与 request_id。
func importOK(t *testing.T, srv *Server, payload []byte) importResponse {
	t.Helper()
	rec := postRawImport(t, srv, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("import code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got importResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode import response %q: %v", rec.Body.String(), err)
	}
	return got
}

// importError 取出失败响应的 error 字段，并断言状态码是 400。
func importError(t *testing.T, srv *Server, payload []byte) string {
	t.Helper()
	rec := postRawImport(t, srv, payload)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400; body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode error response %q: %v", rec.Body.String(), err)
	}
	if out.Error == "" {
		t.Fatalf("the 400 carries no error message: %s", rec.Body.String())
	}
	return out.Error
}

// storedRespBody 逐字节读回一行的 resp_body（NULL 时返回 nil）。
func storedRespBody(t *testing.T, db *sql.DB, requestID int64) []byte {
	t.Helper()
	var body []byte
	if err := db.QueryRow(`SELECT resp_body FROM request WHERE id=?`, requestID).Scan(&body); err != nil {
		t.Fatalf("read resp_body of %d: %v", requestID, err)
	}
	return body
}

const rawGetA = `"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"`

// TestImportBase64BodySurvivesByteExactly 是 A1 的核心：抓到的 ff fe 41（3 字节、不是合法
// UTF-8）经 resp_body_b64 落库之后必须还是这 3 个字节。基线（文本通道）见下一条测试：
// 同一段字节走文本通道会变成 7 字节。
func TestImportBase64BodySurvivesByteExactly(t *testing.T) {
	srv, db := newTestServer(t)
	// "//5B" 是 ff fe 41 的标准 base64（补不补 '=' 都收，这一段本来就无需填充）。
	imp := importOK(t, srv, []byte(`{`+rawGetA+`,"resp_status":200,"resp_body_b64":"//5B"}`))

	got := storedRespBody(t, db, imp.RequestID)
	want := []byte{0xff, 0xfe, 0x41}
	if string(got) != string(want) {
		t.Fatalf("resp_body = % x (%d bytes), want % x (%d bytes): the base64 channel must be byte-exact",
			got, len(got), want, len(want))
	}

	// 无填充的形态同样要收（"//4" 是 ff fe，2 字节）。
	unpadded := importOK(t, srv, []byte(`{`+rawGetA+`,"resp_status":200,"resp_body_b64":"//4"}`))
	if got := storedRespBody(t, db, unpadded.RequestID); string(got) != string([]byte{0xff, 0xfe}) {
		t.Fatalf("unpadded base64 stored % x, want ff fe", got)
	}

	// 头部那一半走的是同一个解码器，也必须逐字节：resp_headers 是 TEXT 列，SQLite 不校验
	// 其中的 UTF-8，所以这些字节能原样存回来（这里钉住它，免得"头部只能传文本"成了默认假定）。
	headers := importOK(t, srv, []byte(`{`+rawGetA+`,"resp_headers_b64":"/v5B"}`))
	var storedHeaders []byte
	if err := db.QueryRow(`SELECT resp_headers FROM request WHERE id=?`, headers.RequestID).
		Scan(&storedHeaders); err != nil {
		t.Fatalf("read resp_headers of %d: %v", headers.RequestID, err)
	}
	if string(storedHeaders) != string([]byte{0xfe, 0xfe, 0x41}) {
		t.Fatalf("resp_headers = % x, want fe fe 41 (the base64 channel must be byte-exact for headers too)",
			storedHeaders)
	}
}

// TestImportTextBodyIsLossyForNonUTF8 把**文本通道的有损性**钉成可观察的事实。
//
// 抓到的 ff fe 41 经 JSON 文本通道落库是 ef bf bd ef bf bd 41（7 字节）：encoding/json
// 把每一个非法 UTF-8 字节换成了 U+FFFD。这正是端点契约里写明的那件事——所以断言的是
// "被改写"，而不是"被保住"：一条把这件事说成保真的测试，比没有测试更糟。
func TestImportTextBodyIsLossyForNonUTF8(t *testing.T) {
	srv, db := newTestServer(t)
	// 负载里的那三个字节是**裸的** 0xff 0xfe 0x41，不是转义写法：转义（\ufffe）会被解成
	// U+FFFE（ef bf be），那是另一种机制，不是这条通道的有损之处。
	payload := []byte(`{` + rawGetA + `,"resp_status":200,"resp_body":"` + "\xff\xfeA" + `"}`)
	imp := importOK(t, srv, payload)

	got := storedRespBody(t, db, imp.RequestID)
	want := []byte{0xef, 0xbf, 0xbd, 0xef, 0xbf, 0xbd, 0x41}
	if string(got) != string(want) {
		t.Fatalf("resp_body = % x, want % x (the documented lossy JSON text path)", got, want)
	}
	if len(got) == 3 {
		t.Fatalf("resp_body is 3 bytes: this test would then claim the text path is byte-exact, " +
			"which the endpoint contract explicitly denies")
	}
}

// TestImportRejectsBothTextAndBase64ForTheSameField 两种形态同时出现是歧义，不是"任选一个"。
//
// 静默偏向其中一个等于替调用方编一个答案：两条通道的字节可能不同（文本那条已经被解码改写过），
// 而落库之后没有任何东西能分辨当初想给的是哪一份。
func TestImportRejectsBothTextAndBase64ForTheSameField(t *testing.T) {
	srv, db := newTestServer(t)
	cases := []struct {
		name    string
		payload string
		fields  []string
	}{
		{
			name:    "body",
			payload: `{` + rawGetA + `,"resp_body":"abc","resp_body_b64":"YWJj"}`,
			fields:  []string{"resp_body", "resp_body_b64"},
		},
		{
			name:    "headers",
			payload: `{` + rawGetA + `,"resp_headers":"X: 1\n","resp_headers_b64":"WDogMQo="}`,
			fields:  []string{"resp_headers", "resp_headers_b64"},
		},
	}
	for _, c := range cases {
		msg := importError(t, srv, []byte(c.payload))
		if !strings.Contains(msg, "both") {
			t.Errorf("%s: the error must say both forms were supplied, got %q", c.name, msg)
		}
		for _, f := range c.fields {
			if !strings.Contains(msg, f) {
				t.Errorf("%s: the error must name %q, got %q", c.name, f, msg)
			}
		}
	}
	// 被拒的请求一行都不许落库（导入端点的第一步是校验，不是先写再看）。
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written by an ambiguous import, want 0", n)
	}
}

// TestImportRejectsInvalidBase64WithoutEchoingIt 解不出来的 base64 是 400，而且**不回显**
// 那段值：它是（可能上千字节的）证据，也可能装的是凭据。
func TestImportRejectsInvalidBase64WithoutEchoingIt(t *testing.T) {
	srv, db := newTestServer(t)
	const value = "SECRET-TOKEN-not*base64"
	msg := importError(t, srv, []byte(`{`+rawGetA+`,"resp_body_b64":"`+value+`"}`))
	if !strings.Contains(msg, "resp_body_b64") {
		t.Fatalf("the error must name the field, got %q", msg)
	}
	if strings.Contains(msg, value) || strings.Contains(msg, "SECRET-TOKEN") {
		t.Fatalf("the error echoes the pasted value: %q", msg)
	}
	if !strings.Contains(msg, "base64") {
		t.Fatalf("the error must say what was expected, got %q", msg)
	}
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written by a rejected base64 payload, want 0", n)
	}
}

// TestImportAcceptsACurlCommand 是 A3 的主用例：交付物声明的第二种输入形态必须真的能导进来。
//
// 此前 ParseCurl 有 15 条用例、零个生产调用方：粘一条 curl 命令会得到
// `400 {"error":"parse raw: raw request: malformed HTTP version \"POST https://…\""}`
// ——一个用户从没写过的字段名，外加把粘进来的证据（可能带着 Bearer token）原样回声。
func TestImportAcceptsACurlCommand(t *testing.T) {
	srv, db := newTestServer(t)
	cmd := `curl -X POST https://example.com/api -H 'Authorization: Bearer t0ken' ` +
		`-H 'Content-Type: application/json' -d '{"a":1}'`
	payload := []byte(`{"raw":` + strconvQuote(cmd) + `}`)

	imp := importOK(t, srv, payload)
	if imp.Parser != "curl" {
		t.Fatalf("parser = %q, want \"curl\" (the response must say which parser read the input)", imp.Parser)
	}

	var method, host, path, headers, body string
	if err := db.QueryRow(`SELECT method, host_key, path, req_headers, req_body FROM request WHERE id=?`,
		imp.RequestID).Scan(&method, &host, &path, &headers, &body); err != nil {
		t.Fatalf("load the imported request: %v", err)
	}
	for _, c := range []struct{ name, got, want string }{
		{"method", method, "POST"},
		{"host_key", host, "example.com"},
		{"path", path, "/api"},
		{"req_headers", headers, "Authorization: Bearer t0ken\nContent-Type: application/json\n"},
		{"req_body", body, `{"a":1}`},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
}

// TestImportRawStillReportsItsParser 反向对照：原始报文那条路径要报告 parser=raw，
// 否则"两个解析器"这句话只是一句装饰。
func TestImportRawStillReportsItsParser(t *testing.T) {
	srv, _ := newTestServer(t)
	imp := importOK(t, srv, []byte(`{`+rawGetA+`}`))
	if imp.Parser != "raw" {
		t.Fatalf("parser = %q, want \"raw\"", imp.Parser)
	}
}

// TestImportDeclaredSchemeIsUsedAndContradictionsAreRejected 钉住 scheme 参数的两半。
//
// 一半是"它真的生效"：origin-form 的报文没有 scheme 可抓，声明 https 之后落库的 scheme 是
// https、scheme_captured 仍然是 0（声明不是抓包），而且 host_key 的默认端口折叠按 **https**
// 计算——`Host: example.com:443` 于是归一成 example.com。这一条正是"事后改 Record.Scheme"做不到
// 的事：那样会留下 example.com:443，于是同一台 HTTPS 资产被拆成两台主机。
//
// 另一半是"它不许覆盖证据"：absolute-form 的 target 自己带着 scheme，声明一个不同的值是矛盾，
// 必须 400 而不是悄悄偏向其中一侧；http/https 之外的 scheme 也拒绝，因为本产品所有的聚合语义
// 都按 HTTP 工作。
func TestImportDeclaredSchemeIsUsedAndContradictionsAreRejected(t *testing.T) {
	srv, db := newTestServer(t)
	imp := importOK(t, srv, []byte(`{"raw":`+
		strconvQuote("GET /secure HTTP/1.1\r\nHost: example.com:443\r\n\r\n")+`,"scheme":"https"}`))

	var scheme, hostKey string
	var captured int
	if err := db.QueryRow(`SELECT scheme, scheme_captured, host_key FROM request WHERE id=?`,
		imp.RequestID).Scan(&scheme, &captured, &hostKey); err != nil {
		t.Fatalf("load the imported row: %v", err)
	}
	if scheme != "https" || captured != 0 {
		t.Fatalf("scheme = %q, scheme_captured = %d; want https and 0 (a declared scheme is not a captured one)",
			scheme, captured)
	}
	if hostKey != "example.com" {
		t.Fatalf("host_key = %q, want example.com: :443 is the default port of the declared https", hostKey)
	}

	for _, c := range []struct{ name, payload string }{
		{
			name: "contradicts the target",
			payload: `{"raw":` + strconvQuote("GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n") +
				`,"scheme":"http"}`,
		},
		{
			name:    "unsupported scheme",
			payload: `{"raw":` + strconvQuote("GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n") + `,"scheme":"ftp"}`,
		},
	} {
		msg := importError(t, srv, []byte(c.payload))
		if !strings.Contains(msg, "scheme") {
			t.Errorf("%s: the error must name the scheme, got %q", c.name, msg)
		}
	}
	if n := countRequests(t, db); n != 1 {
		t.Fatalf("%d request rows exist, want only the one that succeeded", n)
	}
}

// TestImportFailureNamesTheFormsAndDoesNotEchoTheInput 是 A3 的第二半：两条解析路径都失败时，
// 错误必须说清"收哪两种输入"，并且**一个字节的粘贴内容都不许回显**。
//
// 夹具的形状就是实测的那一次：一条带着 Bearer token 的报文，请求行的版本部分写坏了。
// 断言用的是"整段凭据与整段体部都不出现"，而不是"错误非空"——后者对回显毫无约束。
func TestImportFailureNamesTheFormsAndDoesNotEchoTheInput(t *testing.T) {
	srv, db := newTestServer(t)
	// 三种"读不懂"的形状各走一条错误分支，三条都必须不回显：
	//   a) 像原始报文（第一个词是 HTTP 方法）；
	//   b) 像 curl（走到 curl 解析器，它自己失败）；
	//   c) 什么都不是（最后一个兜底分支）。
	shapes := map[string]string{
		"looks like a raw request": "POST https://example.com/api\r\n" +
			"Authorization: Bearer SECRET-BEARER-TOKEN\r\n" +
			"Cookie: session=SECRET-SESSION\r\n" +
			"\r\n" +
			"password=SECRET-BODY",
		"looks like curl": "curl https://example.com/ -H 'Authorization Bearer SECRET-BEARER-TOKEN'",
		"looks like nothing": "notes-from-a-paste SECRET-BEARER-TOKEN SECRET-SESSION " +
			"password=SECRET-BODY",
	}
	for name, pasted := range shapes {
		msg := importError(t, srv, []byte(`{"raw":`+strconvQuote(pasted)+`}`))

		for _, echoed := range []string{
			"SECRET-BEARER-TOKEN", "SECRET-SESSION", "SECRET-BODY",
			"Authorization", "Cookie", "password=", "example.com",
		} {
			if strings.Contains(msg, echoed) {
				t.Fatalf("%s: the error echoes the pasted input (%q): %q", name, echoed, msg)
			}
		}
		// 它仍然要有用：两种被接受的形态都得说出来。
		for _, want := range []string{"raw HTTP request", "curl", "accepted input forms"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("%s: the error must name the accepted forms (%q): %q", name, want, msg)
			}
		}
	}
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written by a failed parse, want 0", n)
	}

	// 认出来的那个词只可以是"类型"（HTTP 方法），不能是内容——而这句话只在那条分支上说。
	msg := importError(t, srv, []byte(`{"raw":`+strconvQuote(shapes["looks like a raw request"])+`}`))
	if !strings.Contains(msg, `"POST"`) {
		t.Fatalf("the error should say the input starts with the method it does start with: %q", msg)
	}
}

// TestImportCurlFailureRedactsTheOffendingValue curl 回退也失败时，解析器的措辞要留着
// （它说清了哪个开关不对），但 %q 打出来的**值**要隐去——那里可能就是一行 Authorization。
func TestImportCurlFailureRedactsTheOffendingValue(t *testing.T) {
	srv, _ := newTestServer(t)
	cmd := `curl https://example.com/ -H 'Authorization Bearer SECRET-IN-HEADER'`
	msg := importError(t, srv, []byte(`{"raw":`+strconvQuote(cmd)+`}`))
	if strings.Contains(msg, "SECRET-IN-HEADER") {
		t.Fatalf("the curl error echoes the header value: %q", msg)
	}
	if !strings.Contains(msg, "header") {
		t.Fatalf("the curl error should still name what was wrong: %q", msg)
	}
	if !strings.Contains(msg, `"…"`) {
		t.Fatalf("the redacted value should be visible as \"…\": %q", msg)
	}
}

// strconvQuote 把一个字符串编成 JSON 字符串字面量（含引号），用来把夹具原样塞进负载。
// 夹具本身不是被测对象，所以这里允许用编码器。
func strconvQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return string(b)
}
