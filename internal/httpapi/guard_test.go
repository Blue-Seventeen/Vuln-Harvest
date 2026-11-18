package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// rawImportBody 是一条能成功导入的最小原始请求。
const rawImportBody = `{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"}`

// send 发一个可以逐项指定 Host / Content-Type 的请求，用来驱动 guard 的每条分支。
// host 传空串表示"请求里没有 Host"（httptest 默认会填 example.com，必须显式清空）。
func send(t *testing.T, srv *Server, method, path, host, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = host
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// errorMessage 解出 JSON 错误响应里的 error 字段；不是 JSON 就直接失败。
func errorMessage(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode error response %q: %v", rec.Body.String(), err)
	}
	if out.Error == "" {
		t.Fatalf("error response %q has no error message", rec.Body.String())
	}
	return out.Error
}

// countRequests 数库里的 request 行，用来断言被拒绝的请求没有落库。
func countRequests(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&n); err != nil {
		t.Fatalf("count request rows: %v", err)
	}
	return n
}

// 跨站表单发不出 application/json：这一层拦的是"一个外部页面用 form 驱动本服务"。
func TestImportRejectsFormContentType(t *testing.T) {
	srv, db := newTestServer(t)
	rec := send(t, srv, http.MethodPost, "/api/import", testHost, "application/x-www-form-urlencoded", rawImportBody)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("code = %d, want 415; body = %s", rec.Code, rec.Body.String())
	}
	if msg := errorMessage(t, rec); !strings.Contains(msg, "application/json") {
		t.Fatalf("error = %q, want it to say what content type is required", msg)
	}
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written by a rejected form post, want 0", n)
	}
}

// 不声明类型与声明成表单同样被拒：否则"不发 Content-Type"就是绕过口子。
func TestImportRejectsMissingContentType(t *testing.T) {
	srv, db := newTestServer(t)
	rec := send(t, srv, http.MethodPost, "/api/import", testHost, "", rawImportBody)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("code = %d, want 415; body = %s", rec.Code, rec.Body.String())
	}
	errorMessage(t, rec)
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written by an untyped post, want 0", n)
	}
}

// 外站 Host 是 DNS rebinding 的形状：evil.example 解析到 127.0.0.1 之后，浏览器会把它
// 当成同源地址。应答之前就必须拒掉，且一个字节都不许落库。
func TestImportRejectsForeignHost(t *testing.T) {
	srv, db := newTestServer(t)
	rec := send(t, srv, http.MethodPost, "/api/import", "evil.example", "application/json", rawImportBody)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
	if msg := errorMessage(t, rec); !strings.Contains(msg, "evil.example") {
		t.Fatalf("error = %q, want it to name the rejected host", msg)
	}
	if n := countRequests(t, db); n != 0 {
		t.Fatalf("%d request rows written for a foreign Host, want 0", n)
	}
}

// 读请求也要过 Host 校验：/api/findings 里的证据正是 rebinding 想读的东西。
// 报告端点同理——它一次吐出本批次的全部证据（含命中的凭据位置），被跨站读到就等于泄漏。
func TestReadsRejectForeignHost(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/api/requests", "/api/findings", "/api/analyzers", "/api/report.md", "/", "/static/index.html"} {
		rec := send(t, srv, http.MethodGet, path, "evil.example", "", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET %s with Host evil.example -> %d, want 403; body = %s", path, rec.Code, rec.Body.String())
		}
		errorMessage(t, rec)
	}
}

// 没有 Host 的请求无法校验来源，按拒绝处理。
func TestRequestsWithoutHostAreRejected(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := send(t, srv, http.MethodGet, "/api/requests", "", "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403; body = %s", rec.Code, rec.Body.String())
	}
}

// countFindings 数库里的 finding 行，用来断言被拒绝的 analyze 没有副作用。
func countFindings(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM finding`).Scan(&n); err != nil {
		t.Fatalf("count finding rows: %v", err)
	}
	return n
}

// 每一个改状态的端点都要自己过 guard，不能靠"别的端点已经拦了"。
func TestEveryPostEndpointIsGuarded(t *testing.T) {
	srv, db := newTestServer(t)
	// 先造一条真有结论的请求：这样"被拒的 analyze 没写行"才是可观察的（0 → 0 是空断言）。
	mustImport(t, srv, map[string]any{
		"raw":       "GET /leak HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"resp_body": "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\n",
	})
	if rec := postJSON(t, srv, "/api/analyze", map[string]any{"request_id": 1, "analyzer": "secret"}); rec.Code != http.StatusOK {
		t.Fatalf("seed analyze code = %d, body = %s", rec.Code, rec.Body.String())
	}
	requests, findings := countRequests(t, db), countFindings(t, db)
	if findings != 1 {
		t.Fatalf("seed produced %d findings, want 1", findings)
	}
	analyzeBody := `{"request_id":1,"analyzer":"secret"}`

	cases := []struct {
		path        string
		host        string
		contentType string
		want        int
	}{
		{"/api/import", "evil.example", "application/json", http.StatusForbidden},
		{"/api/import", testHost, "text/plain", http.StatusUnsupportedMediaType},
		{"/api/analyze", "evil.example", "application/json", http.StatusForbidden},
		{"/api/analyze", testHost, "text/plain", http.StatusUnsupportedMediaType},
	}
	for _, c := range cases {
		rec := send(t, srv, http.MethodPost, c.path, c.host, c.contentType, analyzeBody)
		if rec.Code != c.want {
			t.Fatalf("POST %s host=%q content-type=%q -> %d, want %d; body = %s",
				c.path, c.host, c.contentType, rec.Code, c.want, rec.Body.String())
		}
	}
	if n := countRequests(t, db); n != requests {
		t.Fatalf("request rows = %d after the rejected posts, want %d", n, requests)
	}
	if n := countFindings(t, db); n != findings {
		t.Fatalf("finding rows = %d after the rejected analyze calls, want %d: a rejected request must mutate nothing", n, findings)
	}
}

// 回环的几种写法都必须被接受，否则操作者换个地址访问就被自己的工具挡住。
// localhost. 是带根的 FQDN 写法（浏览器把 http://localhost.:8080/ 原样送到这里），
// 去掉一个尾点后仍是 localhost，所以必须接受。
func TestLoopbackHostVariantsAreAccepted(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, host := range []string{
		"127.0.0.1:18080", "127.0.0.1", "127.0.0.2:18080", "localhost:18080",
		"LOCALHOST:18080", "localhost", "localhost.:18080", "localhost.",
		"[::1]:18080", "[::1]",
	} {
		rec := send(t, srv, http.MethodGet, "/api/requests", host, "", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/requests with Host %q -> %d, want 200; body = %s", host, rec.Code, rec.Body.String())
		}
	}
}

// 非回环名/地址一律拒绝（含 0.0.0.0 与裸 IP）。
func TestNonLoopbackHostsAreRejected(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, host := range []string{
		"evil.example", "example.com:18080", "0.0.0.0:18080", "192.168.1.5:18080",
		"[::]:18080", "10.0.0.1", "120.0.0.1", "127.0.0.1.evil.example",
	} {
		rec := send(t, srv, http.MethodGet, "/api/requests", host, "", "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("GET /api/requests with Host %q -> %d, want 403", host, rec.Code)
		}
	}
}

// 绝不授予任何 CORS 许可：一旦有 Access-Control-Allow-Origin，第二道锁（Content-Type）
// 就作废了——浏览器会允许外部页面直接发 JSON 并读回响应。
//
// 这里按**头名字前缀**扫全部响应头，而不是点两个常量名：要"从不出现"，就得对每一类响应
// 都成立——200、403、415、404 与静态文件响应各扫一遍。
func TestNoCORSGrant(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		name string
		rec  *httptest.ResponseRecorder
	}{
		{"200", send(t, srv, http.MethodGet, "/api/requests", testHost, "", "")},
		{"403", send(t, srv, http.MethodGet, "/api/requests", "evil.example", "", "")},
		{"415", send(t, srv, http.MethodPost, "/api/import", testHost, "text/plain", rawImportBody)},
		{"404", send(t, srv, http.MethodGet, "/not-registered", testHost, "", "")},
		{"static file", send(t, srv, http.MethodGet, "/static/index.html", testHost, "", "")},
	}
	for _, c := range cases {
		for name := range c.rec.Header() {
			if strings.HasPrefix(strings.ToLower(name), "access-control-allow-") {
				t.Fatalf("%s response carries %s: %q; this server must never grant CORS",
					c.name, name, c.rec.Header().Get(name))
			}
		}
	}
}

// Content-Type 带参数也必须被接受（浏览器/客户端都会带 charset）。这是把"解析媒体类型"
// 与"字符串相等"区分开的那条线：退化成 == 之后只有人肉发现页面挂了。
func TestJSONContentTypeWithCharsetIsAccepted(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := send(t, srv, http.MethodPost, "/api/import", testHost, "application/json; charset=utf-8", rawImportBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

// TestAbsoluteFormRequestTargetsAreRejected 是 B5 的回归点。
//
// 实测的旁路（真实 socket）：`GET http://127.0.0.1:PORT/api/requests` 配 `Host: evil.example`
// → **200**；同一个请求换成 origin-form → 403。原因是 Go 的 net/http 在 absolute-form 下用
// URI 里的 authority 覆盖 r.Host 并丢弃 Host 头，于是"校验 Host"校验的是调用方自己写的那一段。
// 一个浏览器页面发不出 absolute-form（它总是 origin-form），所以这个形状的来源只有代理或
// 本地进程——而这两者恰恰是这一层要区分的东西。
func TestAbsoluteFormRequestTargetsAreRejected(t *testing.T) {
	srv, _ := newTestServer(t)

	// 形状一：absolute-form + 回环 authority + 一个外站 Host 头。Host 头在 Go 里被丢弃，
	// 所以修复前这一条会 200（正是实测的那次）。
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18080/api/requests", nil)
	req.Host = "127.0.0.1:18080" // net/http 就是这么填的：来自 URI，不是 Host 头
	req.Header.Set("Host", "evil.example")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("absolute-form target -> %d, want 403 (the Host check cannot see the real Host header here); body = %s",
			rec.Code, rec.Body.String())
	}
	if msg := errorMessage(t, rec); !strings.Contains(msg, "absolute-form") {
		t.Fatalf("the refusal must name the form it rejected, got %q", msg)
	}

	// 形状二：absolute-form 指向一个外站 authority —— 修复前这里就已经是 403（Host 校验生效），
	// 但理由不同；现在两条都走同一条判据。
	for _, target := range []string{
		"http://evil.example/api/requests",
		"https://127.0.0.1:18080/api/report.md",
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("absolute-form target %q -> %d, want 403; body = %s", target, rec.Code, rec.Body.String())
		}
	}

	// 反向对照：origin-form 必须照常工作（否则这条修复等于把整个界面关掉）。
	if rec := send(t, srv, http.MethodGet, "/api/requests", testHost, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("origin-form GET /api/requests -> %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	// 路径里含 "://" 的 origin-form 不是 absolute-form：它必须被接受，不能被这条判据误伤
	// （`/redirect?to=https://x` 是一种完全正常的取证 URL）。
	if rec := send(t, srv, http.MethodGet, "/projects?to=https://example.com", testHost, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("origin-form target with an embedded scheme -> %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

// TestHasSchemePrefixMatchesOnlyAbsoluteForm 是上面那条判据的下限测试：一个永远返回 true
// （或永远 false）的实现必须在这里红。
func TestHasSchemePrefixMatchesOnlyAbsoluteForm(t *testing.T) {
	cases := []struct {
		target string
		want   bool
	}{
		{"http://h/p", true},
		{"https://h:8443/p?q=1", true},
		{"ftp://h/p", true},
		{"h2+c://h/p", true},
		{"/api/requests", false},
		{"/?to=https://example.com", false}, // origin-form，路径里带 ://
		{"/a:b/c", false},
		{"*", false},
		{"", false},
		{"1http://h/p", false}, // scheme 不能以数字开头
		{":://h/p", false},
	}
	for _, c := range cases {
		if got := hasSchemePrefix(c.target); got != c.want {
			t.Errorf("hasSchemePrefix(%q) = %v, want %v", c.target, got, c.want)
		}
	}
}

// TestCrossSiteRequestsAreRejected 钉住 guard 的第三层：浏览器说这是跨站请求就拒绝。
//
// 被拦的具体形状是 <img src="http://127.0.0.1:PORT/api/report.md"> 与一次
// fetch(..., {mode:'no-cors'})：两者都不触发预检、不需要 CORS 许可，Host 还是回环的，
// 而 Content-Type 那道锁管不到 GET。Sec-Fetch-Site 由浏览器填、页面脚本改不了它
// （头名在 forbidden header name 名单里），所以它是这一层唯一可信的输入。
//
// 反向对照同样重要：没有这个头的请求（curl、脚本、不支持它的旧浏览器）必须照常放行——
// 这一层拦的是浏览器里的第三方页面，不是本机进程，把它写成"必须带这个头"会让整个 M1 的
// 命令行用法一夜之间失效。
func TestCrossSiteRequestsAreRejected(t *testing.T) {
	srv, db := newTestServer(t)
	for _, target := range []struct{ method, path string }{
		{http.MethodGet, "/api/report.md"},
		{http.MethodGet, "/api/requests"},
		{http.MethodGet, "/api/findings"},
		{http.MethodGet, "/"},
		{http.MethodPost, "/api/import"},
	} {
		req := httptest.NewRequest(target.method, target.path, strings.NewReader(rawImportBody))
		req.Host = testHost
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		if target.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with Sec-Fetch-Site: cross-site -> %d, want 403; body = %s",
				target.method, target.path, rec.Code, rec.Body.String())
		}
		if msg := errorMessage(t, rec); !strings.Contains(msg, "cross-site") {
			t.Fatalf("%s %s: the refusal must name the reason, got %q", target.method, target.path, msg)
		}
	}
	// 一次跨站导出不被允许，也就不可能在库里留下任何东西（A2 的另一半：导出本身也不写）。
	var runs int
	if err := db.QueryRow(`SELECT COUNT(*) FROM run`).Scan(&runs); err != nil {
		t.Fatalf("count run rows: %v", err)
	}
	if runs != 0 {
		t.Fatalf("rejected cross-site requests left %d run row(s) behind", runs)
	}

	// 反向对照：同源、同站、浏览器明确说"不是导航来的"，以及完全没有这个头（curl）。
	for _, site := range []string{"same-origin", "same-site", "none", ""} {
		req := httptest.NewRequest(http.MethodGet, "/api/requests", nil)
		req.Host = testHost
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("Sec-Fetch-Site %q -> %d, want 200; body = %s", site, rec.Code, rec.Body.String())
		}
	}
}

// TestMuxSynthesizedResponsesAreGuarded ServeMux 自己合成的响应（301 补斜杠、301 路径清理、
// 404、400）根本不进 handler，所以边界必须在外层：allowed(mux) 让它们同样先过 Host 校验。
// 否则"该拦的都拦了"就退化成一张需要人工维护的清单，下一个新路由忘了写 allow 就是静默放行。
//
// 每一条都用 **origin-form** 的 request-target 构造（不再借 absolute-form 的绝对 URL 来
// 触发补斜杠/清理）：absolute-form 现在被 guard 的 0 号判据直接拒绝，那样测到的是那条判据，
// 而不是"mux 合成的响应在不在边界之内"。
func TestMuxSynthesizedResponsesAreGuarded(t *testing.T) {
	srv, _ := newTestServer(t)
	cases := []struct {
		name   string
		method string
		target string
	}{
		{"trailing-slash redirect", http.MethodGet, "/static"},
		{"repeated-slash redirect", http.MethodGet, "//api/requests"},
		{"dot-segment redirect", http.MethodGet, "/api/./import"},
		{"options to the page", http.MethodOptions, "/"},
		{"unregistered path", http.MethodGet, "/not-registered"},
	}
	for _, c := range cases {
		rec := rawTargetRequest(t, srv, c.method, c.target, "evil.example")
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s (%s %s) with Host evil.example -> %d, want 403 (a mux-synthesized response must not escape the guard); body = %s",
				c.name, c.method, c.target, rec.Code, rec.Body.String())
			continue
		}
		// 断言 403 的 JSON body：没有 body 的 403 和"碰巧也是 4xx"的其它响应必须分得开。
		if body := rec.Body.String(); !strings.Contains(body, "evil.example") {
			t.Errorf("%s: body = %q, want it to name the rejected host", c.name, body)
		}
	}

	// 反向对照：同一个 mux，回环 Host 下正常路径必须还是 200。
	// （"首页 / "现在是 302 到 /projects，所以这里取那张真页面；guard 对 302 的拦阻由上面
	// 那组 evil.example 的用例证明——mux 自己合成的重定向也在守卫之内。）
	if rec := send(t, srv, http.MethodGet, "/projects", testHost, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("GET /projects with a loopback Host -> %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

// rawTargetRequest 按**线上形态**构造一个请求：RequestURI 是原样的 origin-form target，
// URL 由 ParseRequestURI 解析。httptest.NewRequest 对相对 target 会走 URL 解析（"//x" 会被
// 当成 scheme 相对地址），测不到 ServeMux 看到的那个形状。
func rawTargetRequest(t *testing.T, srv *Server, method, target, host string) *httptest.ResponseRecorder {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatalf("ParseRequestURI(%q): %v", target, err)
	}
	req := &http.Request{
		Method:     method,
		URL:        u,
		RequestURI: target,
		Host:       host,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		RemoteAddr: "127.0.0.1:12345",
	}
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}
