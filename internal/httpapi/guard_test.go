package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
func TestReadsRejectForeignHost(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/api/requests", "/api/findings", "/api/analyzers", "/", "/static/index.html"} {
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

// 每一个改状态的端点都要自己过 guard，不能靠"别的端点已经拦了"。
func TestEveryPostEndpointIsGuarded(t *testing.T) {
	srv, db := newTestServer(t)
	mustImport(t, srv, map[string]any{
		"raw": "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})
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
	if n := countRequests(t, db); n != 1 {
		t.Fatalf("request rows = %d after the rejected posts, want 1 (only the seed import)", n)
	}
}

// 回环的几种写法都必须被接受，否则操作者换个地址访问就被自己的工具挡住。
func TestLoopbackHostVariantsAreAccepted(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, host := range []string{
		"127.0.0.1:18080", "127.0.0.1", "127.0.0.2:18080", "localhost:18080",
		"LOCALHOST:18080", "localhost", "[::1]:18080", "[::1]",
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
func TestNoCORSGrant(t *testing.T) {
	srv, _ := newTestServer(t)
	recs := []*httptest.ResponseRecorder{
		send(t, srv, http.MethodGet, "/api/requests", testHost, "", ""),
		send(t, srv, http.MethodGet, "/api/requests", "evil.example", "", ""),
		send(t, srv, http.MethodPost, "/api/import", testHost, "text/plain", rawImportBody),
	}
	for i, rec := range recs {
		for _, h := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials"} {
			if v := rec.Header().Get(h); v != "" {
				t.Fatalf("response %d carries %s: %q; this server must never grant CORS", i, h, v)
			}
		}
	}
}
