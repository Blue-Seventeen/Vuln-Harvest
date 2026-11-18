package httpapi

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// newTestRegistry 在一个临时数据目录里建注册表（含默认项目），返回它和默认项目的库。
//
// 多库布局之后"一个测试服务器"对应的是一个**数据目录**，不是一个 *sql.DB：所有项目内端点
// 都要经 Registry.OpenProjectDB 找库。tests 仍然可以直接拿默认项目的句柄做断言（它们测的是
// 默认项目上的行为），但任何"建了 A/B 两个项目"的用例必须用各自的句柄。
func newTestRegistry(t *testing.T) (*store.Registry, *sql.DB) {
	t.Helper()
	dir := t.TempDir()
	registry, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("open the project registry: %v", err)
	}
	t.Cleanup(func() { registry.Close() })
	id, err := registry.DefaultProjectID()
	if err != nil {
		t.Fatalf("default project id: %v", err)
	}
	if id == 0 {
		t.Fatal("OpenRegistry created a registry without a default project")
	}
	db, err := registry.OpenProjectDB(id)
	if err != nil {
		t.Fatalf("open the default project database: %v", err)
	}
	return registry, db
}

// testHost 是测试用的回环 Host。guard 对所有请求校验 Host 必须是回环名字/地址
// （防 DNS rebinding），而 httptest.NewRequest 对相对 target 会把 Host 填成
// "example.com"，所以每个请求都必须显式覆盖它——不覆盖就等于在测"外站 Host 被拒"。
const testHost = "127.0.0.1:18080"

// newTestServer 构造一个带内置 secret 分析器的服务，返回 db 供测试直接查默认项目库断言。
func newTestServer(t *testing.T) (*Server, *sql.DB) {
	t.Helper()
	registry, db := newTestRegistry(t)
	return New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer())), db
}

func postJSON(t *testing.T, srv *Server, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	return sendJSON(t, srv, http.MethodPost, path, payload)
}

// sendJSON 按任意方法发一个 JSON 请求。PATCH/DELETE 现在也有 body（编辑/删除项目），
// 而 guard 对它们同样要求 application/json——所以这三个发请求的 helper 共用这一条路径。
func sendJSON(t *testing.T, srv *Server, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(payload); err != nil {
		t.Fatalf("encode payload for %s: %v", path, err)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

func patchJSON(t *testing.T, srv *Server, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	return sendJSON(t, srv, http.MethodPatch, path, payload)
}

func deleteJSON(t *testing.T, srv *Server, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	return sendJSON(t, srv, http.MethodDelete, path, payload)
}

func getPath(t *testing.T, srv *Server, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = testHost
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// importResponse 是 POST /api/import 的响应体。Parser 让调用方看见这段输入被哪一种解析器
// 读懂（"raw" 或 "curl"）——两种形态的证据形状不同，猜错会让人对比错东西。ProjectID 是
// 这条请求**实际落进**的项目：界面据此证明"导入成功"真的发生在当前打开的那个项目里。
type importResponse struct {
	RequestID int64  `json:"request_id"`
	RunID     int64  `json:"run_id"`
	ProjectID int64  `json:"project_id"`
	Merged    bool   `json:"merged"`
	Parser    string `json:"parser"`
}

// mustImport 导入一条请求；非 200 直接失败，响应体原样带进失败信息。
func mustImport(t *testing.T, srv *Server, payload map[string]any) importResponse {
	t.Helper()
	rec := postJSON(t, srv, "/api/import", payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("import code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got importResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode import response %q: %v", rec.Body.String(), err)
	}
	if got.RequestID == 0 {
		t.Fatalf("import returned no request_id: %s", rec.Body.String())
	}
	return got
}

func TestImportEndpointCreatesRequest(t *testing.T) {
	srv := mustServer(t)
	body := `{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"}`
	req := httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(body))
	req.Host = testHost
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"request_id"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

// 首页是**项目管理**：/ 302 到 /projects。项目维度之后"首页"不再是一张工作台，而是一个
// 选择入口——没有一个项目在上下文里时，工作台那六页没有意义。
func TestIndexRedirectsToProjects(t *testing.T) {
	srv := mustServer(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = testHost
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("GET / = %d, want 302", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/projects" {
		t.Fatalf("GET / Location = %q, want /projects", loc)
	}
	home := getPath(t, srv, "/projects")
	if home.Code != http.StatusOK {
		t.Fatalf("GET /projects = %d", home.Code)
	}
	if !strings.Contains(home.Body.String(), "<html") {
		t.Fatal("want html page")
	}
}

// 静态页必须从内嵌 FS 里取得到：文件服务器按前缀原样服务，所以路径是 /static/<name>.html。
func TestStaticPagesAreServedFromEmbeddedFS(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/static/requests.html", "/static/findings.html"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "<html") {
			t.Fatalf("%s is not an html page: %s", path, rec.Body.String())
		}
	}
}

func TestUnknownPathIsNotFound(t *testing.T) {
	srv, _ := newTestServer(t)
	if rec := getPath(t, srv, "/nope"); rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestImportRejectsNonPost(t *testing.T) {
	srv, _ := newTestServer(t)
	if rec := getPath(t, srv, "/api/import"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
}

// analyze 的成功路径：响应体里带私钥块 → secret 分析器至少给出一条结论。
func TestAnalyzeEndpointReportsSecretFindings(t *testing.T) {
	srv, _ := newTestServer(t)
	imp := mustImport(t, srv, map[string]any{
		"raw":         "GET /leak HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"resp_status": 200,
		"resp_body":   "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
	})

	rec := postJSON(t, srv, "/api/analyze", map[string]any{
		"request_id": imp.RequestID,
		"analyzer":   "secret",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("analyze code = %d, body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Count   int `json:"count"`
		Results []struct {
			Analyzer string `json:"analyzer"`
			Title    string `json:"title"`
		} `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode analyze response %q: %v", rec.Body.String(), err)
	}
	if out.Count < 1 {
		t.Fatalf("count = %d, want >= 1; body = %s", out.Count, rec.Body.String())
	}
	if len(out.Results) != out.Count {
		t.Fatalf("len(results) = %d but count = %d", len(out.Results), out.Count)
	}

	// 结论必须真的落库：findings 列表里能看到它。
	findings := getPath(t, srv, "/api/findings")
	if findings.Code != http.StatusOK {
		t.Fatalf("findings code = %d, body = %s", findings.Code, findings.Body.String())
	}
	if !strings.Contains(findings.Body.String(), `"analyzer":"secret"`) {
		t.Fatalf("findings body should contain the secret finding: %s", findings.Body.String())
	}
}

// analyze 的失败路径：未知分析器必须是带 error 字段的非 2xx，而不是 {"count":0}。
func TestAnalyzeEndpointUnknownAnalyzerIsAnError(t *testing.T) {
	srv, _ := newTestServer(t)
	imp := mustImport(t, srv, map[string]any{
		"raw": "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})

	rec := postJSON(t, srv, "/api/analyze", map[string]any{
		"request_id": imp.RequestID,
		"analyzer":   "does-not-exist",
	})
	if rec.Code < 400 || rec.Code >= 600 {
		t.Fatalf("code = %d, want a non-2xx error; body = %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode error response %q: %v", rec.Body.String(), err)
	}
	if !strings.Contains(out.Error, "does-not-exist") {
		t.Fatalf("error = %q, want it to name the analyzer", out.Error)
	}
}

// 一次导入的分析里“请求不存在”必须是 404，不是 500：调用方的 request_id 错了。
func TestAnalyzeEndpointMissingRequestIsNotFound(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := postJSON(t, srv, "/api/analyze", map[string]any{
		"request_id": 424242,
		"analyzer":   "secret",
	})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("code = %d, want 404; body = %s", rec.Code, rec.Body.String())
	}
}

// 一个进程一个 session run：多次导入全部落在同一个 run_id 下（否则按 run 汇总的报告只会剩最后一次导入），
// 同一请求第二次导入走合并而不是在别的 run 下再开一行。
func TestSessionRunIsStableAcrossImports(t *testing.T) {
	srv, db := newTestServer(t)
	rawA := "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
	rawB := "GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"

	first := mustImport(t, srv, map[string]any{"raw": rawA})
	second := mustImport(t, srv, map[string]any{"raw": rawA, "source": "replay"})
	third := mustImport(t, srv, map[string]any{"raw": rawB})

	for name, imp := range map[string]importResponse{"first": first, "second": second, "third": third} {
		if imp.RunID != first.RunID {
			t.Fatalf("%s import run_id = %d, want %d (one session run per process)", name, imp.RunID, first.RunID)
		}
	}
	if second.Merged != true {
		t.Fatalf("second import of the same request should be merged, got merged=%v", second.Merged)
	}
	if third.Merged {
		t.Fatalf("a different request must not be merged, got merged=%v", third.Merged)
	}

	var distinctRuns, rows int
	if err := db.QueryRow(`SELECT COUNT(DISTINCT run_id) FROM request`).Scan(&distinctRuns); err != nil {
		t.Fatalf("count distinct run_id: %v", err)
	}
	if distinctRuns != 1 {
		t.Fatalf("COUNT(DISTINCT run_id) = %d, want 1", distinctRuns)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&rows); err != nil {
		t.Fatalf("count request: %v", err)
	}
	if rows != 2 {
		t.Fatalf("request rows = %d, want 2 (one merged row + one new)", rows)
	}
}

// 响应证据按“字段是否出现”判定，而不是“是否非空”：抓到一个空响应体也是一次观测，
// 而“这次没抓到响应体”是另一件事（库里是 NULL）。
//
// 断言走 SQL 的 IS NULL / length，而不是扫进 []byte 再看 nil：零长 BLOB 扫进 []byte
// 得到的是 nil（实测），Go 这一层分辨不出“空”与“没有”，但库里的区别是真的存在，
// 下游 store 的合并语义正是靠这个区别工作的。
func TestImportAppliesResponseEvidence(t *testing.T) {
	srv, db := newTestServer(t)
	withEmptyBody := mustImport(t, srv, map[string]any{
		"raw":         "GET /empty HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"resp_status": 204,
		"resp_body":   "",
	})
	withoutBody := mustImport(t, srv, map[string]any{
		"raw": "GET /nobody HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})

	var status, isNull, length int
	if err := db.QueryRow(
		`SELECT resp_status, resp_body IS NULL, length(resp_body) FROM request WHERE id=?`,
		withEmptyBody.RequestID,
	).Scan(&status, &isNull, &length); err != nil {
		t.Fatalf("load request %d: %v", withEmptyBody.RequestID, err)
	}
	if status != 204 {
		t.Fatalf("resp_status = %d, want 204", status)
	}
	if isNull != 0 {
		t.Fatal("resp_body is NULL for an explicitly empty body; want an empty (non-NULL) blob")
	}
	if length != 0 {
		t.Fatalf("length(resp_body) = %d, want 0", length)
	}

	if err := db.QueryRow(
		`SELECT resp_status, resp_body IS NULL FROM request WHERE id=?`,
		withoutBody.RequestID,
	).Scan(&status, &isNull); err != nil {
		t.Fatalf("load request %d: %v", withoutBody.RequestID, err)
	}
	if status != 0 || isNull != 1 {
		t.Fatalf("request without response evidence: status = %d, resp_body IS NULL = %d; want 0 and 1", status, isNull)
	}
}

// 报告的入口：v0.1 的验收标准是"能导出一份 Markdown 报告"，所以必须有一个 URL 拿得到它。
// 这里同时钉住导出的是**最近一批**（store.LatestRunID 的 MAX(id)）：导入的那条请求与分析出的
// 结论都在正文里，而不是一篇空报告。注意它不再"等于本进程的 session run"——导出是只读的，
// 不以本进程是否建过批次为前提（这条曾经是 sessionRun，wave 2 的 A2 改掉了）。
func TestReportMarkdownEndpointExportsSessionRun(t *testing.T) {
	srv, _ := newTestServer(t)
	imp := mustImport(t, srv, map[string]any{
		"raw":         "GET /leak HTTP/1.1\r\nHost: example.com\r\n\r\n",
		"resp_status": 200,
		"resp_body":   "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
	})
	if rec := postJSON(t, srv, "/api/analyze", map[string]any{
		"request_id": imp.RequestID,
		"analyzer":   "secret",
	}); rec.Code != http.StatusOK {
		t.Fatalf("analyze code = %d, body = %s", rec.Code, rec.Body.String())
	}

	got := getPath(t, srv, "/api/report.md")
	if got.Code != http.StatusOK {
		t.Fatalf("report code = %d, body = %s", got.Code, got.Body.String())
	}
	if ct := got.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("Content-Type = %q, want text/markdown; charset=utf-8", ct)
	}
	body := got.Body.String()
	for _, want := range []string{"# 渗透测试报告", "## 资产概览", "## 发现清单", "example.com", "私钥块"} {
		if !strings.Contains(body, want) {
			t.Fatalf("report body missing %q:\n%s", want, body)
		}
	}
}

// 什么都没导入就去点"导出"，也必须拿到 200 和一篇把"没有"说清楚的报告：
// 这是用户拿到链接后最先走到的路径，不能是 404/500。
//
// 同时钉住 A2 的另一半：**导出不创建任何东西**。以前这个端点调 sessionRun("")，它会 INSERT
// 一条 run——于是一个跨站 `<img src=.../api/report.md>` 就能在库里留下一个空白批次，而本进程
// 会把它记成"我的批次"，之后每次导入都挂在它下面（报告的种子值从此永远是"未指定"）。
// 断言是"导出前后 run 行数都是 0"，不是"响应里没有批次 id"。
func TestReportMarkdownOnFreshServerIsAnEmptyReport(t *testing.T) {
	srv, db := newTestServer(t)
	got := getPath(t, srv, "/api/report.md")
	if got.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", got.Code, got.Body.String())
	}
	// 先断言"什么都没写"：这是这条用例存在的理由，也是改动回退时最先该红的那一条。
	var runs int
	if err := db.QueryRow(`SELECT COUNT(*) FROM run`).Scan(&runs); err != nil {
		t.Fatalf("count run rows: %v", err)
	}
	if runs != 0 {
		t.Fatalf("GET /api/report.md created %d run row(s); an export must not create anything", runs)
	}
	for _, want := range []string{
		"## 资产概览", "本批次未采集到请求。", "本批次未产出发现。",
		"这个数据库里还没有任何采集批次", "导出动作本身不会创建批次",
	} {
		if !strings.Contains(got.Body.String(), want) {
			t.Fatalf("empty report missing %q:\n%s", want, got.Body.String())
		}
	}

	// 再取一次也一样：导出是可重复的只读动作，越取越多就是写。
	if rec := getPath(t, srv, "/api/report.md"); rec.Code != http.StatusOK {
		t.Fatalf("second export code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM run`).Scan(&runs); err != nil {
		t.Fatalf("count run rows: %v", err)
	}
	if runs != 0 {
		t.Fatalf("a second export brought the run count to %d", runs)
	}
}

// 导出的证据响应不许被浏览器缓存，也不许被嗅探类型：落进磁盘缓存的那一份跑到了 purge
// 够不着的地方，而响应体里有目标控制的字节。
func TestReportAndListResponsesAreNoStore(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/api/report.md", "/api/requests", "/api/findings"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s code = %d, body = %s", path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s Cache-Control = %q, want no-store", path, got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s X-Content-Type-Options = %q, want nosniff", path, got)
		}
	}
}

// 报告是只读导出：非 GET 一律 405，而不是让它落进"看起来成功了"的分支。
func TestReportMarkdownRejectsNonGet(t *testing.T) {
	srv, _ := newTestServer(t)
	if rec := postJSON(t, srv, "/api/report.md", map[string]any{}); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("code = %d, want 405; body = %s", rec.Code, rec.Body.String())
	}
}

// 导出失败必须是"非 2xx + JSON error"，不能是一篇空报告，也不能是空 200：
// 一篇空报告和"这个批次没有结论"在读者眼里完全一样，那是报告唯一不许说错的谎。
//
// 强制失败的办法：导入一次（库里现在有一个批次），然后关掉库。handler 先问
// store.LatestRunID，那一步就死在读库上——正是 lists.go 里那条分支。它与"库里没有批次"
// 必须分得开：前者是故障，后者是一份说清"没有"的报告。
func TestReportMarkdownExportFailureIsAnError(t *testing.T) {
	srv, db := newTestServer(t)
	mustImport(t, srv, map[string]any{
		"raw": "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
	})
	if err := db.Close(); err != nil {
		t.Fatalf("close db: %v", err)
	}

	rec := getPath(t, srv, "/api/report.md")
	if rec.Code < 400 || rec.Code >= 600 {
		t.Fatalf("code = %d, want a non-2xx error; body = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("error body is not JSON (%q): %v", rec.Body.String(), err)
	}
	if !strings.Contains(out.Error, "latest run id") && !strings.Contains(out.Error, "default project") {
		t.Fatalf("error = %q, want it to name the step that failed", out.Error)
	}
}

// 报告导出页必须有一个真能下载的链接：没有入口的生成器不算交付。
//
// 它以前查的是首页（那时首页就是导出入口）。现在导出有自己的页面（/p/{id}/report），链接就在
// 那里，而且 href 在 HTML 里写死为 /api/report.md——JS 只负责把 ?project= 与 ?run= 补上去。
// 写死是刻意的：一个由脚本注入 href 的下载按钮，在脚本失败时就是一个点不动的按钮。
func TestReportPageOffersTheDownload(t *testing.T) {
	srv, _ := newTestServer(t)
	body := getPath(t, srv, "/p/1/report").Body.String()
	if !strings.Contains(body, `href="/api/report.md"`) {
		t.Fatalf("the report page has no link to /api/report.md:\n%s", body)
	}
	if !strings.Contains(body, "下载 Markdown") {
		t.Fatalf("the report page's download link has no user-visible label:\n%s", body)
	}
	// 预览必须在一个 sandbox 的 iframe 里：报告正文里每一个字都可能来自被扫目标。
	if !strings.Contains(body, `sandbox=""`) || !strings.Contains(body, `id="preview"`) {
		t.Fatalf("the report preview must live in a sandboxed iframe:\n%s", body)
	}
}
