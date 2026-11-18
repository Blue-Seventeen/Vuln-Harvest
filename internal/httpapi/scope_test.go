package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住界面这一轮新增的四个读端点：范围条（/api/scope）、请求详情（/api/requests/{id}）、
// 主机清单（/api/hosts）、报告预览（/api/report）。它们都是只读的，且都从 store 的同一批
// loader 取数——所以这里断言的是**响应里有什么**，不是"handler 被调到了"。
//
// 两个变异各有一条用例针对（见交付报告）：
//   - 把详情接口的某一列去掉 → TestRequestDetailReturnsEveryEvidenceColumn 红；
//   - 把状态 0 改回显示 "0" → internal/store 的 TestStatusTextMarksTheAbsentResponse 红，
//     而 TestRequestRowsCarryTheDisplayStatus 会红在"接了但没接上"那一类上。

// rawSeg 把一段字符串做成 httpreq.Raw（证据只能是输入缓冲区的切片）。
func rawSeg(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// TestRequestDetailReturnsEveryEvidenceColumn 是抽屉的数据契约。
//
// 六个证据列**逐列点名**：少一列（哪怕只是把 JSON 标签删掉）这条用例就会红，而页面那一格会
// 变成一个空的段落——没有任何东西会在页面上报错。
func TestRequestDetailReturnsEveryEvidenceColumn(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "detail")

	urlRaw := "/login?user=admin"
	reqLine := "POST /login?user=admin HTTP/1.1"
	reqHeaders := "Host: detail.example\r\nContent-Type: application/json\r\n"
	reqBody := `{"user":"admin","password":"hunter2"}`
	respHeaders := "Content-Type: application/json\r\n"
	respBody := `{"ok":true}`
	rec := httpreq.Record{
		Method:  "POST",
		Scheme:  "https",
		HostKey: "detail.example",
		Path:    "/login",
		URLRaw:  rawSeg(urlRaw),
		// 请求行与 url_raw 必须互相包含（store 的写路径会核对这一段）。
		RequestLine: rawSeg(reqLine),
		ReqHeaders:  rawSeg(reqHeaders),
		ReqBody:     rawSeg(reqBody),
		RespStatus:  200,
		RespHeaders: rawSeg(respHeaders),
		RespBody:    rawSeg(respBody),
	}
	id, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, store.RawRefInline)
	if err != nil {
		t.Fatalf("insert the request: %v", err)
	}
	seedFindingRow(t, db, runID, id, "High", "请求体中出现明文口令")

	resp := getPath(t, srv, fmt.Sprintf("/api/requests/%d", id))
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/requests/%d -> %d, body = %s", id, resp.Code, resp.Body.String())
	}
	var out struct {
		Request  map[string]any   `json:"request"`
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if out.Request == nil {
		t.Fatal("the detail response has no request object")
	}
	want := map[string]string{
		"url_raw":          urlRaw,
		"request_line":     reqLine,
		"req_headers":      reqHeaders,
		"req_body":         reqBody,
		"resp_headers":     respHeaders,
		"resp_body":        respBody,
		"method":           "POST",
		"host_key":         "detail.example",
		"path":             "/login",
		"source":           "import",
		"resp_status_text": "200",
	}
	for key, value := range want {
		got, ok := out.Request[key]
		if !ok {
			t.Fatalf("the detail response has no %q column; the drawer would show an empty block there", key)
		}
		if s, isString := got.(string); !isString || s != value {
			t.Fatalf("request.%s = %#v, want %q", key, got, value)
		}
	}
	if got := out.Request["resp_status"]; got != float64(200) {
		t.Fatalf("request.resp_status = %#v, want 200", got)
	}
	if got := out.Request["req_body_bytes"]; got != float64(len(reqBody)) {
		t.Fatalf("request.req_body_bytes = %#v, want %d", got, len(reqBody))
	}
	if len(out.Findings) != 1 {
		t.Fatalf("the detail response carries %d findings, want the one this request produced", len(out.Findings))
	}
	if out.Findings[0]["analyzer"] != "secret" {
		t.Fatalf("finding.analyzer = %#v, want secret (the drawer shows 规则出处 from it)", out.Findings[0]["analyzer"])
	}
}

// TestRequestDetailKeepsNullAndEmptyBodiesApart 确认 JSON 里 null 与 "" 是两个值：
// "没抓到"与"抓到了、是空的"是两件不同的事，抽屉里也该显示成两句不同的话。
func TestRequestDetailKeepsNullAndEmptyBodiesApart(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "null-vs-empty")

	bare := seedRequestRow(t, db, runID, "bare.example", "/no-response")
	resp := getPath(t, srv, fmt.Sprintf("/api/requests/%d", bare))
	if resp.Code != http.StatusOK {
		t.Fatalf("GET detail -> %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		Request map[string]any `json:"request"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if v, ok := out.Request["resp_body"]; !ok || v != nil {
		t.Fatalf("resp_body = %#v (present=%v), want JSON null for a request with no captured body", v, ok)
	}
	if out.Request["resp_status_text"] != "—" {
		t.Fatalf("resp_status_text = %#v, want \"—\" (0 is not a status code)", out.Request["resp_status_text"])
	}

	// 抓到了一个空体：非 nil 的 ""。
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "empty.example", Path: "/empty",
		URLRaw: rawSeg("/empty"), RespBody: rawSeg(""),
	}
	emptyID, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, store.RawRefInline)
	if err != nil {
		t.Fatalf("insert the empty-body request: %v", err)
	}
	resp = getPath(t, srv, fmt.Sprintf("/api/requests/%d", emptyID))
	if resp.Code != http.StatusOK {
		t.Fatalf("GET detail -> %d: %s", resp.Code, resp.Body.String())
	}
	out.Request = nil
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if v, ok := out.Request["resp_body"]; !ok || v != "" {
		t.Fatalf("resp_body = %#v (present=%v), want \"\" for an explicitly empty body", v, ok)
	}
}

// TestRequestDetailRejectsBadIDs 钉住两个状态码：坏参数是 400，不存在的请求是 404。
func TestRequestDetailRejectsBadIDs(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, c := range []struct {
		path string
		want int
	}{
		{"/api/requests/abc", http.StatusBadRequest},
		{"/api/requests/0", http.StatusBadRequest},
		// 负数能被 {id} 匹配到，于是它和 abc 一样是"参数不可能成立"（400），不是"没找到"。
		{"/api/requests/-3", http.StatusBadRequest},
		{"/api/requests/999999", http.StatusNotFound},
	} {
		resp := getPath(t, srv, c.path)
		if resp.Code != c.want {
			t.Errorf("GET %s -> %d, want %d (body %s)", c.path, resp.Code, c.want, resp.Body.String())
		}
	}
}

// TestScopeBarReportsProjectBatchesAndAuthorization 是范围条的数据契约。
func TestScopeBarReportsProjectBatchesAndAuthorization(t *testing.T) {
	srv, db := newTestServer(t)
	first := seedRunRow(t, db, "first")
	second := seedRunRow(t, db, "second")
	seedRequestRow(t, db, first, "a.example", "/a")
	seedRequestRow(t, db, first, "a.example", "/b")
	seedRequestRow(t, db, second, "c.example", "/c")

	type scopeJSON struct {
		Projects       []store.ProjectRow   `json:"projects"`
		CurrentProject int64                `json:"current_project"`
		Batches        []store.BatchRow     `json:"batches"`
		CurrentRun     int64                `json:"current_run"`
		Authorization  *store.Authorization `json:"authorization"`
		ScopeJSON      string               `json:"scope_json"`
		Warnings       []string             `json:"warnings"`
	}
	get := func(path string) scopeJSON {
		t.Helper()
		resp := getPath(t, srv, path)
		if resp.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", path, resp.Code, resp.Body.String())
		}
		var out scopeJSON
		if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}

	// 默认项目里没有授权数据：authorization 必须是 null，而不是"剩 0 天"。
	out := get("/api/scope")
	if len(out.Projects) != 1 || out.Projects[0].Name != store.DefaultProjectName {
		t.Fatalf("projects = %+v, want the single 默认项目", out.Projects)
	}
	if out.Projects[0].Batches != 2 {
		t.Fatalf(" project batches = %d, want 2", out.Projects[0].Batches)
	}
	if out.CurrentProject != out.Projects[0].ID {
		t.Fatalf("current_project = %d, want %d", out.CurrentProject, out.Projects[0].ID)
	}
	if len(out.Batches) != 2 || out.Batches[0].RunID != first || out.Batches[1].RunID != second {
		t.Fatalf("batches = %+v, want run ids %d then %d", out.Batches, first, second)
	}
	if out.Batches[0].Seq != 1 || out.Batches[1].Seq != 2 {
		t.Fatalf("batch seq = %d, %d; want 1, 2", out.Batches[0].Seq, out.Batches[1].Seq)
	}
	if out.Batches[0].Label != "第 1 批 · "+store.LocalDateText(out.Batches[0].StartedAt) {
		t.Fatalf("batch label = %q, want 第 N 批 · 日期", out.Batches[0].Label)
	}
	if out.CurrentRun != second {
		t.Fatalf("current_run = %d, want the latest batch %d", out.CurrentRun, second)
	}
	if out.Authorization != nil {
		t.Fatalf("authorization = %+v, want null: an empty scope_json must render as nothing, not 0 days", out.Authorization)
	}

	// 写入授权截止日之后：剩下 10 天（用本地日期算，避免测试自己再实现一遍日期逻辑）。
	until := time.Now().AddDate(0, 0, 10).Format("2006-01-02")
	if _, err := srv.registry.RegistryDB().Exec(`UPDATE project SET authorized_until=? WHERE id=?`, until, out.CurrentProject); err != nil {
		t.Fatalf("set authorized_until: %v", err)
	}
	out = get("/api/scope")
	if out.Authorization == nil {
		t.Fatalf("authorization is null although scope_json has authorized_until (scope_json=%q)", out.ScopeJSON)
	}
	if out.Authorization.Until != until || out.Authorization.DaysLeft != 10 {
		t.Fatalf("authorization = %+v, want until %s with 10 days left", out.Authorization, until)
	}
	if out.ScopeJSON == "" {
		t.Error("scope_json is not echoed back: 目标范围页要显示这一格里到底存着什么")
	}

	// ?run= 选批次。
	out = get(fmt.Sprintf("/api/scope?run=%d", first))
	if out.CurrentRun != first {
		t.Fatalf("current_run = %d with ?run=%d", out.CurrentRun, first)
	}
	// 别的项目的批次 / 不存在的批次：404。
	if resp := getPath(t, srv, "/api/scope?run=999999"); resp.Code != http.StatusNotFound {
		t.Errorf("GET /api/scope?run=999999 -> %d, want 404", resp.Code)
	}
	if resp := getPath(t, srv, "/api/scope?run=abc"); resp.Code != http.StatusBadRequest {
		t.Errorf("GET /api/scope?run=abc -> %d, want 400", resp.Code)
	}
}

// TestBadScopeJSONIsAWarningNotAnOutage 钉住"坏数据不影响打开页面"：scope_json 读不动时
// authorization 是 null，并带一条 warning，而不是 500。
func TestBadScopeJSONIsAWarningNotAnOutage(t *testing.T) {
	srv, db := newTestServer(t)
	seedRunRow(t, db, "x")
	if _, err := srv.registry.RegistryDB().Exec(`UPDATE project SET authorized_until='{oops' WHERE id=1`); err != nil {
		t.Fatalf("corrupt authorized_until: %v", err)
	}
	resp := getPath(t, srv, "/api/scope")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/scope -> %d, want 200 (a bad scope_json must not make the UI unreachable): %s",
			resp.Code, resp.Body.String())
	}
	var out struct {
		Authorization *store.Authorization `json:"authorization"`
		Warnings      []string             `json:"warnings"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.Authorization != nil {
		t.Fatalf("authorization = %+v, want null when scope_json cannot be parsed", out.Authorization)
	}
	if len(out.Warnings) == 0 {
		t.Fatal("no warning was reported for an unparseable scope_json")
	}
}

// TestListEndpointsSwitchWithTheRunParam 钉住"批次下拉真的会换数据"：换一批 = 换 ?run=，
// 三个列表端点都必须跟着换。
func TestListEndpointsSwitchWithTheRunParam(t *testing.T) {
	srv, db := newTestServer(t)
	first := seedRunRow(t, db, "first")
	second := seedRunRow(t, db, "second")
	seedRequestRow(t, db, first, "first.example", "/p1")
	seedRequestRow(t, db, second, "second.example", "/p2")
	seedFindingRow(t, db, second, seedRequestRow(t, db, second, "second.example", "/p3"), "High", "only in second")

	for _, c := range []struct {
		path string
		host string
	}{
		{fmt.Sprintf("/api/requests?run=%d", first), "first.example"},
		{"/api/requests", "second.example"}, // 缺省 = 该项目最新一批
	} {
		resp := getPath(t, srv, c.path)
		if resp.Code != http.StatusOK {
			t.Fatalf("GET %s -> %d: %s", c.path, resp.Code, resp.Body.String())
		}
		var page struct {
			RunID int64            `json:"run_id"`
			Items []map[string]any `json:"items"`
		}
		if err := json.Unmarshal(resp.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode %s: %v", c.path, err)
		}
		if len(page.Items) == 0 {
			t.Fatalf("GET %s returned no rows", c.path)
		}
		for _, item := range page.Items {
			if item["host"] != c.host {
				t.Fatalf("GET %s returned a row of host %v, want only %s (the run scope is not applied)",
					c.path, item["host"], c.host)
			}
		}
		if c.path == "/api/requests" && page.RunID != second {
			t.Fatalf("default run_id = %d, want the latest batch %d", page.RunID, second)
		}
	}

	// 发现清单同样按批次：第 1 批里没有发现。
	resp := getPath(t, srv, fmt.Sprintf("/api/findings?run=%d", first))
	if resp.Code != http.StatusOK {
		t.Fatalf("GET findings -> %d: %s", resp.Code, resp.Body.String())
	}
	var findings struct {
		Total int `json:"total"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &findings); err != nil {
		t.Fatalf("decode findings: %v", err)
	}
	if findings.Total != 0 {
		t.Fatalf("findings of the first batch = %d, want 0", findings.Total)
	}

	// 不存在的批次是 404，不是"这一批是空的"。
	if resp := getPath(t, srv, "/api/requests?run=999999"); resp.Code != http.StatusNotFound {
		t.Errorf("GET /api/requests?run=999999 -> %d, want 404", resp.Code)
	}
}

// TestHostsEndpointAndHostFilter 覆盖资产侦察页与它的那一跳：主机清单 + "看这台的请求"。
func TestHostsEndpointAndHostFilter(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "hosts")
	seedRequestRow(t, db, runID, "a.example", "/1")
	seedRequestRow(t, db, runID, "a.example", "/2")
	seedRequestRow(t, db, runID, "b.example", "/3")

	resp := getPath(t, srv, "/api/hosts")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/hosts -> %d: %s", resp.Code, resp.Body.String())
	}
	var page struct {
		RunID int64           `json:"run_id"`
		Items []store.HostRow `json:"items"`
		Total int             `json:"total"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode hosts: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0].HostKey != "a.example" || page.Items[0].Requests != 2 {
		t.Fatalf("hosts = %+v, want a.example(2) then b.example(1)", page.Items)
	}

	// 资产侦察页每一行的"看这台的请求"：/requests?host=a.example
	resp = getPath(t, srv, "/api/requests?host=a.example")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/requests?host=a.example -> %d: %s", resp.Code, resp.Body.String())
	}
	var filtered struct {
		Items []map[string]any `json:"items"`
		Total int              `json:"total"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &filtered); err != nil {
		t.Fatalf("decode filtered requests: %v", err)
	}
	if filtered.Total != 2 || len(filtered.Items) != 2 {
		t.Fatalf("filtered requests = %d rows (total %d), want the two a.example requests", len(filtered.Items), filtered.Total)
	}
	for _, item := range filtered.Items {
		if item["host"] != "a.example" {
			t.Fatalf("the host filter returned a row of %v", item["host"])
		}
	}
}

// TestReportPreviewRendersInsteadOfDumpingMarkdown 钉住"报告页给的是渲染结果，不是源码"。
//
// 判据有两条：HTML 里出现结构标签（并且没有 Markdown 源码形状），以及 MCP 连接信息里的工具名
// 与服务端注册表一致（五个，来自 mcp.ToolNames，不是手抄）。
func TestReportPreviewRendersInsteadOfDumpingMarkdown(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "report")
	req := seedRequestRow(t, db, runID, "report.example", "/r")
	seedFindingRow(t, db, runID, req, "High", "响应体中出现私钥块")

	resp := getPath(t, srv, "/api/report")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/report -> %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		RunID    int64  `json:"run_id"`
		Markdown string `json:"markdown"`
		HTML     string `json:"html"`
		MCP      struct {
			Command   string   `json:"command"`
			Transport string   `json:"transport"`
			Tools     []string `json:"tools"`
		} `json:"mcp"`
		TimeNote string `json:"time_note"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	if out.RunID != runID {
		t.Fatalf("run_id = %d, want %d", out.RunID, runID)
	}
	if !strings.Contains(out.Markdown, "# 渗透测试报告") {
		t.Fatalf("the markdown payload is empty or wrong: %q", out.Markdown)
	}
	if !strings.Contains(out.HTML, "<h1>渗透测试报告</h1>") {
		t.Fatalf("the preview html has no rendered heading:\n%s", out.HTML)
	}
	if strings.Contains(out.HTML, "| 严重度 |") || strings.Contains(out.HTML, "## 资产概览") {
		t.Fatalf("the preview still contains markdown source: the page would be showing its own input")
	}
	if !strings.Contains(out.HTML, "<table>") || !strings.Contains(out.HTML, "响应体中出现私钥块") {
		t.Fatalf("the preview does not contain the findings table:\n%s", out.HTML)
	}
	if strings.HasPrefix(out.HTML, "&lt;") {
		t.Fatalf("the preview looks like escaped source rather than a document")
	}
	if out.MCP.Command != "vhk mcp" || out.MCP.Transport != "stdio" {
		t.Fatalf("mcp info = %+v, want the vhk mcp stdio entry", out.MCP)
	}
	wantTools := []string{"ingest.request", "analyze.run", "query.assets", "query.findings", "report.export"}
	if len(out.MCP.Tools) != len(wantTools) {
		t.Fatalf("mcp tools = %v, want %v", out.MCP.Tools, wantTools)
	}
	for i, name := range wantTools {
		if out.MCP.Tools[i] != name {
			t.Fatalf("mcp tool #%d = %q, want %q", i, out.MCP.Tools[i], name)
		}
	}
	if out.TimeNote == "" {
		t.Error("the report response has no time_note: the preview shows UTC while the lists show local time")
	}
}

// TestReportPreviewOnAnEmptyDatabaseSaysSoInWords 钉住空库那一格：没有批次时渲染一份说清
// "没有"的报告，而不是 404、也不是把空 Markdown 当成"这一批没有结论"。
func TestReportPreviewOnAnEmptyDatabaseSaysSoInWords(t *testing.T) {
	srv, _ := newTestServer(t)
	resp := getPath(t, srv, "/api/report")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/report on an empty database -> %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		RunID int64  `json:"run_id"`
		HTML  string `json:"html"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out.RunID != 0 {
		t.Fatalf("run_id = %d, want 0 (there is no batch)", out.RunID)
	}
	if !strings.Contains(out.HTML, "没有") {
		t.Fatalf("the empty report does not say in words that there is nothing to export:\n%s", out.HTML)
	}
}

// TestUnknownPageIs404 钉住页面路由：清单之外的路径是 404，而不是一张空白页。
//
// 项目维度之后，"走错"多了三种形状，它们都必须是同一页 HUD 404：项目 id 不是数字、
// 项目不存在、页面名不在项目内那六页里。项目 id 不存在尤其不能渲染成"一个还没数据的项目"
// ——那会让人以为项目丢了。
func TestUnknownPageIs404(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{
		"/nope",
		"/static/missing.css",
		"/overview/extra",
		"/p/abc/requests", // 项目 id 不是数字
		"/p/0/requests",   // 项目 id 必须是正整数
		"/p/999/requests", // 项目不存在（默认项目是 id 1）
		"/p/1/nope",       // 页面名不在项目内那六页里
	} {
		if resp := getPath(t, srv, path); resp.Code != http.StatusNotFound {
			t.Errorf("GET %s -> %d, want 404", path, resp.Code)
		}
	}
	// 项目内页：默认项目（id 1）的请求记录必须真的能打开。
	page := getPath(t, srv, "/p/1/requests")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), `data-page="requests"`) {
		t.Fatalf("GET /p/1/requests -> %d, want the requests page", page.Code)
	}
}

// TestFindingsCarryTheChineseLabels 钉住"枚举不变、显示变中文"这条，两个读路径各测一次。
//
// 库里的枚举是 High / suspected（MCP、排序、既有数据都靠它），界面与报告要的是"高危 / 疑似"。
// 两个字段都必须在 JSON 里：severity 给样式与排序，severity_label 给人看。少一个字段，页面就
// 会显示成 "High" 或者一个空徽章——而这两件事都不会报错，只会看起来像"界面没做完"。
func TestFindingsCarryTheChineseLabels(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "labels")
	req := seedRequestRow(t, db, runID, "labels.example", "/x")
	seedFindingRow(t, db, runID, req, "High", "响应或请求中出现私钥块")

	resp := getPath(t, srv, "/api/findings")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/findings -> %d: %s", resp.Code, resp.Body.String())
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode findings: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("findings page has %d rows, want 1", len(page.Items))
	}
	if got := page.Items[0]["severity"]; got != "High" {
		t.Fatalf("severity = %#v, want the stored enum High (styles and sorting key off it)", got)
	}
	if got := page.Items[0]["severity_label"]; got != "高危" {
		t.Fatalf("severity_label = %#v, want 高危", got)
	}
	if got := page.Items[0]["verdict"]; got != "suspected" {
		t.Fatalf("verdict = %#v, want the stored enum suspected", got)
	}
	if got := page.Items[0]["verdict_label"]; got != "疑似" {
		t.Fatalf("verdict_label = %#v, want 疑似", got)
	}

	// 抽屉那条路径用的是另一个 loader（LoadFindingsOfRequest），必须给出同一对标签。
	resp = getPath(t, srv, fmt.Sprintf("/api/requests/%d", req))
	if resp.Code != http.StatusOK {
		t.Fatalf("GET detail -> %d: %s", resp.Code, resp.Body.String())
	}
	var detail struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if len(detail.Findings) != 1 {
		t.Fatalf("the drawer carries %d findings, want 1", len(detail.Findings))
	}
	if detail.Findings[0]["severity_label"] != "高危" || detail.Findings[0]["verdict_label"] != "疑似" {
		t.Fatalf("the drawer disagrees with the list: %+v", detail.Findings[0])
	}
}

// TestReportPreviewIsStyledAndInChinese 钉住报告预览这一刀。
//
// 三件事：
//   - 文档里必须有一份**自己的排版**（<style> 里有字体族与表格边框）——预览看起来要是交付物；
//   - 文档引用界面样式表（同一套变量），但只允许同源路径；
//   - 报告正文用中文标签（高危 / 疑似），不是库里的英文枚举。
func TestReportPreviewIsStyledAndInChinese(t *testing.T) {
	srv, db := newTestServer(t)
	runID := seedRunRow(t, db, "styled")
	req := seedRequestRow(t, db, runID, "styled.example", "/r")
	seedFindingRow(t, db, runID, req, "High", "响应体中出现私钥块")

	resp := getPath(t, srv, "/api/report")
	if resp.Code != http.StatusOK {
		t.Fatalf("GET /api/report -> %d: %s", resp.Code, resp.Body.String())
	}
	var out struct {
		HTML     string `json:"html"`
		Markdown string `json:"markdown"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode report: %v", err)
	}
	for _, want := range []string{
		`<link rel="stylesheet" href="/static/app.css">`, // 同一套变量
		"<style>",
		"font-family:", // 自带排版（没有它，iframe 里就是一页衬线裸文本）
		"border-collapse:collapse",
	} {
		if !strings.Contains(out.HTML, want) {
			t.Errorf("the preview document has no %q:\n%s", want, out.HTML)
		}
	}
	if strings.Contains(out.HTML, "<script") {
		t.Error("the preview document contains a <script>: it renders target-controlled text inside an iframe")
	}
	if !strings.Contains(out.HTML, "高危") || !strings.Contains(out.HTML, "疑似") {
		t.Errorf("the preview shows the raw enum instead of the Chinese labels:\n%s", out.HTML)
	}
	if strings.Contains(out.HTML, "| High |") || strings.Contains(out.Markdown, "| High |") {
		t.Error("the report still carries the raw severity enum")
	}
	// 报告头是算出来的，不是 run 上那三列死字段。
	for _, want := range []string{"请求数：1", "主机数：1", "发现数：1", "严重度分布：高危 1"} {
		if !strings.Contains(out.Markdown, want) {
			t.Errorf("the report header is missing %q:\n%s", want, out.Markdown)
		}
	}
	for _, dead := range []string{"种子类型", "种子值", "批次状态"} {
		if strings.Contains(out.Markdown, dead) {
			t.Errorf("the report still prints the dead run column %q:\n%s", dead, out.Markdown)
		}
	}
}
