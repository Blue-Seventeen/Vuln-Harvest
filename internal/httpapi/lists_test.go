package httpapi

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住 W3-2 的两条要求：列表端点**按批次**取数（与报告、MCP 默认的那一批相同），
// 并且**诚实地报告截断**（total 是这一批真正的条数，不是 len(items)）。
//
// 两个变异各有一条用例针对：
//   - 去掉 run_id 过滤（回到"界面上两批、报告里一批"）→ TestListEndpointsAreRunScoped 红；
//   - 把 total 写成 len(items)（回到"LIMIT 200 当成总数"）→ TestListEndpointsReportTruncation 红。

// seedRunRow 直写一条 run（新库里依次是 1、2……）。
func seedRunRow(t *testing.T, db *sql.DB, seed string) int64 {
	t.Helper()
	id, err := store.EnsureRun(db, "session", seed)
	if err != nil {
		t.Fatalf("create run %q: %v", seed, err)
	}
	return id
}

// seedRequestRow 走生产的落库路径写一条请求。
func seedRequestRow(t *testing.T, db *sql.DB, runID int64, host, path string) int64 {
	t.Helper()
	raw := httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path))
	rec := httpreq.Record{Method: "GET", Scheme: "http", HostKey: host, Path: path, URLRaw: raw}
	id, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline")
	if err != nil {
		t.Fatalf("insert request %s%s: %v", host, path, err)
	}
	return id
}

// seedFindingRow 直写一条 finding（列表端点只读，不存在"让分析器产出结论"的路径）。
func seedFindingRow(t *testing.T, db *sql.DB, runID, requestID int64, severity, title string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		runID, requestID, "secret", title, "suspected", 60, severity, "d",
		"2026-11-16T00:00:00Z", "2026-11-16T00:00:00Z")
	if err != nil {
		t.Fatalf("insert finding %q: %v", title, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("finding id: %v", err)
	}
	return id
}

// decodeListPage 解一个列表端点的响应，并断言三个数都在。
func decodeListPage(t *testing.T, body []byte) (page struct {
	RunID     int64            `json:"run_id"`
	Items     []map[string]any `json:"items"`
	Total     int              `json:"total"`
	Truncated bool             `json:"truncated"`
}) {
	t.Helper()
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatalf("the list response is not {run_id, items, total, truncated}: %v\n%s", err, body)
	}
	if page.Items == nil {
		t.Fatalf("items is null, want [] (\"this run holds none\" is not \"this field is missing\"): %s", body)
	}
	return page
}

// TestListEndpointsAreRunScoped 是两个列表端点的范围判据。
//
// 库里有两批数据：旧批（older.example）与新批（newer.example）。报告与 MCP 默认读的都是
// "最近一批"（store.LatestRunID），所以界面也必须只显示那一批。以前这两个端点各写一条
// 不带 run_id 的 SELECT，于是重启一次之后界面上是两批、报告里只有一批：人看到 3 条发现，
// 交付的报告说「本批次未产出发现」。
func TestListEndpointsAreRunScoped(t *testing.T) {
	registry, db := newTestRegistry(t)
	older := seedRunRow(t, db, "older")
	oldReq := seedRequestRow(t, db, older, "older.example", "/old")
	seedFindingRow(t, db, older, oldReq, "High", "older finding")

	newer := seedRunRow(t, db, "newer")
	newReq := seedRequestRow(t, db, newer, "newer.example", "/new")
	seedFindingRow(t, db, newer, newReq, "Medium", "newer finding")

	srv := New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

	requests := decodeListPage(t, getPath(t, srv, "/api/requests").Body.Bytes())
	if requests.RunID != newer {
		t.Fatalf("run_id = %d, want the most recent run %d", requests.RunID, newer)
	}
	if len(requests.Items) != 1 || requests.Items[0]["host"] != "newer.example" {
		t.Fatalf("the request list shows rows outside the latest run: %+v", requests.Items)
	}
	if requests.Total != 1 {
		t.Fatalf("total = %d, want 1 (the latest run holds one request)", requests.Total)
	}

	findings := decodeListPage(t, getPath(t, srv, "/api/findings").Body.Bytes())
	if findings.RunID != newer {
		t.Fatalf("run_id = %d, want %d", findings.RunID, newer)
	}
	if len(findings.Items) != 1 || findings.Items[0]["title"] != "newer finding" {
		t.Fatalf("the finding list shows rows outside the latest run: %+v", findings.Items)
	}

	// 报告与界面必须是同一批：报告里出现 newer 的标题，不出现 older 的。
	report := getPath(t, srv, "/api/report.md").Body.String()
	if !strings.Contains(report, "newer finding") || strings.Contains(report, "older finding") {
		t.Fatalf("the report and the list endpoints disagree about which run is current:\n%s", report)
	}
}

// TestListEndpointsReportTruncation 是"total 不是 len(items)"的判据。
//
// 一个批次里放 ListLimit+5 条：响应必须说 items=200、total=205、truncated=true。变异
// （把 total 写成 len(items)）之后 total=200，而页面会重新开始把"显示出来的 200 条"当成
// 整批——"还有 5 条没显示"变成一句看不见的话。
func TestListEndpointsReportTruncation(t *testing.T) {
	registry, db := newTestRegistry(t)
	run := seedRunRow(t, db, "seed")
	const extra = 5
	want := store.ListLimit + extra
	req := seedRequestRow(t, db, run, "a.example", "/x")
	for i := 0; i < want; i++ {
		seedFindingRow(t, db, run, req, "High", fmt.Sprintf("finding %03d", i))
		seedRequestRow(t, db, run, "a.example", fmt.Sprintf("/r%03d", i))
	}

	srv := New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))
	// 两个端点各自的真实条数：请求比发现多一条（夹具先写了一条请求来挂发现）。
	for path, total := range map[string]int{
		"/api/findings": want,
		"/api/requests": want + 1,
	} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d (%s)", path, rec.Code, rec.Body.String())
		}
		page := decodeListPage(t, rec.Body.Bytes())
		if len(page.Items) != store.ListLimit {
			t.Fatalf("%s: items = %d, want the cap %d", path, len(page.Items), store.ListLimit)
		}
		if page.Total != total {
			t.Fatalf("%s: total = %d, want %d (the whole run, not the shown slice)", path, page.Total, total)
		}
		if !page.Truncated {
			t.Fatalf("%s: truncated = false, but %d of %d rows are not shown", path, total-len(page.Items), total)
		}
	}
}

// TestListEndpointsOnAnEmptyDatabaseAreEmptyPages 空库是"还没有导入"，不是一次失败：
// 0 条、run_id 0、不截断，也不是 500。
func TestListEndpointsOnAnEmptyDatabaseAreEmptyPages(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/api/requests", "/api/findings"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d (%s)", path, rec.Code, rec.Body.String())
		}
		page := decodeListPage(t, rec.Body.Bytes())
		if page.RunID != 0 || page.Total != 0 || len(page.Items) != 0 || page.Truncated {
			t.Fatalf("%s on a fresh database = %+v, want an empty page with run_id 0", path, page)
		}
	}
}

// TestListEndpointsUseTheSeverityVocabulary 钉住"严重度只有一个词汇表"在界面这一侧的样子。
//
// 库里 severity 为空时，报告写 Unknown、MCP 返回 Unknown，界面也必须返回 Unknown——而不是
// 一个空白格子（那是 wave 3 之前的形状：同一批结论在三个地方有三种显示）。
func TestListEndpointsUseTheSeverityVocabulary(t *testing.T) {
	registry, db := newTestRegistry(t)
	run := seedRunRow(t, db, "seed")
	req := seedRequestRow(t, db, run, "a.example", "/x")
	seedFindingRow(t, db, run, req, "", "no severity")
	seedFindingRow(t, db, run, req, "high", "lowercase severity")

	srv := New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))
	page := decodeListPage(t, getPath(t, srv, "/api/findings").Body.Bytes())
	if len(page.Items) != 2 {
		t.Fatalf("findings = %+v, want 2", page.Items)
	}
	// 顺序是"严重度降序，再按 id 升序"：high（大小写不影响档位）在前。
	if page.Items[0]["severity"] != "high" || page.Items[1]["severity"] != "Unknown" {
		t.Fatalf("severity display = %v / %v, want \"high\" then the shared Unknown vocabulary",
			page.Items[0]["severity"], page.Items[1]["severity"])
	}
}
