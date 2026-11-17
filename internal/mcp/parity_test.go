package mcp

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpapi"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件是 W3-1 那条硬约束的证据：**同一个动作只有一份实现**。
//
// `POST /api/import` 与 `ingest.request` 调的都是 pipeline.Ingest，`POST /api/analyze` 与
// `analyze.run` 调的都是 pipeline.RunOne。这条用例不满足于"两个门都能用"——它把同一批输入
// 分别从两个门送进去，然后逐列比较两个库里存下来的行、逐个比较解析/合并结果与错误文本。
//
// 为什么必须是逐列比较：一个"看起来一样"的旁路实现（例如 MCP 里直接 ParseRaw +
// InsertOrMergeRequest）在 happy path 下产出的行与 pipeline.Ingest 完全相同，只有加上
// curl 回退、_b64 逐字节通道、scheme 声明、merge 计数与"两种证据形态同时给"的歧义错误之后，
// 两条路才会分开。这也是验收里那个变异的判据：让 MCP 绕过 pipeline.Ingest，这条用例必须红。
//
// 一条同类用例是 internal/httpapi 的导入用例：它们从 HTTP 那一侧把每条规则钉死；这里钉的是
// "两侧是同一份"。

// newPair 造两个互相独立、都已迁移的空库：一个给 HTTP 门，一个给 MCP 门。
func newPair(t *testing.T) (httpDB, mcpDB *sql.DB) {
	t.Helper()
	open := func() *sql.DB {
		db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { db.Close() })
		if err := store.Migrate(db); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		return db
	}
	return open(), open()
}

// httpImport 走真实的 HTTP 路由（含 guard）发一次导入，返回状态码与响应正文。
func httpImport(t *testing.T, srv *httpapi.Server, payload map[string]any) (int, string) {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode the import payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/import", bytes.NewReader(body))
	req.Host = "127.0.0.1:18080" // guard 要求回环 Host（防 DNS rebinding）
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// mcpCall 在工具层调用一个工具（与 tools/call 之后的那一段完全同一条路径）。
func mcpCall(t *testing.T, db *sql.DB, name string, args map[string]any) (string, error) {
	t.Helper()
	tl, ok := findTool(name)
	if !ok {
		t.Fatalf("tool %q is not registered", name)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("encode the tool arguments: %v", err)
	}
	return tl.Run(Deps{DB: db, Reg: analyzer.NewRegistry(analyzer.NewSecretAnalyzer())}, raw)
}

// errorOf 从 HTTP 的错误正文里取出 error 字段。
func errorOf(t *testing.T, body string) string {
	t.Helper()
	var out struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("the import error body is not JSON (%q): %v", body, err)
	}
	if out.Error == "" {
		t.Fatalf("the import error body carries no message: %q", body)
	}
	return out.Error
}

// ingestResult 是两个门都要返回的形状（pipeline.IngestResult 的 JSON）。
type ingestResult struct {
	RequestID int64  `json:"request_id"`
	RunID     int64  `json:"run_id"`
	Merged    bool   `json:"merged"`
	Parser    string `json:"parser"`
}

// decodeIngestResult 要求正文就是这个形状。
func decodeIngestResult(t *testing.T, body string) ingestResult {
	t.Helper()
	var out ingestResult
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("the ingest result is not {request_id, run_id, merged, parser}: %v\n%s", err, body)
	}
	if out.RequestID == 0 || out.RunID == 0 || out.Parser == "" {
		t.Fatalf("the ingest result is missing a field: %s", body)
	}
	return out
}

// requestRows / findingRows 把整张表的每一列都拍成字符串，用来逐列比较两个库。
//
// 列集合是**显式**的，只去掉 first_seen/last_seen（finding 里是 created_at/updated_at）：
// 那几列是落库时取的墙上时间（秒级），两个门是先后跑的，秒数本来就可以不同——把"两次运行的
// 时钟"当成"两份实现"的判据只会造出一条会偶发变红的用例。它们各自的规则（首次观测保留
// first_seen、每次观测刷新 last_seen）由 store 的合并用例守着。
//
// 其余列一个不漏：旁路实现最容易在"它没想到要写的列"上露馅（raw_ref、scheme_captured、
// dedup_key、hit_count）。[]any 扫出来之后用 %v 打，nil（NULL）与空切片（零长 BLOB）因此
// 仍然可区分。
var (
	requestColumns = []string{"id", "run_id", "source", "method", "scheme", "scheme_captured",
		"host_key", "path", "query_keys", "url_raw", "request_line", "req_headers", "req_body",
		"resp_status", "resp_headers", "resp_body", "dedup_key", "hit_count", "raw_ref"}
	findingColumns = []string{"id", "run_id", "request_id", "analyzer", "title", "verdict",
		"confidence", "severity", "detail"}
)

func requestRows(t *testing.T, db *sql.DB) []string {
	t.Helper()
	return allRows(t, db, `SELECT `+strings.Join(requestColumns, ", ")+` FROM request ORDER BY id`)
}

func findingRows(t *testing.T, db *sql.DB) []string {
	t.Helper()
	return allRows(t, db, `SELECT `+strings.Join(findingColumns, ", ")+` FROM finding ORDER BY id`)
}

// timestampsPresent 断言那两列确实被写进去了（它们是唯一被排除在逐列比较之外的列）。
func timestampsPresent(t *testing.T, db *sql.DB) {
	t.Helper()
	rows, err := db.Query(`SELECT first_seen, last_seen FROM request`)
	if err != nil {
		t.Fatalf("query timestamps: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var first, last string
		if err := rows.Scan(&first, &last); err != nil {
			t.Fatalf("scan timestamps: %v", err)
		}
		if first == "" || last == "" {
			t.Fatalf("first_seen/last_seen = %q/%q, want both written", first, last)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate timestamps: %v", err)
	}
}

// runRows 只比较 run 的种子与存在性：started_at 是墙钟时间。
func runRows(t *testing.T, db *sql.DB) []string {
	t.Helper()
	return allRows(t, db, `SELECT id, seed_kind, seed_value, status FROM run ORDER BY id`)
}

func allRows(t *testing.T, db *sql.DB, query string) []string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatalf("query %q: %v", query, err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatalf("columns of %q: %v", query, err)
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatalf("scan %q: %v", query, err)
		}
		out = append(out, fmt.Sprintf("%v", vals))
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate %q: %v", query, err)
	}
	return out
}

// TestHTTPImportAndMCPIngestStoreTheSameRows 是那条硬约束的判据。
//
// 每个用例都在两个**互相独立**的库上各跑一遍（HTTP 一次、MCP 一次），要求：
//   - 两个门给出的结果（request_id / run_id / merged / parser）逐字段相同；
//   - 存下来的行（request 全表、run 的种子）逐列相同；
//   - 失败用例里两个门的错误**逐字**相同，而且两个库都还是空的（被拒的导入不落任何行，
//     也不留下一条空批次）。
func TestHTTPImportAndMCPIngestStoreTheSameRows(t *testing.T) {
	const rawA = "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
	cases := []struct {
		name  string
		in    map[string]any
		times int
		bad   bool
	}{
		{
			name:  "raw packet with response evidence",
			in:    map[string]any{"raw": rawA, "resp_status": 200, "resp_body": "hello"},
			times: 1,
		},
		{
			name: "curl command (the parse fallback)",
			in: map[string]any{"raw": "curl -X POST https://example.com/api -H 'Content-Type: application/json' " +
				`-d '{"a":1}'`},
			times: 1,
		},
		{
			name:  "base64 evidence (byte-exact, not valid UTF-8)",
			in:    map[string]any{"raw": rawA, "resp_status": 200, "resp_body_b64": "//5B", "resp_headers_b64": "/v5B"},
			times: 1,
		},
		{
			name:  "declared scheme on an origin-form target",
			in:    map[string]any{"raw": "GET /secure HTTP/1.1\r\nHost: example.com:443\r\n\r\n", "scheme": "https"},
			times: 1,
		},
		{
			name:  "the same request twice merges instead of inserting",
			in:    map[string]any{"raw": "GET /dup HTTP/1.1\r\nHost: example.com\r\n\r\n"},
			times: 2,
		},
		{
			name:  "both evidence forms for one field",
			in:    map[string]any{"raw": rawA, "resp_body": "abc", "resp_body_b64": "YWJj"},
			times: 1,
			bad:   true,
		},
		{
			name:  "scheme that contradicts the captured target",
			in:    map[string]any{"raw": "GET https://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n", "scheme": "http"},
			times: 1,
			bad:   true,
		},
		{
			name:  "unreadable input",
			in:    map[string]any{"raw": "some notes from a paste"},
			times: 1,
			bad:   true,
		},
		{
			name:  "invalid base64",
			in:    map[string]any{"raw": rawA, "resp_body_b64": "not*base64"},
			times: 1,
			bad:   true,
		},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			httpDB, mcpDB := newPair(t)
			srv := httpapi.New(httpDB, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

			for i := 0; i < c.times; i++ {
				code, body := httpImport(t, srv, c.in)
				text, mcpErr := mcpCall(t, mcpDB, "ingest.request", c.in)

				if c.bad {
					if code != http.StatusBadRequest {
						t.Fatalf("round %d: HTTP import = %d (%s), want 400", i, code, body)
					}
					if mcpErr == nil {
						t.Fatalf("round %d: ingest.request accepted input the HTTP import rejected; it returned %s", i, text)
					}
					// 错误文本来自同一个函数，所以必须逐字相同：一份措辞漂移就说明有第二份实现。
					if got, want := mcpErr.Error(), errorOf(t, body); got != want {
						t.Fatalf("round %d: the two doors report different reasons:\n MCP: %s\nHTTP: %s", i, got, want)
					}
					if rows := requestRows(t, httpDB); len(rows) != 0 {
						t.Fatalf("round %d: the rejected HTTP import wrote %d request row(s): %v", i, len(rows), rows)
					}
					if rows := requestRows(t, mcpDB); len(rows) != 0 {
						t.Fatalf("round %d: the rejected MCP ingest wrote %d request row(s): %v", i, len(rows), rows)
					}
					if rows := runRows(t, httpDB); len(rows) != 0 {
						t.Fatalf("round %d: a rejected input created a run: %v", i, rows)
					}
					continue
				}

				if code != http.StatusOK {
					t.Fatalf("round %d: HTTP import = %d (%s)", i, code, body)
				}
				if mcpErr != nil {
					t.Fatalf("round %d: ingest.request failed while the HTTP import succeeded: %v", i, mcpErr)
				}
				httpRes := decodeIngestResult(t, body)
				mcpRes := decodeIngestResult(t, text)
				if httpRes != mcpRes {
					t.Fatalf("round %d: the two doors disagree about the outcome:\nHTTP: %+v\n MCP: %+v", i, httpRes, mcpRes)
				}
			}

			// 行级别：请求全表逐列相同，run 的种子也相同（两边都是"最近一批 / 没有就建"）。
			if got, want := requestRows(t, mcpDB), requestRows(t, httpDB); !equalStrings(got, want) {
				t.Fatalf("the stored request rows differ between the two doors:\nHTTP:\n%s\nMCP:\n%s",
					strings.Join(want, "\n"), strings.Join(got, "\n"))
			}
			timestampsPresent(t, httpDB)
			timestampsPresent(t, mcpDB)
			if got, want := runRows(t, mcpDB), runRows(t, httpDB); !equalStrings(got, want) {
				t.Fatalf("the runs differ between the two doors:\nHTTP: %v\nMCP: %v", want, got)
			}
		})
	}
}

// TestHTTPAnalyzeAndMCPAnalyzeRunTheSameAnalyzer 钉住第二个门：分析。
//
// 两个门各在自己的库上导入同一条带私钥块的响应，然后各分析一次。要求：返回的形状（count 与
// 每条结果）相同、finding 全表逐列相同。再各分析一次，要求两侧都只更新同一行——幂等规则
// （(request_id, analyzer, title)）是 pipeline.RunOne 的，不是哪个 transport 的。
func TestHTTPAnalyzeAndMCPAnalyzeRunTheSameAnalyzer(t *testing.T) {
	const raw = "GET /leak HTTP/1.1\r\nHost: example.com\r\n\r\n"
	const body = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"
	in := map[string]any{"raw": raw, "resp_status": 200, "resp_body": body}

	httpDB, mcpDB := newPair(t)
	srv := httpapi.New(httpDB, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

	code, resp := httpImport(t, srv, in)
	if code != http.StatusOK {
		t.Fatalf("HTTP import = %d (%s)", code, resp)
	}
	httpReq := decodeIngestResult(t, resp).RequestID
	mcpText, err := mcpCall(t, mcpDB, "ingest.request", in)
	if err != nil {
		t.Fatalf("ingest.request: %v", err)
	}
	mcpReq := decodeIngestResult(t, mcpText).RequestID

	httpAnalyze := func() string {
		payload, _ := json.Marshal(map[string]any{"request_id": httpReq, "analyzer": "secret"})
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader(payload))
		req.Host = "127.0.0.1:18080"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/analyze = %d (%s)", rec.Code, rec.Body.String())
		}
		return rec.Body.String()
	}
	mcpAnalyze := func() string {
		text, err := mcpCall(t, mcpDB, "analyze.run", map[string]any{"request_id": mcpReq, "analyzer": "secret"})
		if err != nil {
			t.Fatalf("analyze.run: %v", err)
		}
		return text
	}

	// 两个门的响应必须能编成同一个 JSON 值（键名与顺序都由 pipeline.AnalyzeResponse 决定）。
	var first struct {
		Count   int `json:"count"`
		Results []struct {
			Analyzer string `json:"analyzer"`
			Title    string `json:"title"`
			Severity string `json:"severity"`
		} `json:"results"`
	}
	httpBody := httpAnalyze()
	if err := json.Unmarshal([]byte(httpBody), &first); err != nil {
		t.Fatalf("the HTTP analyze response is not {count, results}: %v\n%s", err, httpBody)
	}
	if first.Count < 1 || len(first.Results) != first.Count {
		t.Fatalf("the fixture produced no findings, so the parity below would be vacuous: %s", httpBody)
	}
	if got := mcpAnalyze(); !sameJSON(t, got, httpBody) {
		t.Fatalf("the two doors return different analyze results:\nHTTP: %s\n MCP: %s", httpBody, got)
	}
	if got, want := findingRows(t, mcpDB), findingRows(t, httpDB); !equalStrings(got, want) {
		t.Fatalf("the stored findings differ between the two doors:\nHTTP:\n%s\nMCP:\n%s",
			strings.Join(want, "\n"), strings.Join(got, "\n"))
	}

	// 第二次：两个门都只更新同一行（幂等键在 pipeline.RunOne 里）。
	httpSecond := httpAnalyze()
	if got := mcpAnalyze(); !sameJSON(t, got, httpSecond) {
		t.Fatalf("the second run differs between the doors:\nHTTP: %s\n MCP: %s", httpSecond, got)
	}
	if rows := findingRows(t, httpDB); len(rows) != first.Count {
		t.Fatalf("re-running the analyzer through HTTP produced %d rows, want %d", len(rows), first.Count)
	}
	if rows := findingRows(t, mcpDB); len(rows) != first.Count {
		t.Fatalf("re-running the analyzer through MCP produced %d rows, want %d", len(rows), first.Count)
	}
}

// sameJSON 报告两段 JSON 是否表示同一个值（MCP 的正文是缩进过的，HTTP 的没有）。
func sameJSON(t *testing.T, a, b string) bool {
	t.Helper()
	var va, vb any
	if err := json.Unmarshal([]byte(a), &va); err != nil {
		t.Fatalf("MCP text is not JSON: %v\n%s", err, a)
	}
	if err := json.Unmarshal([]byte(b), &vb); err != nil {
		t.Fatalf("HTTP body is not JSON: %v\n%s", err, b)
	}
	return fmt.Sprintf("%v", va) == fmt.Sprintf("%v", vb)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
