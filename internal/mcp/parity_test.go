package mcp

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpapi"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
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

// newPair 造两个互相独立的库：一个给 HTTP 门（注册表里的默认项目库），一个给 MCP 门
// （单库夹具——MCP 层本身不感知多库布局，它只拿一个 *sql.DB）。
func newPair(t *testing.T) (httpDB, mcpDB *sql.DB, registry *store.Registry) {
	t.Helper()
	var err error
	registry, err = store.OpenRegistry(t.TempDir())
	if err != nil {
		t.Fatalf("open the project registry for the HTTP door: %v", err)
	}
	t.Cleanup(func() { registry.Close() })
	id, err := registry.DefaultProjectID()
	if err != nil {
		t.Fatalf("default project id: %v", err)
	}
	httpDB, err = registry.OpenProjectDB(id)
	if err != nil {
		t.Fatalf("open the default project database: %v", err)
	}

	mcpDB, err = store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { mcpDB.Close() })
	if err := store.Migrate(mcpDB); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return httpDB, mcpDB, registry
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
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("encode the tool arguments: %v", err)
	}
	return mcpCallRaw(t, db, name, string(raw))
}

// httpImportBody 把一段**正文原样**发到 /api/import。
//
// 存在的理由只有一个：`[]`、`"text"`、`123`、`null` 这些"是 JSON 但不是对象"的负载没法用
// map 编出来，而它们恰恰是"合法 JSON 被说成非法"那条缺陷的形状。
func httpImportBody(t *testing.T, srv *httpapi.Server, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(body))
	req.Host = "127.0.0.1:18080" // guard 要求回环 Host（防 DNS rebinding）
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// mcpCallRaw 用一段裸 arguments 调一个工具（与 tools/call 之后的那一段完全同一条路径）。
func mcpCallRaw(t *testing.T, db *sql.DB, name, raw string) (string, error) {
	t.Helper()
	tl, ok := findTool(name)
	if !ok {
		t.Fatalf("tool %q is not registered", name)
	}
	return tl.Run(Deps{DB: db, Reg: analyzer.NewRegistry(analyzer.NewSecretAnalyzer())}, json.RawMessage(raw))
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
//
// # 后半张表是"分歧形状"的输入，而不是又一批合法输入
//
// 只喂合法输入的一致性用例只能证明"在合法输入上一致"，而两个门的分歧恰好发生在边缘：
// 拼错的键、多一个字段、范围外的状态码、空的 raw、空白的分析器名。这些用例就是评审实测出
// 分歧的那几种形状——以前 HTTP 用裸 decoder（未知键被静默忽略，于是存下一条**没有响应证据**
// 的请求并返回 200），而 MCP 拒绝同一个负载。现在两个门解同一个结构、用同一个解码器，所以
// 这里断言的是"同一个判决 + 同一句话"，而不是"都能用"。
func TestHTTPImportAndMCPIngestStoreTheSameRows(t *testing.T) {
	const rawA = "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"
	cases := []struct {
		name string
		in   map[string]any
		body string // 非空时原样当正文发出（用来送"不是一个对象"这种负载）
		// wantSubstr 是拒绝文本里必须出现的一句话（空表示不额外要求）：形状错的那几条
		// 必须自己说出期望的形状，而不是退回一句笼统的"解不开"。
		wantSubstr string
		times      int
		bad        bool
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
			// 0 是"没抓到状态"的哨兵，必须照常被接受（与省略这个字段同效）。
			name:  "resp_status 0 (the \"not captured\" sentinel)",
			in:    map[string]any{"raw": rawA, "resp_status": 0},
			times: 1,
		},
		{
			// 上界之内（999）也要被接受：范围检查只该挡住"这不是一个状态码"。
			name:  "resp_status at the accepted upper bound",
			in:    map[string]any{"raw": rawA, "resp_status": 999},
			times: 1,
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
		// —— 分歧形状 ——
		{
			// 评审实测的那一条：resp_body_64 是 resp_body_b64 的拼写错误。以前 HTTP 回 200 并
			// 存下一条**没有响应证据**的请求，MCP 回 unknown argument。
			name:  "a misspelled evidence field",
			in:    map[string]any{"raw": rawA, "resp_body_64": "/v5B"},
			times: 1,
			bad:   true,
		},
		{
			// 以前 HTTP 的 DTO 有这个键、MCP 没有：同一个负载在一个门上成功、在另一个门上
			// unknown argument。现在它不在任何一边。
			name:  "a field that only one door used to accept",
			in:    map[string]any{"raw": rawA, "seed_value": "https://example.com"},
			times: 1,
			bad:   true,
		},
		{
			name:  "empty raw",
			in:    map[string]any{"raw": "   "},
			times: 1,
			bad:   true,
		},
		{
			name:  "no raw at all",
			in:    map[string]any{"source": "replay"},
			times: 1,
			bad:   true,
		},
		{
			name:  "resp_status below the HTTP range",
			in:    map[string]any{"raw": rawA, "resp_status": -7},
			times: 1,
			bad:   true,
		},
		{
			name:  "resp_status above the accepted range",
			in:    map[string]any{"raw": rawA, "resp_status": 1000},
			times: 1,
			bad:   true,
		},
		{
			name:  "a wrongly typed field",
			in:    map[string]any{"raw": rawA, "resp_status": "200"},
			times: 1,
			bad:   true,
		},
		// —— 形状不对：是合法的 JSON，但不是一个对象 ——
		//
		// 这一组以前落在"the input is not valid JSON"这一句里，而那是**假**的：`[]`、`"text"`、
		// `123`、`null` 都是合法 JSON。句子还带着 Go 的类型名（`json: cannot unmarshal array
		// into Go value of type pipeline.IngestInput`）。现在它们各自有自己的那句话，两扇门
		// 逐字相同；`null` 只能在这里认出来——encoding/json 把 null 解进结构体当作"没有变化、
		// 也不报错"，解完之后与 `{}` 分不开。
		{name: "an array instead of an object", body: `[]`, wantSubstr: "must be one JSON object, got an array", times: 1, bad: true},
		{name: "a string instead of an object", body: `"text"`, wantSubstr: "must be one JSON object, got a string", times: 1, bad: true},
		{name: "a number instead of an object", body: `123`, wantSubstr: "must be one JSON object, got a number", times: 1, bad: true},
		{name: "null instead of an object", body: `null`, wantSubstr: "must be one JSON object, got null", times: 1, bad: true},
		{
			// 第一个 JSON 值之后还有东西：json.Decoder 只解第一个、把剩下的静静丢掉，
			// 而"one JSON object"这句话不许它丢。
			name:       "two JSON objects in a row",
			body:       `{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"} {"raw":"GET /b HTTP/1.1\r\nHost: example.com\r\n\r\n"}`,
			wantSubstr: "there is more JSON after it",
			times:      1,
			bad:        true,
		},
		{
			// 真正的语法错：这一类才该说"不是合法 JSON"（与"是 JSON 但不是对象"分开）。
			name:       "text that is not JSON at all",
			body:       `{"raw": }`,
			wantSubstr: "not valid JSON",
			times:      1,
			bad:        true,
		},
	}

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			httpDB, mcpDB, registry := newPair(t)
			srv := httpapi.New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))
			payload := c.body
			if payload == "" {
				encoded, err := json.Marshal(c.in)
				if err != nil {
					t.Fatalf("encode the import payload: %v", err)
				}
				payload = string(encoded)
			}

			for i := 0; i < c.times; i++ {
				code, body := httpImportBody(t, srv, payload)
				text, mcpErr := mcpCallRaw(t, mcpDB, "ingest.request", payload)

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
					// 两个门**都**不许把 Go 的内部名字漏出来：这些字会进用户的日志和模型的上下文，
					// 而且它们既没说清期望什么形状，也没说清该改哪个字段。（"cannot unmarshal"这类
					// json 包的措辞属于同一类：改写过的消息里不该出现。）
					got := mcpErr.Error()
					for _, leak := range []string{"Go value", "Go struct field", "pipeline.", "cannot unmarshal"} {
						if strings.Contains(got, leak) {
							t.Fatalf("round %d: the refusal leaks Go internals (%q): %s", i, leak, got)
						}
					}
					if c.wantSubstr != "" && !strings.Contains(got, c.wantSubstr) {
						t.Fatalf("round %d: the refusal must say %q, got %q", i, c.wantSubstr, got)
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

	httpDB, mcpDB, registry := newPair(t)
	srv := httpapi.New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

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

	// httpAnalyzeRaw 发一次分析请求，把状态码与正文原样交回：错误类别（400 与"工具报错"）
	// 与错误文本都要能比较，而不只是"成功的响应一样"。
	httpAnalyzeRaw := func(requestID int64, analyzer string) (int, string) {
		payload, err := json.Marshal(map[string]any{"request_id": requestID, "analyzer": analyzer})
		if err != nil {
			t.Fatalf("encode the analyze payload: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, "/api/analyze", bytes.NewReader(payload))
		req.Host = "127.0.0.1:18080"
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.Handler.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}
	httpAnalyze := func() string {
		code, body := httpAnalyzeRaw(httpReq, "secret")
		if code != http.StatusOK {
			t.Fatalf("POST /api/analyze = %d (%s)", code, body)
		}
		return body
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

	// —— 名字的归一化：两个门都必须去首尾空白 ——
	//
	// 归一化在 pipeline.RunOne 里（唯一实现），所以 " secret " 在两个门上都是 secret。
	// 以前 MCP 自己 TrimSpace、HTTP 把原样交给注册表：同一个名字一个门成功、另一个门 400，
	// 而调用方看不出原因。
	code, paddedHTTP := httpAnalyzeRaw(httpReq, " secret ")
	if code != http.StatusOK {
		t.Fatalf("HTTP rejected the padded analyzer name (%d: %s): both doors trim it in RunOne", code, paddedHTTP)
	}
	paddedMCP, err := mcpCall(t, mcpDB, "analyze.run",
		map[string]any{"request_id": mcpReq, "analyzer": " secret "})
	if err != nil {
		t.Fatalf("analyze.run rejected the padded analyzer name: %v", err)
	}
	if !sameJSON(t, paddedMCP, paddedHTTP) {
		t.Fatalf("the two doors disagree about a padded analyzer name:\nHTTP: %s\n MCP: %s", paddedHTTP, paddedMCP)
	}

	// —— 坏参数：判决与错误文本都必须相同 ——
	//
	// 从错误里不该能看出这次调用走的是哪个门。参数校验只有一处（RunOne），所以两边的文本
	// 逐字相同；HTTP 用 400，MCP 用"工具执行失败"，两个都是"调用方传错了"这一类。
	for _, c := range []struct {
		name      string
		requestID int64
		analyzer  string
	}{
		{"an unknown analyzer", mcpReq, "nope"},
		{"a blank analyzer", mcpReq, "   "},
		{"a non-positive request id", 0, "secret"},
	} {
		code, body := httpAnalyzeRaw(c.requestID, c.analyzer)
		if code != http.StatusBadRequest {
			t.Fatalf("%s: HTTP = %d (%s), want 400", c.name, code, body)
		}
		_, mcpErr := mcpCall(t, mcpDB, "analyze.run",
			map[string]any{"request_id": c.requestID, "analyzer": c.analyzer})
		if mcpErr == nil {
			t.Fatalf("%s: analyze.run accepted what the HTTP door rejected", c.name)
		}
		if got, want := mcpErr.Error(), errorOf(t, body); got != want {
			t.Fatalf("%s: the two doors report different reasons:\n MCP: %s\nHTTP: %s", c.name, got, want)
		}
	}
}

// TestToolSchemasMatchTheSharedInputStructs 把"两个门的字段集合真的一样"钉到 schema 上。
//
// 解出来的字段集合由 pipeline.IngestInput / pipeline.AnalyzeRequest 决定（两个门都解这两个
// 结构），而 tools/list 对外公布的 properties 是手写的：两份清单漂开的结果是"客户端看不到
// 某个字段"或"schema 里有、解出来却报 unknown field"。这条用例逐名比较它们，并钉住
// ingest.request 的 required 只有 raw。
//
// 它挡的是评审发现的那一类：HTTP 的 DTO 多一个 seed_value，而 MCP 的 schema 没有——同一个
// 动作在两个门上接受的键不同，而没有任何机械检查会红。
func TestToolSchemasMatchTheSharedInputStructs(t *testing.T) {
	for _, c := range []struct {
		tool string
		dst  any
		want []string // required
	}{
		{"ingest.request", pipeline.IngestInput{}, []string{"raw"}},
		{"analyze.run", pipeline.AnalyzeRequest{}, []string{"request_id", "analyzer"}},
	} {
		tl, ok := findTool(c.tool)
		if !ok {
			t.Fatalf("tool %q is not registered", c.tool)
		}
		props, ok := tl.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("%s: the inputSchema has no properties", c.tool)
		}
		declared := make([]string, 0, len(props))
		for name := range props {
			declared = append(declared, name)
		}
		sort.Strings(declared)
		decoded := append([]string(nil), pipeline.JSONFieldNames(c.dst)...)
		sort.Strings(decoded)
		if !equalStrings(declared, decoded) {
			t.Fatalf("%s: tools/list declares %v but the decoder accepts %v; the two lists must be one list",
				c.tool, declared, decoded)
		}
		required, _ := tl.InputSchema["required"].([]string)
		if !equalStrings(required, c.want) {
			t.Fatalf("%s: required = %v, want %v", c.tool, required, c.want)
		}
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
