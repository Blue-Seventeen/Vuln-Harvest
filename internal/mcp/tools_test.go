package mcp

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件的用例全部在**工具层**直接调用（不经过一行 JSON-RPC）：这是"工具层可以独立于
// 协议被调用与测试"这条组织要求的证据。协议层的形状由 server_test.go 负责。

// fixtureTS 是直写 finding 时用的时间戳，与库里的写法一致（UTC RFC3339 秒级）。
const fixtureTS = "2026-11-16T00:00:00Z"

// newDB 开一个空的、已迁移的库：有表，但一个 run 都没有。
// 表结构走生产路径的 store.Migrate，所以这里查不到的列在生产上也查不到。
func newDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// 注册在 TempDir 之后 → LIFO 先跑，句柄关掉再做目录清理（Windows 上顺序反了就删不掉）。
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

// seedRun 建一个采集批次，返回它的 id（新库里依次是 1、2……）。
func seedRun(t *testing.T, db *sql.DB, seedValue string) int64 {
	t.Helper()
	id, err := store.EnsureRun(db, "session", seedValue)
	if err != nil {
		t.Fatalf("create run %q: %v", seedValue, err)
	}
	return id
}

// seedRequest 走生产的落库路径写一条请求（去重键、绝对 URL 校验都参与）。
func seedRequest(t *testing.T, db *sql.DB, runID int64, host, path string) int64 {
	t.Helper()
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: path,
		URLRaw: "http://" + host + path,
	}
	id, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline")
	if err != nil {
		t.Fatalf("insert request %s%s: %v", host, path, err)
	}
	return id
}

// seedFinding 直写一条 finding。工具是只读的，不存在"让它经过分析器产出结论"的路径，
// 所以直写就是这里唯一如实的构造方式（与报告层的用例同一手法）。
func seedFinding(t *testing.T, db *sql.DB, runID, requestID int64, severity, title, verdict, analyzer, detail string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		runID, requestID, analyzer, title, verdict, 60, severity, detail, fixtureTS, fixtureTS,
	)
	if err != nil {
		t.Fatalf("insert finding %q: %v", title, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("finding id of %q: %v", title, err)
	}
	return id
}

// assetJSON / findingJSON 是工具正文的期望形状。用结构体而不是 map 解码，是为了让
// "字段名写错了"当场变成零值，而不是悄悄少一个键。
type assetJSON struct {
	HostKey  string `json:"host_key"`
	Requests int64  `json:"requests"`
}

type findingJSON struct {
	ID       int64  `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Verdict  string `json:"verdict"`
	Analyzer string `json:"analyzer"`
	HostKey  string `json:"host_key"`
	Path     string `json:"path"`
	Detail   string `json:"detail"`
}

// runToolText 在工具层调用一个工具，返回正文或错误。args 为空串表示不给 arguments。
func runToolText(t *testing.T, db *sql.DB, name, args string) (string, error) {
	t.Helper()
	tl, ok := findTool(name)
	if !ok {
		t.Fatalf("tool %q is not registered", name)
	}
	var raw json.RawMessage
	if args != "" {
		raw = json.RawMessage(args)
	}
	return tl.Run(db, raw)
}

// mustRunTool 要求工具成功，返回正文。
func mustRunTool(t *testing.T, db *sql.DB, name, args string) string {
	t.Helper()
	text, err := runToolText(t, db, name, args)
	if err != nil {
		t.Fatalf("%s(%s): unexpected tool error: %v", name, args, err)
	}
	return text
}

func decodeAssets(t *testing.T, text string) []assetJSON {
	t.Helper()
	var out []assetJSON
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("the tool text is not a JSON array of assets: %v\n%s", err, text)
	}
	return out
}

func decodeFindings(t *testing.T, text string) []findingJSON {
	t.Helper()
	var out []findingJSON
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("the tool text is not a JSON array of findings: %v\n%s", err, text)
	}
	return out
}

// TestToolListIsExactlyTheThreeToolNames 钉死工具的名字与"参数全可选"。
//
// 名字是协议：改成别的写法，客户端里的提示词与人对工具的直觉都会跟着坏掉，
// 而且不会有任何编译错误提醒。
func TestToolListIsExactlyTheThreeToolNames(t *testing.T) {
	want := []string{"query.assets", "query.findings", "report.export"}
	defs := toolDefinitions()
	got := make([]string, 0, len(defs))
	for _, d := range defs {
		name, ok := d["name"].(string)
		if !ok {
			t.Fatalf("a tool definition has no string name: %+v", d)
		}
		got = append(got, name)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("tools/list = %v, want exactly %v", got, want)
	}
	for _, d := range defs {
		schema, ok := d["inputSchema"].(map[string]any)
		if !ok {
			t.Errorf("%v: inputSchema is not an object: %+v", d["name"], d["inputSchema"])
			continue
		}
		if schema["type"] != "object" {
			t.Errorf("%v: inputSchema.type = %v, want \"object\"", d["name"], schema["type"])
		}
		// 三个工具的参数（run_id / severity）全部可选，所以 schema 里不该出现 required。
		if _, has := schema["required"]; has {
			t.Errorf("%v: every argument is optional, so inputSchema must not list required: %v", d["name"], schema["required"])
		}
		if props, ok := schema["properties"].(map[string]any); !ok || len(props) == 0 {
			t.Errorf("%v: inputSchema has no properties: %+v", d["name"], schema["properties"])
		}
	}
}

// TestToolDescriptionsStateTheDefaultRunAndReadOnly 把两条"诚实性"要求钉在描述里：
// 省略 run_id 会读到哪一批、以及这些工具不会改任何东西。
//
// 描述是模型唯一能读到的说明。少了默认批次，模型会把"最近一批"当成"全部数据"；
// 少了只读，模型会以为自己能改库。两句话都是承重的，不是文案。
func TestToolDescriptionsStateTheDefaultRunAndReadOnly(t *testing.T) {
	for _, d := range toolDefinitions() {
		desc, _ := d["description"].(string)
		if desc == "" {
			t.Fatalf("%v has no description", d["name"])
		}
		lower := strings.ToLower(desc)
		for _, want := range []string{"read-only", "most recent run"} {
			if !strings.Contains(lower, want) {
				t.Errorf("description of %v must contain %q, got:\n%s", d["name"], want, desc)
			}
		}
	}
}

// TestQueryAssetsGroupsByHostAndSortsByHostKey 钉死 JSON 形状与分组/排序：
// 主机 b 先落库、a 后落库，输出必须是 a 在前（按 host_key 排序，不按插入顺序）。
func TestQueryAssetsGroupsByHostAndSortsByHostKey(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "b.example", "/1")
	seedRequest(t, db, run, "a.example", "/1")
	seedRequest(t, db, run, "a.example", "/2")

	got := mustRunTool(t, db, "query.assets", `{}`)
	const want = "[\n" +
		"  {\n    \"host_key\": \"a.example\",\n    \"requests\": 2\n  },\n" +
		"  {\n    \"host_key\": \"b.example\",\n    \"requests\": 1\n  }\n" +
		"]"
	if got != want {
		t.Fatalf("query.assets =\n%s\nwant\n%s", got, want)
	}
}

// TestQueryAssetsAgreesWithTheReportAssetTable 是 MCP 存在的理由：AI 看到的与人看到的一致。
// 把报告正文里资产表的行解析出来，逐行与工具的 JSON 对照——不是"两边都查了 request 表"，
// 而是两个渲染结果对得上。
func TestQueryAssetsAgreesWithTheReportAssetTable(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "b.example", "/x")
	seedRequest(t, db, run, "a.example", "/x")
	seedRequest(t, db, run, "a.example", "/y")

	assets := decodeAssets(t, mustRunTool(t, db, "query.assets", `{}`))
	if len(assets) != 2 {
		t.Fatalf("want 2 assets, got %+v", assets)
	}
	md, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}
	rows := assetTableRows(t, md)
	if len(rows) != 2 {
		t.Fatalf("the report's asset table has %d rows, want 2:\n%s", len(rows), md)
	}
	if !slices.Equal(assets, rows) {
		t.Fatalf("query.assets = %+v but the report's asset table says %+v", assets, rows)
	}
}

// assetTableRows 从报告正文的资产表里读出 (主机, 请求数) 序列。
// 只认两列都是"主机 + 整数"的行，于是表头与分隔行自动跳过。
func assetTableRows(t *testing.T, md string) []assetJSON {
	t.Helper()
	start := strings.Index(md, "## 资产概览")
	if start < 0 {
		t.Fatalf("the report has no asset section:\n%s", md)
	}
	var rows []assetJSON
	for _, line := range strings.Split(md[start:], "\n") {
		if strings.HasPrefix(line, "## 发现清单") {
			break
		}
		cells := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
		if len(cells) != 2 {
			continue
		}
		n, err := strconv.Atoi(strings.TrimSpace(cells[1]))
		if err != nil {
			continue
		}
		rows = append(rows, assetJSON{HostKey: strings.TrimSpace(cells[0]), Requests: int64(n)})
	}
	return rows
}

// TestQueryFindingsFiltersBySeverityAndOrdersByRank 一次钉三件事：
// 严重度降序（不是字典序、不是 id 序）、同档按 id 升序、以及 severity 过滤。
func TestQueryFindingsFiltersBySeverityAndOrdersByRank(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "Info", "info one", "suspected", "secret", "d-info")
	critical := seedFinding(t, db, run, req, "Critical", "critical one", "suspected", "secret", "d-critical")
	seedFinding(t, db, run, req, "Medium", "medium one", "confirmed", "secret", "d-medium")
	unknown := seedFinding(t, db, run, req, "", "unknown one", "false_positive", "secret", "d-unknown")

	all := decodeFindings(t, mustRunTool(t, db, "query.findings", `{}`))
	wantOrder := []string{"critical one", "medium one", "info one", "unknown one"}
	gotOrder := make([]string, 0, len(all))
	for _, f := range all {
		gotOrder = append(gotOrder, f.Title)
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("query.findings order = %v, want %v (severity rank desc, then id asc)", gotOrder, wantOrder)
	}

	// 行里的每个字段都要对上：这些字段是模型判断"这条结论是什么、出自哪条请求"的全部依据。
	first := all[0]
	want := findingJSON{
		ID: critical, Severity: "Critical", Title: "critical one", Verdict: "suspected",
		Analyzer: "secret", HostKey: "a.example", Path: "/x", Detail: "d-critical",
	}
	if first != want {
		t.Fatalf("query.findings row = %+v, want %+v", first, want)
	}
	// 库里 severity 为空时，报告把它显示成 Unknown；这里必须同一口径，
	// 否则"AI 看到的 Severe 空格子"与"人看到的 Unknown"就是两件事。
	if all[3].Severity != "Unknown" || all[3].ID != unknown {
		t.Fatalf("an empty severity must be shown as Unknown (like the report), got %+v", all[3])
	}

	// severity 过滤：大小写与首尾空白都不影响判定。
	only := decodeFindings(t, mustRunTool(t, db, "query.findings", `{"severity":"  CrItIcAl "}`))
	if len(only) != 1 || only[0].ID != critical {
		t.Fatalf(`{"severity":"  CrItIcAl "} = %+v, want exactly the critical finding`, only)
	}
	// 空判定档用显示值过滤也能命中（过滤与显示同一口径）。
	if got := decodeFindings(t, mustRunTool(t, db, "query.findings", `{"severity":"unknown"}`)); len(got) != 1 || got[0].ID != unknown {
		t.Fatalf(`{"severity":"unknown"} = %+v, want exactly the unknown-severity finding`, got)
	}
	// 没有匹配项是"零条"，不是错误、也不是 null。
	if got := strings.TrimSpace(mustRunTool(t, db, "query.findings", `{"severity":"nonsense"}`)); got != "[]" {
		t.Fatalf(`{"severity":"nonsense"} = %q, want "[]"`, got)
	}
}

// TestQueryFindingsOrderMatchesTheReport 顺序必须与报告的发现表一致：两个读者看同一批结论，
// 看到的第一条不该是两条不同的结论。
func TestQueryFindingsOrderMatchesTheReport(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "Low", "low first-inserted", "suspected", "secret", "d")
	seedFinding(t, db, run, req, "High", "high second-inserted", "suspected", "secret", "d")
	seedFinding(t, db, run, req, "Info", "info third-inserted", "suspected", "secret", "d")

	findings := decodeFindings(t, mustRunTool(t, db, "query.findings", `{}`))
	md, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}
	prev := -1
	for _, f := range findings {
		at := strings.Index(md, f.Title)
		if at < 0 {
			t.Fatalf("the report does not contain the title %q:\n%s", f.Title, md)
		}
		if at <= prev {
			t.Fatalf("query.findings returns %v in a different order than the report's table:\n%s", findings, md)
		}
		prev = at
	}
}

// TestReportExportReturnsTheSameBytesAsTheReportPackage 报告工具不做任何二次加工：
// 逐字节等于 report.ExportMarkdown 的输出，所以"从 MCP 拿到的报告"与"从界面下载的报告"
// 是同一份文件。
func TestReportExportReturnsTheSameBytesAsTheReportPackage(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed-value")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "High", "有一个标题", "suspected", "secret", "细节 | 带表格字符")

	want, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}
	if want == "" {
		t.Fatal("report.ExportMarkdown returned nothing; the equality below would be vacuous")
	}
	if got := mustRunTool(t, db, "report.export", `{}`); got != want {
		t.Fatalf("report.export differs from report.ExportMarkdown:\n--- tool ---\n%q\n--- package ---\n%q", got, want)
	}
}

// TestRunIDOmittedReadsTheLatestRun 是运行范围的核心：MCP 是另一个进程，没有 HTTP 服务的
// session run，所以"省略 run_id"必须有一个写明了、可验证的默认（最近一批）。
// 两个批次都种上数据，才能区分"读到的是最新的"与"读到的只有第一批"。
func TestRunIDOmittedReadsTheLatestRun(t *testing.T) {
	db := newDB(t)
	older := seedRun(t, db, "seed-older")
	olderReq := seedRequest(t, db, older, "older.example", "/x")
	seedFinding(t, db, older, olderReq, "High", "older finding", "suspected", "secret", "d")

	newer := seedRun(t, db, "seed-newer")
	newerReq := seedRequest(t, db, newer, "newer.example", "/x")
	seedFinding(t, db, newer, newerReq, "High", "newer finding", "suspected", "secret", "d")
	if newer <= older {
		t.Fatalf("the fixture is broken: the second run (%d) must be the latest, first was %d", newer, older)
	}

	latest := decodeAssets(t, mustRunTool(t, db, "query.assets", `{}`))
	if len(latest) != 1 || latest[0].HostKey != "newer.example" {
		t.Fatalf("run_id omitted must read the most recent run %d, got %+v", newer, latest)
	}
	old := decodeAssets(t, mustRunTool(t, db, "query.assets", fmt.Sprintf(`{"run_id":%d}`, older)))
	if len(old) != 1 || old[0].HostKey != "older.example" {
		t.Fatalf(`{"run_id":%d} must read the older run, got %+v`, older, old)
	}

	// 三个工具遵守同一条默认规则。种子的字符串在报告头里是原样出现的（没有需要转义的字符），
	// 所以"报告里出现 seed-newer"就是"这份报告来自最新一批"的证据。
	if got := mustRunTool(t, db, "report.export", `{}`); !strings.Contains(got, "seed-newer") || strings.Contains(got, "seed-older") {
		t.Fatalf("report.export without run_id must export the most recent run, got:\n%s", got)
	}
	if got := mustRunTool(t, db, "report.export", fmt.Sprintf(`{"run_id":%d}`, older)); !strings.Contains(got, "seed-older") {
		t.Fatalf(`report.export({"run_id":%d}) must export the older run, got:\n%s`, older, got)
	}
	if got := decodeFindings(t, mustRunTool(t, db, "query.findings", `{}`)); len(got) != 1 || got[0].Title != "newer finding" {
		t.Fatalf("query.findings without run_id must read the most recent run, got %+v", got)
	}
}

// TestEmptyDatabaseIsAToolErrorThatNamesTheRemedy 库里一个 run 都没有时，三个工具都必须
// 报错并说清"先导入点什么"。返回空的成功结果是这里最坏的答案：模型会把它读成
// "这个库确实什么都没有"，而真相是"还没有人导入过"——它永远等不到数据，也永远不会问。
func TestEmptyDatabaseIsAToolErrorThatNamesTheRemedy(t *testing.T) {
	db := newDB(t) // 已迁移，但没有任何 run
	for _, name := range []string{"query.assets", "query.findings", "report.export"} {
		text, err := runToolText(t, db, name, `{}`)
		if err == nil {
			t.Fatalf("%s on an empty database returned %q, want an explicit error", name, text)
		}
		if !strings.Contains(err.Error(), "import") {
			t.Errorf("%s: the error must name the remedy (import something first), got %q", name, err)
		}
	}
}

// TestEmptyRunReturnsEmptyJSONArrayNotNull 有 run 但没有数据时是 []，不是 null：
// null 在模型眼里像"没有这个字段"，[] 才是"有，且为零"。
func TestEmptyRunReturnsEmptyJSONArrayNotNull(t *testing.T) {
	db := newDB(t)
	seedRun(t, db, "seed")
	for _, name := range []string{"query.assets", "query.findings"} {
		if got := strings.TrimSpace(mustRunTool(t, db, name, `{}`)); got != "[]" {
			t.Errorf("%s on a run with no data = %q, want \"[]\"", name, got)
		}
	}
}

// TestRunIDMustBeAnExistingRun 显式 run_id 的两种坏输入都要显式失败：
// 非正数（0 与负数）与不存在的批次。否则"查第 42 批"会静默给出空结果。
func TestRunIDMustBeAnExistingRun(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	cases := []struct{ args, want string }{
		{`{"run_id":0}`, "positive"},
		{`{"run_id":-3}`, "positive"},
		{`{"run_id":999}`, "does not exist"},
	}
	for _, c := range cases {
		_, err := runToolText(t, db, "query.assets", c.args)
		if err == nil {
			t.Errorf("query.assets(%s) accepted an unusable run_id; run %d is the only one", c.args, run)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("query.assets(%s) error = %q, want it to mention %q", c.args, err, c.want)
		}
	}
}

// TestBadArgumentTypesAreToolErrors 参数类型不对是"工具执行失败"，不是协议失败：
// 这里只断言工具层回了错误，信封形状（isError 而非 JSON-RPC error）由 server_test.go 钉。
func TestBadArgumentTypesAreToolErrors(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "a.example", "/x")
	cases := []struct{ name, args, field string }{
		{"query.findings", `{"severity":5}`, "severity"},
		{"query.assets", `{"run_id":"one"}`, "run_id"},
		{"report.export", `{"run_id":1.5}`, "run_id"},
	}
	for _, c := range cases {
		_, err := runToolText(t, db, c.name, c.args)
		if err == nil {
			t.Errorf("%s(%s) accepted a wrongly typed argument", c.name, c.args)
			continue
		}
		if !strings.Contains(err.Error(), c.field) {
			t.Errorf("%s(%s) error = %q, want it to name the offending field %q", c.name, c.args, err, c.field)
		}
	}
}

// TestUninitialisedDatabaseErrorNamesServe 一个只有文件、没有表的库（例如手工放进去的空文件）
// 不能把 "no such table: run" 原样丢给模型：那句话没有给出任何可执行的动作。
func TestUninitialisedDatabaseErrorNamesServe(t *testing.T) {
	// store.Open 会建出文件，但不会建表——这正是要拦的那种库。
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })

	_, err = runToolText(t, db, "query.assets", `{}`)
	if err == nil {
		t.Fatal("a database without tables must not answer a query")
	}
	if !strings.Contains(err.Error(), "vhk serve") {
		t.Errorf("the error must tell the operator to run `vhk serve` once, got %q", err)
	}
}
