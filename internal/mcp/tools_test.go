package mcp

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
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

// rawText 把夹具里的字面字节包成证据：夹具本身就是"抓到的字节"（见 httpreq/evidence.go）。
func rawText(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// seedRequest 走生产的落库路径写一条请求（去重键、证据校验都参与）。
func seedRequest(t *testing.T, db *sql.DB, runID int64, host, path string) int64 {
	t.Helper()
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: path,
		URLRaw: rawText("http://" + host + path),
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
//
// Deps 里装了库与注册表：读工具只用前者，analyze.run 两个都要——这正是两个门共用的那份装配
// （cmd/vhk 的 runMCP 装的是同样的东西）。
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
	return tl.Run(Deps{DB: db, Reg: analyzer.NewRegistry(analyzer.NewSecretAnalyzer())}, raw)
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

// TestToolListIsExactlyTheFiveToolNames 钉死工具的名字、顺序与"谁能写"。
//
// 名字是协议：改成别的写法，客户端里的提示词与人对工具的直觉都会跟着坏掉，
// 而且不会有任何编译错误提醒。required 也是协议的一部分：写工具有必填参数（raw /
// request_id + analyzer），读工具一个都没有——一个空的 required 数组没有意义，
// 有的客户端还会把它当成"必须一个都不给"。
func TestToolListIsExactlyTheFiveToolNames(t *testing.T) {
	want := []string{"ingest.request", "analyze.run", "query.assets", "query.findings", "report.export"}
	// 每个工具必填的参数。读工具一个都不必填（省略 run_id 读最近一批）。
	required := map[string][]string{
		"ingest.request": {"raw"},
		"analyze.run":    {"request_id", "analyzer"},
	}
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
		name, _ := d["name"].(string)
		schema, ok := d["inputSchema"].(map[string]any)
		if !ok {
			t.Errorf("%v: inputSchema is not an object: %+v", name, d["inputSchema"])
			continue
		}
		if schema["type"] != "object" {
			t.Errorf("%v: inputSchema.type = %v, want \"object\"", name, schema["type"])
		}
		wantRequired, isWrite := required[name]
		if !isWrite {
			if _, has := schema["required"]; has {
				t.Errorf("%v: every argument is optional, so inputSchema must not list required: %v",
					name, schema["required"])
			}
		} else {
			listed, ok := schema["required"].([]string)
			if !ok || !slices.Equal(listed, wantRequired) {
				t.Errorf("%v: required = %v, want %v", name, schema["required"], wantRequired)
			}
			// 每个必填参数都必须真的在 properties 里声明，否则 schema 自相矛盾。
			props, _ := schema["properties"].(map[string]any)
			for _, field := range wantRequired {
				if _, ok := props[field]; !ok {
					t.Errorf("%v: required names %q but properties does not declare it", name, field)
				}
			}
		}
		if props, ok := schema["properties"].(map[string]any); !ok || len(props) == 0 {
			t.Errorf("%v: inputSchema has no properties: %+v", name, schema["properties"])
		}
	}
}

// TestToolDescriptionsStateTheDefaultRunAndWhetherTheyWrite 把"诚实性"要求钉在描述里：
// 省略 run_id 会读到哪一批、以及这个工具会不会改库。
//
// 描述是模型唯一能读到的说明。少了默认批次，模型会把"最近一批"当成"全部数据"；少了"会写"，
// 模型会以为自己只是在查询，然后在一个取证库里留下它以为不存在的行。
func TestToolDescriptionsStateTheDefaultRunAndWhetherTheyWrite(t *testing.T) {
	readOnly := map[string]bool{"query.assets": true, "query.findings": true, "report.export": true}
	for _, d := range toolDefinitions() {
		name, _ := d["name"].(string)
		desc, _ := d["description"].(string)
		if desc == "" {
			t.Fatalf("%v has no description", name)
		}
		lower := strings.ToLower(desc)
		if readOnly[name] {
			for _, want := range []string{"read-only", "most recent run"} {
				if !strings.Contains(lower, want) {
					t.Errorf("description of %v must contain %q, got:\n%s", name, want, desc)
				}
			}
			continue
		}
		// 写工具必须**明说会写**：这条要求存在的理由见上面的注释。
		if !strings.Contains(lower, "this tool writes") {
			t.Errorf("the write tool %v must say that it writes, got:\n%s", name, desc)
		}
		if strings.Contains(lower, "read-only") {
			t.Errorf("%v writes, so its description must not call it read-only:\n%s", name, desc)
		}
	}
	// 两个写工具各自还有一件模型看不见就不能自己判断的事。
	writeFacts := map[string][]string{
		// 导入不接 run_id：模型必须知道它写进哪一批，否则会以为能指定。
		"ingest.request": {"most recent run"},
		// 分析是幂等的，键是模型看得见的三个字段。
		"analyze.run": {"idempotent", "(request_id, analyzer, title)"},
	}
	for name, wants := range writeFacts {
		desc, _, ok := toolSchema(name)
		if !ok {
			t.Fatalf("%s is not registered", name)
		}
		for _, want := range wants {
			if !strings.Contains(desc, want) {
				t.Errorf("description of %s must contain %q, got:\n%s", name, want, desc)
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

	// 三个工具遵守同一条默认规则。"这份报告来自哪一批"要看**能从行里算出来的东西**：报告头
	// 已经不再印 run 上的 seed_kind/seed_value（那三列没有写入者），所以这里改用资产表里的主机名
	// 来判断——两批各有一台不同的主机，这是真实数据，不是种子字符串。
	if got := mustRunTool(t, db, "report.export", `{}`); !strings.Contains(got, "newer.example") || strings.Contains(got, "older.example") {
		t.Fatalf("report.export without run_id must export the most recent run, got:\n%s", got)
	}
	if got := mustRunTool(t, db, "report.export", fmt.Sprintf(`{"run_id":%d}`, older)); !strings.Contains(got, "older.example") {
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

// TestUninitialisedDatabaseErrorNamesServe 挪到了 cmd/vhk：schema 探测现在发生在启动阶段
// （store.RequireSchema），工具层只如实上报驱动错误，不再自己拼一句补救说明——同一个
// "先跑一次 vhk serve"的提示有且只有一处。

// TestUnknownArgumentNamesTheAcceptedOnes 未知参数必须报错，不能静默丢掉。
//
// 一个把 run_id 拼成 runs_id 的客户端，如果键被丢掉，工具会按"最近一批"回答，于是
// "查第 11 批"变成一个自信的错答案——比报错糟得多，因为没有人会去复查一个看起来正常的回答。
func TestUnknownArgumentNamesTheAcceptedOnes(t *testing.T) {
	db := newDB(t)
	seedRun(t, db, "seed")
	cases := []struct{ name, args, wantAccepted string }{
		{"query.findings", `{"runs_id":11}`, "run_id, severity"},
		{"query.assets", `{"runid":11}`, "run_id"},
		{"report.export", `{"run":11}`, "run_id"},
	}
	for _, c := range cases {
		_, err := runToolText(t, db, c.name, c.args)
		if err == nil {
			t.Errorf("%s(%s) accepted an unknown argument; the answer would silently use the default run", c.name, c.args)
			continue
		}
		if !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("%s(%s) error = %q, want it to name the unknown field", c.name, c.args, err)
		}
		if !strings.Contains(err.Error(), c.wantAccepted) {
			t.Errorf("%s(%s) error = %q, want it to list the accepted arguments (%s)", c.name, c.args, err, c.wantAccepted)
		}
	}
}

// TestEmptySeverityMeansNoFilter 显式的空 severity（或只有空白）等价于没给这个参数。
//
// 另一种"更严格"的做法是报错；两种都可以，但**不能**是今天这样：当成"匹配不到任何严重度"，
// 返回一个 "[]"——那个空数组与"这一批确实没有发现"字面上完全一样，是一次静默的谎。
func TestEmptySeverityMeansNoFilter(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "High", "high one", "suspected", "secret", "d")
	seedFinding(t, db, run, req, "Low", "low one", "suspected", "secret", "d")

	for _, args := range []string{`{"severity":""}`, `{"severity":"   "}`} {
		got := decodeFindings(t, mustRunTool(t, db, "query.findings", args))
		if len(got) != 2 {
			t.Errorf("%s returned %d findings, want both: an empty filter value means no filter", args, len(got))
		}
	}
	// 这条规则必须写在工具描述里：客户端看不到实现，只能读描述。
	desc, _, ok := toolSchema("query.findings")
	if !ok {
		t.Fatal("query.findings is not registered")
	}
	if !strings.Contains(strings.ToLower(desc), "empty") {
		t.Errorf("the description must state what an empty severity means, got:\n%s", desc)
	}
}

// TestArgumentTypeErrorsArePlainEnglish 参数类型错误要给一句人能照做的话，
// 不把 Go 的结构体名与 json 包的措辞漏给调用方（那些字会进模型的眼睛）。
func TestArgumentTypeErrorsArePlainEnglish(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "a.example", "/x")
	cases := []struct{ name, args, want string }{
		{"query.findings", `{"severity":5}`, `field "severity" must be a string, got number`},
		{"query.assets", `{"run_id":"one"}`, `field "run_id" must be an integer, got string`},
		{"report.export", `{"run_id":1.5}`, `field "run_id" must be an integer, got number 1.5`},
	}
	for _, c := range cases {
		_, err := runToolText(t, db, c.name, c.args)
		if err == nil {
			t.Errorf("%s(%s) accepted a wrongly typed argument", c.name, c.args)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s(%s) error = %q, want it to contain %q", c.name, c.args, err, c.want)
		}
		for _, leak := range []string{"Go struct field", "json: cannot unmarshal"} {
			if strings.Contains(err.Error(), leak) {
				t.Errorf("%s(%s) error leaks Go internals (%q): %q", c.name, c.args, leak, err)
			}
		}
	}
}

// TestReportExportOnARunWithoutFindings 一个"有请求但没有结论"的批次导出的是**如实**的报告，
// 不是一个错误、也不是一篇空白：报告里那句"本批次未产出发现"就是读者需要的信息。
// 把它变成错误会让模型以为这一批导出失败；把它变成空白会让模型以为报告坏了。
func TestReportExportOnARunWithoutFindings(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "a.example", "/x")

	want, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}
	got := mustRunTool(t, db, "report.export", `{}`)
	if got != want {
		t.Fatalf("report.export differs from report.ExportMarkdown:\n--- tool ---\n%q\n--- package ---\n%q", got, want)
	}
	if !strings.Contains(got, "本批次未产出发现") {
		t.Errorf("the report of a run without findings must say so, got:\n%s", got)
	}
	// 请求是有的，所以资产表不能退化成"未采集到请求"。
	if strings.Contains(got, "本批次未采集到请求") {
		t.Errorf("the run has one request, so the asset table must list it:\n%s", got)
	}
}

// TestMCPAndReportShareTheSameRows 两个读侧必须对"这一批有什么"给出同一份答案。
//
// 这不再是"两段 SQL 恰好一致"的巧合，而是共用 loader 的必然结果（见 report.LoadHosts /
// report.LoadFindings）；本用例的价值在 fixture：大小写混合的主机名（BINARY collation 给出的
// 顺序与 COLLATE NOCASE 相反）与一条 verdict=false_positive 的发现（任何"报告里藏起来、
// MCP 里露出来"的过滤都会在这里露馅）。
func TestMCPAndReportShareTheSameRows(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "Example.COM", "/x")
	seedRequest(t, db, run, "api.example.com", "/x")
	seedRequest(t, db, run, "Example.COM", "/y")
	first := seedRequest(t, db, run, "api.example.com", "/z")
	fp := seedFinding(t, db, run, first, "High", "already-triaged", "false_positive", "secret", "d")
	seedFinding(t, db, run, first, "", "unknown severity", "suspected", "secret", "d")

	md, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}

	assets := decodeAssets(t, mustRunTool(t, db, "query.assets", `{}`))
	if want := assetTableRows(t, md); !slices.Equal(assets, want) {
		t.Fatalf("query.assets = %+v but the report's asset table says %+v", assets, want)
	}
	if len(assets) != 2 {
		t.Fatalf("want 2 hosts (host_key keeps the case it was stored with), got %+v", assets)
	}

	findings := decodeFindings(t, mustRunTool(t, db, "query.findings", `{}`))
	prev := -1
	for _, f := range findings {
		at := strings.Index(md, f.Title)
		if at < 0 {
			t.Fatalf("the tool returned %q but the report does not contain it:\n%s", f.Title, md)
		}
		if at <= prev {
			t.Fatalf("the tool's order differs from the report's table: %+v\n%s", findings, md)
		}
		prev = at
	}
	// 报告里没有"隐藏已判定结论"这回事，工具也就不能有。
	// 报告显示的是中文标签（误报），库里与 MCP 的 JSON 仍是 false_positive —— 两处都是这一条
	// 结论，所以这里按显示形态找，再按枚举核对工具那一侧。
	if !strings.Contains(md, "误报") {
		t.Fatalf("the fixture is broken: the report should show the already-triaged finding (误报):\n%s", md)
	}
	var sawFalsePositive bool
	for _, f := range findings {
		if f.ID == fp {
			sawFalsePositive = true
		}
	}
	if !sawFalsePositive {
		t.Fatalf("the tool hid the false_positive finding %d that the report shows: %+v", fp, findings)
	}
}

// TestPackageHoldsNoSQL 把"读侧只有一份 SQL"钉成结构：本包里没有任何查询语句。
//
// 唯一的读入口是 report 的 loader，所以"AI 看到的行"与"人看到的行"不可能因为两段 SQL
// 各自演化而分叉——不是靠一个 fixture 去猜哪种演化会发生。
func TestPackageHoldsNoSQL(t *testing.T) {
	for name, src := range productionSources(t, ".") {
		for _, hit := range sqlStatements(string(src)) {
			t.Errorf("%s contains SQL (%q): read through report.LoadHosts/report.LoadFindings instead, "+
				"so the tool cannot drift away from what the report shows", name, hit)
		}
	}
	// 守卫自己的下限：探测器认不出已知的 SQL，这条用例就什么都没证明。
	sample := "SELECT host_key, COUNT(*) FROM request WHERE run_id=? GROUP BY host_key ORDER BY host_key"
	if got := sqlStatements(sample); len(got) == 0 {
		t.Fatal("the SQL detector matches nothing, so this guard proves nothing")
	}
}

// sqlStatements 找出文本里的 SQL 语句形态。用组合而不是单个关键字，是为了不误报英文散文：
// 注释里出现 from / order 这样的词是正常的，出现"select … from"不是。
func sqlStatements(text string) []string {
	var hits []string
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`(?is)\bselect\b[^;]{0,160}?\bfrom\b`),
		regexp.MustCompile(`(?is)\binsert\s+into\b`),
		regexp.MustCompile(`(?is)\bupdate\s+\w+\s+set\b`),
		regexp.MustCompile(`(?is)\bdelete\s+from\b`),
		regexp.MustCompile(`(?is)\bgroup\s+by\b`),
		regexp.MustCompile(`(?is)\border\s+by\b`),
		// "JOIN" 后面必须跟一个表名（空白 + 标识符），否则 strings.Join(...) 会被误报。
		regexp.MustCompile(`(?is)\bjoin\s+\w`),
	} {
		for _, m := range re.FindAllString(text, -1) {
			hits = append(hits, strings.Join(strings.Fields(m), " "))
		}
	}
	return hits
}

// toolSchema 返回一个工具的描述与 schema；用例靠它检查"写给客户端看的那几句话"。
func toolSchema(name string) (description string, schema map[string]any, ok bool) {
	tl, found := findTool(name)
	if !found {
		return "", nil, false
	}
	return tl.Description, tl.InputSchema, true
}

// ingestText 是 ingest.request 的正文形状。
type ingestText struct {
	RequestID int64  `json:"request_id"`
	RunID     int64  `json:"run_id"`
	Merged    bool   `json:"merged"`
	Parser    string `json:"parser"`
}

func decodeIngest(t *testing.T, text string) ingestText {
	t.Helper()
	var out ingestText
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("the ingest.request text is not {request_id, run_id, merged, parser}: %v\n%s", err, text)
	}
	return out
}

// TestIngestToolRequiresRaw 少一个必填参数必须是一个能照做的错误，而且一行都不写。
//
// schema 里的 required 不是执行体：有的客户端不校验它。所以**实现**（pipeline.Ingest）也要
// 拒绝，并且在建批次之前拒绝——被拒的导入不在库里留下空批次，也不留下批次。
//
// 这句话由实现说，而不是工具自己说：HTTP 的 /api/import 收到同一个空 raw 时得到逐字相同的
// 错误（parity 用例的 "empty raw" 那一条钉着），两个门对同一件事不会各说一句。
func TestIngestToolRequiresRaw(t *testing.T) {
	db := newDB(t)
	for _, args := range []string{`{}`, `{"raw":"   "}`, `{"source":"replay"}`} {
		text, err := runToolText(t, db, "ingest.request", args)
		if err == nil {
			t.Fatalf("ingest.request(%s) was accepted, it returned %s", args, text)
		}
		if !strings.Contains(err.Error(), "the input is empty") {
			t.Fatalf("ingest.request(%s) error = %q, want it to say the input is empty", args, err)
		}
	}
	if rows := mustCount(t, db, `SELECT COUNT(*) FROM run`); rows != 0 {
		t.Fatalf("a rejected ingest created %d run(s)", rows)
	}
	if rows := mustCount(t, db, `SELECT COUNT(*) FROM request`); rows != 0 {
		t.Fatalf("a rejected ingest created %d request row(s)", rows)
	}
}

// mustCount 数一行整数（夹具断言用）。
func mustCount(t *testing.T, db *sql.DB, query string) int64 {
	t.Helper()
	var n int64
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatalf("count (%s): %v", query, err)
	}
	return n
}

// TestIngestToolWritesIntoTheMostRecentRun 钉住"批次不是参数"这条决定：
// 导入写进库里最近的一批；同一请求再导一次是合并，不是新行。
func TestIngestToolWritesIntoTheMostRecentRun(t *testing.T) {
	db := newDB(t)
	older := seedRun(t, db, "seed-older")
	newer := seedRun(t, db, "seed-newer")
	if newer <= older {
		t.Fatalf("fixture: the second run must be the latest (older=%d newer=%d)", older, newer)
	}

	first := decodeIngest(t, mustRunTool(t, db, "ingest.request",
		`{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"}`))
	if first.RunID != newer {
		t.Fatalf("ingest.request wrote into run %d, want the most recent run %d (the same default the read tools use)",
			first.RunID, newer)
	}
	if first.Parser != "raw" || first.Merged {
		t.Fatalf("first ingest = %+v, want parser raw and merged=false", first)
	}

	second := decodeIngest(t, mustRunTool(t, db, "ingest.request",
		`{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n","source":"replay"}`))
	if second.RequestID != first.RequestID || !second.Merged {
		t.Fatalf("a re-ingest of the same request = %+v, want request_id %d and merged=true", second, first.RequestID)
	}
	if got := mustCount(t, db, `SELECT hit_count FROM request WHERE id=`+fmt.Sprint(first.RequestID)); got != 2 {
		t.Fatalf("hit_count = %d, want 2", got)
	}
	if got := mustCount(t, db, `SELECT COUNT(*) FROM request`); got != 1 {
		t.Fatalf("request rows = %d, want 1 (a merge, not a second row)", got)
	}

	// 空库：没有批次时导入自己建一条（否则"AI 先导入"这件事根本没法起步）。
	empty := newDB(t)
	firstEver := decodeIngest(t, mustRunTool(t, empty, "ingest.request",
		`{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"}`))
	if firstEver.RunID == 0 {
		t.Fatalf("ingest.request on an empty database reported run_id 0")
	}
	latest, err := store.LatestRunID(empty)
	if err != nil {
		t.Fatalf("LatestRunID: %v", err)
	}
	if firstEver.RunID != latest {
		t.Fatalf("ingest.request created run %d but the most recent run is %d", firstEver.RunID, latest)
	}
}

// TestIngestToolAcceptsCurlAndByteExactBase64 是"和界面同一份解析与证据代码"的第二个证据：
// curl 回退与 _b64 通道都必须在这个门上也成立。
func TestIngestToolAcceptsCurlAndByteExactBase64(t *testing.T) {
	db := newDB(t)
	curl := decodeIngest(t, mustRunTool(t, db, "ingest.request",
		`{"raw":"curl -X POST https://example.com/api -H 'Content-Type: application/json' -d '{\"a\":1}'"}`))
	if curl.Parser != "curl" {
		t.Fatalf("parser = %q, want curl", curl.Parser)
	}
	var method, body string
	if err := db.QueryRow(`SELECT method, req_body FROM request WHERE id=?`, curl.RequestID).Scan(&method, &body); err != nil {
		t.Fatalf("load the curl row: %v", err)
	}
	if method != "POST" || body != `{"a":1}` {
		t.Fatalf("curl row = %s %s, want POST {\"a\":1}", method, body)
	}

	// //5B 是 ff fe 41：不是合法 UTF-8，只有 _b64 通道能逐字节存下来。
	bin := decodeIngest(t, mustRunTool(t, db, "ingest.request",
		`{"raw":"GET /bin HTTP/1.1\r\nHost: example.com\r\n\r\n","resp_status":200,"resp_body_b64":"//5B"}`))
	var stored []byte
	if err := db.QueryRow(`SELECT resp_body FROM request WHERE id=?`, bin.RequestID).Scan(&stored); err != nil {
		t.Fatalf("load resp_body: %v", err)
	}
	if string(stored) != string([]byte{0xff, 0xfe, 0x41}) {
		t.Fatalf("resp_body = % x, want ff fe 41 (the base64 channel is byte-exact)", stored)
	}

	// 两条通道同时给是歧义，必须拒绝，而且错误要说清是哪两个字段。
	_, err := runToolText(t, db, "ingest.request",
		`{"raw":"GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n","resp_body":"abc","resp_body_b64":"YWJj"}`)
	if err == nil {
		t.Fatal("sending resp_body and resp_body_b64 together was accepted")
	}
	for _, want := range []string{"resp_body", "resp_body_b64", "both"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the ambiguity error must mention %q, got %q", want, err)
		}
	}
}

// TestAnalyzeToolRunsOneAnalyzerAndIsIdempotent 钉住 analyze.run 的三条契约：
// 只跑一个具名分析器、返回 {count, results}、并且按 (request_id, analyzer, title) 幂等。
func TestAnalyzeToolRunsOneAnalyzerAndIsIdempotent(t *testing.T) {
	db := newDB(t)
	ing := decodeIngest(t, mustRunTool(t, db, "ingest.request",
		`{"raw":"GET /leak HTTP/1.1\r\nHost: example.com\r\n\r\n","resp_status":200,`+
			`"resp_body":"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n"}`))

	args := fmt.Sprintf(`{"request_id":%d,"analyzer":"secret"}`, ing.RequestID)
	first := mustRunTool(t, db, "analyze.run", args)
	var got struct {
		Count   int `json:"count"`
		Results []struct {
			Analyzer string `json:"analyzer"`
			Title    string `json:"title"`
			Severity string `json:"severity"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(first), &got); err != nil {
		t.Fatalf("analyze.run text is not {count, results}: %v\n%s", err, first)
	}
	if got.Count < 1 || len(got.Results) != got.Count {
		t.Fatalf("analyze.run = %s, want at least one result with count matching", first)
	}
	for _, r := range got.Results {
		if r.Analyzer != "secret" {
			t.Fatalf("a result is stamped with analyzer %q, want secret", r.Analyzer)
		}
	}
	rows := mustCount(t, db, `SELECT COUNT(*) FROM finding`)
	if rows != int64(got.Count) {
		t.Fatalf("finding rows = %d, want %d", rows, got.Count)
	}

	second := mustRunTool(t, db, "analyze.run", args)
	if second != first {
		t.Fatalf("re-running the same analyzer changed the answer:\nfirst:\n%s\nsecond:\n%s", first, second)
	}
	if again := mustCount(t, db, `SELECT COUNT(*) FROM finding`); again != rows {
		t.Fatalf("re-running the analyzer produced %d rows, want %d (idempotent per (request_id, analyzer, title))",
			again, rows)
	}

	// 具名分析器的两种坏输入各有话说。
	if _, err := runToolText(t, db, "analyze.run",
		fmt.Sprintf(`{"request_id":%d,"analyzer":"nope"}`, ing.RequestID)); err == nil ||
		!strings.Contains(err.Error(), "nope") {
		t.Fatalf("an unknown analyzer must be an error that names it, got %v", err)
	}
	if _, err := runToolText(t, db, "analyze.run", `{"request_id":999999,"analyzer":"secret"}`); err == nil {
		t.Fatal("analyzing a request that does not exist must fail, not return count 0")
	}
	if _, err := runToolText(t, db, "analyze.run", `{"analyzer":"secret"}`); err == nil ||
		!strings.Contains(err.Error(), "request_id") {
		t.Fatalf("a missing request_id must be an error that names it, got %v", err)
	}
}

// TestAnalyzeToolWithoutARegistrySaysSo 一件装配错误必须说清是哪一件：一个没有注册表的服务
// 不该让模型以为"这个分析器不存在"。
func TestAnalyzeToolWithoutARegistrySaysSo(t *testing.T) {
	db := newDB(t)
	tl, ok := findTool("analyze.run")
	if !ok {
		t.Fatal("analyze.run is not registered")
	}
	_, err := tl.Run(Deps{DB: db}, json.RawMessage(`{"request_id":1,"analyzer":"secret"}`))
	if err == nil {
		t.Fatal("analyze.run ran without an analyzer registry")
	}
	if !strings.Contains(err.Error(), "registry") {
		t.Fatalf("the error must name the missing wiring, got %q", err)
	}
}

// TestToolPanicBecomesAToolError 工具崩了不能掐断会话。
//
// 直接测 safeRun 这个机制，而不是伪造一个会 panic 的生产工具：调用链是
// toolsCall → safeRun → t.Run，中间没有别的分支，而 panic 之后还活着的进程才是重点。
// 一个没有 recover 的服务端在这里会以 panic 结束整个 Serve，客户端只看到一个 EOF，
// 不知道是哪个工具、也不知道为什么。
func TestToolPanicBecomesAToolError(t *testing.T) {
	boom := tool{
		Name: "test.boom",
		Run: func(Deps, json.RawMessage) (string, error) {
			panic("kaboom")
		},
	}
	text, err := safeRun(boom, Deps{}, nil)
	if err == nil {
		t.Fatal("a panicking tool must come back as an error, not as a normal result")
	}
	if !strings.Contains(err.Error(), "kaboom") {
		t.Errorf("the error must carry the panic text, got %q", err)
	}
	if text != "" {
		t.Errorf("a panicking tool must not return partial content, got %q", text)
	}
	// 对照：正常的工具不受这层包裹影响。
	ok := tool{Name: "test.ok", Run: func(Deps, json.RawMessage) (string, error) { return "fine", nil }}
	if text, err := safeRun(ok, Deps{}, nil); err != nil || text != "fine" {
		t.Errorf("safeRun changed a healthy tool's result: %q, %v", text, err)
	}
}
