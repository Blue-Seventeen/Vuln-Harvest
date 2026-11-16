// 本文件是 MCP 的工具层：三个工具的定义、schema 与执行体。
//
// 它不感知协议：Run 的输入是"已经解开的 arguments 字节"，输出是"要放进 text 内容块的正文"，
// 所以工具层可以被直接调用与测试（见 tools_test.go），也让 server.go 只剩信封与分发。
//
// 三个工具全是只读查询，规格（spec §9 的意图级命名）在 M1 只落地这三个：
// query.assets、query.findings、report.export。它们之所以读得出的东西与界面一致，
// 在于用的是同一份定义：资产的分组与报告资产表相同，发现的顺序与报告用同一个
// report.SeverityRank，报告的字节直接来自 report.ExportMarkdown。
package mcp

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
)

// 工具名。点点分节是 spec §9 的写法，不是 Go 的命名习惯——它是协议，客户端的内置提示词
// 会按名字引用这些工具，所以名字被 tools_test.go 逐字钉住。
const (
	toolQueryAssets   = "query.assets"
	toolQueryFindings = "query.findings"
	toolReportExport  = "report.export"
)

// runIDParam 是三个工具共用的可选参数。描述是一条对模型可见的契约：省略时的默认行为必须
// 写在这里，否则模型会把"最近一批"当成"全部数据"，然后拿一个偏的结论去回答人。
var runIDParam = map[string]any{
	"type": "integer",
	"description": "Run id to read. Omit it to read the most recent run " +
		"(the highest run id in the database).",
}

// tool 是一个工具的定义与执行体。
//
// 定义与执行放在同一张表里，是因为 tools/list 与 tools/call 必须看同一份东西：分成两张表
// 迟早会出现"列出来了但调不动"，或者反过来——而那两种漂移在客户端看来都是服务端的 bug。
type tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	// Run 执行工具，返回要放进 text 内容块的正文。
	// 返回错误表示**工具执行失败**（协议层是成功的），由 server 折成 result + isError。
	Run func(db *sql.DB, args json.RawMessage) (string, error)
}

// tools 就是全部工具，顺序即 tools/list 的顺序。
//
// 每段 Description 都要说清两件模型看不见就不能自己判断的事（有用例钉着）：
// 省略 run_id 会读到哪一批，以及这个工具不会改任何东西。
var tools = []tool{
	{
		Name: toolQueryAssets,
		Description: "List the assets of one run: one entry per host_key with the number of requests " +
			"recorded under it, ordered by host_key. The grouping and the counts come from the same query as " +
			"the asset table of the Markdown report, so the numbers match what a human sees in the report. " +
			"Read-only: this tool never writes to the database. " +
			"When run_id is omitted the tool reads the most recent run (the highest run id); " +
			"when the database holds no runs at all the call fails and says what to do first.",
		InputSchema: objectSchema(map[string]any{"run_id": runIDParam}),
		Run:         runQueryAssets,
	},
	{
		Name: toolQueryFindings,
		Description: "List the findings of one run, ordered by severity (Critical, High, Medium, Low, Info, " +
			"Unknown) and then by id - the same order the Markdown report's finding table uses. An optional " +
			"severity narrows the list to one level; matching ignores case and surrounding spaces, and a " +
			"severity that is empty in the database is shown and matched as \"Unknown\". " +
			"Read-only: this tool never writes to the database. " +
			"When run_id is omitted the tool reads the most recent run (the highest run id); " +
			"when the database holds no runs at all the call fails and says what to do first.",
		InputSchema: objectSchema(map[string]any{
			"run_id": runIDParam,
			"severity": map[string]any{
				"type": "string",
				"description": "Optional severity to keep: Critical, High, Medium, Low, Info or Unknown " +
					"(case-insensitive). Omit it to get every finding of the run.",
			},
		}),
		Run: runQueryFindings,
	},
	{
		Name: toolReportExport,
		Description: "Export the Markdown report of one run. The text block holds exactly the bytes " +
			"report.ExportMarkdown produces, so it is the same document the web UI downloads. " +
			"Read-only: this tool never writes to the database. " +
			"When run_id is omitted the tool exports the most recent run (the highest run id); " +
			"when the database holds no runs at all the call fails and says what to do first.",
		InputSchema: objectSchema(map[string]any{"run_id": runIDParam}),
		Run:         runReportExport,
	},
}

// objectSchema 拼一个 inputSchema。三个工具的参数全部可选，所以这里不接受 required：
// 一个空的 required 数组在 schema 里没有意义，有的客户端还会把它当成"必须一个都不给"。
func objectSchema(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props}
}

// toolDefinitions 是 tools/list 的正文。
func toolDefinitions() []map[string]any {
	defs := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		defs = append(defs, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
		})
	}
	return defs
}

// findTool 按名字取工具。名字与工具表是同一条查找路径，所以不可能出现"list 里有、call 里没有"。
func findTool(name string) (tool, bool) {
	for _, t := range tools {
		if t.Name == name {
			return t, true
		}
	}
	return tool{}, false
}

// toolNames 给"未知工具"的错误消息用：一个只说"不认识"的错误，会让模型把同一个名字再试一遍。
func toolNames() []string {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	return names
}

// assetView 是 query.assets 的一行。字段名即 JSON 键（不是 Go 的命名习惯）。
type assetView struct {
	HostKey  string `json:"host_key"`
	Requests int64  `json:"requests"`
}

// findingView 是 query.findings 的一行。
//
// 带上 host_key 与 path，是因为一条结论必须能指回它出自哪条请求：没有位置的结论，
// 模型无法让人复核，人也无法在界面上找到它。
type findingView struct {
	ID       int64  `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Verdict  string `json:"verdict"`
	Analyzer string `json:"analyzer"`
	HostKey  string `json:"host_key"`
	Path     string `json:"path"`
	Detail   string `json:"detail"`
}

// decodeArgs 把 arguments 解开。args 为空（调用方没给 arguments）按空对象处理：
// 三个工具的参数全部可选，所以"没有参数"是合法调用，不是 -32602。
func decodeArgs(args json.RawMessage, dst any) error {
	if len(args) == 0 {
		return nil
	}
	if err := json.Unmarshal(args, dst); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	return nil
}

// marshalText 把结果编成工具正文。缩进是刻意的：读它的是模型和在终端里看日志的人，
// 一份能一眼看清结构的东西比省几个字节有用。
//
// 空集合必须编成 `[]`，不能是 null——调用方（本文件里的两个查询）因此一律用
// make(..., 0, n) 而不是 var。null 在模型眼里更像"没有这个字段"，而 [] 才是
// "有，且为零"，两者的后续行为完全不同。
func marshalText(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode the result: %w", err)
	}
	return string(b), nil
}

func runQueryAssets(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return "", err
	}
	runID, err := resolveRun(db, a.RunID)
	if err != nil {
		return "", err
	}
	// 与 report 的资产表同一句分组：MCP 的全部意义就是"AI 看到的与人看到的是同一批数字"。
	// 两处写成两句 SQL 是已知的重复，用例 TestQueryAssetsAgreesWithTheReportAssetTable
	// 把两个渲染结果逐行对照，就是为了让这句 SQL 漂移时立刻红。
	rows, err := db.Query(
		`SELECT host_key, COUNT(*) FROM request WHERE run_id=? GROUP BY host_key ORDER BY host_key`, runID)
	if err != nil {
		return "", fmt.Errorf("query the assets of run %d: %w", runID, err)
	}
	defer rows.Close()

	// 预分配 len 0：空集合必须编成 []，不能是 null（见 marshalText 的说明）。
	assets := make([]assetView, 0, 16)
	for rows.Next() {
		var av assetView
		if err := rows.Scan(&av.HostKey, &av.Requests); err != nil {
			return "", fmt.Errorf("scan an asset of run %d: %w", runID, err)
		}
		assets = append(assets, av)
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("iterate the assets of run %d: %w", runID, err)
	}
	return marshalText(assets)
}

func runQueryFindings(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID    *int64  `json:"run_id"`
		Severity *string `json:"severity"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return "", err
	}
	runID, err := resolveRun(db, a.RunID)
	if err != nil {
		return "", err
	}
	severity := ""
	if a.Severity != nil {
		severity = strings.TrimSpace(*a.Severity)
	}

	rows, err := db.Query(
		`SELECT f.id, f.severity, f.title, f.verdict, f.analyzer, f.detail, r.host_key, r.path
		 FROM finding f JOIN request r ON r.id = f.request_id
		 WHERE f.run_id = ?`, runID)
	if err != nil {
		return "", fmt.Errorf("query the findings of run %d: %w", runID, err)
	}
	defer rows.Close()

	findings := make([]findingView, 0, 16)
	for rows.Next() {
		var (
			f                    findingView
			severityInDB         string
			title, verdict       string
			analyzer, detail     string
			hostKey, requestPath string
		)
		if err := rows.Scan(&f.ID, &severityInDB, &title, &verdict, &analyzer, &detail, &hostKey, &requestPath); err != nil {
			return "", fmt.Errorf("scan a finding of run %d: %w", runID, err)
		}
		// 显示口径与报告表格一致：库里空着的 severity 就是 Unknown（调用方过滤时也用这个值）。
		f.Severity = report.SeverityText(severityInDB)
		if a.Severity != nil && !strings.EqualFold(f.Severity, severity) {
			continue
		}
		f.Title, f.Verdict, f.Analyzer, f.Detail = title, verdict, analyzer, detail
		f.HostKey, f.Path = hostKey, requestPath
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("iterate the findings of run %d: %w", runID, err)
	}

	// 排序在 Go 里做而不是 SQL：严重度的权重是一张表（report.SeverityRank），把它翻成
	// CASE 表达式就等于抄第二份。比较器是全序（id 唯一），所以结果与插入顺序无关。
	sort.Slice(findings, func(i, j int) bool {
		wi, wj := report.SeverityRank(findings[i].Severity), report.SeverityRank(findings[j].Severity)
		if wi != wj {
			return wi > wj // 严重度降序
		}
		return findings[i].ID < findings[j].ID // 同档按 id 升序
	})
	return marshalText(findings)
}

func runReportExport(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return "", err
	}
	runID, err := resolveRun(db, a.RunID)
	if err != nil {
		return "", err
	}
	// 直接返回构建器的字节，不做任何二次加工（不重排、不追加标题）：这样"从 MCP 拿到的
	// 报告"与"从界面下载的报告"是同一份文件，逐字节可比。
	md, err := report.ExportMarkdown(db, runID)
	if err != nil {
		return "", fmt.Errorf("export the report of run %d: %w", runID, err)
	}
	return md, nil
}

// resolveRun 把"可选的 run_id"折成具体的一个批次。
//
// 这是 MCP 与 HTTP 界面最大的不同：HTTP 服务的 session run 是进程内缓存，而 `vhk mcp` 是
// 另一个进程，可能与 serve 同时跑。所以默认范围必须显式、可预期（最近一批 = MAX(id)），
// 而且"库是空的"必须是一个带补救办法的错误，不能是空结果——空结果会被模型读成
// "这个库里确实什么都没有"，而真相是"还没有人导入过"，它永远等不到数据也永远不会问。
//
// 已知的时间窗：显式 run_id 先查存在、再由工具自己查数据，两条语句之间如果恰好有人 purge
// 掉这个批次，工具会返回空集合而不是"不存在"。M1 接受这个窗口（与 T8 报告的撕裂读同类，
// 这里后果更轻：没有编造数据，只是空），彻底关掉它需要一次读事务，留到 M2 与报告的读事务
// 一起做。
func resolveRun(db *sql.DB, want *int64) (int64, error) {
	if want != nil {
		if *want <= 0 {
			return 0, fmt.Errorf("run_id must be a positive run id, got %d", *want)
		}
		var one int
		err := db.QueryRow(`SELECT 1 FROM run WHERE id=?`, *want).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return 0, fmt.Errorf("run %d does not exist in this database; "+
				"call again without run_id to read the most recent run", *want)
		}
		if err != nil {
			return 0, describeStoreError(err)
		}
		return *want, nil
	}

	var id int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM run`).Scan(&id); err != nil {
		return 0, describeStoreError(err)
	}
	if id == 0 {
		return 0, errors.New("this database holds no runs yet, so there is nothing to read: " +
			"import a request first (start `vhk serve` and paste one into the UI), then call this tool again")
	}
	return id, nil
}

// describeStoreError 给"库看起来没初始化"的驱动错误补上一句能照做的话。
//
// 直接把 "no such table: run" 交给模型没有意义：那句话既没说清发生了什么，也没给出动作。
// 这种库来自"文件在、表不在"（例如手工放进去的空文件），补救办法就一条：跑一次 vhk serve。
func describeStoreError(err error) error {
	if strings.Contains(err.Error(), "no such table") {
		return fmt.Errorf("read the harvest database: %w "+
			"(the file exists but is not initialised: run `vhk serve` once to create its schema)", err)
	}
	return fmt.Errorf("read the harvest database: %w", err)
}
