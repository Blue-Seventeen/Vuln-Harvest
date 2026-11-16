// 本文件是 MCP 的工具层：三个工具的定义、schema 与执行体。
//
// 它不感知协议：Run 的输入是"已经解开的 arguments 字节"，输出是"要放进 text 内容块的正文"，
// 所以工具层可以被直接调用与测试（见 tools_test.go），也让 server.go 只剩信封与分发。
//
// 两个结构性约束：
//
//  1. 本包**没有任何查询语句**。读入口只有 internal/report 的 loader（LoadHosts、
//     LoadFindings、ExportMarkdown），所以"AI 看到的行"与"报告渲染的行"是同一份行，
//     不可能因为两段 SQL 各自演化而分叉（TestPackageHoldsNoSQL 守着这条）。
//  2. 三个工具全是只读。M1 只落地 spec §9 里的这三个意图：query.assets、query.findings、
//     report.export。ingest/analyze 类工具是写操作，要先有 scope.check 这道硬闸门（M2）。
package mcp

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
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

// severityParam 的"空值"规则必须写出来：客户端看不到实现，只能读这几句话。
var severityParam = map[string]any{
	"type": "string",
	"description": "Optional severity to keep: Critical, High, Medium, Low, Info or Unknown " +
		"(case-insensitive). Omit it, or pass an empty string, to get every finding of the run.",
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
// 每段 Description 都要说清三件模型看不见就不能自己判断的事（有用例钉着）：
// 省略 run_id 会读到哪一批、这个工具不会改任何东西、以及（对 query.findings）空的 severity
// 是什么意思。
var tools = []tool{
	{
		Name: toolQueryAssets,
		Description: "List the assets of one run: one entry per host_key with the number of requests " +
			"recorded under it, ordered by host_key. The rows come from the same load as the asset table " +
			"of the Markdown report, so the numbers match what a human sees in the report. " +
			"Read-only: this tool never writes to the database. " +
			"When run_id is omitted the tool reads the most recent run (the highest run id); " +
			"when the database holds no runs at all the call fails and says what to do first.",
		InputSchema: objectSchema(map[string]any{"run_id": runIDParam}),
		Run:         runQueryAssets,
	},
	{
		Name: toolQueryFindings,
		Description: "List the findings of one run, ordered by severity (Critical, High, Medium, Low, Info, " +
			"Unknown) and then by id - the same order and the same rows the Markdown report's finding table " +
			"uses, so the tool never hides something the report shows. An optional severity narrows the list " +
			"to one level; matching ignores case and surrounding spaces, and a severity that is empty in the " +
			"database is shown and matched as \"Unknown\". An empty or blank severity means no filter at all. " +
			"Read-only: this tool never writes to the database. " +
			"When run_id is omitted the tool reads the most recent run (the highest run id); " +
			"when the database holds no runs at all the call fails and says what to do first.",
		InputSchema: objectSchema(map[string]any{
			"run_id":   runIDParam,
			"severity": severityParam,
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

// toolLookup 是 tools/call 解析工具名的入口。
//
// 留成变量只有一个理由：让用例能把一个**会 panic 的工具**真的走过 toolsCall → safeRun
// 这条链路。"panic 不会掐断会话"这个承诺，只有让服务在 panic 之后还继续回答问题才算证明了；
// 直接测 safeRun 只能证明那个函数自己被包住了。用例用完即还原（这些用例不能并行跑）。
var toolLookup = findTool

// toolNames 给"未知工具"的错误消息用：一个只说"不认识"的错误，会让模型把同一个名字再试一遍。
func toolNames() []string {
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	return names
}

// decodeArgs 严格解开 arguments，并把人写错的参数变成一句能照做的话。
//
// 三个决定：
//   - args 为空（调用方没给 arguments）按空对象处理：三个工具的参数全部可选；
//   - 未知键**报错**而不是忽略。一个把 run_id 拼成 runs_id 的客户端，如果键被静默丢掉，
//     工具会照默认范围回答，于是"查第 11 批"变成一个自信的错答案——比报错糟得多，
//     因为没有人会去复查一个看起来正常的回答；
//   - 类型错误说人话（`argument "run_id" must be an integer, got string`），不漏
//     Go 的结构体名与 json 包的措辞：这些字会进模型的眼睛，而且它们既没说清哪个字段、
//     也没说清应该是什么。
func decodeArgs(args json.RawMessage, dst any, accepted ...string) error {
	if len(args) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if name, ok := unknownField(err); ok {
			return fmt.Errorf("unknown argument %q; this tool accepts: %s", name, strings.Join(accepted, ", "))
		}
		if field, reason, ok := fieldTypeMismatch(err); ok {
			return fmt.Errorf("argument %q %s", field, reason)
		}
		return errors.New("the arguments must be an object matching this tool's inputSchema")
	}
	return nil
}

// unknownField 认出 encoding/json 的"未知字段"错误，并取出字段名。
//
// json 包没有为这一种错误导出类型，只有一句固定措辞；与其依赖"只要解码失败就当未知字段"，
// 不如把这句措辞验一遍，配上 HasPrefix 与引号剥除，认不出就退回通用消息。
func unknownField(err error) (string, bool) {
	const prefix = `json: unknown field `
	msg := err.Error()
	if !strings.HasPrefix(msg, prefix) {
		return "", false
	}
	name := strings.TrimPrefix(msg, prefix)
	return strings.Trim(name, `"`), true
}

// fieldTypeMismatch 把 json 的类型错误折成"哪个字段 + 应该是什么"。
func fieldTypeMismatch(err error) (field, reason string, ok bool) {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) || typeErr.Field == "" {
		return "", "", false
	}
	return typeErr.Field, fmt.Sprintf("must be %s, got %s", jsonTypeArticle(typeErr.Type), typeErr.Value), true
}

// jsonTypeArticle 描述一个 Go 类型在 JSON 里对应的东西。只覆盖本包 schema 用到的
// （integer、string），其余给一句不猜的兜底。
func jsonTypeArticle(t reflect.Type) string {
	if t == nil {
		return "of the right type"
	}
	switch t.Kind() {
	case reflect.String:
		return "a string"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "an integer"
	case reflect.Float32, reflect.Float64:
		return "a number"
	case reflect.Bool:
		return "a boolean"
	case reflect.Slice, reflect.Array:
		return "an array"
	case reflect.Struct, reflect.Map:
		return "an object"
	default:
		return "of the right type"
	}
}

// marshalText 把结果编成工具正文。缩进是刻意的：读它的是模型和在终端里看日志的人，
// 一份能一眼看清结构的东西比省几个字节有用。
func marshalText(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode the result: %w", err)
	}
	return string(b), nil
}

// safeRun 执行一个工具，把 panic 变成显式错误。
//
// 一个崩在工具里的进程会直接掐断会话：客户端看到一个 EOF，而原因（哪个工具、什么 panic）
// 一个字都没传出去，还会以为是传输层出了问题。recover 之后模型至少能看见"这个工具挂了"，
// 并且可以接着问别的问题——这与 pipeline 里"分析器 panic 不拖垮进程"是同一条纪律。
func safeRun(t tool, db *sql.DB, args json.RawMessage) (text string, err error) {
	defer func() {
		if r := recover(); r != nil {
			text = ""
			err = fmt.Errorf("the tool panicked: %v", r)
		}
	}()
	return t.Run(db, args)
}

func runQueryAssets(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a, "run_id"); err != nil {
		return "", err
	}
	runID, err := resolveRun(db, a.RunID)
	if err != nil {
		return "", err
	}
	hosts, err := report.LoadHosts(db, runID)
	if err != nil {
		return "", err
	}
	return marshalText(hosts)
}

func runQueryFindings(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID    *int64  `json:"run_id"`
		Severity *string `json:"severity"`
	}
	if err := decodeArgs(args, &a, "run_id", "severity"); err != nil {
		return "", err
	}
	runID, err := resolveRun(db, a.RunID)
	if err != nil {
		return "", err
	}
	// 空的（或只有空白的）severity 等价于没给：一个可选的过滤器收到空值，就是"不过滤"。
	// 反过来把它当成"匹配不到任何严重度"是一次静默的谎——返回的 "[]" 与"这一批确实没有
	// 发现"字面上完全一样。
	filter := ""
	if a.Severity != nil {
		filter = strings.TrimSpace(*a.Severity)
	}

	findings, err := report.LoadFindings(db, runID)
	if err != nil {
		return "", err
	}
	if filter != "" {
		kept := findings[:0]
		for _, f := range findings {
			if strings.EqualFold(f.Severity, filter) {
				kept = append(kept, f)
			}
		}
		findings = kept
	}
	return marshalText(findings)
}

func runReportExport(db *sql.DB, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a, "run_id"); err != nil {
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
// 另一个进程，可能与 serve 同时跑。所以默认范围必须显式、可预期（最近一批），而且
// "库是空的"必须是一个带补救办法的错误，不能是空结果——空结果会被模型读成"这个库里确实
// 什么都没有"，而真相是"还没有人导入过"，它永远等不到数据也永远不会问。
//
// 已知的时间窗：显式 run_id 先查存在、再由 loader 查数据，两条语句之间如果恰好有人 purge
// 掉这个批次，工具会返回空集合而不是"不存在"。M1 接受这个窗口（与 T8 报告的撕裂读同类，
// 这里后果更轻：没有编造数据，只是空），彻底关掉它需要一次读事务，留到 M2。
func resolveRun(db *sql.DB, want *int64) (int64, error) {
	if want != nil {
		if *want <= 0 {
			return 0, fmt.Errorf("run_id must be a positive run id, got %d", *want)
		}
		exists, err := store.RunExists(db, *want)
		if err != nil {
			return 0, err
		}
		if !exists {
			return 0, fmt.Errorf("run %d does not exist in this database; "+
				"call again without run_id to read the most recent run", *want)
		}
		return *want, nil
	}
	id, err := store.LatestRunID(db)
	if err != nil {
		return 0, err
	}
	if id == 0 {
		return 0, errors.New("this database holds no runs yet, so there is nothing to read: " +
			"import a request first (start `vhk serve` and paste one into the UI), then call this tool again")
	}
	return id, nil
}
