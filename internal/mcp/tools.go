// 本文件是 MCP 的工具层：五个工具的定义、schema 与执行体。
//
// 它不感知协议：Run 的输入是"已经解开的 arguments 字节"，输出是"要放进 text 内容块的正文"，
// 所以工具层可以被直接调用与测试（见 tools_test.go），也让 server.go 只剩信封与分发。
//
// 三个结构性约束：
//
//  1. 本包**没有任何 SQL，也没有任何解析器、base64 解码或去重逻辑**。两个写工具调的是
//     pipeline.Ingest 与 pipeline.RunOne——与 HTTP 界面调的是同一对函数；三个读工具调的是
//     internal/store 的 loader，与报告渲染用的是同一份行。TestPackageHoldsNoSQL 守着"没有 SQL"，
//     而"调的是同一个函数"由 TestHTTPImportAndMCPIngestStoreTheSameRows 用逐列比较守着。
//
//  2. 工具分成两类，**写工具必须在描述里说清它会写**。ingest.request 与 analyze.run 会改库
//     （插/合并一条请求、插/更新若干条 finding）；三个 query/report 工具只读。
//
//  3. M1 没有 scope.check（spec §9 的硬闸门，M2 的事），所以写工具能写进库、但**不能指定目标
//     范围之外的东西**：它们只写本机的采集库，不发任何网络请求。这是 M1 的边界，不是"已经
//     有闸门"——这句话写在这里，是因为一份容易被读成"安全"的注释比没有注释更危险。
package mcp

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 工具名。点点分节是 spec §9 的写法，不是 Go 的命名习惯——它是协议，客户端的内置提示词
// 会按名字引用这些工具，所以名字被 tools_test.go 逐字钉住。
const (
	toolIngestRequest = "ingest.request"
	toolAnalyzeRun    = "analyze.run"
	toolQueryAssets   = "query.assets"
	toolQueryFindings = "query.findings"
	toolReportExport  = "report.export"
)

// runIDParam 是三个读工具共用的可选参数。描述是一条对模型可见的契约：省略时的默认行为必须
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

// rawParam 说明 raw 收哪两种形态：模型看不到解析器，猜错会让它把一条 curl 命令当成"读不懂"。
var rawParam = map[string]any{
	"type": "string",
	"description": "The captured request. Two forms are accepted, the same two the web UI accepts: " +
		"(1) a raw HTTP request as copied from Burp or Yakit (request line, header block, an empty " +
		"line, then the body); (2) a curl command that uses only -X, -H and -d. The result's " +
		"\"parser\" field says which one read it.",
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
	Run func(deps Deps, args json.RawMessage) (string, error)
}

// tools 就是全部工具，顺序即 tools/list 的顺序（与 spec §9 的顺序一致：两个动作工具在前，
// 三个查询/导出在后）。
//
// 每段 Description 都要说清模型看不见就不能自己判断的事（有用例钉着）：会不会写库、省略
// run_id 会读到/写到哪一批、以及（对 query.findings）空的 severity 是什么意思。
var tools = []tool{
	{
		Name: toolIngestRequest,
		Description: "Ingest one captured HTTP request into the local database. " +
			"THIS TOOL WRITES: it inserts a request row, or merges into an existing one when the same " +
			"method, normalized URL and body were already recorded in the same run (the returned " +
			"\"merged\" flag says which happened, and either way the row keeps the first observation's " +
			"request evidence). It never sends a network request: it only records what you hand it. " +
			"Arguments: raw (required, see below), source (a label for where it came from, default " +
			"\"import\"), scheme (\"http\" or \"https\": only for a raw request whose request-target has no " +
			"scheme, e.g. `GET /p HTTP/1.1`; a target that already carries a scheme contradicts a " +
			"different scheme and is rejected), resp_status, and the response evidence in one of two " +
			"forms per field: resp_headers / resp_body (text; only lossless for UTF-8) or " +
			"resp_headers_b64 / resp_body_b64 (standard base64, padding optional; byte-exact). Sending " +
			"both forms of the same field is an error, and omitting a response field means \"this " +
			"observation did not capture it\" (an existing value is kept). " +
			"The run is not an argument: the request goes into the most recent run, and when the " +
			"database holds no runs at all one is created - the same default the read tools use, so a " +
			"query.assets/query.findings call without run_id reads exactly what this call wrote.",
		InputSchema: objectSchemaRequiring(map[string]any{
			"raw":              rawParam,
			"source":           map[string]any{"type": "string", "description": "Optional label for where this request came from; defaults to \"import\"."},
			"scheme":           map[string]any{"type": "string", "description": "Optional \"http\" or \"https\" for a raw request whose request-target carries no scheme. Ignored for curl input; rejected when it disagrees with a scheme the target already carries."},
			"resp_status":      map[string]any{"type": "integer", "description": "Optional captured response status code (0 or omitted means \"no status was captured\")."},
			"resp_headers":     map[string]any{"type": "string", "description": "Optional captured response header block as UTF-8 text. Lossy for non-UTF-8 captures; mutually exclusive with resp_headers_b64."},
			"resp_body":        map[string]any{"type": "string", "description": "Optional captured response body as UTF-8 text. Lossy for non-UTF-8 captures; mutually exclusive with resp_body_b64. An explicitly empty string means \"the body was captured and it is empty\"."},
			"resp_headers_b64": map[string]any{"type": "string", "description": "Optional captured response header block as standard base64 (padding optional): byte-exact, for non-UTF-8 captures. Mutually exclusive with resp_headers."},
			"resp_body_b64":    map[string]any{"type": "string", "description": "Optional captured response body as standard base64 (padding optional): byte-exact, for non-UTF-8 captures. Mutually exclusive with resp_body."},
		}, "raw"),
		Run: runIngestRequest,
	},
	{
		Name: toolAnalyzeRun,
		Description: "Run exactly one analyzer over one stored request and write its results. " +
			"THIS TOOL WRITES: one finding row per result, keyed on (request_id, analyzer, title), so " +
			"running the same analyzer on the same request again updates those rows instead of adding " +
			"new ones - it is idempotent per (request_id, analyzer, title), and the run id, the row id, " +
			"created_at and verdict are left alone by a re-run. " +
			"Arguments: request_id (required, the id ingest.request or the UI returned) and analyzer " +
			"(required, one of this server's analyzer names). Returns {count, results:[{analyzer, " +
			"title, severity, confidence, detail}]} in the analyzer's own order. An analyzer that is " +
			"not registered, or a request that does not exist, is an error; an analyzer that fails " +
			"internally is an error too and writes nothing - a broken analyzer is never turned into a " +
			"finding.",
		InputSchema: objectSchemaRequiring(map[string]any{
			"request_id": map[string]any{"type": "integer", "description": "The id of a stored request (from ingest.request or the web UI)."},
			"analyzer":   map[string]any{"type": "string", "description": "The name of exactly one registered analyzer to run over that request."},
		}, "request_id", "analyzer"),
		Run: runAnalyzeRun,
	},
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

// objectSchema 拼一个"参数全部可选"的 inputSchema：一个空的 required 数组在 schema 里没有
// 意义，有的客户端还会把它当成"必须一个都不给"。
func objectSchema(props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props}
}

// objectSchemaRequiring 拼一个带 required 的 inputSchema（写工具有必填参数）。
func objectSchemaRequiring(props map[string]any, required ...string) map[string]any {
	schema := objectSchema(props)
	schema["required"] = required
	return schema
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
//   - args 为空（调用方没给 arguments）按空对象处理：此时缺 required 字段由各工具自己报错
//     （"raw is required"），因为 schema 不是执行体，光靠它挡不住一个不校验的客户端；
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
func safeRun(t tool, deps Deps, args json.RawMessage) (text string, err error) {
	defer func() {
		if r := recover(); r != nil {
			text = ""
			err = fmt.Errorf("the tool panicked: %v", r)
		}
	}()
	return t.Run(deps, args)
}

// runIngestRequest 是 ingest.request 的执行体：解参数 → pipeline.Ingest → 把结果编成正文。
//
// 它自己**不解析、不解 base64、不开批次**：那些都在 pipeline.Ingest 里，与 HTTP 的
// POST /api/import 是同一份。正文就是 pipeline.IngestResult 的 JSON，所以两个门的响应同形。
func runIngestRequest(deps Deps, args json.RawMessage) (string, error) {
	var a struct {
		Raw            string  `json:"raw"`
		Source         string  `json:"source"`
		Scheme         string  `json:"scheme"`
		RespStatus     *int    `json:"resp_status"`
		RespHeaders    *string `json:"resp_headers"`
		RespHeadersB64 *string `json:"resp_headers_b64"`
		RespBody       *string `json:"resp_body"`
		RespBodyB64    *string `json:"resp_body_b64"`
	}
	if err := decodeArgs(args, &a, "raw", "source", "scheme", "resp_status",
		"resp_headers", "resp_headers_b64", "resp_body", "resp_body_b64"); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Raw) == "" {
		return "", errors.New(`argument "raw" is required: pass the captured request as text ` +
			"(a raw HTTP request, or a curl command using only -X, -H and -d)")
	}
	res, err := pipeline.Ingest(deps.DB, pipeline.DefaultRun(deps.DB, ""), pipeline.IngestInput{
		Raw:            a.Raw,
		Source:         a.Source,
		Scheme:         a.Scheme,
		RespStatus:     a.RespStatus,
		RespHeaders:    a.RespHeaders,
		RespHeadersB64: a.RespHeadersB64,
		RespBody:       a.RespBody,
		RespBodyB64:    a.RespBodyB64,
	})
	if err != nil {
		return "", err
	}
	return marshalText(res)
}

// runAnalyzeRun 是 analyze.run 的执行体：解参数 → pipeline.RunOne → pipeline.AnalyzeResponse。
//
// 与 HTTP 的 POST /api/analyze 调的是同一个 RunOne，返回的是同一个形状，所以幂等规则
// （(request_id, analyzer, title) 上更新而不是新增）不可能在两边各说一套。
func runAnalyzeRun(deps Deps, args json.RawMessage) (string, error) {
	var a struct {
		RequestID *int64  `json:"request_id"`
		Analyzer  *string `json:"analyzer"`
	}
	if err := decodeArgs(args, &a, "request_id", "analyzer"); err != nil {
		return "", err
	}
	if a.RequestID == nil || *a.RequestID <= 0 {
		return "", errors.New(`argument "request_id" is required and must be a positive integer ` +
			"(the id ingest.request or the web UI returned for a stored request)")
	}
	if a.Analyzer == nil || strings.TrimSpace(*a.Analyzer) == "" {
		return "", errors.New(`argument "analyzer" is required: name exactly one registered analyzer`)
	}
	if deps.Reg == nil {
		return "", errors.New("this server was started without an analyzer registry, so no analyzer can run: " +
			"start it with `vhk mcp`, which wires the same registry `vhk serve` uses")
	}
	results, err := pipeline.RunOne(deps.DB, deps.Reg, *a.RequestID, strings.TrimSpace(*a.Analyzer))
	if err != nil {
		return "", err
	}
	return marshalText(pipeline.NewAnalyzeResponse(results))
}

func runQueryAssets(deps Deps, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a, "run_id"); err != nil {
		return "", err
	}
	runID, err := resolveRun(deps.DB, a.RunID)
	if err != nil {
		return "", err
	}
	hosts, err := store.LoadHosts(deps.DB, runID)
	if err != nil {
		return "", err
	}
	return marshalText(hosts)
}

func runQueryFindings(deps Deps, args json.RawMessage) (string, error) {
	var a struct {
		RunID    *int64  `json:"run_id"`
		Severity *string `json:"severity"`
	}
	if err := decodeArgs(args, &a, "run_id", "severity"); err != nil {
		return "", err
	}
	runID, err := resolveRun(deps.DB, a.RunID)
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

	findings, err := store.LoadFindings(deps.DB, runID)
	if err != nil {
		return "", err
	}
	if filter != "" {
		// 过滤与显示同一口径：Severity 已经是显示形态（空值折成 Unknown），所以
		// {"severity":"unknown"} 也能命中库里 severity 为空的那种行。
		filter = store.SeverityText(filter)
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

func runReportExport(deps Deps, args json.RawMessage) (string, error) {
	var a struct {
		RunID *int64 `json:"run_id"`
	}
	if err := decodeArgs(args, &a, "run_id"); err != nil {
		return "", err
	}
	runID, err := resolveRun(deps.DB, a.RunID)
	if err != nil {
		return "", err
	}
	// 直接返回构建器的字节，不做任何二次加工（不重排、不追加标题）：这样"从 MCP 拿到的
	// 报告"与"从界面下载的报告"是同一份文件，逐字节可比。
	md, err := report.ExportMarkdown(deps.DB, runID)
	if err != nil {
		return "", fmt.Errorf("export the report of run %d: %w", runID, err)
	}
	return md, nil
}

// resolveRun 把"可选的 run_id"折成具体的一个批次。
//
// 这是 MCP 与 HTTP 界面写法上最大的不同（语义上没有不同）：HTTP 的读端点也用
// store.LatestRunID 作为默认批次，但它没有 run_id 参数。默认范围必须显式、可预期（最近一批），
// 而且"库是空的"必须是一个带补救办法的错误，不能是空结果——空结果会被模型读成"这个库里确实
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
			"import a request first (ingest.request, or `vhk serve` and paste one into the UI), then call this tool again")
	}
	return id, nil
}
