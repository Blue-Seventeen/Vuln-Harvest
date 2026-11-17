// Package mcp 是 Vuln-Harvest 的 AI 入口：stdio 上的一个 MCP 服务，把产品的能力（导入、分析、
// 资产、发现、报告）以五个工具交给外部 AI 客户端调用。
//
// 它与 HTTP 界面共用同一份能力实现，不是"另写一套给 AI 的"：ingest.request 调 pipeline.Ingest
// （与 POST /api/import 同一个函数），analyze.run 调 pipeline.RunOne（与 POST /api/analyze
// 同一个函数），query.assets / query.findings 走 store 的 loader（与报告渲染同一份行），
// report.export 直接返回 report.ExportMarkdown 的字节。一致性由两个测试守着：
// TestHTTPImportAndMCPIngestStoreTheSameRows（逐列比较两个门存下来的行）与
// TestReportExportReturnsTheSameBytesAsTheReportPackage（逐字节比较报告）。
//
// 三条约束是本包的结构，不是"注意一下"级别的约定：
//
//  1. 传输只有 stdio，一行一个 JSON-RPC 2.0 对象，不绑任何网络端口。本包不 import "net"
//     （server_test.go 的 TestPackageCannotWriteToStdoutOrOpenPorts 守着），所以"顺手再加一个
//     HTTP 传输"不会悄悄发生。
//
//  2. stdout 只承载协议帧，别的什么都没有。协议输出只走 Serve 的 io.Writer 参数，
//     诊断信息归 CLI 层（写 stderr）。守法分两层，都由
//     TestPackageCannotWriteToStdoutOrOpenPorts 守着：一层是依赖面（本包不 import "os"，
//     所以拿不到 os.Stdout；也不 import "log"，那是一个测试捕获不到的全进程 writer），
//     另一层是源码文本（`fmt` 本来就在包里，`fmt.Println` 不 import 任何东西就能写 stdout，
//     所以再扫一遍 fmt.Print* / print / println 的调用形态）。只靠第一层是不够的，
//     这正是这条注释曾经写过头的地方。
//
//     扫描面是**可达集合**而不是本目录：`go list -deps ./internal/mcp` 里的 os 是从
//     internal/store 进来的、internal/httpreq 又挂在 store 下面，所以这些包与 report、
//     pipeline、analyzer 的源码也在扫描范围内（规则略宽：它们必须用 os，禁的是 fmt.Print*/print/
//     println 与任何 os.Stdout 引用）。只扫本目录的两个文件时，store 读路径里一个 stray Println
//     会让每个客户端错位，而守卫是绿的。
//
//  3. 五个工具里有两个会写库（ingest.request、analyze.run），三个只读。M1 **没有** scope.check
//     那道硬闸门（spec §9，M2）——写工具写的是本机采集库，它们不发任何网络请求，所以"越界
//     目标"这件事在 M1 里没有可发生的入口。这条限制是 M1 的边界，不是"已经有闸门"。
package mcp

import (
	"bufio"
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

// Version 是 serverInfo 里报告的版本号，也就是 `vhk version` 打印的那个版本。
//
// 只有一份定义（cmd/vhk 直接引用这里）：MCP 客户端看到的版本与命令行报告的版本各说一套，
// 只会给排查多造一条假线索。
const Version = "0.1.0-m1"

// protocolVersion 是 initialize 回报的 MCP 协议版本。
//
// 本包实现的是它的一个子集：initialize、ping、tools/list、tools/call，以及"什么都不用回"
// 的通知。没有 resources/*、prompts/* 这类能力——对一个没实现的请求回一个编造的 result，
// 比回 -32601 更糟：客户端会以为自己握手成功了一个能力。
const protocolVersion = "2024-11-05"

// maxLineBytes 是一行输入的上限（16 MiB，够放下任何一段报文或一份报告帧）。
//
// Scanner 超限后会永久停止（返回 ErrTooLong）。这既是内存护栏，也是"这个会话结束了"的
// 判据：读不全的一行会把后面所有帧的分界搞乱，与其猜，不如带着错误退出让客户端看见。
// Serve 在退出前仍然写一帧 -32700：客户端可能正等在某条响应上，"没有任何回应"表现为
// "服务端卡住了"，而一句明确的拒绝至少能让它知道该重连。
const maxLineBytes = 16 << 20

// JSON-RPC 2.0 错误码。只列本包真的会发出的四个。
const (
	codeParseError     = -32700 // 这一行不是 JSON
	codeInvalidRequest = -32600 // 是 JSON，但不是请求对象
	codeMethodNotFound = -32601 // 方法不存在
	codeInvalidParams  = -32602 // 方法与参数形状对不上（协议层）
	codeInternalError  = -32603 // 服务端自己坏了（例如没接库）
)

// Deps 是 Serve 需要的依赖。
//
// 两个字段就是两个门共用的那两份东西：
//   - DB：所有工具都要用它（读 loader、pipeline.Ingest/RunOne 都只接一个 *sql.DB）；
//   - Reg：只有 analyze.run 需要（它要按名字找到分析器）。读工具不看它，所以一个只有 DB 的
//     Deps 能让三个读工具正常工作、并让 analyze.run 明确失败——这正是"少一条依赖"该有的样子。
//
// `vhk mcp` 装的是与 `vhk serve` 同一个注册表（analyzer.NewRegistry(内置分析器)），所以
// "界面能跑的分析器"与"AI 能跑的分析器"是同一份清单。
type Deps struct {
	DB  *sql.DB
	Reg *analyzer.Registry
}

// request 是一条进来的 JSON-RPC 消息。
//
// ID 用 json.RawMessage 而不是 any：本包对 id 的全部承诺是"原样送回"，而解成 any 再
// 序列化一次会改掉数字的表示形式（1e2 → 100、大整数丢精度），客户端就在自己的待办表里
// 找不到这条响应了。
//
// 请求/通知的判据是 **method 与 id 两件事**，不是只看 id：
//   - 有 method、没有 id → 通知（不回帧）；
//   - 有 method、有 id（含显式的 `"id":null`）→ 请求（照常回复。JSON-RPC 只禁止省略 id 的
//     通知，没有把 null 归进去，而两种情况在 len(ID) 上就分开了）；
//   - 没有 method → 两者都不是，-32600（`{}` 是最小的那个形状，它以前被当成通知吞掉了）。
//
// JSONRPC 字段会被解出来但**不参与校验**：本进程只服务一个客户端、不做多路复用，一个漏掉
// "jsonrpc" 的消息仍然语义明确，回一个 -32600 只会让本来能用的客户端连不上。回复里永远写
// "2.0"。
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

// response 是一条出去的 JSON-RPC 响应。Result 与 Error 互斥，用 omitempty 分开。
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func resultResponse(id json.RawMessage, result any) *response {
	return &response{JSONRPC: "2.0", ID: idForEcho(id), Result: result}
}

func errorResponse(id json.RawMessage, code int, msg string) *response {
	return &response{JSONRPC: "2.0", ID: idForEcho(id), Error: &rpcError{Code: code, Message: msg}}
}

// idForEcho 是 id 的**回显**形态：合法 UTF-8 原样返回（逐字节），否则换成 null。
//
// JSON-RPC 的 id 是调用方给的不透明值，本包承诺"原样送回"——但这条承诺有一个前提：stdout 上
// 的每个帧必须自己是合法 UTF-8。`{"jsonrpc":"2.0","id":"\xff\xfe","method":"ping"}` 是
// **语法上合法**的 JSON（Go 的 json.Valid 只查语法，不查编码），它的 id 原样写回去会让流上
// 出现非法 UTF-8：客户端解析那一帧失败，而 stdio 是一条流，后续帧一起跟着遭殃。
//
// 两害相权：回一个 null（那一条请求对不上号，但它失败得明确）好过写坏整条流。合法 id 一个
// 字节都不动——TestIDsKeepTheirOriginalJSONType 与 TestNullAndZeroIDsAreRequests 守着这一半。
func idForEcho(id json.RawMessage) json.RawMessage {
	if len(id) == 0 || utf8.Valid(id) {
		return id
	}
	return nullID()
}

// nullID 是"没有 id 可回"时的 id：解析错误与非请求对象的响应必须带 id: null，
// 而不是省掉这个字段（省掉之后有些客户端会把帧当成通知丢掉）。
func nullID() json.RawMessage { return json.RawMessage("null") }

// Serve 在 r 上读、往 w 上写，跑 MCP stdio 主循环。
//
// EOF 是正常结束（返回 nil，CLI 退出码 0）；读/写失败与超长行返回错误。
// w 上只会出现协议帧：每个 Encode 输出一行，行内没有裸换行（正文里的换行由 JSON 转义）。
// 这是本包唯一的写出口。
func Serve(r io.Reader, w io.Writer, deps Deps) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	enc := json.NewEncoder(w)
	// 协议帧不做 HTML 转义：报告正文里的 < > & 本来会被编成 \u003c 之类，客户端解码后虽然
	// 一模一样，但原样的帧才是能用肉眼读、能用 diff 比较的东西。
	enc.SetEscapeHTML(false)

	firstLine := true
	for sc.Scan() {
		line := sc.Bytes()
		if firstLine {
			// 首行的 UTF-8 BOM 要吃掉。这个 Windows/PowerShell 目标上，重定向与不少编辑器
			// 都会给第一行带上它；BOM 不是空白，TrimSpace 不会动，于是整个会话因为一个看不见
			// 的字节而"解析失败"，而客户端拿不到任何指向原因的线索。
			line = bytes.TrimPrefix(line, utf8BOM)
			firstLine = false
		}
		resp := handleLine(line, deps)
		if resp == nil {
			continue
		}
		if err := enc.Encode(resp); err != nil {
			return fmt.Errorf("write response: %w", err)
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			// 超长的一行让 Scanner 永久停止：后面所有帧的分界已经不可知，所以这个会话该结束了。
			// 但退出之前留下一个明确的答复，总比静默丢包好——客户端可能正等在某条响应上，
			// 而"没有任何回应"表现为"服务端卡住了"。
			frame := errorResponse(nullID(), codeParseError,
				fmt.Sprintf("a line exceeded the %d byte limit, so this session is closed", maxLineBytes))
			if encErr := enc.Encode(frame); encErr != nil {
				return fmt.Errorf("read stdin: %w (and reporting the over-long line failed: %v)", err, encErr)
			}
			return fmt.Errorf("read stdin: %w", err)
		}
		return fmt.Errorf("read stdin: %w", err)
	}
	return nil
}

// utf8BOM 是 UTF-8 的字节序标记。它只可能出现在一个流的最前面，所以只有首行需要处理。
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// handleLine 处理一行输入，返回 nil 表示"这一行不要回复"（空行、通知）。
//
// 这个函数的返回值只有三种：一帧响应、零帧（通知/空行）、一个错误帧。
// 没有第四种可能——尤其没有"写点什么到别处"。
//
// 坏输入的回答不一样，区分它们是承重的：
//   - 根本不是 JSON → -32700 + id:null（连消息是什么都不知道）；
//   - 合法 JSON 但不是对象 → -32600 + id:null；
//   - 合法 JSON 对象、但某个字段类型不对 → -32600 + **尽量回显它的 id**。这一行没有传输
//     问题，id 一读就出来；回 -32700 会让客户端永远对不上这条响应，还会因为"重试"语义
//     对着一个永久写错的请求无限重试；
//   - 合法 JSON 对象、既没有 method 也没有 id（典型形状是 `{}`）→ -32600 + id:null。
//     它不是通知：JSON-RPC 2.0 的通知必须有 method。以前这里按"有没有 id"判定，于是 `{}`
//     被当成通知、一个字节都不回——客户端永远等不到答案，也看不出自己发错了；
//   - 有 id 但没有 method → -32600 + 回显那个 id（method 是请求的必需字段，"unknown method \"\""
//     会把"你少写了一个字段"说成"这个方法不存在"）；
//   - 通知（有 method、没有 id）→ 不回复，这是 JSON-RPC 2.0 的硬规则。
func handleLine(line []byte, deps Deps) *response {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		// 空行不是消息（不少客户端在最后一个帧之后还会多打一个换行）。回一个 parse error
		// 只是往流里塞一个客户端没请求过的帧。
		return nil
	}
	if !json.Valid(trimmed) {
		return errorResponse(nullID(), codeParseError, "the line is not valid JSON")
	}
	if trimmed[0] != '{' {
		return errorResponse(nullID(), codeInvalidRequest, "a JSON-RPC message must be an object")
	}
	var req request
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return errorResponse(idOf(trimmed), codeInvalidRequest,
			"the request object is malformed: "+describeMalformedRequest(err))
	}
	if req.Method == "" {
		// method 是请求与通知的共同必需字段：没有它，这个对象两者都不是。
		if len(req.ID) == 0 {
			return errorResponse(nullID(), codeInvalidRequest,
				"a JSON-RPC message needs a method: this object has neither a method nor an id, "+
					"so it is neither a request nor a notification")
		}
		return errorResponse(req.ID, codeInvalidRequest,
			"a JSON-RPC request needs a method: this object has an id but no method")
	}
	if len(req.ID) == 0 {
		// 通知：不得回复。notifications/initialized 走的就是这条，M1 没有握手状态要维护，
		// 于是"什么都不做"就是正确处理；回一个帧会让客户端收到它没请求过的响应。
		return nil
	}
	return dispatch(req, deps)
}

// idOf 尽量从一行合法 JSON 对象里取出 id；读不出来就返回 null（与"没有 id"同一个答复）。
func idOf(line []byte) json.RawMessage {
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(line, &envelope); err != nil {
		return nullID()
	}
	id, ok := envelope["id"]
	if !ok || len(id) == 0 {
		return nullID()
	}
	return id
}

// describeMalformedRequest 把一个"字段类型不对"的解码错误说成人能照做的话。
//
// 不转述 Go 自己的错误文本（"json: cannot unmarshal number into Go struct field
// request.method of type string"）：那串东西把内部类型名漏给客户端，而且既没说清哪个
// 字段、也没说清应该是什么。措辞来自 pipeline.DescribeTypeMismatch——工具参数那条路用的
// 是同一个函数，所以两类输入（信封字段、工具参数）不会对同一件事说两句不同的话。
func describeMalformedRequest(err error) string {
	if field, reason, ok := pipeline.DescribeTypeMismatch(err); ok {
		return fmt.Sprintf("field %q %s", field, reason)
	}
	return "a field has the wrong JSON type"
}

// dispatch 是方法表。方法名与工具名一样是协议，改名等于改协议。
//
// ping 是 MCP 基类协议里的健康检查：回它一个空对象，客户端据此判定服务端还活着。
// 没实现的 resources/prompts 之类一律回 -32601——编一个 result 比回"没有这个方法"更糟，
// 客户端会以为自己握手成功了一个能力。
func dispatch(req request, deps Deps) *response {
	switch req.Method {
	case "initialize":
		return resultResponse(req.ID, map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "vuln-harvest", "version": Version},
		})
	case "ping":
		return resultResponse(req.ID, map[string]any{})
	case "tools/list":
		return resultResponse(req.ID, map[string]any{"tools": toolDefinitions()})
	case "tools/call":
		return toolsCall(req, deps)
	default:
		return errorResponse(req.ID, codeMethodNotFound, fmt.Sprintf("unknown method %q", req.Method))
	}
}

// toolsCall 解开 tools/call 的信封，把执行结果包成 result。
//
// 这里的顺序是刻意的，而且被用例钉着：先校验信封（-32602），再看服务端有没有库（-32603），
// 最后才执行工具（失败 → result + isError）。把三者混在一起就会让"参数写错了"和
// "工具做不成"在客户端看来一模一样。
func toolsCall(req request, deps Deps) *response {
	params := bytes.TrimSpace(req.Params)
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if len(params) == 0 || params[0] != '{' || json.Unmarshal(params, &p) != nil {
		return errorResponse(req.ID, codeInvalidParams,
			`tools/call needs params shaped like {"name": "<tool>", "arguments": {...}}`)
	}
	if p.Name == "" {
		return errorResponse(req.ID, codeInvalidParams, "tools/call is missing the tool name")
	}
	t, ok := toolLookup(p.Name)
	if !ok {
		return errorResponse(req.ID, codeInvalidParams,
			fmt.Sprintf("unknown tool %q (this server has: %s)", p.Name, strings.Join(toolNames(), ", ")))
	}
	args := bytes.TrimSpace(p.Arguments)
	if string(args) == "null" {
		// "arguments": null 与省略是同一个意思（三个工具的参数全可选）。
		args = nil
	}
	if len(args) > 0 && args[0] != '{' {
		return errorResponse(req.ID, codeInvalidParams, `tools/call "arguments" must be an object`)
	}
	if deps.DB == nil {
		return errorResponse(req.ID, codeInternalError, "this server was started without a database")
	}

	text, err := safeRun(t, deps, args)
	if err != nil {
		// 工具执行失败不是协议失败：调用形状是对的，只是这件事做不成。回一个正常的 result
		// 并置 isError，让模型看见原因、自己决定下一步；回 JSON-RPC error 会被客户端当成
		// 通信故障（有的重试，有的直接断开），真正的原因反而没人看见。
		return resultResponse(req.ID, map[string]any{
			"content": []map[string]any{{"type": "text", "text": err.Error()}},
			"isError": true,
		})
	}
	return resultResponse(req.ID, map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
	})
}
