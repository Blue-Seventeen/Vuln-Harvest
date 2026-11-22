package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
)

// 本文件的用例全部经过真实的 stdin/stdout 两个流：连 Serve 的签名（io.Reader/io.Writer）都是
// 被测试的对象。不启子进程——stdio 的语义在这两个流上已经完整。

// session 把一段 stdin 文本喂给 Serve，返回原始 stdout 与按行切开的帧。
//
// 帧的判据在这里一次做掉，因为它是本包最容易被破坏的性质：**stdout 上每一行都必须是一个
// 完整的 JSON 值，并且以换行结尾**。任何一个走偏的 fmt.Print 都会让这里的用例红，
// 而不是让客户端在一个看起来像服务端 bug 的 parse error 上掉线。
func session(t *testing.T, deps Deps, in string) (string, []string) {
	t.Helper()
	raw, lines, err := sessionAndError(t, deps, in)
	if err != nil {
		t.Fatalf("Serve: %v", err)
	}
	return raw, lines
}

// sessionAndError 与 session 相同，但把 Serve 的返回值也交回来。
//
// 有些用例里"带着错误退出"本身就是契约的一部分（超长行），而那些用例仍然要求帧已经写出去，
// 所以错误不能由辅助函数直接判死。
func sessionAndError(t *testing.T, deps Deps, in string) (string, []string, error) {
	t.Helper()
	var out bytes.Buffer
	serveErr := Serve(strings.NewReader(in), &out, deps)
	raw := out.String()
	if raw == "" {
		return raw, nil, serveErr
	}
	if !strings.HasSuffix(raw, "\n") {
		t.Fatalf("stdout does not end with a newline, so the last frame is not framed: %q", raw)
	}
	// 整条流必须是合法 UTF-8。json.Valid 只查语法、不查编码，所以这一条要单独断言：
	// 一个非法字节就能让客户端解析那一帧失败，而 stdio 是一条流，后面的帧跟着遭殃。
	if !utf8.ValidString(raw) {
		t.Fatalf("stdout is not valid UTF-8 (a frame carries raw bytes the transport cannot hold): %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("stdout line %d is not a single JSON value (something else wrote to stdout): %q", i, line)
		}
	}
	return raw, lines, serveErr
}

// frame 是响应的信封。ID 用 RawMessage：本包对 id 的全部承诺就是"原样送回"，
// 任何把它解成 any 的写法（再序列化一次）都会悄悄改掉数字的表示形式。
type frame struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func decodeFrame(t *testing.T, line string) frame {
	t.Helper()
	var f frame
	if err := json.Unmarshal([]byte(line), &f); err != nil {
		t.Fatalf("the frame is not JSON-RPC: %v\n%s", err, line)
	}
	if f.JSONRPC != "2.0" {
		t.Errorf("the frame must carry jsonrpc \"2.0\": %s", line)
	}
	return f
}

// callResult 是 tools/call 的 result 形状。
type callResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	IsError bool `json:"isError"`
}

// toolResult 取出 tools/call 的 result，并断言这一帧**不是** JSON-RPC 错误。
// 工具执行失败必须是 result + isError：折成 JSON-RPC error 会让客户端把它当成通信故障
// （有的客户端会重试、有的会断开），而真相是"这件事做不成"。
func toolResult(t *testing.T, f frame) callResult {
	t.Helper()
	if f.Error != nil {
		t.Fatalf("tools/call answered with a JSON-RPC error %d (%s); a tool failure belongs in result.isError",
			f.Error.Code, f.Error.Message)
	}
	var res callResult
	if err := json.Unmarshal(f.Result, &res); err != nil {
		t.Fatalf("tools/call result is not the expected shape: %v\n%s", err, f.Result)
	}
	if len(res.Content) != 1 || res.Content[0].Type != "text" {
		t.Fatalf("tools/call result must carry exactly one text content block, got %+v", res.Content)
	}
	return res
}

func TestInitializeReportsProtocolVersionAndToolsCapability(t *testing.T) {
	_, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
	if len(lines) != 1 {
		t.Fatalf("initialize must get exactly one response, got %d: %v", len(lines), lines)
	}
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("initialize failed: %+v", f.Error)
	}
	if string(f.ID) != "1" {
		t.Errorf("id = %s, want 1", f.ID)
	}
	var res struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
		ServerInfo      struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if err := json.Unmarshal(f.Result, &res); err != nil {
		t.Fatalf("initialize result: %v\n%s", err, f.Result)
	}
	if res.ProtocolVersion == "" {
		t.Error("initialize must report protocolVersion; a client that cannot pin a version may refuse the session")
	}
	if _, ok := res.Capabilities["tools"]; !ok {
		t.Errorf("capabilities must announce tools, got %v", res.Capabilities)
	}
	if res.ServerInfo.Name != "vuln-harvest" {
		t.Errorf("serverInfo.name = %q, want \"vuln-harvest\"", res.ServerInfo.Name)
	}
	if res.ServerInfo.Version != Version {
		t.Errorf("serverInfo.version = %q, want %q (the same version `vhk version` prints)", res.ServerInfo.Version, Version)
	}
}

// TestNotificationsGetNoReply 通知（没有 id 的消息）一个字节都不能回。
// notifications/initialized 是最常被顺手回一句的那条：M1 没有握手状态要维护，
// "什么都不做"就是正确处理；回一个帧会让客户端收到它没请求过的响应。
func TestNotificationsGetNoReply(t *testing.T) {
	raw, lines := session(t, Deps{}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n")
	if raw != "" || len(lines) != 0 {
		t.Fatalf("a notification must produce zero bytes of output, got %q", raw)
	}

	raw, lines = session(t, Deps{}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"two","method":"tools/list","params":{}}`,
	}, "\n")+"\n")
	if len(lines) != 2 {
		t.Fatalf("three lines, one of them a notification, must produce exactly 2 responses; got %d:\n%s", len(lines), raw)
	}
	if strings.Contains(raw, "initialized") {
		t.Errorf("the notification leaked into stdout: %s", raw)
	}
}

// TestIDsKeepTheirOriginalJSONType id 必须原样送回。字符串 id 变成数字（或反过来）
// 会让客户端在自己的待办表里找不到这条响应：请求就永远挂着。
func TestIDsKeepTheirOriginalJSONType(t *testing.T) {
	raw, lines := session(t, Deps{}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":"two","method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":1.5,"method":"tools/list"}`,
	}, "\n")+"\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 responses, got %d:\n%s", len(lines), raw)
	}
	want := []string{`"two"`, `7`, `1.5`}
	for i, w := range want {
		if got := string(decodeFrame(t, lines[i]).ID); got != w {
			t.Errorf("frame %d id = %s, want %s", i, got, w)
		}
	}
	if !strings.Contains(raw, `"id":"two"`) {
		t.Errorf("a string id must come back quoted, not bare: %s", raw)
	}
}

func TestUnknownMethodIsMethodNotFound(t *testing.T) {
	_, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":1,"method":"nope"}`+"\n")
	f := decodeFrame(t, lines[0])
	if f.Error == nil || f.Error.Code != -32601 {
		t.Fatalf("unknown method must answer -32601, got %+v", f.Error)
	}
	if string(f.ID) != "1" {
		t.Errorf("the error must still echo the request id, got %s", f.ID)
	}
}

// TestMalformedLineIsAParseErrorWithNullID 解析不出来的行只能回 -32700 且 id 为 null：
// 这一刻我们没有 id 可以回（连请求是什么都不知道）。
func TestMalformedLineIsAParseErrorWithNullID(t *testing.T) {
	raw, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":1,"method":`+"\n")
	if len(lines) != 1 {
		t.Fatalf("an unparseable line must still produce exactly one error frame, got %d:\n%s", len(lines), raw)
	}
	f := decodeFrame(t, lines[0])
	if f.Error == nil || f.Error.Code != -32700 {
		t.Fatalf("a malformed line must answer -32700, got %+v", f.Error)
	}
	if string(f.ID) != "null" {
		t.Errorf("a parse error must carry id null, got %s", f.ID)
	}
	if !strings.Contains(raw, `"id":null`) {
		t.Errorf("the frame must literally carry \"id\":null, got %s", raw)
	}
}

// TestValidJSONThatIsNotARequestIsInvalidRequest 合法 JSON 但不是请求对象（数组、数字）
// 不是"解析失败"，而是"这不是请求"——回 -32700 会把一个格式正确的客户端 bug 说成传输错误。
func TestValidJSONThatIsNotARequestIsInvalidRequest(t *testing.T) {
	for _, in := range []string{`[1,2]`, `"tools/list"`, `42`} {
		_, lines := session(t, Deps{}, in+"\n")
		if len(lines) != 1 {
			t.Fatalf("%s: want exactly one frame, got %d", in, len(lines))
		}
		f := decodeFrame(t, lines[0])
		if f.Error == nil || f.Error.Code != -32600 {
			t.Errorf("%s: want -32600, got %+v", in, f.Error)
		}
		if string(f.ID) != "null" {
			t.Errorf("%s: want id null, got %s", in, f.ID)
		}
	}
}

// TestInvalidUTF8IDDoesNotCorruptTheStream 钉住 C2 的第一条。
//
// `{"jsonrpc":"2.0","id":"\xff\xfe","method":"ping"}` 是**语法上合法**的 JSON（Go 的
// json.Valid 只查语法，不查编码），而它的 id 原样写回去会让 stdout 上出现非法 UTF-8：
// 客户端解析那一帧失败，而 stdio 是一条流，后面的帧也一起废掉。
//
// 修复是不把那个 id 送回去（换成 null）：那一条请求对不上号，但它失败得明确；合法 id 一个
// 字节都不动（相邻的 TestIDsKeepTheirOriginalJSONType 守着这一半）。整条流的合法性由
// sessionAndError 的那条 utf8.ValidString 断言兜住，这里只管"这一帧确实回来了并且 id 是 null"。
func TestInvalidUTF8IDDoesNotCorruptTheStream(t *testing.T) {
	raw, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":"`+"\xff\xfe"+`","method":"ping"}`+"\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one frame, got %d: %q", len(lines), raw)
	}
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("ping with an unusable id should still be answered, got %+v", f.Error)
	}
	if string(f.ID) != "null" {
		t.Fatalf("id = %q, want null (an id that is not valid UTF-8 cannot be echoed)", string(f.ID))
	}
}

// TestEmptyObjectIsAnInvalidRequest 钉住 C2 的第二条：判据是"有 method 或 id"，不是"有 id"。
//
// `{}` 是合法 JSON、不是请求：JSON-RPC 2.0 要求 -32600 并把 id 置为 null。以前它落进
// "没有 id = 通知"那一支，一个字节都不回——客户端永远等不到答案，也看不出自己发错了。
func TestEmptyObjectIsAnInvalidRequest(t *testing.T) {
	cases := []struct {
		name   string
		line   string
		wantID string
	}{
		{"empty object", `{}`, "null"},
		{"only jsonrpc", `{"jsonrpc":"2.0"}`, "null"},
		{"id without a method", `{"jsonrpc":"2.0","id":7}`, "7"},
		{"string id without a method", `{"jsonrpc":"2.0","id":"x"}`, `"x"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw, lines := session(t, Deps{}, c.line+"\n")
			if len(lines) != 1 {
				t.Fatalf("want exactly one frame (silence would look like a hang), got %d: %q", len(lines), raw)
			}
			f := decodeFrame(t, lines[0])
			if f.Error == nil || f.Error.Code != -32600 {
				t.Fatalf("want -32600 (this is not a request), got %+v", f.Error)
			}
			if got := string(f.ID); got != c.wantID {
				t.Fatalf("id = %s, want %s", got, c.wantID)
			}
			if !strings.Contains(f.Error.Message, "method") {
				t.Fatalf("the message must say what is missing, got %q", f.Error.Message)
			}
		})
	}

	// 反向对照：有 method、没有 id 的仍然是通知，一个字节都不回。
	if raw, lines := session(t, Deps{}, `{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"); raw != "" || len(lines) != 0 {
		t.Fatalf("a notification must still get no reply, got %q", raw)
	}
}

// TestToolsListReturnsExactlyTheFiveNames 钉住工具集本身：名字、顺序、描述与 schema 形状。
func TestToolsListReturnsExactlyTheFiveNames(t *testing.T) {
	_, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`+"\n")
	if len(lines) != 1 {
		t.Fatalf("want 1 frame, got %d", len(lines))
	}
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("tools/list failed: %+v", f.Error)
	}
	var res struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(f.Result, &res); err != nil {
		t.Fatalf("tools/list result: %v\n%s", err, f.Result)
	}
	names := make([]string, 0, len(res.Tools))
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		if tl.Description == "" {
			t.Errorf("%s has no description", tl.Name)
		}
		if tl.InputSchema["type"] != "object" {
			t.Errorf("%s: inputSchema.type = %v, want \"object\"", tl.Name, tl.InputSchema["type"])
		}
	}
	want := []string{"ingest.request", "analyze.run", "query.assets", "query.findings", "report.export"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools/list = %v, want exactly %v", names, want)
	}
}

// TestToolCallQueryFindingsOverTheWire 是最常见的那条链路：同一批数据，一次不过滤、
// 一次按 severity 过滤。断言落在正文的 JSON 上（不是子串），因为模型读的就是它。
func TestToolCallQueryFindingsOverTheWire(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "High", "high one", "suspected", "secret", "d-high")
	seedFinding(t, db, run, req, "Low", "low one", "suspected", "secret", "d-low")

	_, lines := session(t, Deps{DB: db}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query.findings","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"query.findings","arguments":{"severity":"high"}}}`,
	}, "\n")+"\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 frames, got %d", len(lines))
	}
	all := toolResult(t, decodeFrame(t, lines[0]))
	if all.IsError {
		t.Fatalf("query.findings failed: %s", all.Content[0].Text)
	}
	findings := decodeFindings(t, all.Content[0].Text)
	if len(findings) != 2 || findings[0].Title != "high one" || findings[1].Title != "low one" {
		t.Fatalf("query.findings = %+v, want the two planted findings ordered High then Low", findings)
	}

	filtered := toolResult(t, decodeFrame(t, lines[1]))
	if filtered.IsError {
		t.Fatalf(`query.findings({"severity":"high"}) failed: %s`, filtered.Content[0].Text)
	}
	only := decodeFindings(t, filtered.Content[0].Text)
	if len(only) != 1 || only[0].Title != "high one" {
		t.Fatalf(`query.findings({"severity":"high"}) = %+v, want only the High finding`, only)
	}
}

// TestReportExportOverTheWireIsOneLineAndMatchesThePackage 报告正文有很多换行，
// 但帧仍然只能占一行（换行在 JSON 字符串里被转义）。这条同时钉住两件事：
// 一行一个对象的分帧，以及"逐字节等于 report.ExportMarkdown"。
func TestReportExportOverTheWireIsOneLineAndMatchesThePackage(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	req := seedRequest(t, db, run, "a.example", "/x")
	seedFinding(t, db, run, req, "Critical", "标题", "suspected", "secret", "详情")

	want, err := report.ExportMarkdown(db, run)
	if err != nil {
		t.Fatalf("report.ExportMarkdown: %v", err)
	}
	raw, lines := session(t, Deps{DB: db},
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"report.export","arguments":{}}}`+"\n")
	if len(lines) != 1 {
		t.Fatalf("the report must arrive as exactly one frame, got %d:\n%s", len(lines), raw)
	}
	res := toolResult(t, decodeFrame(t, lines[0]))
	if res.IsError {
		t.Fatalf("report.export failed: %s", res.Content[0].Text)
	}
	if res.Content[0].Text != want {
		t.Fatalf("the exported text differs from report.ExportMarkdown:\n--- tool ---\n%q\n--- package ---\n%q",
			res.Content[0].Text, want)
	}
}

// TestToolCallsOnAnEmptyDatabaseAreToolErrors 空库（没有任何批次）对每个工具都必须是
// isError + 一句可执行的说明，而不是"零条结论"。
func TestToolCallsOnAnEmptyDatabaseAreToolErrors(t *testing.T) {
	db := newDB(t)
	for _, name := range []string{"query.assets", "query.findings", "report.export"} {
		in := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, name) + "\n"
		_, lines := session(t, Deps{DB: db}, in)
		if len(lines) != 1 {
			t.Fatalf("%s: want 1 frame, got %d", name, len(lines))
		}
		res := toolResult(t, decodeFrame(t, lines[0]))
		if !res.IsError {
			t.Errorf("%s on an empty database must set isError, got %+v", name, res)
			continue
		}
		if !strings.Contains(res.Content[0].Text, "import") {
			t.Errorf("%s: the message must name the remedy, got %q", name, res.Content[0].Text)
		}
	}
}

// TestToolExecutionFailureIsNotAJSONRPCError 参数类型不对（severity 是数字）是工具执行失败。
// 这一条与上面那条分开写，是为了让"不折成 JSON-RPC error"这句话有自己的用例。
func TestToolExecutionFailureIsNotAJSONRPCError(t *testing.T) {
	db := newDB(t)
	run := seedRun(t, db, "seed")
	seedRequest(t, db, run, "a.example", "/x")
	raw, lines := session(t, Deps{DB: db},
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"query.findings","arguments":{"severity":5}}}`+"\n")
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("a failing tool must not become a JSON-RPC error: %s", raw)
	}
	res := toolResult(t, f)
	if !res.IsError {
		t.Fatalf("a failing tool must set isError, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "severity") {
		t.Errorf("the message must say what was wrong, got %q", res.Content[0].Text)
	}
}

// TestToolsCallParamShapeErrorsAreInvalidParams 信封层面的形状错误属于协议层（-32602）：
// 参数不是对象、没有工具名、工具名不存在、arguments 不是对象。
// 这些判断都在"服务端有没有库"之前发生，所以 Deps{} 就够——顺序本身也是被断言的。
func TestToolsCallParamShapeErrorsAreInvalidParams(t *testing.T) {
	cases := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[]}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query.assets","arguments":[1]}}`,
	}
	for _, in := range cases {
		_, lines := session(t, Deps{}, in+"\n")
		if len(lines) != 1 {
			t.Fatalf("%s: want 1 frame, got %d", in, len(lines))
		}
		f := decodeFrame(t, lines[0])
		if f.Error == nil || f.Error.Code != -32602 {
			t.Errorf("%s → %+v, want -32602", in, f.Error)
		}
	}
}

// TestToolCallWithoutADatabaseIsAnInternalError 没接库是服务端装配错误，不是客户端参数错误：
// -32603 让客户端知道"重试同样的请求没有意义"。
func TestToolCallWithoutADatabaseIsAnInternalError(t *testing.T) {
	_, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query.assets"}}`+"\n")
	f := decodeFrame(t, lines[0])
	if f.Error == nil || f.Error.Code != -32603 {
		t.Fatalf("want -32603 for a server without a database, got %+v", f.Error)
	}
}

// TestEOFTerminatesTheLoopCleanly stdin 结束是正常结束：没有错误、没有多余的帧。
// 另外，最后一帧即使没有换行也必须被处理——客户端写完最后一个对象就关管道是合法的。
func TestEOFTerminatesTheLoopCleanly(t *testing.T) {
	var out bytes.Buffer
	if err := Serve(strings.NewReader(""), &out, Deps{}); err != nil {
		t.Fatalf("empty stdin must end the loop with no error, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatalf("empty stdin must produce no output, got %q", out.String())
	}

	out.Reset()
	if err := Serve(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), &out, Deps{}); err != nil {
		t.Fatalf("a last frame without a trailing newline must still be served: %v", err)
	}
	if got := strings.Count(out.String(), "\n"); got != 1 {
		t.Fatalf("want exactly 1 frame, got %d:\n%s", got, out.String())
	}
}

// TestBlankLinesAreIgnored 空行不是消息（很多客户端在最后补一个换行）。回一个 parse error
// 只会往流里塞一个客户端没请求过的帧。
func TestBlankLinesAreIgnored(t *testing.T) {
	raw, lines := session(t, Deps{}, "\n\n"+`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`+"\n\n")
	if len(lines) != 1 {
		t.Fatalf("blank lines must produce no frames, got %d:\n%q", len(lines), raw)
	}
}

// TestToolPanicAtTheWireKeepsTheSessionAlive 把 panic 真的走一遍 toolsCall。
//
// 直接测 safeRun 只能证明"那个函数自己被包住了"；把 server.go 里的 safeRun 换回 t.Run
// 之后仍然 40 个用例全绿——那说明承诺没有被任何东西守住。这条用例发两个请求给同一个会话：
// 第一个让工具 panic，第二个是 initialize。第二帧存在，才证明循环还活着。
func TestToolPanicAtTheWireKeepsTheSessionAlive(t *testing.T) {
	previous := toolLookup
	toolLookup = func(name string) (tool, bool) {
		if name == "test.boom" {
			return tool{Name: "test.boom", Run: func(Deps, json.RawMessage) (string, error) {
				panic("kaboom at the wire")
			}}, true
		}
		return findTool(name)
	}
	t.Cleanup(func() { toolLookup = previous })

	db := newDB(t)
	_, lines := session(t, Deps{DB: db}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"test.boom"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"initialize","params":{}}`,
	}, "\n")+"\n")
	if len(lines) != 2 {
		t.Fatalf("a panicking tool must not end the session: want 2 frames, got %d", len(lines))
	}
	res := toolResult(t, decodeFrame(t, lines[0]))
	if !res.IsError {
		t.Fatalf("a panicking tool must answer with isError, got %+v", res)
	}
	if !strings.Contains(res.Content[0].Text, "kaboom at the wire") {
		t.Errorf("the isError text must carry the panic, got %q", res.Content[0].Text)
	}
	if f := decodeFrame(t, lines[1]); f.Error != nil {
		t.Errorf("the session must keep serving after a panic, but the next request failed: %+v", f.Error)
	}
}

// scannedPackages 是"一次工具调用真的会执行到"的六个包。
//
// `go list -deps ./internal/mcp` 里有 os、net、log——它们是**经 internal/store 与
// internal/httpreq 进来的**（store 直接用 os 做文件系统动作，httpreq 是 store 的依赖）。
// 只扫 internal/mcp 自己的两个文件，等于对这条路径视而不见：store 的读路径里一个
// fmt.Println 会让每个客户端的帧流错位，而守卫是绿的。
//
// pipeline（ingest.request / analyze.run 走它）与 analyzer（RunOne 的分析器注册表）是 W3 之后
// 新进可达集合的两个包：写工具把它们的源码也拉进了"一次工具调用会执行到"的范围。
//
// 六个包的规则不一样，因为它们的职责不一样：
//   - mcp：最严。不 import os / log / net，且任何 fmt.Fprint* 都不许有（协议输出只走
//     Serve 收到的 io.Writer）；
//   - store / report / httpreq / pipeline / analyzer：它们**必须**用 os（store 要 stat 与复制、
//     pipeline 要读库、httpreq 同属可达集合、analyzer 没有用到但同属可达集合），所以不禁
//     import；禁的是"不需要 writer 就会往 stdout 写"的形态（fmt.Print*、内建 print/println）
//     以及任何对 os.Stdout 的引用。report 的 fmt.Fprintf(&sb, ...) 是写进 strings.Builder，
//     不是 stdout。
//
// 文件数：mcp 2、store 6、report 1、httpreq 4、pipeline 2、analyzer 2（production files）。
// 下限按这个数写死，少了任何一个包都会红。
var scannedPackages = []struct{ name, dir string }{
	{"mcp", "."},
	{"store", filepath.Join("..", "store")},
	{"report", filepath.Join("..", "report")},
	{"httpreq", filepath.Join("..", "httpreq")},
	{"pipeline", filepath.Join("..", "pipeline")},
	{"analyzer", filepath.Join("..", "analyzer")},
	{"capability", filepath.Join("..", "capability")},
}

// TestPackageCannotWriteToStdoutOrOpenPorts 是两条结构性要求的机械守卫。
//
// "stdout 只有协议帧"与"绝不绑网络端口"最可靠的守法，是让本包**拿不到**那些东西：
// 不 import os，就写不到 os.Stdout/os.Stderr；不 import net，就 Listen 不了；
// 不 import log，就不存在一个测试捕获不到的全进程 writer。
//
// import 名单还不够：`fmt` 本来就在包里（错误消息要用），所以 `fmt.Println("debug")`
// 能编译、能通过上面那一半。因此这里再扫一遍**源码文本**。而且扫描面必须是**可达集合**
// （见 scannedPackages），否则"没扫到"会被读成"没有"。
func TestPackageCannotWriteToStdoutOrOpenPorts(t *testing.T) {
	fset := token.NewFileSet()
	scanned := 0
	for _, pkg := range scannedPackages {
		files := productionSources(t, pkg.dir)
		if len(files) == 0 {
			t.Fatalf("package %s (%s): no production source files found, so the guard proves nothing", pkg.name, pkg.dir)
		}
		scanned += len(files)
		for name, src := range files {
			label := pkg.name + "/" + name
			f, err := parser.ParseFile(fset, filepath.Join(pkg.dir, name), src, parser.ImportsOnly)
			if err != nil {
				t.Fatalf("parse %s: %v", label, err)
			}
			// import 禁令只对 mcp 自己成立：store 必须 import os 才能 stat 文件。
			if pkg.name == "mcp" {
				for _, imp := range f.Imports {
					path, err := strconv.Unquote(imp.Path.Value)
					if err != nil {
						t.Fatalf("%s: unquote import %s: %v", label, imp.Path.Value, err)
					}
					switch {
					case path == "os":
						t.Errorf("%s imports os: this package must not be able to reach os.Stdout; "+
							"diagnostics belong to the CLI layer and frames go to the io.Writer passed to Serve", label)
					case path == "log":
						t.Errorf("%s imports log: log writes to a process-wide writer no test can capture, "+
							"which is exactly the stray-output hazard this package avoids", label)
					case path == "net" || strings.HasPrefix(path, "net/"):
						t.Errorf("%s imports %s: the M1 transport is stdio only and must never open a port", label, path)
					}
				}
			}
			hits := unqualifiedStdoutWrites(src)
			if pkg.name == "mcp" {
				hits = stdoutWritingCalls(src)
			}
			for _, hit := range hits {
				t.Errorf("%s writes to stdout (%s): a single line there corrupts the frame stream and the client "+
					"drops the session with a parse error that looks like a server bug", label, hit)
			}
		}
	}
	// 下限：扫到的文件数必须真的覆盖可达集合（mcp 2、store 9、report 2、httpreq 4、
	// pipeline 3、analyzer 2、capability 1 = 23）。
	//
	// 这一轮有两处增长，都是真的进了这个集合的源码：
	//   - report 从 1 个文件变成 2 个：html.go 把报告渲染成预览（report.export 的结果要能被
	//     人看着核对），它同样在一次工具调用里被执行到；
	//   - capability 是新包：五个工具名搬过去（界面也要列同一份清单，而界面 import 本包会成环）；
	//   - store 从 6 个文件变成 9 个：project.go 是项目维度（pipeline.Ingest 经由它解析
	//     "这条请求属于哪个项目"），registry.go / registry_project.go 是多库布局的解析层
	//     （项目库路径、默认项目、影子行）。三者都在一次工具调用里被执行到。
	//   - store 到 10 个（2026-11-22）：scope_json.go 是目标范围的保存口，而范围闸门在
	//     pipeline.Ingest 内部——也就是说每一次 ingest.request 都会执行到那一列。
	//   - store 到 11 个：assets.go 是资产视图的聚合读模型（两条 GROUP BY）。它不在 ingest
	//     路径上，但它在 store 包的可达集合里，下限必须跟着走。
	// 一个文件的 fmt.Println 会让每个客户端的帧流错位，而守卫是绿的——所以这份下限必须跟着走。
	const wantFiles = 25
	if scanned != wantFiles {
		t.Fatalf("scanned %d production files across %d packages, want %d: the guard must cover the "+
			"whole reachable set (mcp 2 + store 11 + report 2 + httpreq 4 + pipeline 3 + analyzer 2 + capability 1)",
			scanned, len(scannedPackages), wantFiles)
	}
}

// stdoutWritingCalls 找出源码里所有"往 stdout 写"的调用形态。
//
// 两种形态都要拦：`fmt.Print*`/`fmt.Fprint*`（包内已有 fmt；Fprint 只有在参数是 os.Stdout
// 时才是 stdout，但这个包不该有"直接写某个 writer"的调用——协议输出只走 Serve 的 enc），
// 以及语言内建的 `print`/`println`（不需要任何 import）。匹配要到词边界：`fmt.Fprintf` 里
// 含有 "printf(" 这个子串，所以内建那一项必须要求前面不是标识符字符，否则它会被误报。
func stdoutWritingCalls(src []byte) []string {
	var hits []string
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`fmt\.Print(?:f|ln)?\(`),
		regexp.MustCompile(`fmt\.Fprint(?:f|ln)?\(`),
		regexp.MustCompile(`(?:^|[^\w.])print(?:ln)?\s*\(`),
	} {
		for _, m := range re.FindAll(src, -1) {
			hits = append(hits, strings.TrimSpace(string(m)))
		}
	}
	return hits
}

// unqualifiedStdoutWrites 是**可达包**（store / report）用的判据：不需要 writer 就会写到
// 进程 stdout 的形态，以及任何对 os.Stdout 的引用。
//
// 为什么比 stdoutWritingCalls 宽松一档：report 用 fmt.Fprintf(&sb, ...) 往 strings.Builder
// 里拼报告，那是它的本职工作；把这些一并拦下只会让守卫因为噪声被关掉。而 Fprint 族一旦拿到
// os.Stdout，源码里必然出现 os.Stdout 这个标识符——所以"禁止引用 os.Stdout"覆盖了那一半。
//
// 它是**文本**扫描，所以注释里出现 `os.Stdout` 这几个字节也会被抓到。这个方向是刻意的
// （fail closed）：多一句要改的注释，好过漏掉一行真的写到 stdout 的代码。
func unqualifiedStdoutWrites(src []byte) []string {
	var hits []string
	for _, re := range []*regexp.Regexp{
		regexp.MustCompile(`fmt\.Print(?:f|ln)?\(`),
		regexp.MustCompile(`(?:^|[^\w.])print(?:ln)?\s*\(`),
		regexp.MustCompile(`\bos\.Stdout\b`),
	} {
		for _, m := range re.FindAll(src, -1) {
			hits = append(hits, strings.TrimSpace(string(m)))
		}
	}
	return hits
}

// TestStdoutWritingCallDetectorMatchesItsShapes 是探测器的下限：这些写法一条都不能漏。
// 少了这条，`stdoutWritingCalls` 可以因为正则写错而永远返回空——守卫看起来"通过"，
// 实际上什么都没守。
func TestStdoutWritingCallDetectorMatchesItsShapes(t *testing.T) {
	shapes := map[string]string{
		`fmt.Println(`:  `fmt.Println("x")`,
		`fmt.Print(`:    `fmt.Print("x")`,
		`fmt.Printf(`:   `fmt.Printf("%d", 1)`,
		`fmt.Fprintln(`: `fmt.Fprintln(w, "x")`,
		`fmt.Fprintf(`:  `fmt.Fprintf(w, "x")`,
		`print(`:        `print("x")`,
		`println(`:      `println("x")`,
		`print (`:       `print ("x")`,
		`println (`:     `println ("x")`,
	}
	for label, line := range shapes {
		if got := stdoutWritingCalls([]byte(line)); len(got) == 0 {
			t.Errorf("the detector does not match %s (source: %q)", label, line)
		}
	}
	// 反面：普通调用与格式化函数不能被误报，否则这条守卫会因为噪声被关掉。
	for _, line := range []string{
		`fmt.Errorf("x %d", 1)`,
		`fmt.Sprintf("x")`,
		`strings.Join(names, ", ")`,
		`enc.Encode(resp)`,
	} {
		if got := stdoutWritingCalls([]byte(line)); len(got) != 0 {
			t.Errorf("the detector wrongly flags %q as a stdout write (%v)", line, got)
		}
	}
}

// TestUnqualifiedStdoutDetectorMatchesItsShapes 是可达包那一条判据的下限测试。
//
// 三件事必须都被抓到：fmt.Print*（不需要 writer）、内建 print/println、以及任何 os.Stdout
// 引用（`fmt.Fprintln(os.Stdout, ...)`、`os.Stdout.Write(...)`）。同时它不能误报
// `fmt.Fprintf(&sb, ...)`——report 正是这么拼报告的。
func TestUnqualifiedStdoutDetectorMatchesItsShapes(t *testing.T) {
	for _, line := range []string{
		`fmt.Println("x")`,
		`fmt.Printf("%d", 1)`,
		`print("x")`,
		`println("x")`,
		`fmt.Fprintln(os.Stdout, "x")`,
		`os.Stdout.Write([]byte("x"))`,
	} {
		if got := unqualifiedStdoutWrites([]byte(line)); len(got) == 0 {
			t.Errorf("the reachable-set detector does not match %q", line)
		}
	}
	for _, line := range []string{
		`fmt.Fprintf(&sb, "x %d", 1)`,
		`fmt.Fprintf(w, "x")`,
		`fmt.Errorf("x")`,
		`fmt.Sprintf("x")`,
		`os.Stderr.Write([]byte("x"))`,
	} {
		if got := unqualifiedStdoutWrites([]byte(line)); len(got) != 0 {
			t.Errorf("the reachable-set detector wrongly flags %q (%v)", line, got)
		}
	}
}

// productionSources 读出 dir 下所有非测试源文件，并用"扫到了东西"的下限保证守卫不会空转。
func productionSources(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read the package directory %s: %v", dir, err)
	}
	out := make(map[string][]byte, len(entries))
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", filepath.Join(dir, name), err)
		}
		out[name] = src
	}
	if len(out) == 0 {
		t.Fatalf("no production source files found in %s, so the guard proves nothing", dir)
	}
	return out
}

// TestValidJSONObjectWithAMistypedFieldKeepsItsID 盖住一类很常见的客户端 bug：请求对象是
// 合法 JSON，只是某个字段的类型写错了（method 写成数字、jsonrpc 写成布尔）。
//
// 这一行**不是**解析失败：id 一读就出来。回 -32700 + id:null 有两个后果，都很糟：
// 客户端永远对不上这条响应；而 -32700（"传输坏了，重试"）会让一个永久写错的方法名
// 触发无限重试。所以答案是 -32600（不是请求）+ 回显 id。
func TestValidJSONObjectWithAMistypedFieldKeepsItsID(t *testing.T) {
	cases := []struct {
		line   string
		wantID string
	}{
		{`{"jsonrpc":"2.0","id":1,"method":5}`, "1"},
		{`{"jsonrpc":true,"id":"abc","method":"tools/list"}`, `"abc"`},
	}
	for _, c := range cases {
		_, lines := session(t, Deps{}, c.line+"\n")
		if len(lines) != 1 {
			t.Fatalf("%s: want exactly one frame, got %d", c.line, len(lines))
		}
		f := decodeFrame(t, lines[0])
		if f.Error == nil || f.Error.Code != -32600 {
			t.Errorf("%s: want -32600 (not a request, and not a transport problem), got %+v", c.line, f.Error)
			continue
		}
		if got := string(f.ID); got != c.wantID {
			t.Errorf("%s: id = %s, want %s (a client can only correlate a response it can match)", c.line, got, c.wantID)
		}
		// 消息要能读，但不能把 Go 的内部类型名漏给客户端（它也会进模型的眼睛）。
		if !strings.Contains(f.Error.Message, "must be") {
			t.Errorf("%s: the message should say which field is wrong and what it should be, got %q", c.line, f.Error.Message)
		}
		for _, leak := range []string{"Go struct field", "mcp.request", "json: cannot unmarshal"} {
			if strings.Contains(f.Error.Message, leak) {
				t.Errorf("%s: the message leaks Go internals (%q): %q", c.line, leak, f.Error.Message)
			}
		}
	}
}

// TestPingIsAnsweredWithAnEmptyResult 是 MCP 基类协议里的健康检查：回 -32601 会让一部分
// 客户端判定服务端不可用，而它其实完全健康。
func TestPingIsAnsweredWithAnEmptyResult(t *testing.T) {
	raw, lines := session(t, Deps{}, `{"jsonrpc":"2.0","id":42,"method":"ping"}`+"\n")
	if len(lines) != 1 {
		t.Fatalf("ping must get exactly one response, got %d: %s", len(lines), raw)
	}
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("ping must not answer with an error, got %+v", f.Error)
	}
	if string(f.ID) != "42" {
		t.Errorf("ping must echo the id, got %s", f.ID)
	}
	if got := strings.TrimSpace(string(f.Result)); got != "{}" {
		t.Errorf("ping result = %s, want {}", got)
	}
}

// TestUTF8BOMLineIsStripped 首行的 UTF-8 BOM 必须被吃掉。
//
// 在这个 Windows/PowerShell 目标上，重定向和不少编辑器都会给第一行带上 BOM；BOM 不是空白，
// TrimSpace 不会动它，于是整个会话因为一个看不见的字节而"解析失败"，而客户端拿不到任何
// 指向原因的线索。第一个字节而已，认得出来就吃掉。
func TestUTF8BOMLineIsStripped(t *testing.T) {
	in := "\xEF\xBB\xBF" + `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
	raw, lines := session(t, Deps{}, in)
	if len(lines) != 1 {
		t.Fatalf("want exactly one frame, got %d: %q", len(lines), raw)
	}
	f := decodeFrame(t, lines[0])
	if f.Error != nil {
		t.Fatalf("a leading BOM must not be a parse error, got %+v", f.Error)
	}
	if string(f.ID) != "1" {
		t.Errorf("id = %s, want 1", f.ID)
	}
}

// TestOverlongLineGetsOneLastAnswer 一行超出上限时 Scanner 会永久停止，后面的分界已经不可知，
// 所以这个会话该结束。但退出之前要留下一个明确的 -32700：客户端可能正等在某条响应上，
// 静默丢包会表现为"服务端卡住了"。
func TestOverlongLineGetsOneLastAnswer(t *testing.T) {
	huge := strings.Repeat("x", maxLineBytes+1) + "\n"
	raw, lines, err := sessionAndError(t, Deps{}, huge)
	if err == nil {
		t.Fatal("an over-long line must end the session with an error, not be silently tolerated")
	}
	if len(lines) != 1 {
		t.Fatalf("an over-long line must produce exactly one final frame, got %d: %.80q", len(lines), raw)
	}
	f := decodeFrame(t, lines[0])
	if f.Error == nil || f.Error.Code != -32700 {
		t.Fatalf("want -32700 for an over-long line, got %+v", f.Error)
	}
	if string(f.ID) != "null" {
		t.Errorf("id = %s, want null (we never got far enough to read one)", f.ID)
	}
	if !strings.Contains(f.Error.Message, "limit") {
		t.Errorf("the message must name the cause (the line limit), got %q", f.Error.Message)
	}
}

// TestNullAndZeroIDsAreRequests 只有**省略** id 才是通知。显式的 null 与 0 都是客户端
// 明确给出的 id，必须照常回答并原样回显——把 0 当成"没有 id"会让一个用整数下标当 id 的
// 客户端永远收不到 0 号响应的答案。
func TestNullAndZeroIDsAreRequests(t *testing.T) {
	raw, lines := session(t, Deps{}, strings.Join([]string{
		`{"jsonrpc":"2.0","id":null,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":0,"method":"tools/list"}`,
	}, "\n")+"\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 responses, got %d: %s", len(lines), raw)
	}
	if got := string(decodeFrame(t, lines[0]).ID); got != "null" {
		t.Errorf(`"id":null must come back as null, got %s`, got)
	}
	if got := string(decodeFrame(t, lines[1]).ID); got != "0" {
		t.Errorf(`"id":0 must come back as 0, got %s`, got)
	}
	for i, line := range lines {
		if f := decodeFrame(t, line); f.Error != nil {
			t.Errorf("frame %d answered with an error: %+v", i, f.Error)
		}
	}
}
