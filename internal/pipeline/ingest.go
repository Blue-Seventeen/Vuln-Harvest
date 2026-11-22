package pipeline

import (
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/scope"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件是管线的**入口**：把一段粘贴文本变成一条落库的请求记录。
//
// 它存在的原因只有一个：`vhk serve` 的 POST /api/import 与 MCP 的 ingest.request 是同一个
// 动作的两个门，而一个动作只允许有一份实现（spec §3 的入口层边界、§12 的 kernel 准入判据）。
// 解析器回退、响应证据的两条通道、`scheme` 的声明、写进哪一批、insert-or-merge——全部在这里，
// 两个 transport 只做自己的那点事（HTTP 解 JSON、MCP 解 arguments），谁都没有第二份。
//
// 一条实现规则由 internal/mcp 的 TestHTTPImportAndMCPIngestStoreTheSameRows 守着：同一批输入
// 分别走两个 transport，存下来的行与解析/合并结果必须逐列相同。

// ErrBadInput 标记"输入本身读不懂"这一类失败：解析不了、两个证据通道同时给了、base64 解不开、
// scheme 不合法或与前缀里的 scheme 矛盾。它们都是调用方的错（HTTP 上是 400），与"库坏了/写不
// 进去"（500）必须分开——一条 500 会让读的人以为服务端有问题，然后去查一个没问题的库。
//
// 判据是 errors.Is，不用字符串匹配：错误文本是给人读的，它会改。
var ErrBadInput = errors.New("the input cannot be ingested as given")

// IsBadInput 报告 err 是不是"输入读不懂"这一类。非 nil 且不是这一类的错误都算服务端失败。
func IsBadInput(err error) bool { return errors.Is(err, ErrBadInput) }

// DefaultSource 是一次导入没有声明来源时的 source 值。
//
// 它必须有一个值：source 是"这条记录从哪来"的标签（报告与界面都会显示），空串读起来像
// "没有来源"，而事实是"调用方没说，按导入记"。
const DefaultSource = "import"

// IngestInput 是一次导入的全部输入，两个 transport 的**唯一**交汇点。
//
// 它同时是线上的字段契约：POST /api/import 的 JSON 体与 ingest.request 的 arguments 都解进
// 这个结构（都走 DecodeStrict，未知字段一律报错）。字段集合因此不可能是两份——以前 HTTP 的
// DTO 还多一个 seed_value，而 MCP 没有它，于是同一个动作在两个门上接受的键不同。
//
// 关于批次：写入哪一批不是参数。批次由 store.InsertOrMergeIntoProjectRun 在**执行插入的那个
// 事务里**解析（这个项目里最近一批，一批都没有就建），所以两个门、两个进程写的是同一批，而且
// "先查后建"的窗口不存在。run 的 seed 也不是客户端输入：本 build 建的批次固定是
// seed_kind='session' 与一个空的 seed_value。
//
// 关于项目：ProjectID 为 0 表示"调用方没点名" → 落到**项目库里的默认项目**
// （store.LocalDefaultProjectID）。这条回退是 MCP 现有工具继续可用的原因（它们没有
// project 参数），也是这一版明写下来的债。
// 将来 MCP 加上项目维度之后，0 应该变成一条错误，而不是一个默认值。非 0 时必须存在，否则
// store.ErrProjectNotFound（HTTP 上是 404）——一个手误的 id 不许被悄悄折成默认项目。
//
// 响应证据用指针区分三件事，这个区别是承重的（合并语义依赖它，见 store 的 upsertRequestSQL）：
//   - 字段为 nil：这次观测**没抓到**那一列 → 库里已有的值原样保留；
//   - 字段非 nil 且指向空串：**抓到了，就是空的**（resp_body 会落成零长 BLOB）；
//   - 字段非 nil 且有内容：这次观测的响应证据。
//
// 文本通道（RespHeaders/RespBody）是有损的：它们的值在到达本进程之前已经过一次 JSON 解码，
// 任何非法 UTF-8 字节都已被换成 U+FFFD。要逐字节保真只有 _b64 通道（见 evidenceField）。
// 同一个字段的两种形态**不许同时出现**：哪一个才是抓到的字节无法从请求本身判断。
//
// RespStatus 的取值范围是 0..999（0 表示"没抓到状态"）：HTTP 没有 0 号状态，也没有 1000 号
// 状态，而这一列会进证据表、会被报告原样打印，所以越界值是**输入错误**，不是"另一个状态码"。
type IngestInput struct {
	Raw    string `json:"raw"`    // 原始 HTTP 报文，或一条 curl 命令
	Source string `json:"source"` // "" → DefaultSource
	Scheme string `json:"scheme"` // "" → 不声明；只对 origin-form 的 raw 报文有效（见 httpreq.ParseRawWithScheme）

	// ProjectID 是"这条请求属于哪个项目"：0 = 没点名（默认项目，见上面的说明）。
	// 它同时是 "?project=" 查询参数在 HTTP 那一侧的落点（见 httpapi.handleImport）。
	ProjectID int64 `json:"project_id"`

	RespStatus     *int    `json:"resp_status"`
	RespHeaders    *string `json:"resp_headers"`
	RespHeadersB64 *string `json:"resp_headers_b64"`
	RespBody       *string `json:"resp_body"`
	RespBodyB64    *string `json:"resp_body_b64"`
}

// ErrOutOfScope 标记"这条请求的目标不在项目的目标范围里"。
//
// 与 ErrBadInput 分开：输入是对的，是这个目标不允许碰。HTTP 上它是 403 而不是 400——
// 400 会让用户去检查自己粘贴的报文，而问题在目标范围页。
var ErrOutOfScope = errors.New("the target is outside this project's scope")

// IsOutOfScope 报告 err 是不是"目标越界"。判据同样是 errors.Is。
func IsOutOfScope(err error) bool { return errors.Is(err, ErrOutOfScope) }

// enforceScope 用项目当前的策略判断这个主机能不能进来。
//
// 它每次都从库里读策略，而不是缓存：范围是"刚刚改过就该立刻生效"的东西，而一次
// `SELECT scope_json` 在本机 SQLite 上是微秒级。缓存会带来一个很难解释的现象——用户
// 加了黑名单、页面显示已保存、但接下来几分钟里流量还在进。
func enforceScope(db *sql.DB, projectID int64, host string) error {
	raw, err := store.LoadProjectScopeJSON(db, projectID)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	policy, _, err := scope.Parse([]byte(raw))
	if err != nil {
		// 读不懂的策略**不放行**：把"配置坏了"当成"没有配置"就等于在用户不知情的时候
		// 关掉了范围限制。错误里带上原因，让他能去修。
		return fmt.Errorf("ingest: %w", err)
	}
	d := scope.Match(policy, host)
	if d.Allowed {
		return nil
	}
	return fmt.Errorf("%w: %s：%s", ErrOutOfScope, host, d.Why)
}

// IngestResult 是一次导入的结果，也是两个 transport 的响应形状本身（带 json 标签，HTTP 直接
// 序列化它，MCP 直接把它编成工具正文）：两个门返回的东西必须同形，否则调用方的代码要为
// "我从哪个门进来的"分叉。
//
// ProjectID 是这条请求**实际落进**的项目：调用方给了哪个项目、或者没给时回退到了默认项目，
// 都在这里说清楚。没有它，界面上"导入成功"这句话无法证明数据进了当前打开的项目。
type IngestResult struct {
	RequestID int64  `json:"request_id"`
	RunID     int64  `json:"run_id"`
	ProjectID int64  `json:"project_id"`
	Merged    bool   `json:"merged"`
	Parser    string `json:"parser"` // "raw" 或 "curl"：这段输入被哪一种解析器读懂的
}

// maxRespStatus 是 resp_status 允许的上界。
//
// 100..599 是 HTTP 的语义范围，这里放到 999 是为了收下那些真实抓包里出现过的非标状态码
// （例如某些设备回的 7xx）；再往上是"这不是一个状态码"。0 单独合法，含义是"这次没抓到状态"。
const maxRespStatus = 999

// Ingest 把一段输入落库：解析 → 校验响应证据 → 解析项目 → 写进该项目的默认批次（批次解析与
// 插入在同一个事务里）。
//
// 顺序是刻意的，而且每一步都能单独失败：
//  1. 解析（raw 优先，失败且以 curl 开头时退回 ParseCurl）。失败时**一个字节都不回显**，
//     见 parseInput；
//  2. resp_status 的范围，与响应证据两条通道的折合：两种形态同时给是 400 级歧义，base64
//     解不开也是；
//  3. store.ResolveLocalProjectID：没点名（0）落到本地默认项目，点名了就必须存在
//     （ErrProjectNotFound）。
//     它在任何写入之前，所以一个写错项目的导入连事务都不会开；
//  4. store.InsertOrMergeIntoProjectRun：批次解析与 insert-or-merge 在同一个事务里（去重键
//     与证据校验都在那一层——写路径的把关只有一份）。
//
// 错误分两类（见 ErrBadInput）：1、2 是输入的问题，3、4 是库的问题（3 里那条"项目不存在"
// 由 HTTP 折成 404）。调用方按 IsBadInput / errors.Is(store.ErrProjectNotFound) 分派，
// 本函数不替它们决定状态码。
//
// 没有"调用方自己指定 run"的入口：写入范围只有"某个项目的默认批次"，而它的解析必须与插入
// 同事务（见 store.InsertOrMergeIntoProjectRun 的注释），所以这里不给调用方留一个"先解析、
// 后写入"的钩子。
func Ingest(db *sql.DB, in IngestInput) (IngestResult, error) {
	rec, parser, err := parseInput(in.Raw, in.Scheme)
	if err != nil {
		return IngestResult{}, err
	}

	if in.RespStatus != nil && (*in.RespStatus < 0 || *in.RespStatus > maxRespStatus) {
		return IngestResult{}, fmt.Errorf("%w: resp_status must be between 0 and %d (0 means "+
			"\"no status was captured\"), got %d", ErrBadInput, maxRespStatus, *in.RespStatus)
	}
	if in.RespStatus != nil {
		rec.RespStatus = *in.RespStatus
	}

	// 响应证据有两条通道（见 IngestInput 的说明）。base64 那条的缓冲区就是解码结果，所以证据
	// 是**这块缓冲区的切片**；文本那条的缓冲区是 JSON 解码出来的字符串——两者形状相同、
	// 保真度不同（httpreq/evidence.go 的"这个保证有多强"一节说的就是这件事）。
	headers, err := evidenceField(in.RespHeaders, in.RespHeadersB64, "resp_headers")
	if err != nil {
		return IngestResult{}, err
	}
	if headers != nil {
		rec.RespHeaders = *headers
	}
	body, err := evidenceField(in.RespBody, in.RespBodyB64, "resp_body")
	if err != nil {
		return IngestResult{}, err
	}
	if body != nil {
		rec.RespBody = *body
	}

	source := strings.TrimSpace(in.Source)
	if source == "" {
		source = DefaultSource
	}
	// 项目解析在写之前：一个不存在的 project_id 在这里就是 ErrProjectNotFound（HTTP 404），
	// 一个也没点名（0）则落到本地默认项目。两种结局都不写库。
	//
	// 注意这里是**项目库内部**的解析（store.ResolveLocalProjectID）：调用方交给 Ingest 的
	// db 已经是某个项目的数据库（HTTP 经注册表解析后打开它，MCP 用默认项目的库），
	// project_id 只在这个库的 project 表里查。跨库的项目解析在 store.Registry。
	projectID, err := store.ResolveLocalProjectID(db, in.ProjectID)
	if err != nil {
		return IngestResult{}, err
	}
	if projectID == 0 {
		return IngestResult{}, errors.New("ingest: no project exists to write into (run `vhk serve` " +
			"once to create the default project, or create one via POST /api/projects)")
	}
	// 目标范围：不在范围内的目标**不许入库**。
	//
	// 这是第二个执行点（第一个在被动收集的代理里，转发前就拦掉）。两处都要有，因为入口不止
	// 一个：粘贴导入、MCP、代理都会走到这里，而代理那条路上"已经发出去了"的请求也需要被挡住
	// 记录——不然范围页显示的"已拦截"与实际数据会各说各话。
	if err := enforceScope(db, projectID, rec.HostKey); err != nil {
		return IngestResult{}, err
	}
	id, runID, merged, err := store.InsertOrMergeIntoProjectRun(db, projectID, "", source, rec, store.RawRefInline)
	if err != nil {
		return IngestResult{}, fmt.Errorf("ingest: %w", err)
	}
	return IngestResult{RequestID: id, RunID: runID, ProjectID: projectID, Merged: merged, Parser: parser}, nil
}

// acceptedForms 是两个被接受的输入形态的教学文本，两条解析失败的消息共用一份。
const acceptedForms = "accepted input forms: (1) a raw HTTP request as copied from Burp or Yakit " +
	"(request line, headers, an empty line, then the body); (2) a curl command using only -X, -H and -d"

// knownHTTPMethods 是错误消息里唯一允许被回显的"第一个词"白名单。
//
// 判据刻意是白名单而不是"看起来像不像一个词"：一段被贴进来的凭据、一个带 token 的 URL
// 同样"像词"，而错误消息会出现在页面上、日志里、截屏里。只有 HTTP 方法名与 curl 程序名
// 是**这段输入的类型**而不是它的内容，才可以说出来。
var knownHTTPMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "OPTIONS": true, "TRACE": true, "CONNECT": true,
}

// parseInput 把一段粘贴文本变成一条请求记录，并报告用的是哪个解析器（"raw"/"curl"）。
//
// 先按原始 HTTP 报文（Burp/Yakit 形态）解析。失败且输入以 curl 开头时退回 ParseCurl：
// 粘贴一条 curl 命令本来就是交付物声明的第二种输入形态，而此前 ParseCurl 有 15 条用例
// 却没有任何生产调用方——一份没有任何入口能走到的能力，实际等于不存在。
//
// 两条都失败时**不回显输入**：导入框里贴的往往是带 Authorization/Cookie 的真实报文，
// 而这条路径的输出会落到页面、日志与截屏里。错误消息只说两件不敏感的事——被认出来的
// 那个程序名（白名单见 knownHTTPMethods）与两个被接受的形态。
func parseInput(raw, scheme string) (httpreq.Record, string, error) {
	rec, rawErr := httpreq.ParseRawWithScheme(raw, scheme)
	if rawErr == nil {
		return rec, "raw", nil
	}
	// scheme 的问题**不是**"也许这是一条 curl 命令"：一条矛盾的声明退回 curl 解析器也不会变
	// 合法，而把它折成"读不懂这段输入"会把一句准确的错误换成一句误导的。
	if errors.Is(rawErr, httpreq.ErrDeclaredScheme) {
		return httpreq.Record{}, "", fmt.Errorf("%w: parse: %v", ErrBadInput, rawErr)
	}
	if prog, ok := httpreq.CurlProgram(raw); ok {
		rec, curlErr := httpreq.ParseCurl(raw)
		if curlErr == nil {
			return rec, "curl", nil
		}
		return httpreq.Record{}, "", fmt.Errorf("%w: parse: this input starts with %q, so it was read as a "+
			"curl command; that failed too: %s. %s",
			ErrBadInput, prog, redactQuoted(curlErr.Error()), acceptedForms)
	}
	return httpreq.Record{}, "", fmt.Errorf("%w: parse: %s. %s", ErrBadInput, unreadableInputHint(raw), acceptedForms)
}

// unreadableInputHint 是"读不懂这段输入"时唯一敢说的那句话。
//
// 输入的第一个词只有在它是 HTTP 方法时才被说出来（那是"这段输入是什么类型"的陈述）；其余
// 情况一律只说"认不出类型"，不回显任何一个字节。
//
// 这里刻意**不**再判一次"是不是 curl"：本函数唯一的调用方在 CurlProgram 已经返回 false
// 之后才走到这里，所以"看起来像 curl"这条分支永远不可达。留一段不可达的代码比不留更糟——
// 它会让人以为这条路径能说出程序名。
func unreadableInputHint(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "the input is empty"
	}
	if method := strings.ToUpper(fields[0]); knownHTTPMethods[method] {
		return fmt.Sprintf("the input starts with the HTTP method %q but could not be read as a raw HTTP "+
			"request (check the request line and the header block)", method)
	}
	return "the input is neither a raw HTTP request nor a curl command this tool recognises"
}

// redactQuoted 把错误文本里被引号包住的片段换成 "…"。
//
// 解析器的措辞要留着（它说清了是哪个开关、哪个字段不对），但 %q 打出来的**值**可能是
// 一段凭据：`curl -H 'Authorization Bearer …'` 的失败消息会把整行头部原样带出来。
// 两个引号之间的字节一律不出现，人能读到"哪个参数错了"，读不到它的值。
func redactQuoted(msg string) string {
	var b strings.Builder
	b.Grow(len(msg))
	for i := 0; i < len(msg); i++ {
		if msg[i] != '"' {
			b.WriteByte(msg[i])
			continue
		}
		b.WriteString(`"…"`)
		// 跳到配对的引号（%q 会把内部引号写成 \"，所以反斜杠要跳过）。
		j := i + 1
		for j < len(msg) {
			if msg[j] == '\\' {
				j += 2
				continue
			}
			if msg[j] == '"' {
				break
			}
			j++
		}
		i = j
	}
	return b.String()
}

// evidenceField 把一对（文本 / base64）响应证据字段折成一个可选的 Raw。
//
// 返回 nil 表示"这个字段没出现"（库里已有值原样保留，见 IngestInput 的说明）。
// 三个决定：
//   - 两个都给 = 歧义，显式报错。静默偏向其中一个等于替调用方编一个答案，而这两条通道的
//     字节可能不同（文本那条已经被 JSON 解码改写过）；
//   - 只给 _b64：解码出来的缓冲区就是证据，Slice 在这块缓冲区上切，逐字节保真；
//   - 只给文本：把它按 UTF-8 包成 Raw，并知道这是有损的（见 IngestInput 的说明）。
func evidenceField(plain, b64 *string, field string) (*httpreq.Raw, error) {
	if plain != nil && b64 != nil {
		return nil, fmt.Errorf("%w: %s and %s_b64 are both set: send the captured bytes in %s_b64 "+
			"(byte-exact) or the text in %s (UTF-8 only, lossy for non-UTF-8 captures), not both",
			ErrBadInput, field, field, field, field)
	}
	if b64 != nil {
		buf, err := decodeStandardBase64(*b64)
		if err != nil {
			// 不回显字段值：它是一段（可能上千字节的）证据，且可能含凭据。
			return nil, fmt.Errorf("%w: %s_b64 is not standard base64 (%s): %v", ErrBadInput, field, base64Rule, err)
		}
		raw := httpreq.Slice(buf, 0, len(buf))
		return &raw, nil
	}
	if plain != nil {
		buf := []byte(*plain)
		raw := httpreq.Slice(buf, 0, len(buf))
		return &raw, nil
	}
	return nil, nil
}

// base64Rule 是 _b64 字段的解码契约，错误消息里原样引用：决定"补不补 '='"这件事必须写在
// 调用方看得见的地方——JS 的 btoa 补、有些工具会去掉，两种都得收。
const base64Rule = "RFC 4648 standard alphabet, padding optional"

// decodeStandardBase64 解一段标准 base64，补不补 '=' 都接受。
//
// 只接受**标准**字母表（+/），不接受 URL-safe 的 -_：后者是另一种编码，猜错字母表会让
// 一段 URL-safe 的值被解成完全不同的字节，而调用方还以为自己传对了。
func decodeStandardBase64(s string) ([]byte, error) {
	if buf, err := base64.StdEncoding.DecodeString(s); err == nil {
		return buf, nil
	}
	// 去掉填充后再试一次：RawStdEncoding 只接受无填充的形态。
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
}
