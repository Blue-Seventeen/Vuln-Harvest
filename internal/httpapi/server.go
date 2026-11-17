// Package httpapi 是 Vuln-Harvest 的第一个可运行界面：一套本地 JSON API 加三张内嵌页面。
//
// 这一层只做搬运与整形（httpreq 解析、store 落库合并、pipeline 跑分析），不实现任何分析或
// 去重规则。服务没有鉴权，所以只允许绑回环地址（见 cmd/vhk 的 serve），且每个入口的第一行
// 都是 allow，拦掉从别的页面发起的请求（见 guard）。
package httpapi

import (
	"cmp"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

//go:embed static/*.html
var staticFS embed.FS

const (
	// indexPage 由 handleIndex 直接写到 "/" 上。内嵌 FS 的路径带 static/ 前缀，文件服务器又
	// 按原路径找文件（真实地址是 /static/<name>.html），所以 "/" 交给文件服务器会 404。
	indexPage = "static/index.html"

	// sessionRunSeedKind 是本进程那个唯一 run 的种子类型；种子值取第一次导入里的 seed_value。
	sessionRunSeedKind = "session"

	// maxBodyBytes 只是内存护栏：报文大小的真正上限在 httpreq（8 MiB 体部）。
	maxBodyBytes = 16 << 20
)

// Server 持有依赖与路由。Handler 是唯一对外入口：测试调 srv.Handler.ServeHTTP，
// cmd/vhk 把它装进 http.Server。
type Server struct {
	db      *sql.DB
	reg     *analyzer.Registry
	Handler http.Handler

	// mu 保护 runID；runID == 0 表示本进程还没建 session run（见 sessionRun）。
	mu    sync.Mutex
	runID int64
}

func New(db *sql.DB, reg *analyzer.Registry) *Server {
	s := &Server{db: db, reg: reg}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/import", s.handleImport)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/requests", s.handleRequests)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/analyzers", s.handleAnalyzers)
	// 报告是只读导出——现在这句话是真的：handleReportMarkdown 读 store.LatestRunID，
	// 没有批次就渲染空报告，一行都不写（以前它会顺手 INSERT 一条 run，于是一个跨站 GET
	// 就能往库里写）。只读导出让它可以跟其他读端点一样挂在守卫之内（外层 allowed(mux)
	// 已经覆盖），而 guard 里那条 Sec-Fetch-Site: cross-site → 403 是读端点的第二层。
	mux.HandleFunc("/api/report.md", s.handleReportMarkdown)
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/", s.handleIndex)
	// 边界在**外层**：mux 自己合成的重定向/错误响应（301、307、400、404）也要过 guard，
	// 只靠 handler 里的 allow(...) 拦不到它们（见 guard.go）。
	s.Handler = allowed(mux)
	return s
}

// importInput 是 POST /api/import 的输入。响应证据用指针而不是 string：store 靠 nil 与
// []byte{} 区分"这次没抓到响应体"和"抓到了、就是空的"；用 string 的话"字段没出现"与
// "字段是空串"都是 ""，一次只贴了请求的导入会把已有响应证据清空。
//
// 端点契约（四种写法各有不同后果，改之前先读 store.upsertRequestSQL 的合并语义）：
//   - 字段**不出现**（指针为 nil）：这次观测没抓到那一列 → 库里已有值原样保留，raw_ref 不动；
//   - "resp_status": 0：**不构成替换**——0 是"没有状态"的哨兵（见 store 的列谓词），一个
//     显式的 0 与省略这个字段得到的结果完全一样。想表达"服务器回了 0xx"是做不到的（HTTP
//     没有 0 号状态），所以这里不需要额外的歧义错误；
//   - "resp_body": ""（指针非 nil、值为空串）：**明确报告"体是空的"** → 库里已有的体被换成
//     零长 BLOB，raw_ref 指到这一包。这是有信息的陈述（服务器确实回了一个空体），不是"没说"，
//     所以它算一次替换；调用方要表达"没抓到"就必须省略这个字段，不能发空串；
//   - "resp_headers": ""：与上一条相反，**不构成替换**——resp_headers 只有 ” 一个空值，
//     "抓到一个空头部块"与"没抓到"在这里不可区分，合并只能把 ” 当成"没东西要说"
//     （不对称的原因见 schema_v1.sql 里 resp_headers 列的注释）。
//
// # 响应证据的两条通道：文本（有损）与 base64（逐字节）
//
// resp_body / resp_headers 是**文本**字段：JSON 只能承载 UTF-8 字符串，而这些字段的值在
// 到达本进程之前已经过了一次 JSON 解码，所以它们只适合"人眼里是文本"的响应。抓到的字节
// 里只要有 JSON 不能承载的东西（GBK/GB18030、二进制附件、任何非法 UTF-8 序列），解码这一
// 步就已经把它改写了——实测抓到的 3 字节 ff fe 41 经这条通道落库是 7 字节
// ef bf bd ef bf bd 41。**这条通道是有损的，别把它当证据的字节**（见下面的 crossReference）。
//
// resp_body_b64 / resp_headers_b64 是**逐字节**通道：值是标准 base64（RFC 4648 字母表），
// 补不补 '=' 都接受（JS 的 btoa 补、有些工具会去掉）。解码出来的字节就是证据，切片落库，
// 一个字节都不改。要保住非 UTF-8 的原始响应，只有这一条路。
//
// 同一个字段的文本形态与 base64 形态**不许同时出现**：两种都给了，哪一个才是抓到的字节
// 无法从请求本身判断，静默偏向其中一个是替调用方编一个答案，所以这是 400。
type importInput struct {
	Raw         string  `json:"raw"`
	Source      string  `json:"source"`
	SeedValue   string  `json:"seed_value"`
	RespStatus  *int    `json:"resp_status"`
	RespHeaders *string `json:"resp_headers"`
	RespBody    *string `json:"resp_body"`

	// 逐字节通道（见上面的说明）。两个字段的值都是标准 base64。
	RespHeadersB64 *string `json:"resp_headers_b64"`
	RespBodyB64    *string `json:"resp_body_b64"`
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in importInput
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	rec, parser, err := parseImportInput(in.Raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 响应证据有两条通道（见 importInput 的说明）。base64 那条的缓冲区就是解码结果，所以
	// 证据是**这块缓冲区的切片**；文本那条的缓冲区是 JSON 解码出来的字符串，两者形状相同、
	// 保真度不同。
	//
	// 文本通道是有损的，而这一点在 httpreq/evidence.go 的类型说明里写着（那里说"JSON 解码
	// 不是抓包"），却在**缺陷真正发生的地方**看不见——本函数就是那个地方。所以这里显式指向
	// 它：那些字节已经不是抓到的字节，只是 JSON 能承载的那个版本。
	// 见 internal/httpreq/evidence.go:26-30（"已知的、非切片来源"那一段）。
	if in.RespStatus != nil {
		rec.RespStatus = *in.RespStatus
	}
	headers, err := evidenceField(in.RespHeaders, in.RespHeadersB64, "resp_headers")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if headers != nil {
		rec.RespHeaders = *headers
	}
	body, err := evidenceField(in.RespBody, in.RespBodyB64, "resp_body")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body != nil {
		rec.RespBody = *body
	}
	source := cmp.Or(in.Source, "import")
	runID, err := s.sessionRun(in.SeedValue)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, merged, err := store.InsertOrMergeRequest(s.db, runID, source, rec, "inline")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// "parser" 让调用方（页面、脚本）看见这段输入是被哪一种解析器读懂的：两种形态的
	// 证据形状不同（curl 没有请求行，头部块的行终止符是合成的），猜错会让人对比错东西。
	writeJSON(w, map[string]any{"request_id": id, "run_id": runID, "merged": merged, "parser": parser})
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

// parseImportInput 把一段粘贴文本变成一条请求记录，并报告用的是哪个解析器（"raw"/"curl"）。
//
// 先按原始 HTTP 报文（Burp/Yakit 形态）解析。失败且输入以 curl 开头时退回 ParseCurl：
// 粘贴一条 curl 命令本来就是交付物声明的第二种输入形态，而此前 ParseCurl 有 15 条用例
// 却没有任何生产调用方——一份没有任何入口能走到的能力，实际等于不存在。
//
// 两条都失败时**不回显输入**：导入框里贴的往往是带 Authorization/Cookie 的真实报文，
// 而这条路径的输出会落到页面、日志与截屏里。错误消息只说两件不敏感的事——被认出来的
// 那个程序名（白名单见 knownHTTPMethods）与两个被接受的形态。
func parseImportInput(raw string) (httpreq.Record, string, error) {
	rec, rawErr := httpreq.ParseRaw(raw)
	if rawErr == nil {
		return rec, "raw", nil
	}
	if prog, ok := httpreq.CurlProgram(raw); ok {
		rec, curlErr := httpreq.ParseCurl(raw)
		if curlErr == nil {
			return rec, "curl", nil
		}
		return httpreq.Record{}, "", fmt.Errorf(
			"parse: this input starts with %q, so it was read as a curl command; that failed too: %s. %s",
			prog, redactQuoted(curlErr.Error()), acceptedForms)
	}
	return httpreq.Record{}, "", fmt.Errorf("parse: %s. %s", unreadableInputHint(raw), acceptedForms)
}

// unreadableInputHint 是"读不懂这段输入"时唯一敢说的那句话。
//
// 输入的第一个词只有在它是 HTTP 方法或 curl 程序名时才被说出来（两者都是"这段输入是什么
// 类型"的陈述）；其余情况一律只说"认不出类型"，不回显任何一个字节。
func unreadableInputHint(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "the input is empty"
	}
	if method := strings.ToUpper(fields[0]); knownHTTPMethods[method] {
		return fmt.Sprintf("the input starts with the HTTP method %q but could not be read as a raw HTTP "+
			"request (check the request line and the header block)", method)
	}
	if prog, ok := httpreq.CurlProgram(raw); ok {
		return fmt.Sprintf("the input starts with %q but could not be read as a curl command", prog)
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
// 返回 nil 表示"这个字段没出现"（库里已有值原样保留，见 importInput 的说明）。
// 三个决定：
//   - 两个都给 = 歧义，显式报错。静默偏向其中一个等于替调用方编一个答案，而这两条通道的
//     字节可能不同（文本那条已经被 JSON 解码改写过）；
//   - 只给 _b64：解码出来的缓冲区就是证据，Slice 在这块缓冲区上切，逐字节保真；
//   - 只给文本：把它按 UTF-8 包成 Raw，并知道这是有损的（见 handleImport 里的说明）。
func evidenceField(plain, b64 *string, field string) (*httpreq.Raw, error) {
	if plain != nil && b64 != nil {
		return nil, fmt.Errorf("%s and %s_b64 are both set: send the captured bytes in %s_b64 "+
			"(byte-exact) or the text in %s (UTF-8 only, lossy for non-UTF-8 captures), not both",
			field, field, field, field)
	}
	if b64 != nil {
		buf, err := decodeStandardBase64(*b64)
		if err != nil {
			// 不回显字段值：它是一段（可能上千字节的）证据，且可能含凭据。
			return nil, fmt.Errorf("%s_b64 is not standard base64 (%s): %v", field, base64Rule, err)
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

// sessionRun 返回本进程唯一的 run id，首次调用时创建并缓存。
//
// 刻意不是"每次导入开一个新 run"：ux_request_dedup 是 (run_id, dedup_key)，合并只发生在
// 同一个 run 内。每次导入新开 run 的后果是同一条请求每导入一次就在新 run 下多一行
// （去重永不生效），而按 run 汇总的视图只看得见最后一次导入——操作者看到的就是
// "我明明导进去了，报告却是空的"。
//
// 代价是明知的：run 的生命周期等于进程生命周期（重启重开一个），并发导入共享同一个 run；
// 多 run（按目标/批次分组）推迟到 M2。失败不缓存：EnsureRun 出错时 runID 保持 0，
// 下一次导入会重试，不会把一个错误钉成这个进程的永久状态。锁里只有一条 INSERT。
func (s *Server) sessionRun(seedValue string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.runID != 0 {
		return s.runID, nil
	}
	id, err := store.EnsureRun(s.db, sessionRunSeedKind, seedValue)
	if err != nil {
		return 0, fmt.Errorf("create session run: %w", err)
	}
	s.runID = id
	return id, nil
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in struct {
		RequestID int64  `json:"request_id"`
		Analyzer  string `json:"analyzer"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if in.RequestID <= 0 {
		writeErr(w, http.StatusBadRequest, "request_id must be a positive number")
		return
	}
	results, err := pipeline.RunOne(s.db, s.reg, in.RequestID, in.Analyzer)
	if err != nil {
		// 错误原样上报：折成 {"count":0} 会让一次真实故障看起来像"这次没发现东西"。
		writeErr(w, analyzeStatus(s.reg, in.Analyzer, err), err.Error())
		return
	}
	writeJSON(w, map[string]any{"count": len(results), "results": resultViews(results)})
}

// analyzeStatus 决定 pipeline 失败时的状态码：分析器未注册是调用方传错名字（400），请求
// 不存在是 404，其余——分析器 panic、结果集非法、事务失败——是服务端（500）。
func analyzeStatus(reg *analyzer.Registry, name string, err error) int {
	if _, ok := reg.Get(name); !ok {
		return http.StatusBadRequest
	}
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}
