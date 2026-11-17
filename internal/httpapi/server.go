// Package httpapi 是 Vuln-Harvest 的第一个可运行界面：一套本地 JSON API 加三张内嵌页面。
//
// 这一层只做搬运与整形（解 JSON、决定状态码、写响应），**不做任何解析、证据折合或去重**：
// 导入调 pipeline.Ingest，分析调 pipeline.RunOne，读侧调 internal/store 的 loader，报告调
// internal/report。这些能力每一个都只有一份实现，另一个门是 MCP（见 internal/mcp）——
// 两个门共用同一批函数，"AI 能做的和人能做的是同一件事"因此不靠两份代码对齐。
//
// 服务没有鉴权，所以只允许绑回环地址（见 cmd/vhk 的 serve），且每个入口的第一行都是 allow，
// 拦掉从别的页面发起的请求（见 guard）。
package httpapi

import (
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

//go:embed static/*.html
var staticFS embed.FS

const (
	// indexPage 由 handleIndex 直接写到 "/" 上。内嵌 FS 的路径带 static/ 前缀，文件服务器又
	// 按原路径找文件（真实地址是 /static/<name>.html），所以 "/" 交给文件服务器会 404。
	indexPage = "static/index.html"

	// maxBodyBytes 只是内存护栏：报文大小的真正上限在 httpreq（8 MiB 体部）。
	maxBodyBytes = 16 << 20
)

// Server 持有依赖与路由。Handler 是唯一对外入口：测试调 srv.Handler.ServeHTTP，
// cmd/vhk 把它装进 http.Server。
//
// 它**不持有任何批次状态**：导入写进哪一批由 pipeline.DefaultRun 决定（库里最近一批，没有就
// 建一条），与 `vhk mcp` 和读侧用的是同一条规则。以前这里缓存着"本进程的 session run"，
// 于是重启一次就多出一批：界面上两批、报告里一批，而两边都看不出异常。
type Server struct {
	db      *sql.DB
	reg     *analyzer.Registry
	Handler http.Handler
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

// importInput 是 POST /api/import 的输入：一个 transport 的 DTO，与 MCP 的 ingest.request
// 参数一一对应（同一个动作，两个门允许的字段必须一样，否则"界面能做的 AI 也能做"就不成立）。
//
// 端点契约（四种写法各有不同后果，改之前先读 store.upsertRequestSQL 的合并语义）：
//   - 字段**不出现**（指针为 nil）：这次观测没抓到那一列 → 库里已有值原样保留，raw_ref 不动；
//   - "resp_status": 0：**不构成替换**——0 是"没有状态"的哨兵（见 store 的列谓词），一个
//     显式的 0 与省略这个字段得到的结果完全一样。想表达"服务器回了 0xx"是做不到的（HTTP
//     没有 0 号状态），所以这里不需要额外的歧义错误；
//   - "resp_body": ""（指针非 nil、值为空串）：**明确报告"体是空的"** → 库里已有的体被换成
//     零长 BLOB，raw_ref 指到这一包。这是有信息的陈述（服务器确实回了一个空体），不是"没说"，
//     所以它算一次替换；调用方要表达"没抓到"就必须省略这个字段，不能发空串；
//   - "resp_headers": ""：与上一条相反，**不构成替换**——resp_headers 只有 "" 一个空值，
//     "抓到一个空头部块"与"没抓到"在这里不可区分，合并只能把 "" 当成"没东西要说"
//     （不对称的原因见 schema_v1.sql 里 resp_headers 列的注释）。
//
// 两条响应证据通道（文本有损 / base64 逐字节）与"同一字段两种形态不许同时出现"的规则写在
// pipeline.IngestInput 上——实现也在那里，这里只是把 JSON 字段搬过去。
type importInput struct {
	Raw       string `json:"raw"`
	Source    string `json:"source"`
	Scheme    string `json:"scheme"`
	SeedValue string `json:"seed_value"`

	RespStatus  *int    `json:"resp_status"`
	RespHeaders *string `json:"resp_headers"`
	RespBody    *string `json:"resp_body"`

	// 逐字节通道（见 pipeline.IngestInput）。两个字段的值都是标准 base64。
	RespHeadersB64 *string `json:"resp_headers_b64"`
	RespBodyB64    *string `json:"resp_body_b64"`
}

// handleImport 是 HTTP 这一侧的全部：解 JSON、把字段搬进 pipeline.IngestInput、按错误类别
// 决定状态码、把 pipeline.IngestResult 原样写回去。
//
// **这里没有解析、没有 base64 解码、没有批次创建。** 同一个动作的另一扇门是 MCP 的
// ingest.request；两者调的是同一个 pipeline.Ingest，一致性由 internal/mcp 的
// TestHTTPImportAndMCPIngestStoreTheSameRows 用逐列比较守着。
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
	res, err := pipeline.Ingest(s.db, pipeline.DefaultRun(s.db, in.SeedValue), pipeline.IngestInput{
		Raw:            in.Raw,
		Source:         in.Source,
		Scheme:         in.Scheme,
		RespStatus:     in.RespStatus,
		RespHeaders:    in.RespHeaders,
		RespHeadersB64: in.RespHeadersB64,
		RespBody:       in.RespBody,
		RespBodyB64:    in.RespBodyB64,
	})
	if err != nil {
		// 输入读不懂是 400，其余（库写不进去、批次解析失败）是 500。这个分派只有一份，
		// 判据是 pipeline.IsBadInput，不是字符串匹配。
		if pipeline.IsBadInput(err) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// "parser" 让调用方（页面、脚本）看见这段输入是被哪一种解析器读懂的：两种形态的
	// 证据形状不同（curl 没有请求行，头部块的行终止符是合成的），猜错会让人对比错东西。
	writeJSON(w, res)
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
	writeJSON(w, pipeline.NewAnalyzeResponse(results))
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
