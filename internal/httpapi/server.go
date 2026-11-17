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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// 报告是只读导出，所以它跟其他读端点一样挂在守卫之内（外层 allowed(mux) 已经覆盖）。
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
// 端点契约（三种写法各有不同后果，改之前先读 store.upsertRequestSQL 的合并语义）：
//   - 字段**不出现**（指针为 nil）：这次观测没抓到那一列 → 库里已有值原样保留，raw_ref 不动；
//   - "resp_body": ""（指针非 nil、值为空串）：**明确报告"体是空的"** → 库里已有的体被换成
//     零长 BLOB，raw_ref 指到这一包。这是有信息的陈述（服务器确实回了一个空体），不是"没说"，
//     所以它算一次替换；调用方要表达"没抓到"就必须省略这个字段，不能发空串；
//   - "resp_headers": ""：与上一条相反，**不构成替换**——resp_headers 只有 ” 一个空值，
//     "抓到一个空头部块"与"没抓到"在这里不可区分，合并只能把 ” 当成"没东西要说"
//     （不对称的原因见 schema_v1.sql 里 resp_headers 列的注释）。
type importInput struct {
	Raw         string  `json:"raw"`
	Source      string  `json:"source"`
	SeedValue   string  `json:"seed_value"`
	RespStatus  *int    `json:"resp_status"`
	RespHeaders *string `json:"resp_headers"`
	RespBody    *string `json:"resp_body"`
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
	rec, err := httpreq.ParseRaw(in.Raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "parse raw: "+err.Error())
		return
	}
	// 响应证据来自请求负载本身（这个 JSON 字段就是"抓到的响应"），所以它是自己那段输入的
	// 切片——httpreq.Slice 在这里和解析器里是同一个语义：缓冲区里的字节就是证据的字节。
	if in.RespStatus != nil {
		rec.RespStatus = *in.RespStatus
	}
	if in.RespHeaders != nil {
		rec.RespHeaders = httpreq.Slice([]byte(*in.RespHeaders), 0, len(*in.RespHeaders))
	}
	if in.RespBody != nil {
		rec.RespBody = httpreq.Slice([]byte(*in.RespBody), 0, len(*in.RespBody))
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
	writeJSON(w, map[string]any{"request_id": id, "run_id": runID, "merged": merged})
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
