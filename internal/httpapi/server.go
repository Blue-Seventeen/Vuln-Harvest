// Package httpapi 是 Vuln-Harvest 的第一个可运行界面：一套本地 JSON API 加三张内嵌页面。
//
// 这一层只做搬运与整形（httpreq 解析、store 落库合并、pipeline 跑分析），不实现任何分析
// 或去重规则：每个 handler 只负责把输入校验成下游能接受的形状，把结果/错误原样报出去。
// 没有鉴权，所以只允许绑回环地址（见 cmd/vhk 的 serve），默认 127.0.0.1:8080。
package httpapi

import (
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
	// indexPage 由 handleIndex 直接写到 "/" 上：内嵌 FS 的路径带 static/ 前缀，文件服务器
	// 又按原路径在 FS 里找文件，所以内嵌页的真实地址是 /static/<name>.html；把 "/" 交给
	// 文件服务器会去找 FS 根下的 index.html（不存在）而 404。
	indexPage = "static/index.html"

	// sessionRunSeedKind 是本进程那个唯一 run 的种子类型。M1 的界面没有"扫描目标"概念，
	// 种子值取第一次导入里可选填的 seed_value（操作者心里的目标），没填就是空串。
	sessionRunSeedKind = "session"

	// maxBodyBytes 只是内存护栏：报文大小的真正上限在 httpreq（8 MiB 体部）。
	maxBodyBytes = 16 << 20
)

// Server 持有依赖与路由。Handler 是唯一对外的入口：测试直接调 srv.Handler.ServeHTTP，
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
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/", s.handleIndex)
	s.Handler = mux
	return s
}

// importInput 是 POST /api/import 的输入。响应证据用指针而不是 string：
// store.InsertOrMergeRequest 靠 nil 与 []byte{} 区分"这次没抓到响应体"和"抓到了、就是空的"；
// 用 string 的话"字段没出现"与"字段是空串"都是 ""，一次只贴了请求的导入会把已有响应证据清空。
type importInput struct {
	Raw         string  `json:"raw"`
	Source      string  `json:"source"`
	SeedValue   string  `json:"seed_value"`
	RespStatus  *int    `json:"resp_status"`
	RespHeaders *string `json:"resp_headers"`
	RespBody    *string `json:"resp_body"`
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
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
	if in.RespStatus != nil {
		rec.RespStatus = *in.RespStatus
	}
	if in.RespHeaders != nil {
		rec.RespHeaders = *in.RespHeaders
	}
	if in.RespBody != nil {
		rec.RespBody = []byte(*in.RespBody)
	}
	source := in.Source
	if source == "" {
		source = "import"
	}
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

// analyzeStatus 决定 pipeline 失败时的状态码：分析器未注册是调用方传错名字（400），
// 请求不存在是资源问题（404），其余——分析器 panic、结果集非法、事务失败——是服务端（500）。
func analyzeStatus(reg *analyzer.Registry, name string, err error) int {
	if _, ok := reg.Get(name); !ok {
		return http.StatusBadRequest
	}
	if errors.Is(err, sql.ErrNoRows) {
		return http.StatusNotFound
	}
	return http.StatusInternalServerError
}

// resultViews 把 analyzer.Result 翻成小写键的 map：直接序列化 Result 会得到 PascalCase 键，
// 前端就要为 /api/analyze 与 /api/findings 写两套取值方式。
func resultViews(results []analyzer.Result) []map[string]any {
	out := make([]map[string]any, 0, len(results))
	for _, r := range results {
		out = append(out, map[string]any{
			"analyzer": r.Analyzer, "title": r.Title, "severity": r.Severity,
			"confidence": r.Confidence, "detail": r.Detail,
		})
	}
	return out
}

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(
		`SELECT id, method, host_key, path, resp_status, hit_count, last_seen
		 FROM request ORDER BY id DESC LIMIT 200`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	out := make([]map[string]any, 0, 32)
	for rows.Next() {
		var id, status, hits int64
		var method, host, path, last string
		if err := rows.Scan(&id, &method, &host, &path, &status, &hits, &last); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, map[string]any{
			"id": id, "method": method, "host": host, "path": path,
			"status": status, "hits": hits, "last_seen": last,
		})
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"items": out})
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(
		`SELECT f.id, f.request_id, f.analyzer, f.title, f.severity, f.verdict, f.confidence
		 FROM finding f ORDER BY f.id DESC LIMIT 200`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	out := make([]map[string]any, 0, 32)
	for rows.Next() {
		var id, reqID, conf int64
		var an, title, sev, verdict string
		if err := rows.Scan(&id, &reqID, &an, &title, &sev, &verdict, &conf); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, map[string]any{
			"id": id, "request_id": reqID, "analyzer": an, "title": title,
			"severity": sev, "verdict": verdict, "confidence": conf,
		})
	}
	if err := rows.Err(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"items": out})
}

// handleAnalyzers 让页面知道有哪些分析器可选，而不是把名字硬编码进 HTML。
func (s *Server) handleAnalyzers(w http.ResponseWriter, r *http.Request) {
	names := make([]string, 0, 4)
	for _, a := range s.reg.All() {
		names = append(names, a.Name())
	}
	writeJSON(w, map[string]any{"items": names})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		writeErr(w, http.StatusNotFound, "not found")
		return
	}
	page, err := staticFS.ReadFile(indexPage)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "embedded index page unreadable: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page) // 响应已经开始写了，失败无处可报，显式丢弃
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Fprintf(w, `{"error":"encode failed"}`)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
