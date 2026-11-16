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
	"mime"
	"net"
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
	// 文件服务器不是我们写的 handler，套一层 allowed 让 Host 校验同样覆盖 /static/。
	mux.Handle("/static/", allowed(http.FileServer(http.FS(staticFS))))
	mux.HandleFunc("/", s.handleIndex)
	s.Handler = mux
	return s
}

// guardError 是 guard 的拒绝原因，带上要上报的状态码。
type guardError struct {
	status int
	reason string
}

func (e guardError) Error() string { return e.reason }

// guard 判定这个请求是不是"从本机界面上发的"，是每个入口的第一道检查。
//
//  1. Host 必须是回环名字或地址。只绑回环端口不够：DNS rebinding 能让外部页面把
//     evil.example 解析到 127.0.0.1 后当同源地址去读 /api/findings 里的证据；
//     校验请求自带的 Host 才是这一层的实质，读请求同样要校验。
//  2. POST 必须声明 Content-Type: application/json。跨站表单发不出这个类型而不触发 CORS
//     预检，而本服务从不授予 CORS（绝不写 Access-Control-Allow-*：写了第二道锁就作废）。
func guard(r *http.Request) error {
	if !loopbackHost(r.Host) {
		return guardError{http.StatusForbidden, fmt.Sprintf(
			"host %q is not a loopback host: this API only answers to 127.0.0.1, [::1] and localhost", r.Host)}
	}
	if r.Method == http.MethodPost && !isJSONContentType(r.Header.Get("Content-Type")) {
		return guardError{http.StatusUnsupportedMediaType,
			`content-type must be "application/json": form posts are rejected because this API grants no CORS`}
	}
	return nil
}

// allow 是每个 handler 的第一行：策略在 guard 里，这里只负责把拒绝写成响应。
// 不是 guardError 的错误按 500 上报（不该发生，但不能把它伪装成成功）。
func allow(w http.ResponseWriter, r *http.Request) bool {
	err := guard(r)
	if err == nil {
		return true
	}
	var ge guardError
	status := http.StatusInternalServerError
	if errors.As(err, &ge) {
		status = ge.status
	}
	writeErr(w, status, err.Error())
	return false
}

// loopbackHost 判断 Host 的主机部分是不是回环名字或地址（localhost、127.0.0.0/8、::1）。
// 判不出来（空、乱码、外站名）一律 false。域名不做 DNS 解析——那正是 rebinding 的着力点。
func loopbackHost(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host // 没有端口（裸 localhost、[::1]）时整段就是主机
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	if strings.EqualFold(name, "localhost") {
		return true
	}
	ip := net.ParseIP(name) // 空串与乱码都得到 nil
	return ip != nil && ip.IsLoopback()
}

// isJSONContentType 判断 Content-Type 是否为 application/json（允许 charset 等参数）。
// 空串不算：否则"不发类型"就成了绕过口子。
func isJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && mediaType == "application/json"
}

// importInput 是 POST /api/import 的输入。响应证据用指针而不是 string：store 靠 nil 与
// []byte{} 区分"这次没抓到响应体"和"抓到了、就是空的"；用 string 的话"字段没出现"与
// "字段是空串"都是 ""，一次只贴了请求的导入会把已有响应证据清空。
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
	if in.RespStatus != nil {
		rec.RespStatus = *in.RespStatus
	}
	if in.RespHeaders != nil {
		rec.RespHeaders = *in.RespHeaders
	}
	if in.RespBody != nil {
		rec.RespBody = []byte(*in.RespBody)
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
