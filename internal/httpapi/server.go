// Package httpapi 是 Vuln-Harvest 的界面层：一套本地 JSON API 加内嵌页面。
//
// 页面分两层（见 pages.go）：全局四页（项目管理/插件管理/模型管理/知识中心，地址在根下）
// 与项目内六页（项目概览/目标范围/资产侦察/请求记录/漏洞发现/报告导出，地址在
// /p/{projectID}/ 下），外加一页说明"为什么文本框不是逐字节保真"与一页 404。全局页不属于
// 任何项目，项目内页把项目写进 URL——这是这一版修正的信息架构（以前两层混在一条 URL 空间里，
// 当前项目只能靠一个下拉框表达）。所有页面共用 static/app.css 与 static/app.js——样式与 JS
// 都不许出现在页面自己身上，那是十二个页面各漂一份的开始。
//
// 这一层只做搬运与整形（解 JSON、决定状态码、写响应），**不做任何解析、证据折合或去重**：
// 导入调 pipeline.Ingest，分析调 pipeline.RunOne，读侧调 internal/store 的 loader，报告调
// internal/report。这些能力每一个都只有一份实现，另一个门是 MCP（见 internal/mcp）——
// 两个门共用同一批函数，"AI 能做的和人能做的是同一件事"因此不靠两份代码对齐。
//
// **项目作用域**在这一层收敛成一个函数：scopedProject（见 scope.go）。每个数据端点的
// ?project= 都经过它，没点名时回退到默认项目——那条回退是 MCP 现有工具继续可用的原因，
// 也是这一版明写下来的债（注释在 scopedProject 与 store.DefaultProjectID 上）。
//
// 服务没有鉴权，所以只允许绑回环地址（见 cmd/vhk 的 serve），且每个入口的第一行都是 allow，
// 拦掉从别的页面发起的请求（见 guard）。
package httpapi

import (
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

//go:embed static/*.html static/*.css static/*.js
var staticFS embed.FS

const (
	// maxBodyBytes 只是内存护栏：报文大小的真正上限在 httpreq（8 MiB 体部）。
	maxBodyBytes = 16 << 20
)

// Server 持有依赖与路由。Handler 是唯一对外入口：测试调 srv.Handler.ServeHTTP，
// cmd/vhk 把它装进 http.Server。
//
// 它**不持有任何批次状态**：导入写进哪一批由 store.InsertOrMergeIntoDefaultRun 在写事务里
// 决定（库里最近一批，没有就建一条），与 `vhk mcp` 和读侧用的是同一条规则。以前这里缓存着
// "本进程的 session run"，于是重启一次就多出一批：界面上两批、报告里一批，而两边都看不出异常。
type Server struct {
	db      *sql.DB
	reg     *analyzer.Registry
	dataDir string
	version string
	Handler http.Handler
}

// SetRuntime 记下本进程的运行时事实（数据目录与构建版本），供 GET /api/meta 报告。
//
// 为什么不在 New 的参数里：New 的调用方有一大批测试，它们不关心这两个字符串；把一个
// 与数据无关的运行时信息塞进构造函数，只会逼每个测试多传两个空串。cmd/vhk 在 New 之后
// 调一次，handler 在请求时才读，所以顺序不影响。
func (s *Server) SetRuntime(dataDir, version string) {
	s.dataDir = dataDir
	s.version = version
}

func New(db *sql.DB, reg *analyzer.Registry) *Server {
	s := &Server{db: db, reg: reg}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/projects", s.handleProjectsEndpoint)
	mux.HandleFunc("/api/import", s.handleImport)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/requests", s.handleRequests)
	// 详情抽屉：{id} 由 net/http 的模式匹配解析（Go 1.22+），r.PathValue("id") 取出。
	mux.HandleFunc("/api/requests/{id}", s.handleRequestDetail)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.HandleFunc("/api/hosts", s.handleHosts)
	// 顶部范围条（项目 ▾ / 批次 ▾ / 授权剩 N 天）的数据源。
	mux.HandleFunc("/api/scope", s.handleScope)
	mux.HandleFunc("/api/analyzers", s.handleAnalyzers)
	// 运行时事实：数据目录、schema 版本、构建版本、真实表行数、MCP 工具名。
	// 左栏底部与空态页的"我们实际有什么"都读这一份，不各自编数字。
	mux.HandleFunc("/api/meta", s.handleMeta)
	// 报告预览：渲染后的 HTML + 下载入口 + MCP 连接信息。/api/report.md 仍然是那份可下载的
	// Markdown 本身，两者读的是同一个 run 与同一个 renderer。
	mux.HandleFunc("/api/report", s.handleReportPreview)
	// 报告是只读导出——现在这句话是真的：handleReportMarkdown 读 store.LatestRunID，
	// 没有批次就渲染空报告，一行都不写（以前它会顺手 INSERT 一条 run，于是一个跨站 GET
	// 就能往库里写）。只读导出让它可以跟其他读端点一样挂在守卫之内（外层 allowed(mux)
	// 已经覆盖），而 guard 里那条 Sec-Fetch-Site: cross-site → 403 是读端点的第二层。
	mux.HandleFunc("/api/report.md", s.handleReportMarkdown)
	// /static/ 现在只服务 app.css 与 app.js：页面本身有干净的 URL（见 pages.go）。
	mux.Handle("/static/", http.FileServer(http.FS(staticFS)))
	mux.HandleFunc("/", s.handlePage)
	// 边界在**外层**：mux 自己合成的重定向/错误响应（301、307、400、404）也要过 guard，
	// 只靠 handler 里的 allow(...) 拦不到它们（见 guard.go）。
	s.Handler = allowed(mux)
	return s
}

// importInput 已经不存在了：HTTP 这一侧直接解进 pipeline.IngestInput——与 MCP 的
// ingest.request 是**同一个结构**，所以两个门接受的字段集合不可能是两份。（以前这里有一个
// 自己的 DTO，它多一个 seed_value、而解码器不拒绝未知字段：于是 `resp_body_64` 这样的拼写
// 错误在 HTTP 上得到 200 并落库一条没有响应证据的请求，同一个负载从 MCP 进来却被拒绝。）

// handleImport 是 HTTP 这一侧的全部：严格解 JSON、把输入交给 pipeline.Ingest、按错误类别
// 决定状态码、把 pipeline.IngestResult 原样写回去。
//
// **这里没有解析、没有 base64 解码、没有批次创建、没有参数校验。** 同一个动作的另一扇门是
// MCP 的 ingest.request：两者解同一个结构（pipeline.IngestInput）、调同一个函数
// （pipeline.Ingest）、用同一个解码器（pipeline.DecodeStrict），所以字段集合、错误文本与
// 行为不可能是两份。一致性由 internal/mcp 的 parity 用例用逐列比较与逐字比较守着。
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
//     （不对称的原因见 schema_v1.sql 里 resp_headers 列的注释）；
//   - "resp_status" 的合法范围是 0..999，越界值（例如 -7）是 400，不是"另一个状态码"；
//   - **未知字段是 400**：一个把 resp_body_b64 拼成 resp_body_64 的调用方，如果键被静默
//     丢掉，会得到 200 与一条没有响应证据的记录——一次"成功"的半导入。
//
// 两条响应证据通道（文本有损 / base64 逐字节）与"同一字段两种形态不许同时出现"的规则写在
// pipeline.IngestInput 上——实现也在那里，这里只是把解出来的结构交过去。
func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in pipeline.IngestInput
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 项目可以写在查询串上（?project=N，界面走这条：它知道自己在哪个项目里），也可以写在
	// body 里（project_id，脚本与 curl 走这条）。两个都给且不同时**拒绝**，不挑一个信：
	// 挑一个信等于让"我以为导进了 A"变成一次无法解释的错位。
	queryProject, err := projectFromQuery(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if queryProject != 0 && in.ProjectID != 0 && queryProject != in.ProjectID {
		writeErr(w, http.StatusBadRequest,
			"project and project_id disagree: say which project this request belongs to once")
		return
	}
	if queryProject != 0 {
		in.ProjectID = queryProject
	}
	res, err := pipeline.Ingest(s.db, in)
	if err != nil {
		switch {
		// 输入读不懂是 400，点名了一个不存在的项目是 404，其余（库写不进去）是 500。
		// 这个分派只有一份，判据是 typed error，不是字符串匹配。
		case pipeline.IsBadInput(err):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrProjectNotFound):
			writeErr(w, http.StatusNotFound, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	// "parser" 让调用方（页面、脚本）看见这段输入是被哪一种解析器读懂的：两种形态的
	// 证据形状不同（curl 没有请求行，头部块的行终止符是合成的），猜错会让人对比错东西。
	writeJSON(w, res)
}

// handleAnalyze 与 MCP 的 analyze.run 是同一个动作的两个门：解同一个结构
// （pipeline.AnalyzeRequest）、调同一个 pipeline.RunOne、用同一个解码器。
//
// 参数校验（request_id 为正、analyzer 非空且已注册）**不在这一层**：它在 RunOne 里，
// 所以两个门对同一个坏输入给出逐字相同的错误文本。这里只按错误类别决定状态码。
func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in pipeline.AnalyzeRequest
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// 项目作用域只走查询串（?project=N）：这一侧的 body 是 pipeline.AnalyzeRequest，它与
	// **MCP 的 analyze.run 是同一个结构**，往里加一个 project_id 会让 MCP 那个工具也声明一个
	// 它并不解释的参数（"声明了但不生效"比"没声明"更糟）。查询串上的项目在这里只做一件事：
	// 断言这条请求属于它（不是就是 404），分析器本身按 request_id 干活。
	projectID, err := s.scopedProject(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if projectID != 0 {
		belongs, err := store.RequestBelongsToProject(s.db, in.RequestID, projectID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if !belongs && in.RequestID > 0 {
			writeErr(w, http.StatusNotFound,
				fmt.Sprintf("request %d does not exist in project %d", in.RequestID, projectID))
			return
		}
	}
	results, err := pipeline.RunOne(s.db, s.reg, in.RequestID, in.Analyzer)
	if err != nil {
		// 错误原样上报：折成 {"count":0} 会让一次真实故障看起来像"这次没发现东西"。
		writeErr(w, analyzeStatus(err), err.Error())
		return
	}
	writeJSON(w, pipeline.NewAnalyzeResponse(results))
}

// analyzeStatus 决定 pipeline 失败时的状态码：参数不可能成立（request_id 非正、analyzer
// 为空或未注册）是调用方传错（400），请求不存在是 404，其余——分析器 panic、结果集非法、
// 事务失败——是服务端（500）。
//
// 判据是 pipeline 的 typed error，不是"再查一遍注册表"：以前这里用 reg.Get(name) 判断，
// 而 RunOne 在内部会对名字做归一化，于是同一个名字在两边可以有不同结论。
func analyzeStatus(err error) int {
	switch {
	case errors.Is(err, pipeline.ErrInvalidArgument):
		return http.StatusBadRequest
	case errors.Is(err, sql.ErrNoRows):
		return http.StatusNotFound
	default:
		return http.StatusInternalServerError
	}
}

// handleProjectsEndpoint 把同一个 URL 的两个方法分给两个文件里的 handler：
// GET /api/projects 在 projects.go（读侧，被"读侧不许写库"的守卫逐行扫），
// POST /api/projects 在 projectcreate.go（这一层唯一的建行端点）。
//
// 为什么不在一个 handler 里 if 一下：守卫是按**文件**扫的。一个文件里同时放着 GET 与 POST，
// TestReadSideCannotWriteToTheDatabase 就只能对整份文件弃权，于是下一次有人往 GET 分支里加
// 一句写库，守卫是绿的。分文件之后，"这个文件不写库"这句话仍然是一句可以机械核对的话。
func (s *Server) handleProjectsEndpoint(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		s.handleProjects(w, r)
	case http.MethodPost:
		s.handleCreateProject(w, r)
	default:
		if !allow(w, r) {
			return
		}
		writeErr(w, http.StatusMethodNotAllowed, "GET or POST only")
	}
}
