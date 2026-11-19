// 本文件是界面专用的读端点：范围条（项目/批次/授权）、请求详情抽屉、主机清单、报告预览。
//
// 与 lists.go 的关系：那三个列表端点（requests/findings/hosts）共用 store 的 loader 与
// NewListPage 的截断语义；本文件补的是"某一批是哪一批"（?run=）、"这一条请求的全文是什么"
// （抽屉）、"报告渲染出来长什么样"（预览）。**这里同样没有任何状态变更**：没有 Exec、没有
// 建批次、没有写库的 store 入口——internal/httpapi/reads_test.go 把本文件也一起扫。
//
// 多库布局之后，这里每一个数据端点的作用域解析都是**两步**：注册表回答"哪个项目"
// （s.scopedProject），store.Registry.OpenProjectDB 回答"那个项目的数据在哪个库"
// （s.scopedProjectDB）。两步刻意没有合并成一个"猜一个库"的函数：读侧与写侧都必须先
// 确认项目存在，再拿它的库——一个手误的 id 不许落到默认项目的库上。
package httpapi

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/capability"
	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 三个 sentinel：把"参数写错了"（400）、"这一批不存在"（404）与"点名的批次不属于这个项目"
// （也是 404，但不是同一句话）分开。
//
// 用 sentinel 而不是匹配错误文本：以后谁改了措辞，状态码不该跟着变。
var (
	errBadRunParam     = errors.New("bad run parameter")
	errRunNotFound     = errors.New("run not found")
	errBadProjectParam = errors.New("bad project parameter")
)

// projectFromQuery 解析 ?project=N：没给 → 0（= 没点名，由 scopedProject 落到默认项目），
// 给了但不是正整数 → errBadProjectParam（400）。
//
// 注意它只做语法判断，"这个项目存在吗"在 scopedProject 里（那是 404，不是 400）。
func projectFromQuery(r *http.Request) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("project"))
	if raw == "" {
		return 0, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: project must be a positive integer, got %q", errBadProjectParam, raw)
	}
	return id, nil
}

// scopedProject 回答"这个请求作用于哪个项目"，是本层项目作用域的唯一入口：
//
//   - ?project=N 给了 → 必须存在（不存在是 store.ErrProjectNotFound → 404，**不许**折成默认项目）；
//   - 没给 → 默认项目（store.Registry.DefaultProjectID，名字是 DefaultProjectName 的那一个）。
//
// # 那条回退是明写的债
//
// 没给 project 时退回默认项目，是 **MCP 现有五个工具继续可用**的原因：它们没有 project 参数，
// 走的就是这条旧路径。它也是这一版要还的债——将来 MCP 有了项目维度，这条回退应该变成一条
// 错误（"你没有说哪个项目"），而不是一个默认值。在它还在这里的每一天，它必须是**一个**函数、
// 写着这句话，而不是散在七八个 handler 里的 `if project == 0 { ... }`。
//
// 返回值 0 只可能出现在"注册表里一个项目都没有"时（操作者删掉了最后一个项目）：调用方
// 按空处理（空列表 / 空报告 / 404 页面），而不是去打开一个不存在的库。
func (s *Server) scopedProject(r *http.Request) (int64, error) {
	id, err := projectFromQuery(r)
	if err != nil {
		return 0, err
	}
	return s.registry.ResolveProjectID(id)
}

// scopedProjectDB 是"项目 + 它的数据库"的唯一入口：注册表解析项目，再打开该项目自己的库。
//
// 返回的 db 是 Registry 缓存的那个句柄（DELETE 会先关它，所以"关句柄 → 删文件"能成立）。
// 调用方**不许** Close 它。
//
// registry 为空（0）时返回 (0, nil, nil)：这不是错误，而是一个真实状态——每个 handler 对
// "没有项目"的回答不一样（空列表 / 空报告 / 404 HTML），由调用方决定，不由这里替它选。
func (s *Server) scopedProjectDB(r *http.Request) (int64, *sql.DB, func(), error) {
	projectID, err := s.scopedProject(r)
	if err != nil {
		return 0, nil, nil, err
	}
	if projectID == 0 {
		return 0, nil, nil, nil
	}
	db, release, err := s.registry.AcquireProjectDB(projectID)
	if err != nil {
		return 0, nil, nil, err
	}
	return projectID, db, release, nil
}

// writeProjectErr 把作用域解析的两类失败折成 400 / 404，其余按 500。
func writeProjectErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBadProjectParam):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrProjectNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// runFromQuery 解析 ?run=N，缺省时回落到 projectID 那一批最新的。
//
// 默认范围为什么按项目而不是按整库：界面上的范围条当前显示的是"某个项目的某一批"，列表端点
// 若默认读整库最近一批，会在多项目时显示另一个项目的数据——而界面上没有任何东西说明这一点。
// 多库布局之后这条规则不再有"整库"这个歧义选项：每个项目库只装一个项目的数据。
func (s *Server) runFromQuery(r *http.Request, db *sql.DB, projectID int64) (int64, error) {
	raw := strings.TrimSpace(r.URL.Query().Get("run"))
	if raw == "" {
		if projectID == 0 || db == nil {
			return 0, nil
		}
		runID, err := store.LatestRunOfProject(db, projectID)
		if err != nil {
			return 0, fmt.Errorf("read the latest run id of project %d: %w", projectID, err)
		}
		return runID, nil
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: run must be a positive integer, got %q", errBadRunParam, raw)
	}
	if db == nil {
		return 0, fmt.Errorf("%w: run %d", errRunNotFound, id)
	}
	exists, err := store.RunExists(db, id)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: run %d", errRunNotFound, id)
	}
	return id, nil
}

// runOfProject 是"这个项目里的哪一批"的**唯一**实现：?run=N 或该项目最新一批，并校验
// 点名的批次确实属于这个项目。
//
// 多库布局之后每个库只装一个项目，这条校验在数据上已经由"打开的是哪个文件"保证；保留它是
// 因为一个被外部改过/收养来的多项目单库仍然可能存在，而"这个批次属于这个项目"必须在读之前
// 成立，不能靠"文件里通常只有一个项目"这个假设。
func (s *Server) runOfProject(r *http.Request, db *sql.DB, projectID int64) (int64, error) {
	runID, err := s.runFromQuery(r, db, projectID)
	if err != nil {
		return 0, err
	}
	if runID == 0 || projectID == 0 || db == nil {
		return runID, nil
	}
	belongs, err := store.RunBelongsToProject(db, runID, projectID)
	if err != nil {
		return 0, err
	}
	if !belongs {
		return 0, fmt.Errorf("%w: run %d does not belong to project %d", errRunNotFound, runID, projectID)
	}
	return runID, nil
}

// writeRunErr 把 runFromQuery 的两类错误折成 400 / 404，其余按 500。
func writeRunErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBadRunParam):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, errRunNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// scopeResponse 是范围条需要的全部数据。
//
// Authorization 是 *store.Authorization：没有授权数据的项目编成 null，页面据此**不显示**
// "授权剩 N 天"（而 0 天是一句"今天到期"的断言，见 store.Registry.Authorization）。
type scopeResponse struct {
	Projects       []store.ProjectRow   `json:"projects"`
	CurrentProject int64                `json:"current_project"`
	Batches        []store.BatchRow     `json:"batches"`
	CurrentRun     int64                `json:"current_run"`
	Authorization  *store.Authorization `json:"authorization"`
	ScopeJSON      string               `json:"scope_json"`
	Warnings       []string             `json:"warnings"`
}

// handleScope 给顶部范围条供数据：项目清单、当前项目的批次清单、当前批次、授权剩余天数。
//
// 参数：?project=N 选项目（缺省 = 默认项目，见 scopedProject 的那段债），?run=N 选批次
// （缺省 = 该项目最新一批）。
//
// 它在**全局页**上也会被调用（页面壳统一拉一次范围数据），所以"一个项目都没有"是一个必须
// 能正常回答的状态：那时返回空集合而不是 500。
func (s *Server) handleScope(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	projects, err := s.registry.LoadProjects()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 空集合要编成 []：null 与"有，且为零"在页面上是两句不同的话。
	resp := scopeResponse{Projects: projects, Batches: []store.BatchRow{}, Warnings: []string{}}
	if len(projects) == 0 {
		writeJSON(w, resp)
		return
	}

	// 项目：?project=N 必须存在（404），没给则默认项目。这一步与列表端点共用同一个函数，
	// 所以"范围条上写着 A"与"列表读的是 A"不可能是两个答案。
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	if projectID == 0 || db == nil {
		writeJSON(w, resp)
		return
	}
	resp.CurrentProject = projectID

	batches, err := store.LoadBatches(db, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp.Batches = batches

	runID, err := s.runOfProject(r, db, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	resp.CurrentRun = runID

	scopeJSON, err := s.registry.ProjectScopeJSON(projectID)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	resp.ScopeJSON = scopeJSON
	auth, err := s.registry.Authorization(projectID, time.Now())
	if err != nil {
		// 一条坏的 authorized_until 不该让整个界面打不开：把它作为一条 warning 交给页面显示，
		// 而"授权剩 N 天"这一格不出现（不知道就是不知道）。
		resp.Warnings = append(resp.Warnings, err.Error())
	} else {
		resp.Authorization = auth
	}
	writeJSON(w, resp)
}

// requestDetailResponse 是抽屉的响应：这一条请求的全部证据 + 它产生的结论。
type requestDetailResponse struct {
	Request  store.RequestDetail `json:"request"`
	Findings []store.FindingRow  `json:"findings"`
}

// handleRequestDetail 是 GET /api/requests/{id}：抽屉里显示的那一份。
//
// 六列证据（url_raw / request_line / req_headers / req_body / resp_headers / resp_body）原样
// 返回；体部是 null（没抓到）还是 ""（抓到了、是空的）在 JSON 里分得开，因为它们是两件不同
// 的事（见 schema_v2.sql）。
//
// 项目作用域与列表端点同一条规则：?project=N 点名时，这一条请求必须属于那个项目（不是就是
// 404），没点名时按默认项目算。**这是隔离的一端**：A 的请求证据不许出现在 B 的抽屉里——
// 一个 id 猜对了也不行。
func (s *Server) handleRequestDetail(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("request id must be a positive integer, got %q", raw))
		return
	}
	if projectID == 0 || db == nil {
		writeErr(w, http.StatusNotFound, "no project exists yet, so there is no request to show")
		return
	}
	belongs, err := store.RequestBelongsToProject(db, id, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !belongs {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("request %d does not exist in project %d", id, projectID))
		return
	}
	detail, err := store.LoadRequestDetail(db, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("request %d does not exist", id))
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := store.LoadFindingsOfRequest(db, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, requestDetailResponse{Request: detail, Findings: findings})
}

// handleHosts 列出一个批次里的主机（资产侦察页）。范围规则与两个列表端点相同：项目由
// scopedProject 解析，批次是该项目的 ?run= 或最新一批。
func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	if projectID == 0 || db == nil {
		writeJSON(w, store.NewListPage(int64(0), []store.HostRow{}, store.ListLimit))
		return
	}
	runID, err := s.runOfProject(r, db, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	rows, err := store.LoadHosts(db, runID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, store.NewListPage(runID, rows, store.ListLimit))
}

// mcpInfo 是"报告导出"页上那段 MCP 连接信息：启动命令、传输方式、以及 AI 侧能调的五个工具名。
type mcpInfo struct {
	Command   string   `json:"command"`
	Transport string   `json:"transport"`
	Tools     []string `json:"tools"`
}

// reportPreview 是 GET /api/report：报告的渲染结果（不是 Markdown 源码）+ 下载入口 + MCP 信息。
type reportPreview struct {
	RunID    int64   `json:"run_id"`
	Markdown string  `json:"markdown"`
	HTML     string  `json:"html"`
	MCP      mcpInfo `json:"mcp"`
	TimeNote string  `json:"time_note"`
}

// mcpCommand 是界面上写的启动命令。它与 README 的快速开始必须是同一句；写在这里是为了让
// 页面不用自己拼一遍（拼一遍就会有一个地方忘了改）。
const mcpCommand = "vhk mcp"

// appStylesheetPath 是共用的界面样式表。报告预览把它引进来，于是预览的字体、边框色、行高与
// 列表页同源（不是各抄一份字面量颜色），报告看起来是"应用里的交付物"而不是"一个网页源码"。
const appStylesheetPath = "/static/app.css"

// handleReportPreview 渲染报告并连同 MCP 连接信息一起返回。
//
// "渲染"发生在服务端：页面拿到的是一份自包含的 HTML 文档，塞进一个 sandbox 的 iframe 里显示
// （见 static/report.html）。这样页面**不需要**用 innerHTML 去拼任何东西——报告正文里每一个
// 字都可能来自被扫目标。
//
// 导出本身仍然只读：库里没有批次时渲染 report.EmptyMarkdown，与 /api/report.md 一致。
func (s *Server) handleReportPreview(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// 报告的范围与 /api/report.md 完全一致：项目由 scopedProject 解析（缺省 = 默认项目），
	// ?run= 指定批次（必须是这个项目的批次）。一个"预览的是这批、下载的是另一批"的界面比
	// 没有预览更糟。
	projectID, db, release, err := s.scopedProjectDB(r)
	if err != nil {
		writeProjectErr(w, err)
		return
	}
	if release != nil {
		defer release()
	}
	var runID int64
	if projectID != 0 && db != nil {
		runID, err = s.runOfProject(r, db, projectID)
		if err != nil {
			writeRunErr(w, err)
			return
		}
	}
	var md string
	if runID == 0 {
		md = report.EmptyMarkdown()
	} else {
		md, err = report.ExportMarkdown(db, runID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	noStore(w)
	writeJSON(w, reportPreview{
		RunID:    runID,
		Markdown: md,
		// 传界面的样式表路径：预览因此和应用是同一套字体与颜色，而不是浏览器默认的衬线页。
		HTML: report.PreviewDocument(md, appStylesheetPath),
		MCP: mcpInfo{
			Command:   mcpCommand,
			Transport: "stdio",
			// 名字来自 internal/capability：那是协议词汇表的唯一出处（见那个包的说明）。
			// 手抄一份到界面里，工具改名之后这里会继续显示旧名字，而客户端只认协议里的名字。
			Tools: capability.Tools(),
		},
		// 报告是交付物，正文里的时间按 UTC 记录（可 diff）；界面上的时间是本地时间。
		// 这句话放在这里，是因为预览里显示的是 UTC，而操作者在列表页看到的是本地时间——
		// 不解释一句，就会有人以为两边对不上。
		TimeNote: "报告正文里的时间按 UTC 记录（它是可以逐字节 diff 的交付物）；列表与抽屉里的时间是本地时间。",
	})
}
