// 本文件是界面专用的读端点：范围条（项目/批次/授权）、请求详情抽屉、主机清单、报告预览。
//
// 与 lists.go 的关系：那三个列表端点（requests/findings/hosts）共用 store 的 loader 与
// NewListPage 的截断语义；本文件补的是"某一批是哪一批"（?run=）、"这一条请求的全文是什么"
// （抽屉）、"报告渲染出来长什么样"（预览）。**这里同样没有任何状态变更**：没有 Exec、没有
// 建批次、没有写库的 store 入口——internal/httpapi/reads_test.go 把本文件也一起扫。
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

// 两个 sentinel：把"参数写错了"（400）与"这一批不存在"（404）分开。
//
// 用 sentinel 而不是匹配错误文本：以后谁改了措辞，状态码不该跟着变。
var (
	errBadRunParam = errors.New("bad run parameter")
	errRunNotFound = errors.New("run not found")
)

// defaultProjectID 返回范围条默认选中的项目：最早的哪一个（Migrate 建出来的"默认项目"）。
//
// 升序的第一个而不是"最近建的"：M1 只有一个项目，而"最早"在只有一行时是确定的、在将来多项目
// 也只有一种解释。返回 0 表示库里一个项目都没有（被外部改过的库），调用方按空处理。
func (s *Server) defaultProjectID() (int64, error) {
	projects, err := store.LoadProjects(s.db)
	if err != nil {
		return 0, err
	}
	if len(projects) == 0 {
		return 0, nil
	}
	return projects[0].ID, nil
}

// runFromQuery 解析 ?run=N，缺省时回落到 projectID 那一批最新的。
//
// 默认范围为什么按项目而不是按整库：界面上的范围条当前显示的是"某个项目的某一批"，列表端点
// 若默认读整库最近一批，会在多项目时显示另一个项目的数据——而界面上没有任何东西说明这一点。
// 只有一个项目的安装里两种规则给出同一个答案。（报告导出与 MCP 的默认范围仍是 store.LatestRunID，
// 那是"这一批"在交付物上的定义，见 lists.go。）
func (s *Server) runFromQuery(r *http.Request, projectID int64) (int64, error) {
	// projectID == 0 是"不按项目取默认"，用于报告导出：那几个端点的缺省范围一直是整库最近
	// 一批（与 MCP 的默认范围同一个答案），因为报告是**交付物**，不是"当前项目的一个视图"。
	raw := strings.TrimSpace(r.URL.Query().Get("run"))
	if raw == "" {
		if projectID == 0 {
			return store.LatestRunID(s.db)
		}
		return store.LatestRunOfProject(s.db, projectID)
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, fmt.Errorf("%w: run must be a positive integer, got %q", errBadRunParam, raw)
	}
	exists, err := store.RunExists(s.db, id)
	if err != nil {
		return 0, err
	}
	if !exists {
		return 0, fmt.Errorf("%w: run %d", errRunNotFound, id)
	}
	return id, nil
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
// "授权剩 N 天"（而 0 天是一句"今天到期"的断言，见 store.ReadAuthorization）。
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
// 参数：?project=N 选项目（缺省 = 默认项目），?run=N 选批次（缺省 = 该项目最新一批）。
func (s *Server) handleScope(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	projects, err := store.LoadProjects(s.db)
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

	projectID := projects[0].ID
	if raw := strings.TrimSpace(r.URL.Query().Get("project")); raw != "" {
		id, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || id <= 0 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("project must be a positive integer, got %q", raw))
			return
		}
		found := false
		for _, p := range projects {
			if p.ID == id {
				found, projectID = true, id
			}
		}
		if !found {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("project %d does not exist", id))
			return
		}
	}
	resp.CurrentProject = projectID

	batches, err := store.LoadBatches(s.db, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp.Batches = batches

	runID, err := s.runFromQuery(r, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	// 点名的批次必须属于当前项目：不然范围条会显示"A 项目的批次名 + B 项目的批次内容"。
	if runID != 0 {
		belongs := false
		for _, b := range batches {
			if b.RunID == runID {
				belongs = true
			}
		}
		if !belongs {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("run %d does not belong to project %d", runID, projectID))
			return
		}
	}
	resp.CurrentRun = runID

	scopeJSON, err := store.LoadProjectScopeJSON(s.db, projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp.ScopeJSON = scopeJSON
	auth, err := store.ReadAuthorization(scopeJSON, time.Now())
	if err != nil {
		// 一条坏的 scope_json 不该让整个界面打不开：把它作为一条 warning 交给页面显示，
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
func (s *Server) handleRequestDetail(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	raw := strings.TrimSpace(r.PathValue("id"))
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("request id must be a positive integer, got %q", raw))
		return
	}
	detail, err := store.LoadRequestDetail(s.db, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusNotFound, fmt.Sprintf("request %d does not exist", id))
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := store.LoadFindingsOfRequest(s.db, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, requestDetailResponse{Request: detail, Findings: findings})
}

// handleHosts 列出一个批次里的主机（资产侦察页）。范围规则与两个列表端点相同。
func (s *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	projectID, err := s.defaultProjectID()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	runID, err := s.runFromQuery(r, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	rows, err := store.LoadHosts(s.db, runID)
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
	// 报告的范围与 /api/report.md 完全一致：?run= 指定批次，缺省整库最近一批（项目参数传 0）。
	// 一个"预览的是这批、下载的是另一批"的界面比没有预览更糟。
	runID, err := s.runFromQuery(r, 0)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	var md string
	if runID == 0 {
		md = report.EmptyMarkdown()
	} else {
		md, err = report.ExportMarkdown(s.db, runID)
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
