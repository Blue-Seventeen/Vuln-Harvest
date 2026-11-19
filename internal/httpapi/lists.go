// 本文件是 httpapi 的读侧：列表端点、内嵌首页与 JSON 响应写出。
//
// 这里没有任何状态变更。这是**被一条守卫钉住的约定**，不是被类型保证的：
// TestReadSideCannotWriteToTheDatabase 扫这个文件的源码，拒绝 SQL 写语句（INSERT / UPDATE …
// SET / DELETE FROM / REPLACE INTO）、任何 `.Exec(`，以及会建批次或插请求的 store 入口。
// （上一版注释写的是"被结构保证"，而当时没有任何东西在保证它——同一类"把修复写成更强保证"
// 的缺陷，所以这次补的是守卫本身。）
//
// 这一层也**不再写自己的 SQL**：列表端点读的是 store 的三个 loader（LoadRequests /
// LoadFindings / LoadHosts），与报告、MCP 是同一份行、同一份排序、同一份严重度显示。以前
// 这里各写一条 SELECT，范围不带 run_id、`LIMIT 200` 被当成总数、排序也与报告不同，于是
// serve 重启一次之后界面上是两批数据、报告里只有一批。
//
// 范围与报告/MCP 默认的那一批是同一个"默认"概念，但**项目维度之后有一处刻意的分叉**：
// 界面这一侧缺省读"默认项目的最新一批"，而 MCP 的读工具缺省读"整库最新一批"（它们没有
// project 参数，见 store.Registry.DefaultProjectID 的那段债）。只有一个项目的安装里两者永远是同一批；
// 多项目时它们会分开，而那正是"界面在项目里、AI 在整库上"这件事的真实形状——把它写在这里，
// 而不是让读者以为两边还是同一个答案。
//
// 截断也是诚实的：store.NewListPage 同时给出 items / total / truncated，页面写"显示 N / 共 M"，
// 而不是把 len(items) 当成总数。
//
// 每个端点各自的方式：首页与 /api/analyzers 根本不查库；两个列表端点只读 loader；报告端点
// 用 runOfProject + report 的只读 loader，库里没有批次时渲染 report.EmptyMarkdown，
// 而不是像以前那样顺手 INSERT 一条 run（一次跨站 GET 就能触发的写入口，见
// handleReportMarkdown）。guard 之外的策略仍然一条也没有（每个 handler 的第一行还是 allow）。
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 页面（HTML）的路由在 pages.go：这一层不负责"哪个 URL 给哪张页面"。
//
// 列表端点现在的范围是**两个参数**：项目（?project=N，缺省 = 默认项目）与批次（?run=N，缺省
// = 该项目最新一批）。点名的批次必须属于点名的项目，否则 404——这是项目隔离的读侧（见
// scope.go 的 runOfProject）。规则只有一处实现，四个读端点（requests/findings/hosts/report）
// 都走它。

// handleRequests 列出本批次的请求。
//
// 响应是 {run_id, items, total, truncated}：total 是这个批次真正有多少条，truncated 说明列表
// 被 store.ListLimit 截过。三个数由 store.NewListPage 一处算出，页面照着写"显示 N / 共 M"。
func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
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
		writeJSON(w, store.NewListPage(int64(0), []store.RequestRow{}, store.ListLimit))
		return
	}
	runID, err := s.runOfProject(r, db, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	// ?host= 是资产侦察页跳过来的落点（"这一批里这台主机的请求"）。空串等于不过滤；
	// 过滤在 SQL 里做，不是在页面里筛已经截断的 200 条——那样"共 M 条"会变成"显示出来的
	// 那几条里有多少条"，而截断本来就是这一层最容易被读错的地方。
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	var rows []store.RequestRow
	if host == "" {
		rows, err = store.LoadRequests(db, runID)
	} else {
		rows, err = store.LoadRequestsOfHost(db, runID, host)
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, store.NewListPage(runID, rows, store.ListLimit))
}

// handleFindings 列出本批次的发现。
//
// 与报告、MCP 的 query.findings 读同一份行：严重度是同一份显示形态（空值折成 Unknown，
// 不是界面上的一个空白格），顺序是同一份全序（严重度降序，再按 id 升序）。
func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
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
		writeJSON(w, store.NewListPage(int64(0), []store.FindingRow{}, store.ListLimit))
		return
	}
	runID, err := s.runOfProject(r, db, projectID)
	if err != nil {
		writeRunErr(w, err)
		return
	}
	rows, err := store.LoadFindings(db, runID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, store.NewListPage(runID, rows, store.ListLimit))
}

// handleAnalyzers 让页面知道有哪些分析器可选，而不是把名字硬编码进 HTML。
func (s *Server) handleAnalyzers(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	names := make([]string, 0, 4)
	for _, a := range s.reg.All() {
		names = append(names, a.Name())
	}
	writeJSON(w, map[string]any{"items": names})
}

// handleReportMarkdown 把最近一个采集批次导出成 Markdown（GET /api/report.md）。
//
// **导出不创建任何东西。** 读的是 store.LatestRunID：库里没有批次时返回 0，本函数就渲染
// report.EmptyMarkdown（一份把"没有批次"逐格说清的报告），一行都不写库。
//
// 以前这里调的是 sessionRun("")，它会在库里 INSERT 一条 run。GET 端点做写入意味着
// `<img src="http://127.0.0.1:PORT/api/report.md">` 这种跨站 GET 就能建出一个空白批次
// （不需要预检，也不需要 CORS）；而那个批次一旦被记住成"本进程的批次"，之后每次导入都挂在
// 它下面，报告的开始时间从此是攻击者的、种子值永远是"未指定"。只读端点的第一职责就是真的
// 只读，所以这里连"顺手建一个空的"都不做。
//
// 报告构建本身在 internal/report：这一层只管 HTTP（状态码、Content-Type、错误形状），
// 转义与排序都在那边，两边不互相知道对方的细节。
func (s *Server) handleReportMarkdown(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	// 范围：项目由 scopedProject 解析（?project=N 必须存在；缺省 = 默认项目），批次由
	// ?run=N 指定（必须是这个项目的批次；缺省 = 该项目最新一批）。报告导出页会把它带上，
	// 于是下载的文件与看到的预览是同一批。
	//
	// 这里以前是"整库最近一批"：那让一份报告在项目 A 的页面上（url 里写着 A）可能带着项目 B
	// 的发现。报告是交付物，但交付物的范围仍然是它所属项目的某一批。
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
	// charset 明确写出来：报告是 UTF-8 中文，交给浏览器猜编码会得到乱码文件。
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	noStore(w)
	_, _ = w.Write([]byte(md)) // 响应已开始写，失败无处可报，显式丢弃
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

// writeJSONStatus 是带状态码的那个出口（201 需要它：建项目成功与"请求被接受"要说得出区别）。
//
// 两个出口共用同一组头：一个响应是不是证据与它的状态码无关，noStore/nosniff 因此不能只挂在
// 其中一个上。
func writeJSONStatus(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	noStore(w)
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Fprintf(w, `{"error":"encode failed"}`)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	noStore(w)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// noStore 给每一个承载证据的响应加上"不要缓存、不要猜类型"两个头。
//
// 两个都是边界的一部分，不是性能偏好：
//   - Cache-Control: no-store —— 采集结果（请求、发现、报告）落进浏览器磁盘缓存之后，就
//     跑到了 purge 够不着的地方：清空命令只能清数据目录，清不掉浏览器里的那一份副本。报告
//     尤其是这样，它是一份可以整个存下来的交付物；
//   - X-Content-Type-Options: nosniff —— 响应体里有目标控制的字节（标题、路径、报告正文），
//     没有这个头时浏览器可能无视 Content-Type 去嗅探类型，把一段 JSON 当成别的什么东西执行。
//
// 只加在这两个写出口与报告端点上，而不是做一个全局中间件：静态页面不需要（它们自己就是
// 类型明确的 HTML，而且不含证据），而"证据型响应"这个集合必须一眼可见。
func noStore(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}
