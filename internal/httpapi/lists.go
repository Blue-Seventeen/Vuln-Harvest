// 本文件是 httpapi 的读侧：列表端点、内嵌首页与 JSON 响应写出。
//
// 这里没有任何状态变更。这是**被一条守卫钉住的约定**，不是被类型保证的：
// TestReadSideCannotWriteToTheDatabase 扫这个文件的源码，拒绝 SQL 写语句（INSERT / UPDATE …
// SET / DELETE FROM / REPLACE INTO）、任何 `.Exec(`，以及会建批次或插请求的 store 入口。
// （上一版注释写的是"被结构保证"，而当时没有任何东西在保证它——同一类"把修复写成更强保证"
// 的缺陷，所以这次补的是守卫本身。）
//
// 每个端点各自的方式：首页与 /api/analyzers 根本不查库；两个列表端点只发 SELECT；报告端点
// 用 store.LatestRunID + report 的只读 loader，库里没有批次时渲染 report.EmptyMarkdown，
// 而不是像以前那样顺手 INSERT 一条 run（一次跨站 GET 就能触发的写入口，见
// handleReportMarkdown）。guard 之外的策略仍然一条也没有（每个 handler 的第一行还是 allow）。
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// handleIndex 把内嵌首页写到 "/" 上；其余未匹配路径 404。
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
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

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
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
	if !allow(w, r) {
		return
	}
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
	if !allow(w, r) {
		return
	}
	names := make([]string, 0, 4)
	for _, a := range s.reg.All() {
		names = append(names, a.Name())
	}
	writeJSON(w, map[string]any{"items": names})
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
	runID, err := store.LatestRunID(s.db)
	if err != nil {
		// 原样上报而不是给一篇空报告：一次真实的读库失败不能伪装成"这个批次没有结论"，
		// 也不能伪装成"库里还没有批次"。
		writeErr(w, http.StatusInternalServerError, err.Error())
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
	// charset 明确写出来：报告是 UTF-8 中文，交给浏览器猜编码会得到乱码文件。
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	noStore(w)
	_, _ = w.Write([]byte(md)) // 响应已开始写，失败无处可报，显式丢弃
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	noStore(w)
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
