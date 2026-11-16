// 本文件是 httpapi 的读侧：列表端点、内嵌首页与 JSON 响应写出。
//
// 与 server.go 分开只为让两边都读得完：这里没有任何状态变更，也没有 guard 之外的策略
// （每个 handler 的第一行仍然是 allow，见 guard.go）。
package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/report"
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

// handleReportMarkdown 把本进程的 session run 导出成 Markdown（GET /api/report.md）。
//
// 导出的 run 就是 UI 上那一个（sessionRun），所以正文与 /api/requests、/api/findings 看到的
// 是同一批数据；没有第二个"报告用的 run"可以走偏。第一次取报告会顺带把 session run 建出来
// （与首次导入同样的行为），于是"还没导入就先点导出"得到的是 200 加一份说清"没有"的报告，
// 而不是一个 404。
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
	runID, err := s.sessionRun("")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	md, err := report.ExportMarkdown(s.db, runID)
	if err != nil {
		// 原样上报而不是给一篇空报告：一次真实的读库失败不能伪装成"这个批次没有结论"。
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// charset 明确写出来：报告是 UTF-8 中文，交给浏览器猜编码会得到乱码文件。
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	_, _ = w.Write([]byte(md)) // 响应已开始写，失败无处可报，显式丢弃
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
