// 本文件是知识中心读侧的端点测试：三条端点各自的形状、失败语义与"不被项目作用域影响"。
//
// 这一组测试用**真实文件**（临时目录里的 KB 根），不 mock 扫描：读侧的价值就在于"磁盘上
// 那份文件被读成了什么"，mock 掉文件系统之后这个测试只能证明 handler 会调函数。
package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// kbTestServer 造一个带数据目录的 server（知识库根就在数据目录下）。
func kbTestServer(t *testing.T) (*Server, string) {
	t.Helper()
	srv, _ := newTestServer(t)
	dataDir := t.TempDir()
	srv.dataDir = dataDir
	return srv, filepath.Join(dataDir, "kb")
}

func writeKBEntry(t *testing.T, kbRoot, relPath string, header map[string]any, body string) {
	t.Helper()
	rawHeader, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	content := "---json\n" + string(rawHeader) + "\n---\n" + body
	abs := filepath.Join(kbRoot, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func kbHeader(id, kind, title string) map[string]any {
	return map[string]any{
		"schema": 1, "id": id, "kind": kind, "title": title,
		"summary": title + " 的摘要", "created_at": "2026-11-19T10:00:00+08:00",
	}
}

func getKBJSON(t *testing.T, srv *Server, path string) (int, map[string]any) {
	t.Helper()
	rec := getPath(t, srv, path)
	if rec.Code != http.StatusOK {
		return rec.Code, map[string]any{"raw": rec.Body.String()}
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s 返回的不是 JSON: %v (%s)", path, err, rec.Body.String())
	}
	return rec.Code, out
}

func TestKbSummaryReportsCountsAndBrokenFiles(t *testing.T) {
	srv, kbRoot := kbTestServer(t)
	writeKBEntry(t, kbRoot, "entries/vulnerability/weblogic-file-upload.md",
		kbHeader("vulnerability/weblogic-file-upload", "vulnerability", "WebLogic 任意文件上传"), "正文")
	writeKBEntry(t, kbRoot, "entries/fingerprint/weblogic.md",
		map[string]any{"schema": 1, "id": "fingerprint/weblogic", "kind": "fingerprint",
			"title": "WebLogic 版本识别", "summary": "从响应头抽版本",
			"created_at": "2026-11-19T10:00:00+08:00"}, "规则")
	writeKBEntry(t, kbRoot, "entries/fingerprint/broken.md", nil, "")
	// 上面那次写入会产出一个没有头的文件（header 为空 map 时仍然有 ---json 头）。
	// 再写一个真正没有头的：
	if err := os.WriteFile(filepath.Join(kbRoot, "entries/fingerprint/no-header.md"), []byte("正文而已\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out := getKBJSON(t, srv, "/api/kb/summary")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if out["exists"] != true {
		t.Fatalf("exists = %v", out["exists"])
	}
	if got := int(out["total"].(float64)); got != 2 {
		t.Fatalf("total = %d, want 2", got)
	}
	counts, ok := out["counts"].(map[string]any)
	if !ok {
		t.Fatalf("counts 形状不对: %v", out["counts"])
	}
	if int(counts["vulnerability"].(float64)) != 1 || int(counts["fingerprint"].(float64)) != 1 {
		t.Fatalf("counts = %v", counts)
	}
	errs, ok := out["errors"].([]any)
	if !ok || len(errs) != 2 {
		t.Fatalf("errors = %v, want 2 个坏文件", out["errors"])
	}
	first := errs[0].(map[string]any)
	if !strings.HasPrefix(first["path"].(string), "entries/") {
		t.Fatalf("坏文件路径应当是相对 KB 根的: %v", first)
	}
	if first["error"] == "" {
		t.Fatalf("坏文件必须带原因: %v", first)
	}
}

func TestKbSummaryWithoutDataDirIsNotAnError(t *testing.T) {
	srv, _ := newTestServer(t) // 没有 SetRuntime → dataDir 为空
	code, out := getKBJSON(t, srv, "/api/kb/summary")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if out["total"].(float64) != 0 || out["exists"] != false {
		t.Fatalf("空数据目录应当报 0 条且 exists=false: %v", out)
	}
}

func TestKbEntriesFiltersAndExcludesDrafts(t *testing.T) {
	srv, kbRoot := kbTestServer(t)
	writeKBEntry(t, kbRoot, "entries/vulnerability/sqli-bool.md",
		kbHeader("vulnerability/sqli-bool", "vulnerability", "布尔盲注"), "")
	writeKBEntry(t, kbRoot, "entries/vulnerability/xss.md",
		withStatus(kbHeader("vulnerability/xss", "vulnerability", "反射型 XSS"), "draft"), "")
	writeKBEntry(t, kbRoot, "entries/playbook/sql-blind.md",
		withStatus(kbHeader("playbook/sql-blind", "playbook", "SQL 盲注流程"), "active"), "")

	code, out := getKBJSON(t, srv, "/api/kb/entries")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if got := int(out["total"].(float64)); got != 3 {
		t.Fatalf("total（库里的总数） = %d, want 3", got)
	}
	if got := int(out["matched"].(float64)); got != 2 {
		t.Fatalf("默认匹配 = %d, want 2（draft 不出现）", got)
	}

	code, out = getKBJSON(t, srv, "/api/kb/entries?include_draft=1")
	if got := int(out["matched"].(float64)); got != 3 {
		t.Fatalf("include_draft = %d, want 3", got)
	}
	if got := int(out["total"].(float64)); got != 3 {
		t.Fatalf("total 不该被筛选改变 = %d", got)
	}

	code, out = getKBJSON(t, srv, "/api/kb/entries?kind=playbook")
	items := out["items"].([]any)
	if len(items) != 1 {
		t.Fatalf("kind=playbook = %d, want 1", len(items))
	}
	row := items[0].(map[string]any)
	if row["kind_label"] != "流程库" {
		t.Fatalf("kind_label = %v", row["kind_label"])
	}
	if row["path"] != "entries/playbook/sql-blind.md" {
		t.Fatalf("path = %v", row["path"])
	}

	// 搜索跨库：同一次检索要能同时命中漏洞库与流程库（知识是按"我会遇到什么"查的，
	// 不是先选书架再查）。
	code, out = getKBJSON(t, srv, "/api/kb/entries?query=盲注")
	if got := int(out["matched"].(float64)); got != 2 {
		t.Fatalf("query=盲注 = %d, want 2（一条漏洞 + 一条流程）", got)
	}

	code, out = getKBJSON(t, srv, "/api/kb/entries?query=布尔")
	if got := int(out["matched"].(float64)); got != 1 {
		t.Fatalf("query=布尔 = %d, want 1", got)
	}

	// 列表绝不带正文：正文只走详情端点。
	code, out = getKBJSON(t, srv, "/api/kb/entries?kind=playbook")
	row = out["items"].([]any)[0].(map[string]any)
	if _, has := row["body"]; has {
		t.Fatalf("列表行不该带正文: %v", row)
	}
}

func TestKbEntryDetailAndFailures(t *testing.T) {
	srv, kbRoot := kbTestServer(t)
	writeKBEntry(t, kbRoot, "entries/vulnerability/weblogic-file-upload.md",
		kbHeader("vulnerability/weblogic-file-upload", "vulnerability", "WebLogic 任意文件上传"),
		"# 介绍\n\n正文。\n")
	writeKBEntry(t, kbRoot, "entries/playbook/no-header.md", nil, "")
	if err := os.WriteFile(filepath.Join(kbRoot, "entries/playbook/no-header.md"), []byte("没有头\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	code, out := getKBJSON(t, srv, "/api/kb/entry?id=vulnerability/weblogic-file-upload")
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if out["title"] != "WebLogic 任意文件上传" {
		t.Fatalf("title = %v", out["title"])
	}
	if !strings.Contains(out["body"].(string), "正文。") {
		t.Fatalf("body = %q", out["body"])
	}
	kv, ok := out["header_kv"].([]any)
	if !ok || len(kv) == 0 {
		t.Fatalf("header_kv 形状不对: %v", out["header_kv"])
	}
	first := kv[0].(map[string]any)
	if first["key"] != "schema" || first["label"] != "格式版本" {
		t.Fatalf("第一个字段应当是 schema/格式版本: %v", first)
	}

	// 缺 id → 400；不存在 → 404；文件在但读不动 → 422（三种失败分开报）。
	if code, _ := getKBJSON(t, srv, "/api/kb/entry"); code != http.StatusBadRequest {
		t.Fatalf("缺 id = %d, want 400", code)
	}
	if code, _ := getKBJSON(t, srv, "/api/kb/entry?id=vulnerability/nope"); code != http.StatusNotFound {
		t.Fatalf("不存在 = %d, want 404", code)
	}
	code, out = getKBJSON(t, srv, "/api/kb/entry?id=playbook/no-header")
	if code != http.StatusUnprocessableEntity {
		t.Fatalf("读不动的文件 = %d, want 422（body=%v）", code, out)
	}
}

func TestKbEndpointsAreReadOnlyAndNotScopedToProject(t *testing.T) {
	srv, kbRoot := kbTestServer(t)
	writeKBEntry(t, kbRoot, "entries/vulnerability/sqli-bool.md",
		kbHeader("vulnerability/sqli-bool", "vulnerability", "布尔盲注"), "")

	// 带一个不存在的项目参数不该改变结果：知识是全局的，不属于任何项目。
	code, out := getKBJSON(t, srv, "/api/kb/entries?project=999999")
	if code != http.StatusOK || int(out["total"].(float64)) != 1 {
		t.Fatalf("project 参数不该影响知识列表: code=%d out=%v", code, out)
	}

	// POST 一律 405：读端点不接写。
	req := httptest.NewRequest(http.MethodPost, "/api/kb/entries", strings.NewReader("{}"))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusForbidden {
		t.Fatalf("POST /api/kb/entries = %d, want 405（或护城河 403）", rec.Code)
	}
}

func withStatus(h map[string]any, status string) map[string]any {
	h["status"] = status
	return h
}

func withRisk(h map[string]any, risk string) map[string]any {
	h["risk"] = risk
	return h
}
