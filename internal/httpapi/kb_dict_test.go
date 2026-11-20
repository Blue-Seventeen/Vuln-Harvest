// 本文件是**字典值端点的测试**：值的列表/详情、导入的预览/写入、以及两侧权威的对账。
//
// 与前一组一样，这里用真实文件 + 真实 kb.db，不 mock：值的价值就在于"点开能看见值"，
// mock 掉的图只能证明 handler 会调函数。
package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dictTestServer 造一个带 KB 根与一条字典条目的 server，并写好值文件。
func dictTestServer(t *testing.T, values string) (*Server, string, string) {
	t.Helper()
	srv, _ := newTestServer(t)
	dataDir := t.TempDir()
	srv.dataDir = dataDir
	kbRoot := filepath.Join(dataDir, "kb")
	entryID := "dictionary/admin-paths"
	rel := "dictionaries/admin-paths/values.txt"
	writeDictEntry(t, kbRoot, entryID, rel)
	writeValuesFile(t, kbRoot, rel, values)
	return srv, kbRoot, entryID
}

// writeDictEntry 写一个最小的合法字典条目（entries/dictionary/<slug>.md）。
func writeDictEntry(t *testing.T, kbRoot, entryID, valuesFile string) {
	t.Helper()
	slug := strings.TrimPrefix(entryID, "dictionary/")
	header := map[string]any{
		"schema": 1, "id": entryID, "kind": "dictionary",
		"title": "后台路径", "summary": "常见后台入口",
		"values_file": valuesFile, "values_version": 1,
		"created_at": "2026-11-20T10:00:00+08:00", "updated_at": "2026-11-20T10:00:00+08:00",
	}
	raw, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	content := "---json\n" + string(raw) + "\n---\n# 后台路径\n"
	abs := filepath.Join(kbRoot, "entries", "dictionary", slug+".md")
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatalf("write entry: %v", err)
	}
}

func writeValuesFile(t *testing.T, kbRoot, rel, content string) {
	t.Helper()
	abs := filepath.Join(kbRoot, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatalf("write values: %v", err)
	}
}

// importDict 走一遍"预览 → 导入"，返回导入响应。测试里的导入都走这条真实路径。
func importDict(t *testing.T, srv *Server, entryID string) map[string]any {
	t.Helper()
	rec := postJSON(t, srv, "/api/kb/dict/preview", map[string]any{"entry_id": entryID})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body.String())
	}
	var preview map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil {
		t.Fatalf("preview body: %v", err)
	}
	if problem := preview["problem"]; problem != nil && problem != "" {
		t.Fatalf("preview problem = %v", problem)
	}
	hash, _ := preview["values_sha256"].(string)
	rec = postJSON(t, srv, "/api/kb/dict/import", map[string]any{
		"entry_id": entryID, "expected_values_sha256": hash,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("import body: %v", err)
	}
	return out
}

func TestKbValuesAreVisibleAfterImport(t *testing.T) {
	srv, _, entryID := dictTestServer(t, "/admin\n/login\n/admin\n")
	importDict(t, srv, entryID)

	code, out := getKBJSON(t, srv, "/api/kb/values?entry="+entryID)
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if out["problem"] != nil {
		t.Fatalf("problem = %v", out["problem"])
	}
	items, _ := out["items"].([]any)
	if len(items) != 2 {
		t.Fatalf("items = %d, want 2（/admin 重复只算一条）", len(items))
	}
	first := items[0].(map[string]any)
	if first["value"] == "" {
		t.Fatal("值没有出现在响应里：这正是这次要修的问题")
	}
	// /admin 在文件里出现两次 → hint_count = 2，于是它的权重最高、排在最前。
	if first["value"] != "/admin" {
		t.Fatalf("第一行 = %v, want /admin（重复次数最高）", first["value"])
	}
	if int(first["hint_count"].(float64)) != 2 {
		t.Fatalf("hint_count = %v, want 2", first["hint_count"])
	}
	if int(out["all_values"].(float64)) != 2 || int(out["total"].(float64)) != 2 {
		t.Fatalf("all_values/total = %v/%v", out["all_values"], out["total"])
	}
	// 权重规则必须标明来源，否则页面上的 73 分无法解释。
	if out["weight_rule_source"] != "default" {
		t.Fatalf("weight_rule_source = %v", out["weight_rule_source"])
	}

	// 对账：导入后库里内容与条目头哈希一致 → in_sync。
	state, _ := out["state"].(map[string]any)
	if state == nil {
		t.Fatal("响应里没有 state：页面无法判断要不要提示重新导入")
	}
	if state["in_sync"] != true {
		t.Fatalf("state = %v, want in_sync", state)
	}
}

func TestKbValuesPaginateAndSearch(t *testing.T) {
	srv, _, entryID := dictTestServer(t, "a\nb\nc\nd\ne\nf\ng\n")
	importDict(t, srv, entryID)

	code, out := getKBJSON(t, srv, "/api/kb/values?entry="+entryID+"&limit=3&offset=0&sort=value")
	if code != http.StatusOK {
		t.Fatal(code)
	}
	if n := len(out["items"].([]any)); n != 3 {
		t.Fatalf("first page = %d, want 3", n)
	}
	if int(out["total"].(float64)) != 7 {
		t.Fatalf("total = %v, want 7", out["total"])
	}
	code, out = getKBJSON(t, srv, "/api/kb/values?entry="+entryID+"&query=d")
	if code != http.StatusOK {
		t.Fatal(code)
	}
	items := out["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["value"] != "d" {
		t.Fatalf("搜索 d = %v", items)
	}
	// 搜索是筛选：total 变成 1，all_values 仍是 7。
	if int(out["total"].(float64)) != 1 || int(out["all_values"].(float64)) != 7 {
		t.Fatalf("total/all = %v/%v", out["total"], out["all_values"])
	}
}

func TestKbValuesUnknownEntryIs404(t *testing.T) {
	srv, _, _ := dictTestServer(t, "a\n")
	code, _ := getKBJSON(t, srv, "/api/kb/values?entry=dictionary/nope")
	if code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404（不存在的字典不能与空字典一样）", code)
	}
}

func TestKbValueDetailHasAssociations(t *testing.T) {
	srv, _, entryID := dictTestServer(t, "admin\n123456\n")
	importDict(t, srv, entryID)
	code, out := getKBJSON(t, srv, "/api/kb/values?entry="+entryID+"&sort=index")
	if code != http.StatusOK {
		t.Fatal(code)
	}
	items := out["items"].([]any)
	id := int64(items[0].(map[string]any)["id"].(float64))

	code, detail := getKBJSON(t, srv, "/api/kb/value?id="+itoa(id))
	if code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if detail["value"] != "admin" {
		t.Fatalf("value = %v", detail["value"])
	}
	// 单池之下"这个值属于哪份字典"没有唯一答案，所以详情回的是 sources 列表。
	sources, _ := detail["sources"].([]any)
	if len(sources) != 1 {
		t.Fatalf("sources = %v, want 1 条（只导入了这一份字典）", detail["sources"])
	}
	if got := sources[0].(map[string]any)["entry_id"]; got != entryID {
		t.Fatalf("sources[0].entry_id = %v, want %s", got, entryID)
	}
	if _, ok := detail["associations"].([]any); !ok {
		t.Fatalf("associations 形状不对：%v", detail["associations"])
	}

	if code, _ := getKBJSON(t, srv, "/api/kb/value?id=abc"); code != http.StatusBadRequest {
		t.Fatalf("非数字 id = %d, want 400", code)
	}
	if code, _ := getKBJSON(t, srv, "/api/kb/value?id=999999"); code != http.StatusNotFound {
		t.Fatalf("不存在的 id = %d, want 404", code)
	}
}

func TestKbDictPreviewDoesNotWrite(t *testing.T) {
	srv, kbRoot, entryID := dictTestServer(t, "a\nb\n")
	rec := postJSON(t, srv, "/api/kb/dict/preview", map[string]any{"entry_id": entryID})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if int(out["values"].(float64)) != 2 {
		t.Fatalf("values = %v", out["values"])
	}
	// kb.db **一个字节都不该出现**：预览不建库、不写值。
	if _, err := os.Stat(filepath.Join(kbRoot, "kb.db")); err == nil {
		t.Error("预览把 kb.db 建出来了：预览必须是纯读")
	}
}

func TestKbDictImportRejectsChangedFile(t *testing.T) {
	srv, kbRoot, entryID := dictTestServer(t, "a\nb\n")
	rec := postJSON(t, srv, "/api/kb/dict/preview", map[string]any{"entry_id": entryID})
	var preview map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &preview)
	hash, _ := preview["values_sha256"].(string)

	// 预览之后文件被改了（编辑器自动保存、同步盘）。
	writeValuesFile(t, kbRoot, "dictionaries/admin-paths/values.txt", "a\nc\n")
	rec = postJSON(t, srv, "/api/kb/dict/import", map[string]any{
		"entry_id": entryID, "expected_values_sha256": hash})
	if rec.Code != http.StatusConflict {
		t.Fatalf("import = %d, want 409（文件变了不是 400：调用方没错）", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "changed between preview and import") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestKbDictImportRejectsUndecodable(t *testing.T) {
	srv, kbRoot, entryID := dictTestServer(t, "a\n")
	// 裸 0xFF 0xFF 既不是 UTF-8 也不是可解码的 GB18030。
	abs := filepath.Join(kbRoot, "dictionaries", "admin-paths", "values.txt")
	if err := os.WriteFile(abs, []byte{0xFF, 0xFF, '\n'}, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, srv, "/api/kb/dict/import", map[string]any{"entry_id": entryID})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import = %d, want 422（数据问题，重试没用）— %s", rec.Code, rec.Body.String())
	}
	// 拒绝之后库里不该有半份数据。
	if _, err := os.Stat(filepath.Join(kbRoot, "kb.db")); err == nil {
		// 库可能因为 OpenDictDB 被建出来，但里面不该有值。
		code, out := getKBJSON(t, srv, "/api/kb/values?entry="+entryID)
		if code == http.StatusOK && int(out["all_values"].(float64)) != 0 {
			t.Fatalf("被拒绝的导入写了 %v 条值", out["all_values"])
		}
	}
}

func TestKbDictImportIsIdempotentOverHTTP(t *testing.T) {
	srv, _, entryID := dictTestServer(t, "a\nb\n")
	first := importDict(t, srv, entryID)
	outcome := first["outcome"].(map[string]any)
	if int(outcome["inserted"].(float64)) != 2 {
		t.Fatalf("first outcome = %v", outcome)
	}
	second := importDict(t, srv, entryID)
	outcome2 := second["outcome"].(map[string]any)
	if outcome2["no_op"] != true {
		t.Fatalf("第二次导入 = %v, want no_op", outcome2)
	}
}

func TestKbDictImportRejectsPathEscape(t *testing.T) {
	srv, kbRoot, _ := dictTestServer(t, "a\n")
	// 条目头里写一个越界的 values_file：这是条目文件被写坏，不是请求错。
	writeDictEntry(t, kbRoot, "dictionary/evil", "../../../etc/passwd")
	rec := postJSON(t, srv, "/api/kb/dict/import", map[string]any{"entry_id": "dictionary/evil"})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import = %d, want 422（路径越界）", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "escapes the knowledge base root") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestKbDictWriteEndpointsRejectGet(t *testing.T) {
	srv, _, entryID := dictTestServer(t, "a\n")
	for _, path := range []string{"/api/kb/dict/preview", "/api/kb/dict/import"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 405（或护城河 403）", path, rec.Code)
		}
	}
	_ = entryID
}
