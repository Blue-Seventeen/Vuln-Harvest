// 本文件是**字典值端点的测试**：值的列表/详情、导入的预览/写入、以及导入批次的溯源。
//
// 与另几组一样，这里用真实文件 + 真实 dictionary.db，不 mock：值的价值就在于"点开能看见值"，
// mock 掉的图只能证明 handler 会调函数。
//
// v4 之后这些用例的输入变了一处：**不再造"字典条目"**。字典库没有条目了（spec §17.5 J），
// 导入的输入就是一个值文件路径 + 可选的分类/标签。少造一个文件，也少一条会过时的假设。
package httpapi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// dictTestServer 造一个带 KB 根与一份值文件的 server。
//
// 返回值里的 file 是**相对 KB 根**的路径 —— 它是导入端点的输入，也是页面显示的"来自哪个文件"。
func dictTestServer(t *testing.T, values string) (srv *Server, kbRoot, file string) {
	t.Helper()
	srv, _ = newTestServer(t)
	dataDir := t.TempDir()
	srv.dataDir = dataDir
	kbRoot = filepath.Join(dataDir, "kb")
	file = "dictionaries/admin-paths/values.txt"
	writeValuesFile(t, kbRoot, file, values)
	return srv, kbRoot, file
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
//
// categories/tags 可以为 nil（大多数用例不关心分类）。
func importDict(t *testing.T, srv *Server, file string, categories, tags []string) map[string]any {
	t.Helper()
	// 预览也带分类：分类会**改变值**（接口路径类的值要去掉前导斜杠，spec §17.5 Q），
	// 不带分类的预览显示的是"不会被入库的样子"。标签仍然只给导入——它不影响值。
	previewBody := map[string]any{"file": file}
	if categories != nil {
		previewBody["categories"] = categories
	}
	rec := postJSON(t, srv, "/api/kb/dict/preview", previewBody)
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
	importBody := map[string]any{"file": file, "expected_values_sha256": hash}
	if categories != nil {
		importBody["categories"] = categories
	}
	if tags != nil {
		importBody["tags"] = tags
	}
	rec = postJSON(t, srv, "/api/kb/dict/import", importBody)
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
	srv, kbRoot, file := dictTestServer(t, "/admin\n/login\n")
	importDict(t, srv, file, nil, nil)
	// 第二份文件也收 /admin。**跨文件的重复**才是 hint_count 该数到的东西：
	// 同一份文件里写两遍只算一次（spec §17.5 N），所以这里要靠第二份文件把它顶上去。
	second := "dictionaries/top-common/values.txt"
	writeValuesFile(t, kbRoot, second, "/admin\n")
	importDict(t, srv, second, nil, nil)

	code, out := getKBJSON(t, srv, "/api/kb/values?file="+file)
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
	// /admin 被**两份文件**收录 → hint_count = 2，于是它的权重最高、排在最前。
	// （在同一份文件里写两遍不会得到这个结果：那是我们要否掉的旧语义。）
	if first["value"] != "/admin" {
		t.Fatalf("第一行 = %v, want /admin（重复次数最高）", first["value"])
	}
	if int(first["hint_count"].(float64)) != 2 {
		t.Fatalf("hint_count = %v, want 2", first["hint_count"])
	}
	if int(out["all_values"].(float64)) != 2 || int(out["total"].(float64)) != 2 {
		t.Fatalf("all_values/total = %v/%v", out["all_values"], out["total"])
	}
	// 权重规则必须标明来源，否则页面上的分数无法解释。
	if out["weight_rule_source"] != "default" {
		t.Fatalf("weight_rule_source = %v", out["weight_rule_source"])
	}

	// 对账：库里的记录与文件当前内容一致 → in_sync。
	state, _ := out["state"].(map[string]any)
	if state == nil {
		t.Fatal("响应里没有 state：页面无法判断要不要提示重新导入")
	}
	if state["in_sync"] != true {
		t.Fatalf("state = %v, want in_sync", state)
	}
}

// TestKbImportRejectsUnknownCategory 钉住"分类是封闭词表"在接口层的两个面：
// 状态码要对，错误信息要能照着改。
//
// 为什么状态码也是被钉的对象：校验失败曾经落到 default 分支返回 500，而 500 在页面上意味着
// "服务器出错，重试一下"。用户会重试，然后同样失败。422 才说得对——这是数据的问题，改数据
// 才有用，重试没有意义。
func TestKbImportRejectsUnknownCategory(t *testing.T) {
	srv, _, file := dictTestServer(t, "/admin\n")
	rec := postJSON(t, srv, "/api/kb/dict/import",
		map[string]any{"file": file, "categories": []string{"凭据·账号"}})
	body := rec.Body.String()
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("状态码 = %d，want 422（分类不在词表里是数据问题，不是服务器出错）：%s", rec.Code, body)
	}
	// 错误信息必须列出合法取值，否则作者只能猜。
	for _, want := range []string{"凭据·账号", "接口路径", "攻击载荷"} {
		if !strings.Contains(body, want) {
			t.Errorf("错误信息里没有 %q：%s", want, body)
		}
	}
	// 合法的分类要能通过 —— 否则"拒绝"可能只是把所有人都拒了。
	rec = postJSON(t, srv, "/api/kb/dict/import",
		map[string]any{"file": file, "categories": []string{"接口路径"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("合法分类被拒：%d %s", rec.Code, rec.Body.String())
	}
}

// TestKbImportAppliesCategoriesAndTags 钉住"导入时就打分类/标签"。
//
// 这是 v4 的核心动作：字典库没有条目，所以"这组值什么时候用"只能靠导入时打上的分类与标签。
// 少了它，倒进池的值就是一盘散沙——用户看得见值，但没法按用途筛出来。
func TestKbImportAppliesCategoriesAndTags(t *testing.T) {
	srv, _, file := dictTestServer(t, "/admin\n/login\n/backup\n")
	importDict(t, srv, file, []string{"接口路径", "攻击载荷"}, []string{"可爆破"})

	_, out := getKBJSON(t, srv, "/api/kb/values?file="+file+"&sort=value")
	items := out["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items = %d, want 3", len(items))
	}
	for _, raw := range items {
		it := raw.(map[string]any)
		cats, _ := it["categories"].([]any)
		tags, _ := it["tags"].([]any)
		if len(cats) != 2 || len(tags) != 1 {
			t.Fatalf("值 %v 的分类/标签 = %v/%v，want 2/1（导入时应整批打上）",
				it["value"], cats, tags)
		}
	}

	// 按分类筛：三个值都该在。
	_, out = getKBJSON(t, srv, "/api/kb/values?category="+url.QueryEscape("接口路径"))
	if int(out["total"].(float64)) != 3 {
		t.Fatalf("按分类筛 = %v 条，want 3", out["total"])
	}
	// 按标签筛。
	_, out = getKBJSON(t, srv, "/api/kb/values?tag="+url.QueryEscape("可爆破"))
	if int(out["total"].(float64)) != 3 {
		t.Fatalf("按标签筛 = %v 条，want 3", out["total"])
	}
	// 用不存在的分类筛 → 0 条（而不是"没筛"）。
	_, out = getKBJSON(t, srv, "/api/kb/values?category="+url.QueryEscape("不存在的分类"))
	if int(out["total"].(float64)) != 0 {
		t.Fatalf("不存在的分类筛出 %v 条，want 0", out["total"])
	}
}

func TestKbValuesPaginateAndSearch(t *testing.T) {
	srv, _, file := dictTestServer(t, "a\nb\nc\nd\ne\nf\ng\n")
	importDict(t, srv, file, nil, nil)

	code, out := getKBJSON(t, srv, "/api/kb/values?file="+file+"&limit=3&offset=0&sort=value")
	if code != http.StatusOK {
		t.Fatal(code)
	}
	if n := len(out["items"].([]any)); n != 3 {
		t.Fatalf("first page = %d, want 3", n)
	}
	if int(out["total"].(float64)) != 7 {
		t.Fatalf("total = %v, want 7", out["total"])
	}
	code, out = getKBJSON(t, srv, "/api/kb/values?file="+file+"&query=d")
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

// TestKbValuesUnknownFileIsEmptyPool 钉住"筛一个不存在的文件"不是错误。
//
// 旧的实现给不存在的**字典条目**回 404（"这个字典不存在"和"这个字典是空的"必须分开）。
// v4 之后筛选条件是一个文件路径，它可能只是还没导过——那和"库里没有这个文件的值"是同一件事，
// 回 0 条并说明白就够了。真正的 404 留给了"值的 id 不存在"。
func TestKbValuesUnknownFileIsEmptyPool(t *testing.T) {
	srv, _, file := dictTestServer(t, "a\n")
	importDict(t, srv, file, nil, nil)
	code, out := getKBJSON(t, srv, "/api/kb/values?file=dictionaries/never-imported/values.txt")
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200（没导过就是 0 条，不是错误）", code)
	}
	if int(out["total"].(float64)) != 0 {
		t.Fatalf("total = %v, want 0", out["total"])
	}
	if out["items"] == nil {
		t.Fatal("items 必须是空数组而不是 null")
	}
}

func TestKbValueDetailHasAssociations(t *testing.T) {
	srv, _, file := dictTestServer(t, "admin\n123456\n")
	importDict(t, srv, file, nil, nil)
	code, out := getKBJSON(t, srv, "/api/kb/values?file="+file+"&sort=index")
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
		t.Fatalf("sources = %v, want 1 条（只导入了这一份文件）", detail["sources"])
	}
	if got := sources[0].(map[string]any)["import_path"]; got != file {
		t.Fatalf("sources[0].import_path = %v, want %s", got, file)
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
	srv, kbRoot, file := dictTestServer(t, "a\nb\n")
	rec := postJSON(t, srv, "/api/kb/dict/preview", map[string]any{"file": file})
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
	// dictionary.db **一个字节都不该出现**：预览不建库、不写值。
	if _, err := os.Stat(filepath.Join(kbRoot, "dictionary.db")); err == nil {
		t.Error("预览把 dictionary.db 建出来了：预览必须是纯读")
	}
}

func TestKbDictImportRejectsChangedFile(t *testing.T) {
	srv, kbRoot, file := dictTestServer(t, "a\nb\n")
	rec := postJSON(t, srv, "/api/kb/dict/preview", map[string]any{"file": file})
	var preview map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &preview)
	hash, _ := preview["values_sha256"].(string)

	// 预览之后文件被改了（编辑器自动保存、同步盘）。
	writeValuesFile(t, kbRoot, file, "a\nc\n")
	rec = postJSON(t, srv, "/api/kb/dict/import", map[string]any{
		"file": file, "expected_values_sha256": hash})
	if rec.Code != http.StatusConflict {
		t.Fatalf("import = %d, want 409（文件变了不是 400：调用方没错）", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "changed between preview and import") {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestKbDictImportRejectsUndecodable(t *testing.T) {
	srv, kbRoot, file := dictTestServer(t, "a\n")
	// 裸 0xFF 0xFF 既不是 UTF-8 也不是可解码的 GB18030。
	abs := filepath.Join(kbRoot, filepath.FromSlash(file))
	if err := os.WriteFile(abs, []byte{0xFF, 0xFF, '\n'}, 0o644); err != nil {
		t.Fatal(err)
	}
	rec := postJSON(t, srv, "/api/kb/dict/import", map[string]any{"file": file})
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("import = %d, want 422（数据问题，重试没用）— %s", rec.Code, rec.Body.String())
	}
	// 拒绝之后库里不该有半份数据。
	if _, err := os.Stat(filepath.Join(kbRoot, "dictionary.db")); err == nil {
		code, out := getKBJSON(t, srv, "/api/kb/values?file="+file)
		if code == http.StatusOK && int(out["all_values"].(float64)) != 0 {
			t.Fatalf("被拒绝的导入写了 %v 条值", out["all_values"])
		}
	}
}

func TestKbDictImportIsIdempotentOverHTTP(t *testing.T) {
	srv, _, file := dictTestServer(t, "a\nb\n")
	first := importDict(t, srv, file, nil, nil)
	outcome := first["outcome"].(map[string]any)
	if int(outcome["inserted"].(float64)) != 2 {
		t.Fatalf("first outcome = %v", outcome)
	}
	second := importDict(t, srv, file, nil, nil)
	outcome2 := second["outcome"].(map[string]any)
	if outcome2["no_op"] != true {
		t.Fatalf("第二次导入 = %v, want no_op", outcome2)
	}
}

func TestKbDictImportRejectsPathEscape(t *testing.T) {
	srv, _, _ := dictTestServer(t, "a\n")
	for _, bad := range []string{
		"../outside.txt",
		"dictionaries/../../etc/passwd",
		"/etc/passwd",
		"C:/Windows/win.ini",
	} {
		rec := postJSON(t, srv, "/api/kb/dict/import", map[string]any{"file": bad})
		if rec.Code != http.StatusUnprocessableEntity {
			t.Errorf("import %q = %d, want 422（路径不合法）— %s", bad, rec.Code, rec.Body.String())
		}
	}
	// 反斜杠的路径应当被规整**接受**（用户在 Windows 上复制出来的样子），而不是被当成越界。
	rec := postJSON(t, srv, "/api/kb/dict/preview",
		map[string]any{"file": "dictionaries\\admin-paths\\values.txt"})
	if rec.Code != http.StatusOK {
		t.Fatalf("反斜杠路径的预览 = %d，应当被规整成斜杠后接受：%s", rec.Code, rec.Body.String())
	}
}

func TestKbDictWriteEndpointsRejectGet(t *testing.T) {
	srv, _, _ := dictTestServer(t, "a\n")
	for _, path := range []string{"/api/kb/dict/preview", "/api/kb/dict/import"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 405（或护城河 403）", path, rec.Code)
		}
	}
}
