package httpapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 本文件钉住**多库布局在 HTTP 上的形状**：GET /api/projects 的两个新字段（db_path /
// size_bytes）、PATCH 的合并语义、DELETE 的二次确认与"文件真的消失"，以及删除最后一个项目
// 之后服务仍然可用。
//
// 项目隔离（A 的数据不出现在 B 的接口里）继续由 project_layer_test.go 的
// TestProjectIsolationBetweenTwoProjects 钉着；这里补的是"项目自己的那个文件"这一层。

// decodeProject 解一个项目对象（GET 列表的一项 / POST / PATCH 的响应体同形）。
func decodeProject(t *testing.T, body []byte) createdProject {
	t.Helper()
	var out createdProject
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode project %q: %v", body, err)
	}
	return out
}

// projectItems 读 GET /api/projects 的全部 items。
func projectItems(t *testing.T, srv *Server) []createdProject {
	t.Helper()
	rec := getPath(t, srv, "/api/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects -> %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []createdProject `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode items: %v (%s)", err, rec.Body.String())
	}
	if out.Items == nil {
		t.Fatal("items is null; an empty project list must be []")
	}
	return out.Items
}

// TestProjectsListReportsEveryProjectsOwnDatabase 钉住两个新字段的来源：
// db_path 必须是该项目自己的数据库绝对路径，size_bytes 必须是磁盘上的真实字节数。
func TestProjectsListReportsEveryProjectsOwnDatabase(t *testing.T) {
	srv, _ := newTestServer(t)
	a := createProject(t, srv, map[string]any{"name": "项目 A"})
	b := createProject(t, srv, map[string]any{"name": "项目 B"})

	if a.DBPath == "" || b.DBPath == "" {
		t.Fatalf("created projects must carry db_path, got %q / %q", a.DBPath, b.DBPath)
	}
	if !filepath.IsAbs(a.DBPath) {
		t.Fatalf("db_path = %q, want an absolute path", a.DBPath)
	}
	if a.DBPath == b.DBPath {
		t.Fatalf("two projects report the same db_path %q", a.DBPath)
	}
	if a.SizeBytes <= 0 {
		t.Fatalf("size_bytes = %d, want a real file size", a.SizeBytes)
	}
	if _, err := os.Stat(a.DBPath); err != nil {
		t.Fatalf("db_path %q does not exist: %v", a.DBPath, err)
	}

	items := projectItems(t, srv)
	seen := map[int64]createdProject{}
	for _, item := range items {
		seen[item.ID] = item
	}
	for _, want := range []createdProject{a, b} {
		got, ok := seen[want.ID]
		if !ok {
			t.Fatalf("project %d is missing from the list", want.ID)
		}
		if got.DBPath != want.DBPath {
			t.Fatalf("project %d db_path = %q, want %q", want.ID, got.DBPath, want.DBPath)
		}
		if got.SizeBytes <= 0 {
			t.Fatalf("project %d size_bytes = %d, want positive", want.ID, got.SizeBytes)
		}
	}
}

// TestPatchProjectOnlyChangesProvidedFields 钉住 PATCH 的合并语义与三条拒绝。
func TestPatchProjectOnlyChangesProvidedFields(t *testing.T) {
	srv, _ := newTestServer(t)
	p := createProject(t, srv, map[string]any{
		"name": "原名", "authorized_until": "2026-12-31", "notes": "旧备注",
	})
	path := "/api/projects/" + itoa(p.ID)

	// 只给 name：其余字段必须原样保留。
	rec := patchJSON(t, srv, path, map[string]any{"name": "新名"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH name -> %d: %s", rec.Code, rec.Body.String())
	}
	got := decodeProject(t, rec.Body.Bytes())
	if got.Name != "新名" || got.Notes != "旧备注" || got.AuthorizedUntil == nil || *got.AuthorizedUntil != "2026-12-31" {
		t.Fatalf("PATCH name changed more than the name: %+v", got)
	}

	// 只给 notes。
	rec = patchJSON(t, srv, path, map[string]any{"notes": "新备注"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH notes -> %d: %s", rec.Code, rec.Body.String())
	}
	if got := decodeProject(t, rec.Body.Bytes()); got.Notes != "新备注" || got.Name != "新名" {
		t.Fatalf("PATCH notes = %+v", got)
	}

	// authorized_until: null = 清空。
	rec = patchJSON(t, srv, path, map[string]any{"authorized_until": nil})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH authorized_until=null -> %d: %s", rec.Code, rec.Body.String())
	}
	got = decodeProject(t, rec.Body.Bytes())
	if got.AuthorizedUntil != nil || got.DaysLeft != nil {
		t.Fatalf("cleared authorization still reports %v / %v", got.AuthorizedUntil, got.DaysLeft)
	}
	scope := getPath(t, srv, "/api/scope?project="+itoa(p.ID))
	if scope.Code != http.StatusOK {
		t.Fatalf("GET /api/scope -> %d: %s", scope.Code, scope.Body.String())
	}
	var sc struct {
		ScopeJSON string `json:"scope_json"`
	}
	if err := json.Unmarshal(scope.Body.Bytes(), &sc); err != nil {
		t.Fatalf("decode scope: %v", err)
	}
	if sc.ScopeJSON != "{}" {
		t.Fatalf("scope_json after clearing = %q, want {}", sc.ScopeJSON)
	}

	// 改成一个新日期。
	rec = patchJSON(t, srv, path, map[string]any{"authorized_until": "2027-01-01"})
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH a date -> %d: %s", rec.Code, rec.Body.String())
	}
	if got := decodeProject(t, rec.Body.Bytes()); got.AuthorizedUntil == nil || *got.AuthorizedUntil != "2027-01-01" {
		t.Fatalf("authorized_until = %v, want 2027-01-01", got.AuthorizedUntil)
	}

	// 重名 → 409（不是静默改名；返回的必须是同一个 409 措辞）。
	createProject(t, srv, map[string]any{"name": "另一个"})
	dup := patchJSON(t, srv, path, map[string]any{"name": "另一个"})
	if dup.Code != http.StatusConflict {
		t.Fatalf("PATCH to an existing name -> %d, want 409: %s", dup.Code, dup.Body.String())
	}
	if msg := errorMessage(t, dup); !strings.Contains(msg, "already exists") {
		t.Fatalf("duplicate-name error = %q", msg)
	}

	// 空名 / 坏日期 / 未知字段都是 400。
	for name, body := range map[string]map[string]any{
		"empty name": map[string]any{"name": "   "},
		"bad date":   map[string]any{"authorized_until": "2026-02-30"},
		"empty date": map[string]any{"authorized_until": "   "},
		"unknown key": map[string]any{
			"authorised_until": "2026-12-31",
		},
		"wrong type": map[string]any{"authorized_until": 123},
	} {
		if rec := patchJSON(t, srv, path, body); rec.Code != http.StatusBadRequest {
			t.Errorf("PATCH with %s -> %d, want 400: %s", name, rec.Code, rec.Body.String())
		}
	}

	// 拒绝之后注册表保持原样（"新名"仍在，"另一个"没有被覆盖）。
	items := projectItems(t, srv)
	for _, item := range items {
		if item.ID == p.ID && item.Name != "新名" {
			t.Fatalf("a refused PATCH changed the project name to %q", item.Name)
		}
	}
	// 不存在的项目 → 404（不是 400，也不是默认项目）。
	if rec := patchJSON(t, srv, "/api/projects/999999", map[string]any{"notes": "x"}); rec.Code != http.StatusNotFound {
		t.Fatalf("PATCH a missing project -> %d, want 404: %s", rec.Code, rec.Body.String())
	}
	// 非数字 / 非正数是 400。
	for _, bad := range []string{"/api/projects/abc", "/api/projects/0", "/api/projects/-2"} {
		if rec := patchJSON(t, srv, bad, map[string]any{"notes": "x"}); rec.Code != http.StatusBadRequest {
			t.Errorf("PATCH %s -> %d, want 400", bad, rec.Code)
		}
	}
}

// TestDeleteProjectRequiresTheNameAndRemovesTheFile 钉住 DELETE 的机器可验证确认与真删。
func TestDeleteProjectRequiresTheNameAndRemovesTheFile(t *testing.T) {
	srv, _ := newTestServer(t)
	p := createProject(t, srv, map[string]any{"name": "要删的"})
	path := "/api/projects/" + itoa(p.ID)

	// 名字不匹配：400，文件还在，列表里还在。
	bad := deleteJSON(t, srv, path, map[string]any{"confirm": "别的名字"})
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("DELETE with a wrong confirm -> %d, want 400: %s", bad.Code, bad.Body.String())
	}
	if msg := errorMessage(t, bad); !strings.Contains(msg, "要删的") {
		t.Fatalf("the refusal must name the real project name, got %q", msg)
	}
	if _, err := os.Stat(p.DBPath); err != nil {
		t.Fatalf("a refused DELETE removed the database: %v", err)
	}
	found := false
	for _, item := range projectItems(t, srv) {
		if item.ID == p.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("a refused DELETE removed the registry row")
	}

	// 缺 confirm 也是 400。
	if rec := deleteJSON(t, srv, path, map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Fatalf("DELETE without confirm -> %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// 正确确认：200、文件消失、列表里没有、项目页 404。
	ok := deleteJSON(t, srv, path, map[string]any{"confirm": "要删的"})
	if ok.Code != http.StatusOK {
		t.Fatalf("DELETE -> %d, want 200: %s", ok.Code, ok.Body.String())
	}
	var deleted deleteProjectResponse
	if err := json.Unmarshal(ok.Body.Bytes(), &deleted); err != nil {
		t.Fatalf("decode delete response: %v (%s)", err, ok.Body.String())
	}
	if !deleted.Deleted || deleted.ID != p.ID || deleted.Name != "要删的" {
		t.Fatalf("delete response = %+v", deleted)
	}
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if _, err := os.Stat(p.DBPath + suffix); !os.IsNotExist(err) {
			t.Fatalf("%s still exists after DELETE (stat err %v)", p.DBPath+suffix, err)
		}
	}
	for _, item := range projectItems(t, srv) {
		if item.ID == p.ID {
			t.Fatalf("project %d still appears in the list after DELETE", p.ID)
		}
	}
	if rec := getPath(t, srv, "/p/"+itoa(p.ID)+"/overview"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /p/%d/overview after DELETE -> %d, want 404", p.ID, rec.Code)
	}
	// 再删一次是 404。
	if rec := deleteJSON(t, srv, path, map[string]any{"confirm": "要删的"}); rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE a missing project -> %d, want 404: %s", rec.Code, rec.Body.String())
	}
}

// TestDeleteLastProjectLeavesTheServiceUsable 钉住"删掉最后一个项目是允许的"：
// 空列表、空列表页、空报告、项目页 404，而不是一次启动失败或 500。
func TestDeleteLastProjectLeavesTheServiceUsable(t *testing.T) {
	srv, _ := newTestServer(t)
	items := projectItems(t, srv)
	if len(items) != 1 {
		t.Fatalf("%d projects, want the default one", len(items))
	}
	def := items[0]
	if rec := deleteJSON(t, srv, "/api/projects/"+itoa(def.ID), map[string]any{"confirm": def.Name}); rec.Code != http.StatusOK {
		t.Fatalf("DELETE the last project -> %d: %s", rec.Code, rec.Body.String())
	}

	// 列表是 []（不是 null），HTTP 仍然是 200。
	empty := getPath(t, srv, "/api/projects")
	if empty.Code != http.StatusOK {
		t.Fatalf("GET /api/projects after deleting everything -> %d: %s", empty.Code, empty.Body.String())
	}
	var listed struct {
		Items []createdProject `json:"items"`
	}
	if err := json.Unmarshal(empty.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if listed.Items == nil || len(listed.Items) != 0 {
		t.Fatalf("items = %v, want [] (empty, not null)", listed.Items)
	}

	// 项目内读端点回答"没有"而不是 500：列表空页、范围条空集合、报告是"没有批次"那一份。
	list := getPath(t, srv, "/api/requests")
	if list.Code != http.StatusOK {
		t.Fatalf("GET /api/requests after deleting everything -> %d: %s", list.Code, list.Body.String())
	}
	var page struct {
		RunID int64 `json:"run_id"`
		Total int   `json:"total"`
		Items []any `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode requests: %v", err)
	}
	if page.RunID != 0 || page.Total != 0 || page.Items == nil {
		t.Fatalf("empty project list page = %+v, want run_id 0 / total 0 / items []", page)
	}
	scope := getPath(t, srv, "/api/scope")
	if scope.Code != http.StatusOK || !strings.Contains(scope.Body.String(), `"projects":[]`) {
		t.Fatalf("GET /api/scope after deleting everything -> %d: %s", scope.Code, scope.Body.String())
	}
	report := getPath(t, srv, "/api/report.md")
	if report.Code != http.StatusOK || !strings.Contains(report.Body.String(), "这个数据库里还没有任何采集批次") {
		t.Fatalf("GET /api/report.md after deleting everything -> %d: %s", report.Code, report.Body.String())
	}

	// 项目页 404；不带 project 的导入明确失败（409），不是悄悄写进一个不存在的项目。
	if rec := getPath(t, srv, "/p/1/overview"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET /p/1/overview after deleting everything -> %d, want 404", rec.Code)
	}
	if rec := postJSON(t, srv, "/api/import", map[string]any{
		"raw": "GET /x HTTP/1.1\r\nHost: x.example\r\n\r\n",
	}); rec.Code != http.StatusConflict {
		t.Fatalf("POST /api/import with no project -> %d, want 409: %s", rec.Code, rec.Body.String())
	}
}

// TestDeleteProjectRefusesAnEscapedDbPath 钉住"路径必须来自它自己的 db_path，且必须在
// <data>/ 前缀内"：一个被改过的注册表不能借 DELETE 删掉数据目录之外的文件。
func TestDeleteProjectRefusesAnEscapedDbPath(t *testing.T) {
	srv, _ := newTestServer(t)
	p := createProject(t, srv, map[string]any{"name": "自己的"})

	outside := filepath.Join(t.TempDir(), "precious.db")
	if err := os.WriteFile(outside, []byte("not yours"), 0o600); err != nil {
		t.Fatalf("write the outside file: %v", err)
	}
	if _, err := srv.registry.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, outside, p.ID); err != nil {
		t.Fatalf("tamper db_path: %v", err)
	}

	rec := deleteJSON(t, srv, "/api/projects/"+itoa(p.ID), map[string]any{"confirm": "自己的"})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("DELETE with an escaped db_path -> %d, want 500: %s", rec.Code, rec.Body.String())
	}
	if msg := errorMessage(t, rec); !strings.Contains(msg, "refusing") {
		t.Fatalf("the refusal must carry the reason, got %q", msg)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("the refused DELETE removed a file outside the data dir: %v", err)
	}
	// 注册表行没有被删：拒绝发生在删任何东西之前。
	found := false
	for _, item := range projectItems(t, srv) {
		if item.ID == p.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("the refused DELETE removed the registry row")
	}
}

// TestProjectWritesRequireJSON 钉住 guard 对 PATCH/DELETE 的同一层边界：
// 跨站表单发不出 application/json，所以这两个（会改/删数据的）入口也必须要求它。
func TestProjectWritesRequireJSON(t *testing.T) {
	srv, _ := newTestServer(t)
	p := createProject(t, srv, map[string]any{"name": "内容类型"})
	for _, c := range []struct {
		method, path, body string
	}{
		{http.MethodPatch, "/api/projects/" + itoa(p.ID), `{"notes":"x"}`},
		{http.MethodDelete, "/api/projects/" + itoa(p.ID), `{"confirm":"内容类型"}`},
	} {
		rec := send(t, srv, c.method, c.path, testHost, "text/plain", c.body)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("%s %s with text/plain -> %d, want 415: %s", c.method, c.path, rec.Code, rec.Body.String())
		}
	}
	if _, err := os.Stat(p.DBPath); err != nil {
		t.Fatalf("a rejected DELETE removed the database: %v", err)
	}
}

// itoa 是测试里唯一的整数格式化（不想为一条路径引 strconv）。
func itoa(v int64) string {
	digits := [20]byte{}
	i := len(digits)
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	for v > 0 {
		i--
		digits[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		digits[i] = '-'
	}
	return string(digits[i:])
}
