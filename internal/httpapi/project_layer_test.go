package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// 本文件钉住**项目维度**的 HTTP 契约：项目列表与新建、每个数据端点的项目作用域、默认项目
// 回退、旧扁平地址的重定向、以及两层页面的路由。
//
// 最重要的一条是 TestProjectIsolationBetweenTwoProjects：项目 A 的请求与发现，在项目 B 的
// 任何接口里都不许出现。它是这一版的核心不变式，所以它用**真实的两条数据 + 逐个端点**来证明，
// 而不是"看了一遍代码觉得没问题"。

// createdProject 是 POST /api/projects 的响应（= 一张卡片的读数）。
type createdProject struct {
	ID              int64   `json:"id"`
	Name            string  `json:"name"`
	Status          string  `json:"status"`
	Notes           string  `json:"notes"`
	RunCount        int64   `json:"run_count"`
	RequestCount    int64   `json:"request_count"`
	FindingCount    int64   `json:"finding_count"`
	LastActivity    *string `json:"last_activity"`
	LastActivityTxt string  `json:"last_activity_text"`
	// 多库布局新增的两个字段：项目库文件的绝对路径与实测字节数。
	DBPath    string `json:"db_path"`
	SizeBytes int64  `json:"size_bytes"`
}

// createProject 建一个项目；任何非 201 都直接失败。
func createProject(t *testing.T, srv *Server, body map[string]any) createdProject {
	t.Helper()
	rec := postJSON(t, srv, "/api/projects", body)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/projects %v -> %d: %s", body, rec.Code, rec.Body.String())
	}
	var out createdProject
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode created project %q: %v", rec.Body.String(), err)
	}
	if out.ID == 0 {
		t.Fatalf("created project has no id: %s", rec.Body.String())
	}
	return out
}

// importInto 把一条原始请求（外加可选的响应证据）导入指定项目（?project=N）。
func importInto(t *testing.T, srv *Server, projectID int64, raw string, extra map[string]any) importResponse {
	t.Helper()
	payload := map[string]any{"raw": raw}
	for k, v := range extra {
		payload[k] = v
	}
	rec := postJSON(t, srv, fmt.Sprintf("/api/import?project=%d", projectID), payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("import into project %d -> %d: %s", projectID, rec.Code, rec.Body.String())
	}
	var out importResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode import response %q: %v", rec.Body.String(), err)
	}
	return out
}

// TestCreateProjectWithoutAuthorizationField 是移除授权到期后的正向契约：POST 只带
// name/notes 就能建项目，响应与列表里都不再出现授权字段。
func TestCreateProjectWithoutAuthorizationField(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := postJSON(t, srv, "/api/projects", map[string]any{"name": "无授权字段", "notes": "只填备注"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/projects without authorized_until -> %d: %s", rec.Code, rec.Body.String())
	}
	var item map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &item); err != nil {
		t.Fatalf("decode created project: %v", err)
	}
	for _, field := range []string{"authorized_until", "days_left"} {
		if _, ok := item[field]; ok {
			t.Fatalf("created project still contains removed field %q: %s", field, rec.Body.String())
		}
	}
	list := getPath(t, srv, "/api/projects")
	if list.Code != http.StatusOK {
		t.Fatalf("GET /api/projects -> %d: %s", list.Code, list.Body.String())
	}
	if strings.Contains(list.Body.String(), "authorized_until") || strings.Contains(list.Body.String(), "days_left") {
		t.Fatalf("GET /api/projects still exposes removed authorization keys: %s", list.Body.String())
	}
}

// TestProjectsListCarriesEveryCardField 钉住 GET /api/projects 的字段集合。
//
// 卡片的每一格都必须能从这一个响应里拿到：少一个字段，页面就只能去猜或者去读别的端点，
// 而"卡片上的数字来自哪里"一旦分叉，两个数字迟早会说两件事。
func TestProjectsListCarriesEveryCardField(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := getPath(t, srv, "/api/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects -> %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body.String())
	}
	if len(out.Items) != 1 {
		t.Fatalf("%d projects, want 1 (the default project Migrate creates)", len(out.Items))
	}
	for _, field := range []string{
		"id", "name", "status",
		"run_count", "request_count", "finding_count", "last_activity",
		// 显示形态也由服务端给（与状态码 0 显示 "—" 同一条规矩）。
		"last_activity_text",
	} {
		if _, ok := out.Items[0][field]; !ok {
			t.Errorf("GET /api/projects item has no %q: the project card renders that field", field)
		}
	}
	// 授权到期整体移除：JSON 里不许再出现这两个键（不是 null，是**没有这个键**）。
	for _, field := range []string{"authorized_until", "days_left", "scope_warning"} {
		if _, ok := out.Items[0][field]; ok {
			t.Errorf("GET /api/projects item still contains removed field %q: %s", field, rec.Body.String())
		}
	}
	if got := string(out.Items[0]["last_activity"]); got != "null" {
		t.Errorf("a project with no activity must report null last_activity, got %s", got)
	}
	if got := string(out.Items[0]["last_activity_text"]); got != `"—"` {
		t.Errorf("last_activity_text = %s, want \"—\" (missing values are not rendered as 0)", got)
	}
}

// TestCreateProjectRefusesDuplicatesAndEmptyNames 钉住新建项目的两条硬规则：
// 名称必填、重名拒绝（不静默改名）。
func TestCreateProjectRefusesDuplicatesAndEmptyNames(t *testing.T) {
	srv, _ := newTestServer(t)

	first := createProject(t, srv, map[string]any{"name": "客户 A", "notes": "附件 2"})
	if first.Name != "客户 A" || first.Status != "active" {
		t.Fatalf("created = %+v, want name 客户 A / status active", first)
	}
	if first.Notes != "附件 2" {
		t.Fatalf("notes = %q, want 附件 2", first.Notes)
	}

	// 重名 → 409，而且那句话要说清是名字冲突。
	dup := postJSON(t, srv, "/api/projects", map[string]any{"name": "客户 A"})
	if dup.Code != http.StatusConflict {
		t.Fatalf("duplicate name -> %d, want 409: %s", dup.Code, dup.Body.String())
	}
	if msg := errorMessage(t, dup); !strings.Contains(msg, "already exists") {
		t.Fatalf("duplicate name error = %q, want it to say the name is taken", msg)
	}

	if rec := postJSON(t, srv, "/api/projects", map[string]any{"name": "   "}); rec.Code != http.StatusBadRequest {
		t.Errorf("empty name -> %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, srv, "/api/projects", map[string]any{"name": "老字段", "authorized_until": "2026-12-31"}); rec.Code != http.StatusBadRequest {
		t.Errorf("removed authorized_until on create -> %d, want 400: %s", rec.Code, rec.Body.String())
	}
	// 未知字段是 400（与 /api/import 同一条解码纪律）。
	if rec := postJSON(t, srv, "/api/projects", map[string]any{"name": "x", "authorised_until": "2026-12-31"}); rec.Code != http.StatusBadRequest {
		t.Errorf("misspelled field -> %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

// TestProjectIsolationBetweenTwoProjects 是这一版最重要的不变式：
// 项目 A 的请求与发现，在项目 B 的**任何**接口里都不许出现。
//
// 形状：建 A、B 两个项目 → 往 A 导一条请求并分析它 → 逐个端点用 ?project=B 去要，必须都是
// "B 里没有"，而且 A 自己必须看得见。它同时证明了三件事：写侧按项目落批、读侧按项目过滤、
// 以及点名的批次跨项目时是 404 而不是"读到别的项目的数据"。
func TestProjectIsolationBetweenTwoProjects(t *testing.T) {
	srv, _ := newTestServer(t)
	a := createProject(t, srv, map[string]any{"name": "项目 A"})
	b := createProject(t, srv, map[string]any{"name": "项目 B"})

	const rawA = "GET /only-in-a HTTP/1.1\r\nHost: a.example\r\n\r\n"
	// 响应体里放一个 secret 分析器认得出的形状：分析之后 A 必须真的有一条发现，否则下面
	// "B 里没有发现"那条断言是空的（两边都是 0 时它也会绿）。
	imp := importInto(t, srv, a.ID, rawA, map[string]any{
		"resp_status": 200,
		"resp_body":   "password=hunter2secret\n",
	})
	if imp.ProjectID != a.ID {
		t.Fatalf("import reported project %d, want %d", imp.ProjectID, a.ID)
	}

	// 在 A 里跑一次分析器，让 A 有一条发现。
	if rec := postJSON(t, srv, fmt.Sprintf("/api/analyze?project=%d", a.ID), map[string]any{
		"request_id": imp.RequestID, "analyzer": "secret",
	}); rec.Code != http.StatusOK {
		t.Fatalf("analyze in A -> %d: %s", rec.Code, rec.Body.String())
	}

	// 1) 请求列表：A 有 1 条，B 有 0 条。
	pageA := listPageOf(t, srv, fmt.Sprintf("/api/requests?project=%d", a.ID))
	pageB := listPageOf(t, srv, fmt.Sprintf("/api/requests?project=%d", b.ID))
	if pageA.Total != 1 {
		t.Fatalf("project A requests total = %d, want 1", pageA.Total)
	}
	if pageB.Total != 0 {
		t.Fatalf("project B requests total = %d, want 0: project A's request leaked into B", pageB.Total)
	}
	if pageB.RunID != 0 {
		t.Fatalf("project B reports batch %d; B has never imported anything", pageB.RunID)
	}

	// 2) 主机：B 里没有 a.example。
	hostsB := getPath(t, srv, fmt.Sprintf("/api/hosts?project=%d", b.ID))
	if strings.Contains(hostsB.Body.String(), "a.example") {
		t.Fatalf("project B's host list names a.example: %s", hostsB.Body.String())
	}

	// 3) 发现：A 有一条，B 一条都没有。
	findA := listPageOf(t, srv, fmt.Sprintf("/api/findings?project=%d", a.ID))
	findB := listPageOf(t, srv, fmt.Sprintf("/api/findings?project=%d", b.ID))
	if findA.Total == 0 {
		t.Fatal("project A has no findings after analyzing its request; the fixture is wrong")
	}
	if findB.Total != 0 || strings.Contains(findB.Raw, "only-in-a") {
		t.Fatalf("project B's findings = %d / %s: project A's findings leaked into B", findB.Total, findB.Raw)
	}

	// 4) 详情抽屉：用 B 去要 A 的请求 → 404，而不是把证据显示出来。
	detailB := getPath(t, srv, fmt.Sprintf("/api/requests/%d?project=%d", imp.RequestID, b.ID))
	if detailB.Code != http.StatusNotFound {
		t.Fatalf("GET /api/requests/%d?project=B -> %d, want 404: %s", imp.RequestID, detailB.Code, detailB.Body.String())
	}
	// 同一个 id 在 A 里必须能打开（否则上面那条 404 可能只是"什么都找不到"）。
	if rec := getPath(t, srv, fmt.Sprintf("/api/requests/%d?project=%d", imp.RequestID, a.ID)); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/requests/%d?project=A -> %d: %s", imp.RequestID, rec.Code, rec.Body.String())
	}

	// 5) 报告：B 的 Markdown 里不许出现 A 的主机。
	mdB := getPath(t, srv, fmt.Sprintf("/api/report.md?project=%d", b.ID)).Body.String()
	if strings.Contains(mdB, "a.example") {
		t.Fatalf("project B's report names a.example:\n%s", mdB)
	}
	mdA := getPath(t, srv, fmt.Sprintf("/api/report.md?project=%d", a.ID)).Body.String()
	if !strings.Contains(mdA, "a.example") {
		t.Fatalf("project A's report does not name a.example:\n%s", mdA)
	}

	// 6) 跨项目的批次：把 A 的批次 id 挂到 B 上必须 404（不是"读到 A 的数据"）。
	scopeA := getPath(t, srv, fmt.Sprintf("/api/scope?project=%d", a.ID))
	var sc struct {
		CurrentRun int64 `json:"current_run"`
	}
	if err := json.Unmarshal(scopeA.Body.Bytes(), &sc); err != nil {
		t.Fatalf("decode scope: %v", err)
	}
	if sc.CurrentRun == 0 {
		t.Fatal("project A has no current batch after importing a request")
	}
	cross := getPath(t, srv, fmt.Sprintf("/api/requests?project=%d&run=%d", b.ID, sc.CurrentRun))
	if cross.Code != http.StatusNotFound {
		t.Fatalf("GET /api/requests?project=B&run=<A's batch> -> %d, want 404: %s", cross.Code, cross.Body.String())
	}

	// 7) 分析：在 B 里分析 A 的请求必须 404。
	if rec := postJSON(t, srv, fmt.Sprintf("/api/analyze?project=%d", b.ID), map[string]any{
		"request_id": imp.RequestID, "analyzer": "secret",
	}); rec.Code != http.StatusNotFound {
		t.Fatalf("analyze A's request in B -> %d, want 404: %s", rec.Code, rec.Body.String())
	}

	// 8) 项目卡片：A 的计数是它自己的，B 是 0。
	list := getPath(t, srv, "/api/projects")
	var projs struct {
		Items []createdProject `json:"items"`
	}
	if err := json.Unmarshal(list.Body.Bytes(), &projs); err != nil {
		t.Fatalf("decode projects: %v", err)
	}
	for _, p := range projs.Items {
		switch p.ID {
		case a.ID:
			if p.RequestCount != 1 || p.FindingCount == 0 || p.RunCount != 1 {
				t.Fatalf("project A card = {runs:%d requests:%d findings:%d}, want {1,1,>0}",
					p.RunCount, p.RequestCount, p.FindingCount)
			}
		case b.ID:
			if p.RequestCount != 0 || p.FindingCount != 0 || p.RunCount != 0 {
				t.Fatalf("project B card = {runs:%d requests:%d findings:%d}, want all zero",
					p.RunCount, p.RequestCount, p.FindingCount)
			}
			if p.LastActivity != nil {
				t.Fatalf("project B has never had activity but reports %v", p.LastActivity)
			}
		}
	}
}

// TestUnknownProjectIs404NotTheDefault 钉住"手误的 project id 不许被折成默认项目"。
//
// 这条是隔离的另一半：如果 ?project=999 退回默认项目，那么一台以默认项目为主库的机器上，
// 任何写错的 URL 都读得到真实数据——而页面上写着另一个项目的名字。
func TestUnknownProjectIs404NotTheDefault(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{
		"/api/requests?project=999",
		"/api/findings?project=999",
		"/api/hosts?project=999",
		"/api/scope?project=999",
		"/api/report?project=999",
		"/api/report.md?project=999",
	} {
		if rec := getPath(t, srv, path); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s -> %d, want 404 (an unknown project must not fall back to the default one): %s",
				path, rec.Code, rec.Body.String())
		}
	}
	// 非数字 / 非正数是 400（语法错），与"不存在"分开。
	for _, path := range []string{"/api/requests?project=abc", "/api/requests?project=0", "/api/requests?project=-2"} {
		if rec := getPath(t, srv, path); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s -> %d, want 400", path, rec.Code)
		}
	}
	// 写侧同样：点名一个不存在的项目不许把请求悄悄写进默认项目。
	if rec := postJSON(t, srv, "/api/import?project=999", map[string]any{
		"raw": "GET /x HTTP/1.1\r\nHost: x.example\r\n\r\n",
	}); rec.Code != http.StatusNotFound {
		t.Errorf("import into project 999 -> %d, want 404: %s", rec.Code, rec.Body.String())
	}
	var n int
	if err := countRows(t, srv, &n); err != nil {
		t.Fatalf("count requests: %v", err)
	}
	if n != 0 {
		t.Fatalf("%d requests were written for a refused project import", n)
	}
}

// TestNoProjectFallsBackToTheDefaultProject 钉住那条**明写的债**：
// 不传 project 时退回默认项目。
//
// 它是 MCP 现有五个工具继续可用的原因（它们没有 project 参数，走的就是这条路），也是这一版
// 要还的债。这条用例的存在方式很关键：它证明回退**现在**成立，而不是让回退安静地活着。
// 将来把 MCP 的项目维度接上、把 0 变成错误时，这条用例应该跟着改——那正是它的用途。
func TestNoProjectFallsBackToTheDefaultProject(t *testing.T) {
	srv, _ := newTestServer(t)
	def := getPath(t, srv, "/api/projects")
	var dflt struct {
		Items []createdProject `json:"items"`
	}
	if err := json.Unmarshal(def.Body.Bytes(), &dflt); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(dflt.Items) != 1 {
		t.Fatalf("%d projects, want the default one", len(dflt.Items))
	}
	defaultID := dflt.Items[0].ID

	// 不传 project 导入 → 落到默认项目。
	imp := mustImport(t, srv, map[string]any{"raw": "GET /legacy-path HTTP/1.1\r\nHost: legacy.example\r\n\r\n"})
	if imp.ProjectID != defaultID {
		t.Fatalf("import without project landed in project %d, want the default project %d", imp.ProjectID, defaultID)
	}
	if page := listPageOf(t, srv, "/api/requests"); page.Total != 1 {
		t.Fatalf("GET /api/requests (no project) total = %d, want 1: the default fallback is what MCP still uses", page.Total)
	}
	// 另一个项目里什么都看不到。
	other := createProject(t, srv, map[string]any{"name": "另一个"})
	if page := listPageOf(t, srv, fmt.Sprintf("/api/requests?project=%d", other.ID)); page.Total != 0 {
		t.Fatalf("the other project sees %d requests; the default project's row leaked", page.Total)
	}
}

// TestLegacyFlatRoutesAreGoneForGood 钉住"旧地址不存在，也不做重定向"。
//
// 软件尚未发布，没有部署在用的书签要照顾。留一条 302 等于给"两套 URL 都算数"开一个口子——
// 而"哪一套是真的"迟早有一个页面回答错（同一个 /requests 到底属于哪个项目？）。所以旧的
// 扁平地址与其它走错的地址一样落到 HUD 404：一个能点回去的页面，不是 JSON，也不是白页。
//
// 首页 "/" 是**例外**：它不是旧地址，是应用的入口（一个不属于任何项目的第一屏）。
func TestLegacyFlatRoutesAreGoneForGood(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{
		"/requests", "/findings", "/recon", "/overview", "/scope", "/report",
		"/requests?run=3", "/requests?project=1&request=2",
	} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s -> %d, want 404（旧地址不重定向）", path, rec.Code)
			continue
		}
		if loc := rec.Header().Get("Location"); loc != "" {
			t.Errorf("GET %s 带了 Location: %q：旧地址不该跳到任何地方", path, loc)
		}
	}
	// 首页是入口，不是旧地址：它仍然把用户送到项目管理。
	if rec := getPath(t, srv, "/"); rec.Code != http.StatusFound ||
		rec.Header().Get("Location") != "/projects" {
		t.Errorf("GET / -> %d %q, want 302 /projects", rec.Code, rec.Header().Get("Location"))
	}
	// 目标页必须真的存在（重定向到一个 404 只是把错误往后挪了一屏）。
	if rec := getPath(t, srv, "/projects"); rec.Code != http.StatusOK {
		t.Fatalf("GET /projects -> %d", rec.Code)
	}
}

// TestProjectPageRoutes 钉住 /p/{id}/{页面} 这一层的路由。
func TestProjectPageRoutes(t *testing.T) {
	srv, _ := newTestServer(t)
	a := createProject(t, srv, map[string]any{"name": "路由测试"})

	pages := map[string]string{
		"overview": "overview",
		"scope":    "scope",
		"recon":    "recon",
		"requests": "requests",
		"findings": "findings",
		"report":   "report",
	}
	for leaf, pageName := range pages {
		path := fmt.Sprintf("/p/%d/%s", a.ID, leaf)
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
			continue
		}
		if want := `data-page="` + pageName + `"`; !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET %s does not carry %s", path, want)
		}
	}
	// 裸的 /p/{id} 是"进入这个项目"：302 到默认页（概览）。
	rec := getPath(t, srv, fmt.Sprintf("/p/%d", a.ID))
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != fmt.Sprintf("/p/%d/overview", a.ID) {
		t.Errorf("GET /p/%d -> %d %q, want 302 /p/%d/overview",
			a.ID, rec.Code, rec.Header().Get("Location"), a.ID)
	}
	// 尾斜杠是同一页。
	if rec := getPath(t, srv, fmt.Sprintf("/p/%d/requests/", a.ID)); rec.Code != http.StatusOK {
		t.Errorf("GET /p/%d/requests/ -> %d, want 200", a.ID, rec.Code)
	}
}

// TestProjectsPageIsARealPage 钉住项目管理页的 DOM 形状：Yakit 式抬头（标题 + 总数 + 搜索）、
// 四个操作块（三个明确未实现且 disabled）、一行一项目的表格容器，以及一句诚实的空态引导。
//
// 新建项目走**居中模态框**（按钮带 aria-haspopup="dialog"，模态壳由 app.js 的 createModal
// 生成）：页面上不许再出现内联表单——那条路径与编辑/删除是两套交互，已经整体删掉。
// 它是**全局页**：所以它的静态 HTML 里没有项目内那六页的入口（左栏由 app.js 按层画，
// 见 TestRailIsTwoLayered 与 ui-audit 的 nav-layer 检查）。
func TestProjectsPageIsARealPage(t *testing.T) {
	body := getPath(t, mustServer(t), "/projects").Body.String()
	for _, want := range []string{
		`id="project-count"`,     // 抬头里的「共 N 个」
		`id="project-search"`,    // 抬头右侧的客户端搜索
		`id="act-new"`,           // 四个操作块里唯一可用的
		`aria-haspopup="dialog"`, // 新建项目打开的是模态框，不是内联表单
		`id="act-temp"`,          // 下面三个是 disabled + aria-disabled 的"未实现"
		`id="act-folder"`,
		`id="act-import"`,
		`disabled aria-disabled="true"`,
		`id="project-rows"`, // 一行一项目的表格容器
		`id="list-status"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("projects.html is missing %q", want)
		}
	}
	// 内联新建表单已经被模态框取代：它的 DOM（panel / form / 两个输入 / 提交按钮）不许回来。
	for _, banned := range []string{`id="new-project"`, `id="project-form"`, `id="new-name"`, `id="new-notes"`, `id="project-create"`} {
		if strings.Contains(body, banned) {
			t.Errorf("projects.html still contains %q: creating a project is a modal, not an inline form", banned)
		}
	}
	// 用户明确要求删掉的「汇总」区块（四块 tile）不许偷偷回来：它在别的页面没有用途。
	for _, banned := range []string{`id="sum-projects"`, `class="tiles`, "汇总"} {
		if strings.Contains(body, banned) {
			t.Errorf("projects.html still contains %q: the summary band was removed on purpose", banned)
		}
	}
	// 空态那句话写在 app.js 里（它是渲染出来的），源码里必须存在且说得具体。
	js := pageSources(t)["app.js"]
	if !strings.Contains(js, "还没有项目") {
		t.Error("app.js has no honest empty state for a database with zero projects")
	}
}

// TestRailIsTwoLayered 是"左栏只有这一层的项"的**源码级**守卫。
//
// 真正渲染出来的 DOM 由 ui-audit 的 nav-layer 检查证明（它在一个真实 Chromium 里读
// document.querySelector('.rail').textContent）：全局页里不许出现项目内那六个词，项目页里
// 不许出现插件/模型/知识中心。这里钉的是同一件事的实现前提——renderRail 必须先判断自己在
// 哪一层，而且两层的清单各只有一处：
//   - 全局分支只用 GLOBAL_PAGES，项目分支只用 PROJECT_PAGES；
//   - 全局分支在画项目项之前就 return 了。
//
// 没有这一条，一次"顺手把十项都画上"的改动会让 ui-audit 红，但红的地方离原因很远。
func TestRailIsTwoLayered(t *testing.T) {
	js := pageSources(t)["app.js"]
	body := functionBody(t, js, "renderRail")
	if body == "" {
		t.Fatal("app.js has no renderRail()")
	}
	if !strings.Contains(body, "inProject()") {
		t.Error("renderRail does not ask which layer the page is on: the rail would mix two layers")
	}
	globalAt := strings.Index(body, "GLOBAL_PAGES")
	projectAt := strings.Index(body, "PROJECT_PAGES")
	if globalAt < 0 || projectAt < 0 {
		t.Fatalf("renderRail does not name both page lists (GLOBAL_PAGES=%d, PROJECT_PAGES=%d)", globalAt, projectAt)
	}
	// 全局分支必须在画项目项之前结束（return），否则全局页上会出现项目内的六项。
	earlyReturn := strings.Index(body[:projectAt], "return;")
	if earlyReturn < 0 || earlyReturn > projectAt {
		t.Error("renderRail reaches PROJECT_PAGES without an earlier return: a global page would show project items")
	}

	// 顶栏同理：全局页上没有项目名，项目页里有回到项目管理的入口。
	top := functionBody(t, js, "renderTop")
	if !strings.Contains(top, "inProject()") {
		t.Error("renderTop does not branch on the layer: a global page would render a project name and an auth pill")
	}
	if !strings.Contains(top, "← 项目管理") {
		t.Error("renderTop has no way back to the project list inside a project")
	}
}

// TestProjectsListHasNoAuthorizationFields 钉住"项目授权到期"整体移除：列表里的每一项都
// 不再有 authorized_until / days_left（也不是 null，而是没有这个键）。
func TestProjectsListHasNoAuthorizationFields(t *testing.T) {
	srv, _ := newTestServer(t)
	p := createProject(t, srv, map[string]any{"name": "无授权"})
	rec := getPath(t, srv, "/api/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects -> %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var found bool
	for _, item := range out.Items {
		var id int64
		if err := json.Unmarshal(item["id"], &id); err != nil {
			t.Fatalf("decode item id: %v", err)
		}
		if id != p.ID {
			continue
		}
		found = true
		for _, field := range []string{"authorized_until", "days_left", "scope_warning"} {
			if _, ok := item[field]; ok {
				t.Fatalf("project item still contains removed field %q: %s", field, rec.Body.String())
			}
		}
	}
	if !found {
		t.Fatalf("project %d is missing from the list", p.ID)
	}
}

// ---------------------------------------------------------------- 小工具

// listPage 是三个列表端点共用的响应外壳里本文件用得到的那几个字段。
type listPage struct {
	RunID int64 `json:"run_id"`
	Total int64 `json:"total"`
	Items []struct {
		ID      int64  `json:"id"`
		HostKey string `json:"host_key"`
		Title   string `json:"title"`
	} `json:"items"`
	Raw string `json:"-"`
}

func listPageOf(t *testing.T, srv *Server, path string) listPage {
	t.Helper()
	rec := getPath(t, srv, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s -> %d: %s", path, rec.Code, rec.Body.String())
	}
	var out listPage
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode %s: %v (%s)", path, err, rec.Body.String())
	}
	out.Raw = rec.Body.String()
	return out
}

// countRows 直接查库数 request 行数（用于证明"被拒绝的导入一行都没写"）。
// 多库布局下它查的是默认项目的库——被拒绝的导入不写任何项目，所以那一个库是 0 就够证明。
func countRows(t *testing.T, srv *Server, n *int) error {
	t.Helper()
	id, err := srv.registry.DefaultProjectID()
	if err != nil {
		return err
	}
	db, err := srv.registry.OpenProjectDB(id)
	if err != nil {
		return err
	}
	return db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(n)
}

func mustServer(t *testing.T) *Server {
	t.Helper()
	srv, _ := newTestServer(t)
	return srv
}

// functionBody 截出一个 `function name(...) { ... }` 的函数体（到下一个顶格的 "}" 为止）。
// app.js 里所有函数都是顶格写的，所以这个近似够用；取不到时返回空串。
func functionBody(t *testing.T, src, name string) string {
	t.Helper()
	head := "function " + name + "("
	i := strings.Index(src, head)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	end := strings.Index(rest, "\n}\n")
	if end < 0 {
		return rest
	}
	return rest[:end]
}
