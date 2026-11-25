package httpapi

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// 本文件是界面的机械守卫。没有浏览器可跑（零构建、无 npm），所以能机械检查的是**源码形状**，
// 而形状在这里恰好很能说明问题：
//
//   - 页面里不许有 <style>、不许有内联 <script>：样式与 JS 只能来自 /static/app.css 与
//     /static/app.js。上一版每张页面各带一份 <style>，三份样式已经开始各自漂，十张页面时
//     那会变成十份。
//   - 全站不许出现 innerHTML：页面上每一个值都可能来自被扫目标。
//   - app.js 里每一个 fetch **调用点**都必须在 try/catch 里，并且先看 res.ok。
//   - 导航里的每一条路径都必须有一张页面文件（URL 与文件两处清单不许漂），且两层不许混。
//   - 五张"还没有功能"的页面必须用一行 12px 灰注释说清缺什么，且页面上不再出现
//     "边界 / 诚实 / SPEC § / NOT IMPLEMENTED"这类解释性脚手架；并且不许出现"敬请期待"这类话。
//
// 这些都不假装是浏览器测试：真正渲染出来的行为仍要人打开页面看一次（截图见交付报告）。

// pageSources 读出全部内嵌页面（以 pages.go 的 pageFiles 为准）、404 兜底页与两份共用资源。
//
// 输入是**生产代码的那张表**，不是测试里手抄的文件名列表：上一版手抄了三个文件名，于是加
// 第四页时这条守卫静静地少看了一页。404.html 不在 pageFiles 里（/404 不是路由，是所有未命中
// 页面的响应），但仍然是一张会出现在浏览器里的页面，所以也要过 innerHTML / 外链这些检查。
func pageSources(t *testing.T) map[string]string {
	t.Helper()
	out := make(map[string]string, len(pageFiles)+3)
	for path, name := range pageFiles {
		b, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			t.Fatalf("read embedded page %s (URL %s): %v", name, path, err)
		}
		if len(b) == 0 {
			t.Fatalf("embedded page %s is empty", name)
		}
		out[name] = string(b)
	}
	for _, name := range []string{"app.css", "app.js", "404.html"} {
		b, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			t.Fatalf("read embedded asset %s: %v", name, err)
		}
		if len(b) == 0 {
			t.Fatalf("embedded asset %s is empty", name)
		}
		out[name] = string(b)
	}
	// 模块文件（module-*.js / module-*.css）与 app.js 受同一套文本守卫约束：
	// 它们同样是浏览器里执行的代码，不能因为"是模块自己的文件"就绕开 innerHTML / fetch 检查。
	// 用 ReadDir + 前缀过滤而不是手抄清单：加一个模块文件自动进入检查范围。
	entries, err := staticFS.ReadDir("static")
	if err != nil {
		t.Fatalf("read embedded static dir: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "module-") {
			continue
		}
		b, err := staticFS.ReadFile("static/" + e.Name())
		if err != nil {
			t.Fatalf("read embedded module asset %s: %v", e.Name(), err)
		}
		out[e.Name()] = string(b)
	}
	return out
}

// pageFilesUnderTest 是"页面文件"这一侧的名字集合（不含两份共用资源）。
func pageFilesUnderTest(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var names []string
	for _, name := range pageFiles {
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// unguardedFetches 返回所有**没有被 try/catch 包住**的 fetch 调用点（字节下标）。
//
// 判据是逐个调用点，而不是"文件里出现过 try 与 catch"：后者对一个文件里**第二个**没被包住的
// fetch 一无所知，而那正是这一层要防的形态。做法是给每个调用点找三样东西：
//   - 它之前最近的 "try {"（prevTry）与最近的函数边界（prevFunc）；
//   - 它之后最近的 "} catch"（nextCatch）与最近的函数边界（nextFunc）。
//
// 只有 prevTry 晚于 prevFunc、且 nextCatch 在 nextFunc 之前出现，这个调用点才算被包住。
func unguardedFetches(src string) []int {
	boundaries := []string{"async function", "function ", "=> {"}
	lastBoundary := func(s string) int {
		best := -1
		for _, b := range boundaries {
			if i := strings.LastIndex(s, b); i > best {
				best = i
			}
		}
		return best
	}
	firstBoundary := func(s string) int {
		best := -1
		for _, b := range boundaries {
			if i := strings.Index(s, b); i >= 0 && (best < 0 || i < best) {
				best = i
			}
		}
		return best
	}

	var bad []int
	for i := 0; ; {
		j := strings.Index(src[i:], "fetch(")
		if j < 0 {
			break
		}
		at := i + j
		i = at + len("fetch(")
		prevTry := strings.LastIndex(src[:at], "try {")
		prevFunc := lastBoundary(src[:at])
		nextCatch := strings.Index(src[at:], "} catch")
		nextFunc := firstBoundary(src[at:])
		guarded := prevTry > prevFunc && nextCatch >= 0 && (nextFunc < 0 || nextCatch < nextFunc)
		if !guarded {
			bad = append(bad, at)
		}
	}
	return bad
}

// TestEveryPageUsesTheSharedStyleAndScript 钉住"一份样式、一份 JS"。
//
// 它同时是页面集合的完整性检查：pageFiles 里每一个 URL 都必须真的有一张页面文件，而每张页面
// 都必须引用那两个共用资源。少引一处，那页就会以裸 HTML 的样子出现在浏览器里——那正是这一轮
// 开始时"界面都没渲染过"的形状。
func TestEveryPageUsesTheSharedStyleAndScript(t *testing.T) {
	pages := pageSources(t)
	for _, name := range pageFilesUnderTest(t) {
		src := pages[name]
		if !strings.Contains(src, `href="/static/app.css"`) {
			t.Errorf("%s does not link /static/app.css", name)
		}
		if !strings.Contains(src, `src="/static/app.js"`) {
			t.Errorf("%s does not load /static/app.js", name)
		}
		if strings.Contains(src, "<style") {
			t.Errorf("%s carries its own <style> block: styles live in app.css only", name)
		}
		// 内联脚本也要禁止：它会是第二份不受 app.js 守卫约束的 JS。
		if regexp.MustCompile(`(?s)<script(?:\s[^>]*)?>\s*[^\s<]`).MatchString(src) {
			t.Errorf("%s carries an inline <script>: all JS lives in app.js", name)
		}
		if !strings.Contains(src, `id="chrome"`) {
			t.Errorf("%s has no #chrome container: the top scope bar and the two nav rows are rendered there", name)
		}
		if !strings.Contains(src, "data-page=") {
			t.Errorf("%s does not name its page (data-page): app.js dispatches on it", name)
		}
	}
	if len(pageFilesUnderTest(t)) < 10 {
		t.Fatalf("only %d page files were checked: the guard is looking at too little", len(pageFilesUnderTest(t)))
	}
}

// TestPagesWriteTextNotHTML 钉住"用 textContent 而不是 innerHTML"：标题、路径、主机、报文原文
// 都来自被扫目标（攻击者能影响的文本），把它们塞进 innerHTML 等于在操作者浏览器里执行目标的脚本。
func TestPagesWriteTextNotHTML(t *testing.T) {
	pages := pageSources(t)
	// 判据是**赋值/取值**（`x.innerHTML = ...`、`x.innerHTML += ...`），不是字符串出现过：
	// 注释里写"不许用 innerHTML"不该让守卫红，而真正危险的东西只有一个形状——往这个属性里写。
	assignment := regexp.MustCompile(`\.(?:innerHTML|outerHTML|insertAdjacentHTML)\s*\+?=`)
	for name, src := range pages {
		if assignment.MatchString(src) {
			t.Errorf("%s assigns to innerHTML/outerHTML: every value rendered there comes from a captured packet", name)
		}
	}
	// reports 页把服务端渲染好的报告塞进 iframe 的 srcdoc：那是**另一个文档**，而且 iframe 带
	// sandbox=""。这一条断言它确实带着 sandbox ——否则 srcdoc 就成了一个逃逸口。
	if !strings.Contains(pages["report.html"], `sandbox=""`) {
		t.Error("report.html renders the report preview without sandbox=\"\": srcdoc would run in this origin")
	}
}

// TestEveryFetchIsGuarded 钉住"每一次网络请求都有话说"：一个没被 catch 的 fetch 会让页面停在
// 上一句话上，"连接断了"与"没有数据"从此同形。
func TestEveryFetchIsGuarded(t *testing.T) {
	pages := pageSources(t)
	js := pages["app.js"]
	if !strings.Contains(js, "fetch(") {
		t.Fatal("app.js has no fetch call at all, so there is nothing to guard (and this check is vacuous)")
	}
	for _, at := range unguardedFetches(js) {
		line := 1 + strings.Count(js[:at], "\n")
		t.Errorf("app.js:%d has a fetch that is not inside try/catch", line)
	}
	// 模块脚本是浏览器里跑的同一类代码：不能只在 app.js 上守。没有 fetch 的模块
	// （只有 DOM）不需要这段豁免——检查是"每个调用点"，零调用点自然零违规。
	for name, src := range pages {
		if !strings.HasSuffix(name, ".js") || name == "app.js" {
			continue
		}
		for _, at := range unguardedFetches(src) {
			line := 1 + strings.Count(src[:at], "\n")
			t.Errorf("%s:%d has a fetch that is not inside try/catch", name, line)
		}
	}

	// 探测器自己的下限：一段"第二个 fetch 没包 try"的源码必须被抓到。
	const sample = `async function a() {
  try { await fetch('/x'); } catch (e) { report(e); }
  await fetch('/y');
}`
	if got := unguardedFetches(sample); len(got) != 1 {
		t.Fatalf("the fetch guard found %d unguarded call sites in a sample with exactly one: %v", len(got), got)
	}
}

// TestModuleAssetsComeInPairsAndRegister 钉住并行开发的模块合同：
//
//	module-<name>.js 与 module-<name>.css 必须成对出现，且 JS 必须调用
//	window.VHK.registerModule({...})。
//
// 为什么这是机械检查而不是约定：一个只有 CSS 没有 JS 的模块是死样式；一个忘记注册的
// JS 永远不会被执行——两种失败都不会报错，只会让"这个模块怎么没反应"变成一个靠猜的问题。
func TestModuleAssetsComeInPairsAndRegister(t *testing.T) {
	pages := pageSources(t)
	pageNames := append(pageFilesUnderTest(t), "404.html")
	entries, err := staticFS.ReadDir("static")
	if err != nil {
		t.Fatalf("read embedded static dir: %v", err)
	}
	have := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "module-") {
			have[e.Name()] = true
		}
	}
	if len(have) == 0 {
		t.Fatal("no module-* files: the parallel-development module contract is unenforced")
	}
	for name := range have {
		switch {
		case strings.HasSuffix(name, ".js"):
			css := strings.TrimSuffix(name, ".js") + ".css"
			if !have[css] {
				t.Errorf("%s has no %s: a module is a JS/CSS pair", name, css)
			}
			b, err := staticFS.ReadFile("static/" + name)
			if err != nil {
				t.Fatalf("read %s: %v", name, err)
			}
			src := string(b)
			if !strings.Contains(src, "window.VHK.registerModule(") {
				t.Errorf("%s does not call window.VHK.registerModule: it will never run", name)
			}
			if !strings.Contains(src, "所有者：") {
				t.Errorf("%s does not name its owner: parallel work needs a visible owner", name)
			}
			// 文件存在却没有任何页面加载它 = 死文件。注册表再好，脚本不下发就等于没写。
			jsURL := "/static/" + name
			cssURL := "/static/" + css
			loaded := false
			for _, pageName := range pageNames {
				pageSrc := pages[pageName]
				if strings.Contains(pageSrc, jsURL) && strings.Contains(pageSrc, cssURL) {
					loaded = true
					break
				}
			}
			if !loaded {
				t.Errorf("%s / %s exist but no page loads both: a module nobody loads is dead code", name, css)
			}
		case strings.HasSuffix(name, ".css"):
			js := strings.TrimSuffix(name, ".css") + ".js"
			if !have[js] {
				t.Errorf("%s has no %s: a module is a JS/CSS pair", name, js)
			}
		}
	}
}

// TestListPagesDistinguishEmptyFromFailed 钉住列表页的三件事：读状态码、区分"空"与"失败"、
// 报告实际收到的条数与总数（"显示 N / 共 M"）。
func TestListPagesDistinguishEmptyFromFailed(t *testing.T) {
	js := pageSources(t)["app.js"]
	for _, want := range []string{
		"res.ok",            // 非 2xx 是失败，不是"0 条"
		"加载失败",              // 失败要有话说
		"data.items.length", // 报告的条数必须来自真正收到的那一份
		"Array.isArray",     // 200 但形状不对同样是失败
		"data.total",        // 分母来自服务端，不是 len(items)
		"truncated",         // 列表被上限截过时必须说出来
		"共 ",                // 页面写"显示 N / 共 M"
		"describeList",      // 上面那条话只有一份实现
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q: a list page must distinguish \"empty\" from \"failed\" in words", want)
		}
	}
	// 这条是原先的缺陷本身：把"响应里没有 items"折成空列表，然后打印长度。
	if strings.Contains(js, "data.items || []") {
		t.Error("app.js still folds a malformed response into an empty list (`data.items || []`)")
	}
}

// TestStatusZeroIsNeverShownAsZero 钉住本轮修的那个缺陷：没抓到响应时显示 "—"，不是 "0"。
//
// 判据是"状态列只读 status_text"：页面若从 it.status 自己格式化，就会把 0 原样打出来，而那
// 一行会被读成"服务器回了状态码 0"（HTTP 没有 0 号状态，schema 里 0 是"没抓到"的哨兵）。
func TestStatusZeroIsNeverShownAsZero(t *testing.T) {
	js := pageSources(t)["app.js"]
	if !strings.Contains(js, "it.status_text") {
		t.Error("app.js does not render the request status through status_text: the display form belongs to the server")
	}
	if !strings.Contains(js, "'status-absent'") {
		t.Error("app.js has no distinct style for \"no response captured\": 0 and a real status must look different")
	}
	if strings.Contains(js, "String(it.status)") || strings.Contains(js, "it.status +") {
		t.Error("app.js formats it.status itself: that is how 0 got displayed as a status code")
	}
	// 抽屉里的状态行同样必须说明 0 是哨兵，而不是把它显示成 "0"。
	if !strings.Contains(js, "没有抓到响应") {
		t.Error("the request drawer does not say \"没有抓到响应\" for resp_status = 0")
	}
	// 时间同理：本地时间由服务端折好（*_text），不许在这里 new Date(...).toLocaleString。
	if !strings.Contains(js, "it.last_seen_text") {
		t.Error("app.js does not render last_seen_text: the UI must show local time, not raw UTC")
	}
	if strings.Contains(js, "toLocaleString") || strings.Contains(js, "new Date(") {
		t.Error("app.js formats timestamps itself: the display form belongs to the server (store.LocalTimeText)")
	}
}

// navEntry 是 app.js 里 GLOBAL_PAGES / PROJECT_PAGES 的一条。
type navEntry struct {
	path  string
	label string
	scope string
	icon  string
}

// navEntries 从 app.js 源码里解出导航清单。
//
// 解源码而不是在 Go 里再抄一份清单：这条用例的全部意义就是"两份清单不许漂开"，而抄一份到自己
// 这边的清单在漂开时仍然是绿的。
func navEntries(t *testing.T, js string) []navEntry {
	t.Helper()
	// 一条形如 { path: '/overview', label: '项目概览', glyph: '▤', scope: 'project' }。
	// 从 `{ path:` 起抓到这个对象的 `}` 为止，再在片段里取 label 与 scope——不写一条把
	// 所有可选键（count 有的有、有的没有）都钉死的正则，那种正则在加一个键时会假红。
	start := regexp.MustCompile(`\{\s*path:\s*'([^']+)'`)
	var out []navEntry
	for _, loc := range start.FindAllStringSubmatchIndex(js, -1) {
		path := js[loc[2]:loc[3]]
		end := strings.Index(js[loc[0]:], "}")
		if end < 0 {
			continue
		}
		obj := js[loc[0] : loc[0]+end+1]
		e := navEntry{path: path}
		if m := regexp.MustCompile(`label:\s*'([^']+)'`).FindStringSubmatch(obj); m != nil {
			e.label = m[1]
		}
		if m := regexp.MustCompile(`scope:\s*'([^']+)'`).FindStringSubmatch(obj); m != nil {
			e.scope = m[1]
		}
		if m := regexp.MustCompile(`icon:\s*'([^']+)'`).FindStringSubmatch(obj); m != nil {
			e.icon = m[1]
		}
		out = append(out, e)
	}
	return out
}

// TestNavigationAndPagesAgree 钉住两层导航与页面清单的一致性。
//
// 导航写在 app.js（GLOBAL_PAGES / PROJECT_PAGES，每条带 scope），页面路由写在 pages.go
// （globalPages / projectPages）。四个方向的漂开都必须红：
//   - 导航里有、pages.go 里没有 → 点了 404；
//   - pages.go 里有、导航里没有 → 那一页没有入口（死页）；
//   - 一条导航项的 scope 与它所在的那张表不一致 → 左栏会把它画到错的层里；
//   - 项目内页的地址必须带 /p/{project}/ 前缀，全局页必须不带。
func TestNavigationAndPagesAgree(t *testing.T) {
	js := pageSources(t)["app.js"]
	nav := navEntries(t, js)
	if len(nav) != len(globalPages)+len(projectPages) {
		t.Fatalf("app.js declares %d nav entries, want %d (four global + seven project pages)",
			len(nav), len(globalPages)+len(projectPages))
	}

	seenGlobal, seenProject := 0, 0
	for _, e := range nav {
		switch e.scope {
		case "global":
			seenGlobal++
			if _, ok := globalPages[e.path]; !ok {
				t.Errorf("the nav declares %s as a global page but pages.go has no such global page", e.path)
			}
		case "project":
			seenProject++
			if _, ok := projectPages[strings.TrimPrefix(e.path, "/")]; !ok {
				t.Errorf("the nav declares %s as a project page but pages.go has no such project page", e.path)
			}
		default:
			t.Errorf("nav entry %q has scope %q; every entry must declare 'global' or 'project' "+
				"(the rail is drawn from that field)", e.path, e.scope)
		}
	}
	if seenGlobal != len(globalPages) {
		t.Errorf("the nav declares %d global pages, want %d", seenGlobal, len(globalPages))
	}
	if seenProject != len(projectPages) {
		t.Errorf("the nav declares %d project pages, want %d", seenProject, len(projectPages))
	}

	// 反方向：pages.go 里每一页都必须从导航里点得到（说明页除外：它从正文里链进来）。
	for path := range globalPages {
		if !strings.Contains(js, "'"+path+"'") {
			t.Errorf("global page %s exists but no navigation entry points at it", path)
		}
	}
	for leaf := range projectPages {
		if !strings.Contains(js, "'/"+leaf+"'") {
			t.Errorf("project page /p/{project}/%s exists but no navigation entry points at it", leaf)
		}
	}

	// 两层导航的标签必须是四个汉字（架构决定的），而且不许出现"敬请期待"式的占位。
	for _, e := range nav {
		if utf8.RuneCountInString(e.label) != 4 {
			t.Errorf("nav label %q is not four characters; the rail labels are fixed to four characters", e.label)
		}
	}
	for name, src := range pageSources(t) {
		if strings.Contains(src, "敬请期待") || strings.Contains(src, "coming soon") {
			t.Errorf("%s says \"敬请期待\": a page must say what is missing, not when it will arrive", name)
		}
	}
}

// TestProjectPageLinksCarryTheProjectPrefix 钉住"项目内页的链接都带 /p/{id} 前缀"这条。
//
// 漏一个前缀的后果不是 404，而是**跳回项目管理**（旧的扁平地址现在 302 到 /projects）：
// 点"这条请求"或"看这台的请求"之后回到首页，看起来像 bug，实际上是链接拼错了。所以这里扫的是
// app.js 里所有指向项目内页的拼接点。
func TestProjectPageLinksCarryTheProjectPrefix(t *testing.T) {
	js := pageSources(t)["app.js"]
	for _, leaf := range []string{"/requests", "/findings", "/recon", "/overview", "/scope", "/report"} {
		// 允许两种写法：projectPath('/requests')（内部链接）与 nav 表里的 path（由 pageHref
		// 拼前缀）。裸写 "'/requests" + 查询串 是这一条要挡的形状。
		raw := regexp.MustCompile(`= '/` + strings.TrimPrefix(leaf, "/") + `\?`)
		if raw.MatchString(js) {
			t.Errorf("app.js builds a project page URL by hand (%s): every project link must go through projectPath()/pageHref()", leaf)
		}
	}
	if !strings.Contains(js, "function projectPath(") {
		t.Error("app.js has no projectPath(): project links would have no /p/{id} prefix")
	}
	if !strings.Contains(js, "function pageHref(") {
		t.Error("app.js has no pageHref(): the rail would have no /p/{id} prefix")
	}
}

// honestPages 是这一轮**没有实现功能**的页：它们用一行 12px 灰注释 + title 说清"缺什么"，
// 不再铺三张说明卡，也不出现"边界 / 诚实"这类词。
//
// projects.html 从这份名单里**移出**了：它现在是真功能（卡片 + 新建表单 + 进入），不是一张
// 说明"将来放什么"的占位页。它的内容要求（空态、卡片字段、新建表单）由
// project_layer_test.go 里的用例钉。
// kb.html 也从这份名单里**移出**了：知识中心现在是真功能（五类书架 + 列表 + 筛选 + 详情），
// 它的内容要求由 kb_page_test.go 里的用例钉。
// scope.html 同样**移出**（2026-11-22）：目标范围现在是一份会执行的策略——白/黑名单逐条编辑
// （含 IPv6）、"空白名单是否放行"的开关、以及代理转发前与入库前的两处拦截。它的一行限制
// 说明（CIDR 不解析域名）仍留在页面上，但那条不再由本守卫钉。
var honestPages = map[string]string{
	"plugins.html":  "外部适配器未实现",
	"models.html":   "内置推理未实现",
	"overview.html": "多批次趋势与主动探测面未实现",
}

// TestHonestPagesSayWhatIsMissingInline 钉住新皮肤下的空态表达：
//   - 每页有一个 class="foot-note" 的单行注释（12px 灰）与一句具体的"缺什么"；
//   - 长解释只能进 title，不能再占版面；
//   - 页面上不再出现"这一页的边界 / 诚实 / SPEC § / NOT IMPLEMENTED"这类装饰性文案。
func TestHonestPagesSayWhatIsMissingInline(t *testing.T) {
	pages := pageSources(t)
	for name, want := range honestPages {
		src, ok := pages[name]
		if !ok {
			t.Fatalf("%s is not embedded: the honest-page list points at a file that does not exist", name)
		}
		if !strings.Contains(src, `class="foot-note"`) {
			t.Errorf("%s has no one-line foot-note: the long explanation cards belong in a title, not the page", name)
		}
		if !strings.Contains(src, want) {
			t.Errorf("%s does not say %q in its foot-note", name, want)
		}
		// 灰色假按钮：看得见、点不动、也不解释。
		if strings.Contains(src, "<button") && strings.Contains(src, "disabled") {
			t.Errorf("%s ships a disabled button: either it does something or it is not there", name)
		}
	}
	for name, src := range pages {
		if !strings.HasSuffix(name, ".html") {
			continue
		}
		for _, banned := range []string{"这一页的边界", "诚实", "SPEC §", "NOT IMPLEMENTED", "这一页将来放什么", "现在为什么", "缺什么才能有"} {
			if strings.Contains(src, banned) {
				t.Errorf("%s still carries the old explanation scaffolding %q", name, banned)
			}
		}
	}
}

// TestImportPanelSaysWhatTheTextChannelLoses 钉住"文本框不是逐字节保真"这件事写在用户看得见的
// 地方，而不是只写在 Go 注释里，并且那个"为什么"链接真的指向一个存在的页面。
func TestImportPanelSaysWhatTheTextChannelLoses(t *testing.T) {
	pages := pageSources(t)
	requests := pages["requests.html"]
	if !strings.Contains(requests, "resp_body_b64") {
		t.Error("requests.html does not mention resp_body_b64: the page still implies the text box is byte-faithful")
	}
	if !strings.Contains(requests, "/why/utf8") {
		t.Error("requests.html has no link to the explanation page")
	}
	why := pages["why-utf8.html"]
	for _, want := range []string{"U+FFFD", "resp_body_b64", "UTF-8"} {
		if !strings.Contains(why, want) {
			t.Errorf("why-utf8.html does not explain %q", want)
		}
	}
	// 导入的失败分支与"用了哪个解析器"必须在 JS 里可见（导入面板已从首页搬到请求记录页）。
	js := pages["app.js"]
	for _, want := range []string{"导入失败", "data.parser"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q (the import panel must say which parser read the input, and why an import failed)", want)
		}
	}
}

// TestANALYZERFAILUREHASITSOWNSINK 钉住一个真实的交互缺陷（复盘 item 11）：分析器列表加载失败
// 被写进状态行，紧接着列表加载把它覆盖掉，于是用户只看到一个空下拉框。
func TestAnalyzerFailureHasItsOwnSink(t *testing.T) {
	js := pageSources(t)["app.js"]
	if !strings.Contains(js, "$('analyzer-note').textContent") {
		t.Error("the analyzer-list failure needs its own sink (#analyzer-note); writing it to #list-status " +
			"means the list load overwrites it in the same tick")
	}
	if !strings.Contains(js, "if (!analyzer)") {
		t.Error("app.js posts analyzer: \"\" when the dropdown is empty, which produces an unrelated 400")
	}
	// 分析结果必须在 load() 之后再拼上去，否则会被列表加载覆盖。
	loadAt := strings.Index(js, "await load();\n    setStatus(status, '分析完成")
	if loadAt < 0 {
		t.Error("the analyze result must be composed **after** load() refreshes the list")
	}
}

// TestFindingsTableShowsWhereEachConclusionCameFrom 钉住发现页第 5 列这一刀。
//
// 上一版这一列是「判定」，五行全是 suspected——一列从来不会变的值占着位置，只会让人以为它能变
// （判定的写入链 finding_event 在本 build 里没有写入者）。现在换成「来源」= 分析器 · 置信度：
// 每一行都真的不同，而且能回答"这条结论是谁报的、多确定"。
//
// 判据同时钉住反面：判定列不许再出现在**发现页**的表头里（它还在抽屉里，那里是真值、
// 也是"本版本不可改"的说明所在地）。
func TestFindingsTableShowsWhereEachConclusionCameFrom(t *testing.T) {
	src, err := os.ReadFile("static/findings.html")
	if err != nil {
		t.Fatalf("read findings.html: %v", err)
	}
	page := string(src)
	head := page[strings.Index(page, "<thead>"):strings.Index(page, "</thead>")]
	for _, want := range []string{"<th>严重度</th>", "<th>来源</th>", "<th>置信度</th>"} {
		if want == "<th>置信度</th>" {
			// 置信度不再是独立列：它合成进「来源」了。
			if strings.Contains(head, want) {
				t.Errorf("the findings table still has a standalone 置信度 column; it is part of 来源 now")
			}
			continue
		}
		if !strings.Contains(head, want) {
			t.Errorf("the findings table has no %q column:\n%s", want, head)
		}
	}
	if strings.Contains(head, "<th>判定</th>") {
		t.Errorf("the findings table shows a 判定 column again: in this build every row is 疑似, "+
			"so the column cannot tell anything apart (it belongs in the drawer until verdicts are writable):\n%s", head)
	}
	// 来源那一格必须是「分析器 · 置信度」两段，而不是只有分析器（那会让人以为置信度消失了）。
	js, err := os.ReadFile("static/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	if !strings.Contains(string(js), "it.analyzer") || !strings.Contains(string(js), "it.confidence") {
		t.Error("app.js no longer builds the 来源 cell from analyzer + confidence")
	}
}

// TestStaticAssetsCarryValidators 钉住"共用资源不会被浏览器悄悄缓存"。
//
// 起因是一次真实事故：数据模型改成单池、页面 HTML 也已经是 8 列的值表，但浏览器还在跑
// 上礼拜的 app.js（7 列），于是"收录"这一列根本不存在——**改对了却看不出来**。
// 根因是 /static/ 走 http.FileServer，而 embed.FS 的文件 ModTime 是零值：FileServer 于是
// 既不发 Last-Modified 也不发 ETag，更没有 Cache-Control，浏览器就按启发式缓存留着了。
func TestStaticAssetsCarryValidators(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/static/app.css", "/static/app.js"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s = %d", path, rec.Code)
		}
		if got := rec.Header().Get("Cache-Control"); got != "no-cache" {
			t.Errorf("%s Cache-Control = %q, want no-cache（可以是缓存，但每次必须回来验证）", path, got)
		}
		etag := rec.Header().Get("ETag")
		if etag == "" {
			t.Fatalf("%s 没有 ETag：没有校验器的资源只能靠启发式缓存，改了就看不到", path)
		}
		if len(rec.Body.Bytes()) == 0 {
			t.Fatalf("%s 响应体是空的", path)
		}
		// 同一个 ETag 回请求 → 304，不重发字节。
		rec2 := getStaticWithHeader(t, srv, path, "If-None-Match", etag)
		if rec2.Code != http.StatusNotModified {
			t.Errorf("%s 带 If-None-Match 的请求 = %d, want 304", path, rec2.Code)
		}
		if rec2.Body.Len() != 0 {
			t.Errorf("%s 304 却回了 %d 字节", path, rec2.Body.Len())
		}
		// 不同的 ETag → 200 + 完整内容（"改了就必须看得到"）。
		rec3 := getStaticWithHeader(t, srv, path, "If-None-Match", `"stale"`)
		if rec3.Code != http.StatusOK || rec3.Body.Len() == 0 {
			t.Errorf("%s 带过期 ETag 的请求 = %d / %d 字节, want 200 + 完整内容", path, rec3.Code, rec3.Body.Len())
		}
	}
	// 不存在的静态资源是 404，不许回落到某个默认文件。
	if rec := getPath(t, srv, "/static/nope.js"); rec.Code != http.StatusNotFound {
		t.Errorf("/static/nope.js = %d, want 404", rec.Code)
	}
}

// getStaticWithHeader 发一个带指定请求头的 GET。只在本文件用：静态资源的缓存行为需要
// 控制 If-None-Match，而公共的 getPath 刻意保持"最朴素的一次 GET"。
func getStaticWithHeader(t *testing.T, srv *Server, path, header, value string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host = testHost
	req.Header.Set(header, value)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	return rec
}

// ---------------------------------------------------------------- 经典脚本的隐形陷阱

// topLevelNames 收一份脚本里所有顶层绑定名。只认行首声明——缩进的都是函数体内的局部变量，
// 重名是合法的，不该报。
func topLevelNames(script string) map[string]int {
	names := map[string]int{}
	fn := regexp.MustCompile(`(?m)^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
	vd := regexp.MustCompile(`(?m)^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*[=;]`)
	for _, re := range []*regexp.Regexp{fn, vd} {
		for _, m := range re.FindAllStringSubmatchIndex(script, -1) {
			name := script[m[2]:m[3]]
			line := strings.Count(script[:m[0]], "\n") + 1
			if _, dup := names[name]; !dup {
				names[name] = line
			}
		}
	}
	return names
}

// TestNoDuplicateTopLevelDeclarations 守一条经典脚本的隐形陷阱：顶层同名声明不会报错。
//
// app.js 是普通脚本（不是 ES module），同一个 realm 里后声明覆盖先声明，而且**没有任何警告**。
// 2026-11-26 审计发现 copyText 被声明了两次：末尾那份生效，中间那份从来没跑过。
// 危险不在"多了一段死代码"，而在于：两份实现只差一个 `if (!text)` 这类边界判断时，
// 改上面那份的人会以为改生效了——点击时才出问题，现象是"按了没反应"。
//
// 这条测试把所有顶层绑定名收一遍，重名即红。函数声明与 const/let/var 都在内，
// 因为经典脚本里这三种都能被后续脚本按裸名读到（const/let 不进 window，但进全局词法环境）。
func TestNoDuplicateTopLevelDeclarations(t *testing.T) {
	sources := pageSources(t)
	script := sources["app.js"]

	fn := regexp.MustCompile(`(?m)^(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
	vd := regexp.MustCompile(`(?m)^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*[=;]`)

	type decl struct {
		line int
		kind string
	}
	seen := map[string]decl{}
	var dupes []string

	collect := func(re *regexp.Regexp, kind string) {
		for _, m := range re.FindAllStringSubmatchIndex(script, -1) {
			name := script[m[2]:m[3]]
			line := strings.Count(script[:m[0]], "\n") + 1
			if prev, ok := seen[name]; ok {
				dupes = append(dupes, fmt.Sprintf("%s：%s 第 %d 行 与 %s 第 %d 行",
					name, prev.kind, prev.line, kind, line))
				continue
			}
			seen[name] = decl{line: line, kind: kind}
		}
	}
	collect(fn, "function")
	collect(vd, "变量")

	if len(dupes) > 0 {
		sort.Strings(dupes)
		t.Fatalf("app.js 里有 %d 个顶层重名声明（经典脚本不报错，后声明静默覆盖先声明）：\n\t%s\n"+
			"删掉不生效的那一份；若两份都有用，改名并把用途写进注释。",
			len(dupes), strings.Join(dupes, "\n\t"))
	}

	// 反向保险：将来 app.js 若被包进 IIFE，行首声明就收不到了，这条测试会变成永远绿。
	// 所以断言"确实收到了足够多的名字"，锚点失效时能红。
	if len(seen) < 100 {
		t.Fatalf("只收到 %d 个顶层声明，明显不对（app.js 现在有几百个）："+
			"这条测试的锚点可能失效了，先修锚点再信它的结果", len(seen))
	}
}

// TestModuleFilesDoNotUseBareShellIdentifiers 守第二条隐形通道。
//
// 经典脚本里，app.js 的顶层 `function foo()` 会挂到 window，`const $ = ...` 不挂 window
// 但**进了全局词法环境**——两种情况后续脚本都能用裸名读到。于是模块写 `syncSelectAll()`
// 或 `$('x')` 都能跑，review 与测试都不会红；可一旦 app.js 把那个函数改名/改成 const/包进 IIFE，
// 模块就在**点击时**才 ReferenceError，表现成"按了没反应"。
//
// 要求：模块文件里出现的 app.js 顶层名字，只能经由 `vhk` 解构或 `window.VHK.xxx` 使用，
// 不能以裸调用形式出现。模块自己声明的同名局部（含解构形参）自动豁免。
func TestModuleFilesDoNotUseBareShellIdentifiers(t *testing.T) {
	sources := pageSources(t)
	script := sources["app.js"]
	shellNames := topLevelNames(script)

	modules := []string{"module-dict.js", "module-playbook.js", "module-assets.js"}
	var offences []string
	for _, name := range modules {
		src, ok := sources[name]
		if !ok {
			continue
		}
		local := map[string]bool{}
		for n := range topLevelNames(src) {
			local[n] = true
		}
		// 解构：`const { $, el } = vhk;` —— 花括号里的名字算模块自己的。
		for _, m := range regexp.MustCompile(`(?s)const\s*\{([^}]*)\}\s*=`).FindAllStringSubmatch(src, -1) {
			for _, part := range strings.Split(m[1], ",") {
				k := strings.TrimSpace(strings.SplitN(part, ":", 2)[0])
				k = strings.TrimPrefix(k, "...")
				if k != "" {
					local[k] = true
				}
			}
		}

		for i, line := range strings.Split(src, "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
				continue
			}
			for n := range shellNames {
				if local[n] {
					continue
				}
				// 只抓"裸调用"：前面不是标识符字符、`$` 或 `.`。
				if regexp.MustCompile(`(^|[^\w$.])` + regexp.QuoteMeta(n) + `\s*\(`).MatchString(line) {
					offences = append(offences, name+":"+strconv.Itoa(i+1)+"  裸调用 "+n+"()："+trimmed)
				}
			}
		}
	}

	if len(offences) > 0 {
		sort.Strings(offences)
		t.Fatalf("模块文件在裸用 app.js 的顶层名字（今天能跑，重构后会静默 ReferenceError）：\n\t%s\n"+
			"改成从 vhk 解构，或走 window.VHK.xxx。", strings.Join(offences, "\n\t"))
	}
}
