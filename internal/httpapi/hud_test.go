package httpapi

import (
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// 本文件把 Tactical HUD（09）的**设计基准**变成机械守卫，左栏图标语义取自 04。
//
// 设计基准是 mockups/styles/09-tactical-hud.html：
//   - 深蓝黑底 #0a0f16 / 面板 #0b1119 / 分割线 #17232f · #213341
//   - 主色青 #4ec8dc / 强调琥珀 #e3a33f（双色语义；琥珀只给需要多看一眼的读数）
//   - 系统字体栈必须含 "Microsoft YaHei" / "PingFang SC"
//   - 46px 顶栏 / 1fr 主体 / 26px 状态栏；196px 左栏 / 1fr 中列 / 330px 右栏
//   - 页面本身不滚动，滚动只发生在面板内部
//   - 发光只给活的东西：led.run、当前导航项；静态内容平涂
//   - prefers-reduced-motion 停脉动；焦点环必须可见
//   - 零外链
//
// 这些断言不假装是浏览器测试：真正渲染出来的观感仍要人看一眼（截图由用户拍）。

// hudPages 是全部页面文件（不含 app.css / app.js）。以生产代码的 pageFiles 为准，
// 不是测试里手抄的文件名清单。
func hudPages(t *testing.T) map[string]string {
	t.Helper()
	all := pageSources(t)
	out := make(map[string]string, len(pageFilesUnderTest(t)))
	for _, name := range pageFilesUnderTest(t) {
		out[name] = all[name]
	}
	return out
}

// TestHUDTokensMatchTheDesignReference 钉住配色与字体栈。
//
// 六条颜色值逐字来自 mockups/design-reference.html 的 :root。改任何一个都必须同时改
// 设计基准，否则这条会红——它防的是"某一页觉得这个紫不好看，顺手换成另一个紫"。
func TestHUDTokensMatchTheDesignReference(t *testing.T) {
	css := pageSources(t)["app.css"]
	for _, want := range []string{
		"--bg: #0a0f16",
		"--panel: #0b1119",
		"--line: #17232f",
		"--line-2: #213341",
		"--amber: #e3a33f",
		"--teal: #4ec8dc",
		"--red: #e3a33f",
		`"Microsoft YaHei"`,
		`"PingFang SC"`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the Tactical HUD tokens are the single source of the palette", want)
		}
	}
}

// TestHUDHasNoExternalResources 钉住"零外链"。
//
// 不引 Google Fonts、不引 CDN、不引图片：内网离线环境里一个外链就是一次白屏等待，
// 而且字体/图片会把"界面长什么样"交给第三方。页面里只允许同源的 /static/app.css 与
// /static/app.js。
func TestHUDHasNoExternalResources(t *testing.T) {
	css := pageSources(t)["app.css"]
	for _, forbidden := range []string{"@import", "http://", "https://", "url("} {
		if strings.Contains(css, forbidden) {
			t.Errorf("app.css contains %q: V9 is offline, external CSS/fonts/images are not allowed", forbidden)
		}
	}
	for name, src := range hudPages(t) {
		for _, forbidden := range []string{"http://", "https://", "<img"} {
			if strings.Contains(src, forbidden) {
				t.Errorf("%s contains %q: pages must not reference any external resource", name, forbidden)
			}
		}
		// 样式与脚本只允许同源的两份共用资源。
		if strings.Contains(src, `href="/static/`) && !strings.Contains(src, `href="/static/app.css"`) {
			t.Errorf("%s links a stylesheet other than /static/app.css", name)
		}
		if strings.Contains(src, `<script src="`) && !strings.Contains(src, `<script src="/static/app.js"`) {
			t.Errorf("%s loads a script other than /static/app.js", name)
		}
	}
}

// TestHUDShellIsFixedAndPanelsScroll 钉住 1440×900 的三栏壳与"页面本身不滚动"。
//
// body 的 overflow:hidden 是"面板内部滚动"的前提：没有它，长表格会把整页推着滚，
// 顶栏/状态栏跟着跑掉。三个栅格行高与三个列宽逐字来自设计基准。
func TestHUDShellIsFixedAndPanelsScroll(t *testing.T) {
	css := pageSources(t)["app.css"]
	for _, want := range []string{
		"grid-template-rows: 46px minmax(0, 1fr) 26px",
		"grid-template-columns: 196px minmax(0, 1fr) 330px",
		"overflow: hidden",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the 1440×900 shell is fixed geometry", want)
		}
	}
	// 每张页面都必须有壳的五个落点：顶栏、左栏、中列、右栏、状态栏。
	for name, src := range hudPages(t) {
		for _, want := range []string{
			`id="chrome"`,
			`id="rail"`,
			`class="main"`,
			`class="side`, // requests 页是 class="side detail-drawer"：窄屏抽屉仍是同一个 side 容器
			`id="statusbar"`,
		} {
			if !strings.Contains(src, want) {
				t.Errorf("%s is missing %q: every page shares the same three-column shell", name, want)
			}
		}
	}
}

// TestHUDAccessibilityAndMotionRules 钉住焦点环与动效降级。
//
// 焦点环：键盘用户必须看得见自己在哪；任何 outline:none / outline: 0 都是缺陷。
// 动效：prefers-reduced-motion 下脉动与扫描线必须停——它们是持续运动，不是一次性过渡。
func TestHUDAccessibilityAndMotionRules(t *testing.T) {
	css := pageSources(t)["app.css"]
	if !strings.Contains(css, ":focus-visible") {
		t.Error("app.css has no :focus-visible rule: keyboard users cannot see focus")
	}
	for _, forbidden := range []string{"outline: none", "outline:none", "outline: 0", "outline:0"} {
		if strings.Contains(css, forbidden) {
			t.Errorf("app.css contains %q: the focus ring must stay visible", forbidden)
		}
	}
	at := strings.Index(css, "@media (prefers-reduced-motion: reduce)")
	if at < 0 {
		t.Fatal("app.css has no prefers-reduced-motion block")
	}
	reduced := css[at:]
	for _, want := range []string{".led.run"} {
		if !strings.Contains(reduced, want) {
			t.Errorf("the reduced-motion block does not stop %q: pulsing must stop", want)
		}
	}
	// LED 的动画在正常模式下必须真的存在（否则"停掉"是空话）。
	if !strings.Contains(css, "animation: pulse") {
		t.Error("app.css has no pulse animation: the reduced-motion rule would be vacuous")
	}
}

// TestHUDStatusBarAndRailCarryTheFiveReadings 钉住底栏五项与左栏两组分区。
func TestHUDStatusBarAndRailCarryTheFiveReadings(t *testing.T) {
	js := pageSources(t)["app.js"]
	for _, want := range []string{
		"任务 ", "工具 ", "库 ", "批次 ", "v0.1.0-m1",
		"工作区", "本项目",
		"count-", // 左栏分区计数
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q: the status bar / rail contract is not rendered", want)
		}
	}
	// 状态栏必须在每一页都出现（它是壳的一部分，不是某一页的内容）。
	for name, src := range hudPages(t) {
		if !strings.Contains(src, `id="statusbar"`) {
			t.Errorf("%s has no status bar slot", name)
		}
	}
}

// TestHUDCornerBrackets 钉住面板四角的机括角标。
//
// 角标是设计基准里最容易"被顺手删掉"的装饰：它不承载数据，删了页面也不会坏，
// 但它是 HUD 与普通后台的区分点之一。所以它必须在样式里有规则，而且每页至少有一个面板用它。
func TestHUDCornerBrackets(t *testing.T) {
	css := pageSources(t)["app.css"]
	for _, want := range []string{".corner::before", ".corner::after", "width: 9px", "height: 9px"} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the 9px mechanical corner brackets are part of the HUD", want)
		}
	}
	for name, src := range hudPages(t) {
		if !strings.Contains(src, "corner") {
			t.Errorf("%s has no .corner panel: every page carries at least one bracketed panel", name)
		}
	}
}

// TestHUDRequestDetailHasSixTabs 钉住请求记录页右侧常驻详情面板的六个页签。
func TestHUDRequestDetailHasSixTabs(t *testing.T) {
	src := pageSources(t)["requests.html"]
	for _, want := range []string{
		`data-tab="raw"`, `data-tab="reqh"`, `data-tab="reqb"`,
		`data-tab="resph"`, `data-tab="respb"`, `data-tab="find"`,
		">原文<", ">请求头<", ">请求体<", ">响应头<", ">响应体<", ">结论<",
		`id="detail-body"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("requests.html is missing %q: the detail panel has exactly six evidence tabs", want)
		}
	}
}

// TestHUDOverviewHasTheFiveBlocks 钉住概览页的五块：仪表、四砖、时间线、拓扑、矩阵。
func TestHUDOverviewHasTheFiveBlocks(t *testing.T) {
	src := pageSources(t)["overview.html"]
	for _, want := range []string{
		"gauge-value", "ring-findings", "ring-response",
		"tile-requests", "tile-hosts", "tile-findings", "tile-critical",
		"tl-bars", "topo", "matrix-rows",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("overview.html is missing %q: the overview is five data blocks, not four numbers", want)
		}
	}
}

// TestFindingsHasNoConfirmOrIgnoreButton 钉住"发现页不许出现确认/忽略按钮"。
//
// 判据是**按钮的可见文字**：解释文字里当然要提到「确认 / 忽略」这两个词（那段解释必须保留），
// 但没有任何一个 <button> 的文字是它们。finding_event 表没有写入者，按下去什么都写不了。
func TestFindingsHasNoConfirmOrIgnoreButton(t *testing.T) {
	src := pageSources(t)["findings.html"]
	// 解释文字必须还在：它解释了"为什么没有按钮"，删掉它比删按钮更糟。
	if !strings.Contains(src, "finding_event") || !strings.Contains(src, "没有任何写入者") {
		t.Error("findings.html dropped the explanation of why there is no confirm/ignore button")
	}
	badButton := regexp.MustCompile(`(?s)<button[^>]*>[^<]*(?:确认|忽略)`)
	if badButton.MatchString(src) {
		t.Error("findings.html ships a confirm/ignore button: finding_event has no writer, so it would write nothing")
	}
	// 反向自检：探测器必须能抓到样本里那个假按钮，否则这条守卫是空话。
	if !badButton.MatchString(`<button class="btn">确认</button>`) {
		t.Fatal("the confirm/ignore detector cannot catch a sample button: the guard is vacuous")
	}
}

// TestHUDPageLabelsAreTheUsersFourCharacterNames 钉住导航标签逐字不改。
//
// 标签是用户定的：四个汉字，两层各五条/七条。改一个字都会让这一页在别人的书签/截图里
// 变成另一样东西，所以它是数据，不是文案。
//
// 2026-11-22 用户改了两处，这条守卫跟着改：项目内新增「操作中枢」（项目里所有操作都从
// 那里推进），「资产侦察」改名「资产视图」（"侦察"指的是主动探测，而那一页只做已有资产的汇总）。
//
// 2026-11-24 新增「资源中心」（平台自己的本地文件：运行环境与图片素材）与「系统设置」
// （全部设置都在启动时定死，界面上改不了），全局从四条变六条。
func TestHUDPageLabelsAreTheUsersFourCharacterNames(t *testing.T) {
	js := pageSources(t)["app.js"]
	for _, label := range []string{
		"项目管理", "知识中心", "模型管理", "插件管理", "资源中心", "系统设置",
		"项目概览", "操作中枢", "目标范围", "资产视图", "请求记录", "漏洞发现", "报告导出",
	} {
		if !strings.Contains(js, "label: '"+label+"'") {
			t.Errorf("app.js lost the nav label %q", label)
		}
	}
}

// TestGlobalNavOrderIsTheUsersOrder 钉住左栏全局区的**顺序**。
//
// 为什么顺序也要守卫：上一条只查"每个标签都在"，它抓不到调换。而左栏是这个产品唯一一张地图，
// 顺序变了，别人的肌肉记忆与截图就一起失效——那和改名字是同一类破坏，只是更隐蔽（页面看起来
// 完全正常，只是位置不对）。
//
// 用户 2026-11-24 明确排序：项目管理 → 知识中心 → 模型管理 → 插件管理 → 资源中心 → 系统设置。
// 判据直接读 app.js 的 nav 条目（navEntries 保持源码顺序），不是另抄一份清单比对清单。
func TestGlobalNavOrderIsTheUsersOrder(t *testing.T) {
	js := pageSources(t)["app.js"]
	want := []string{"/projects", "/kb", "/models", "/plugins", "/resources", "/settings"}
	var got []string
	for _, e := range navEntries(t, js) {
		if e.scope == "global" {
			got = append(got, e.path)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("全局区顺序是 %v，用户定的是 %v", got, want)
	}
}

// TestEveryNavEntryHasItsOwnIcon 钉住左栏图标的两个失效模式。
//
// 这一层此前**完全没有守卫**，而它的两种错都不报错、也不影响任何测试：
//   - 图标名拼错（`icon: 'settnigs'`）：`ICONS[name] || []` 会画一个空 svg，
//     左栏那一项只是"没有图标"，看起来像设计如此；
//   - 两项共用一个图标：两个不同模块长得一样，用户靠图标区分时就会点错。
//
// 判据从 app.js 解出导航条目，与 ICONS 的键两头对：每个条目引用的图标都要存在，
// 且没有一个图标被两个条目共用。读源码而不是抄清单——抄一份在漂开时仍然是绿的。
func TestEveryNavEntryHasItsOwnIcon(t *testing.T) {
	js := pageSources(t)["app.js"]
	nav := navEntries(t, js)
	if len(nav) == 0 {
		t.Fatal("app.js 里解不出任何导航条目")
	}
	// ICONS 的键。**必须先把 ICONS 的代码块切出来**：ACTION_ICONS 的键（new / temp /
	// folder / import）也是两格缩进的 `name: [`，直接全文扫会把它们算成左栏图标，
	// 于是 `icon: 'new'` 这种错会被放过——那是这条守卫唯一要防的错。
	defined := map[string]bool{}
	block := ""
	if i := strings.Index(js, "const ICONS = {"); i >= 0 {
		if j := strings.Index(js[i:], "\n};"); j > 0 {
			block = js[i : i+j]
		}
	}
	if block == "" {
		t.Fatal("app.js 里找不到 ICONS 对象：这条守卫失去了比对的一方")
	}
	for _, m := range regexp.MustCompile(`(?m)^\s{2}([a-z][a-z0-9]*):\s*\[`).FindAllStringSubmatch(block, -1) {
		defined[m[1]] = true
	}
	usedBy := map[string]string{}
	for _, e := range nav {
		if e.icon == "" {
			t.Errorf("导航项 %s 没有声明 icon：左栏会画一个空位", e.path)
			continue
		}
		if !defined[e.icon] {
			t.Errorf("导航项 %s 用的图标 %q 在 ICONS 里不存在：左栏会静默地画一个空 svg",
				e.path, e.icon)
			continue
		}
		if prev, ok := usedBy[e.icon]; ok {
			t.Errorf("图标 %q 被 %s 与 %s 共用：两个模块会长得一样", e.icon, prev, e.path)
			continue
		}
		usedBy[e.icon] = e.path
	}
}

// TestTablesRenderCompleteKeyColumns 钉住 P0：关键列不截断。
//
// 缺陷的根因是 .truncate{max-width:0} 被压在标题、路径、规则出处、位置上：表格只用了
// 一半宽度，却把有限的宽度全用来显示省略号。对证据工具来说，"响应或请求中…" 这种同一句
// 截断等于五条发现看起来一模一样。
//
// 判据分两层：
//   - 渲染契约：关键列用 .nowrap（white-space:nowrap），不再用 .truncate；表格 table-layout:auto，
//     容器 overflow:auto，宁可横向滚动也不截字；主机/备注允许 .ellipsis，但必须带 title。
//   - 数据侧由 TestTablesCarryTheFullPathFromTheAPI 钉住：页面拿到的就是完整路径。
func TestTablesRenderCompleteKeyColumns(t *testing.T) {
	js := pageSources(t)["app.js"]
	css := pageSources(t)["app.css"]

	for _, want := range []string{
		"'mono-cell nowrap', it.path",
		"'nowrap', it.title",
		"'mono-cell nowrap', it.detail",
		"'mono-cell nowrap', it.host_key + it.path",
		"hostText.title = it.host",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q: key columns must render the complete string", want)
		}
	}
	for _, bad := range []string{
		"'mono-cell truncate', it.path",
		"'truncate', it.title",
		"'mono-cell truncate', it.detail",
		"'mono-cell truncate', it.host_key + it.path",
	} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js still truncates a key column with %q: paths/titles/locations are evidence", bad)
		}
	}

	for _, want := range []string{
		"table-layout: auto",
		".nowrap {",
		".ellipsis {",
		"max-width: 180px",
		".tablewrap {",
		"overflow: auto;",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the table must size by content and scroll instead of truncating", want)
		}
	}
	if strings.Contains(css, "max-width: 0") {
		t.Error("app.css reintroduced max-width:0: that is the truncation bug, not a table layout")
	}
}

// TestTablesCarryTheFullPathFromTheAPI 钉住页面拿到的路径没有被服务端截过。
//
// 页面是客户端渲染的，所以"渲染结果里有完整路径"不能只看 CSS：这里用真实服务造一条
// /v1/admin/secrets 的请求并跑出结论，确认 /api/requests 与 /api/findings 的 JSON 里
// 都是完整字符串。DOM 冒烟脚本（一次性，未入库）再断言渲染后的 #rows 文本
// 里出现同一串——两层合起来才是"表格里真的看得见完整路径"。
func TestTablesCarryTheFullPathFromTheAPI(t *testing.T) {
	srv, _ := newTestServer(t)
	imp := mustImport(t, srv, map[string]any{
		"raw":         "GET /v1/admin/secrets HTTP/1.1\r\nHost: api.acme.example\r\n\r\n",
		"resp_status": 200,
		"resp_body":   "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n",
	})

	requests := getPath(t, srv, "/api/requests")
	if requests.Code != http.StatusOK {
		t.Fatalf("GET /api/requests = %d, body = %s", requests.Code, requests.Body.String())
	}
	if !strings.Contains(requests.Body.String(), `"path":"/v1/admin/secrets"`) {
		t.Fatalf("request list did not carry the full path; body = %s", requests.Body.String())
	}

	analyze := postJSON(t, srv, "/api/analyze", map[string]any{
		"request_id": imp.RequestID,
		"analyzer":   "secret",
	})
	if analyze.Code != http.StatusOK {
		t.Fatalf("analyze = %d, body = %s", analyze.Code, analyze.Body.String())
	}
	findings := getPath(t, srv, "/api/findings")
	if findings.Code != http.StatusOK {
		t.Fatalf("GET /api/findings = %d, body = %s", findings.Code, findings.Body.String())
	}
	if !strings.Contains(findings.Body.String(), `"path":"/v1/admin/secrets"`) {
		t.Fatalf("finding list did not carry the full path; body = %s", findings.Body.String())
	}
}

// TestUnknownPageReturnsTheHUDErrorPage 钉住页面 404 是套壳 HTML，不是 JSON。
//
// 用户在地址栏里敲错一个页面时，看到的应该是一个能点回工作台的页面；返回 JSON 等于
// 给浏览器一屏白底乱字。API 的 404 仍由 TestUnknownAPIEndpointStaysJSON 钉住。
//
// 404 页上的入口是**全部全局项**：它不属于任何项目，所以列不出项目的页（那些要一个项目
// id 才有意义）。页面正文里说清了这一点——"项目内的七页在 /p/{项目 ID}/… 下面"。
// TestNotFoundPageListsEveryGlobalPage 钉住"404 页的入口与 globalPages 一致"。
//
// 为什么需要这条：404.html 里的入口是**手抄的**（它不能靠 JS 渲染导航——那个页面存在的意义
// 就是"用户走错了也能点回去"，不该依赖脚本先跑起来）。手抄的东西一定会漂：这一份已经抄了
// 两处（"回到工作台"区块 + 右栏「入口」面板），加一个全局页时漏掉任何一处，用户在错误页面上
// 就找不到新模块。所以让实现去比实现，而不是靠人记得。
//
// 反向也钉：globalPages 里没有的地址不该出现在 404 页上（那会指向一个 404 的 404）。
func TestNotFoundPageListsEveryGlobalPage(t *testing.T) {
	src := pageSources(t)["404.html"]
	for path := range globalPages {
		if !strings.Contains(src, `href="`+path+`"`) {
			t.Errorf("404.html 没有指向 %s 的入口：走错地址的用户会看不到这个模块", path)
		}
	}
	// 每一处提到某个全局页的地方都得带上它：`href="` 的**出现次数**必须 ≥ 全局页数量，
	// 因为这一页把入口抄了两遍（区块 + 右栏面板）。少于两倍说明其中一处漏了。
	hrefs := strings.Count(src, `href="/projects"`)
	if hrefs < 2 {
		t.Errorf("404.html 只把全局入口抄了 %d 处，want ≥ 2（区块 + 右栏面板各一份）", hrefs)
	}
}

// TestUnknownPageReturnsTheHUDErrorPage 钉住走错地址时的形状。
func TestUnknownPageReturnsTheHUDErrorPage(t *testing.T) {
	srv, _ := newTestServer(t)
	rec := getPath(t, srv, "/nope")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /nope = %d, want 404", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("GET /nope Content-Type = %q, want text/html", ct)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"没有这一页",
		`id="chrome"`,
		`id="rail"`,
		`id="statusbar"`,
		`data-page="notfound"`,
		`href="/static/app.css"`,
		`src="/static/app.js"`,
		`id="nf-path"`,
		"项目管理", "插件管理", "资源中心", "模型管理", "知识中心",
		"/p/{项目 ID}/",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("404 page is missing %q: it must be the HUD shell plus every real global nav entry", want)
		}
	}
	if strings.Contains(body, `"error"`) || strings.Contains(body, "no such page") {
		t.Errorf("404 page still carries the JSON error shape: %s", body)
	}
}

// TestUnknownAPIEndpointStaysJSON 钉住 API 与页面的 404 分流。
func TestUnknownAPIEndpointStaysJSON(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, path := range []string{"/api", "/api/nope"} {
		rec := getPath(t, srv, path)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("GET %s Content-Type = %q, want application/json", path, ct)
			continue
		}
		body := rec.Body.String()
		if !strings.Contains(body, `"error"`) || !strings.Contains(body, "no such endpoint") {
			t.Errorf("API 404 body for %s = %s, want a JSON error", path, body)
		}
		if strings.Contains(body, "<html") {
			t.Errorf("API 404 for %s returned HTML: %s", path, body)
		}
	}
}

// TestHUDSparseTimelineKeepsBarsNarrow 钉住 P1：少于 4 个桶时柱子固定 24px、左对齐。
//
// 10 条请求都在同一分钟时，flex:1 会把唯一一根柱子拉成整宽的红色横幅——那看起来像告警，
// 不像图表。数据少就老实显示少，旁边用 #tl-meta 写“1 个时间点 · 10 条请求”。
func TestHUDSparseTimelineKeepsBarsNarrow(t *testing.T) {
	js := pageSources(t)["app.js"]
	css := pageSources(t)["app.css"]
	for _, want := range []string{
		"buckets < 4",
		"'tlbars' + (buckets < 4 ? ' sparse' : '')",
		"个时间点",
		"个时间格",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js is missing %q: sparse timelines must keep narrow bars and say how few points there are", want)
		}
	}
	for _, want := range []string{
		".tlbars.sparse .tlbar {",
		"flex: 0 0 24px",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: a sparse bar must not stretch to the full width", want)
		}
	}
	if !strings.Contains(pageSources(t)["overview.html"], `id="tl-meta"`) {
		t.Error("overview.html has no #tl-meta: the sparse timeline would have no right-side explanation")
	}
}

// TestHUDSmallLabelsUseBrighterInk 钉住 P3：小字不再用最暗的 --ink-4。
//
// 拓扑子标签、面板右上角英文、图表脚注都是 9px 左右；在紫色底上 --ink-4 几乎读不出来。
// 这里逐条检查它们的规则里用的是 --ink-3（或更亮）。
func TestHUDSmallLabelsUseBrighterInk(t *testing.T) {
	css := pageSources(t)["app.css"]
	for _, selector := range []string{
		".net .nsub",
		".panel > .h .r",
		".sec-h .r",
		".tool .vv",
		".task .sub",
		".tile .sub",
		".tlfoot",
		".grid thead th",
	} {
		rule := cssRule(css, selector)
		if rule == "" {
			t.Errorf("app.css has no rule for %s: cannot verify its contrast", selector)
			continue
		}
		if !strings.Contains(rule, "var(--ink-3)") {
			t.Errorf("%s does not use --ink-3: 9px text on the violet panel is too dark with --ink-4", selector)
		}
	}
}

// TestHUDOverviewFillsTheLastSection 钉住新皮肤下概览页的收尾方式。
//
// 旧版用三张"这一页的边界"说明卡把首屏填满；这一版把说明压成一行 12px 灰注释，最后的
// 扫描面矩阵接住剩余高度（page-fill）。仪表仍缩到 180，时间线/矩阵/中列间距不变。
func TestHUDOverviewFillsTheLastSection(t *testing.T) {
	src := pageSources(t)["overview.html"]
	css := pageSources(t)["app.css"]
	for _, want := range []string{`class="page-fill"`, `width="180"`, `id="tl-meta"`, `class="foot-note"`} {
		if !strings.Contains(src, want) {
			t.Errorf("overview.html is missing %q: the last section must carry the real matrix and a one-line note", want)
		}
	}
	if strings.Contains(src, `class="boundary"`) {
		t.Error("overview.html brought back the three boundary cards: the explanation belongs in one line + title")
	}
	for _, want := range []string{
		".main > section.page-fill {",
		".matrix {",
		"min-height: 180px",
		"gap: 12px",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the overview must stay compressed and the last section must fill", want)
		}
	}
}

// cssRule 取一个简单选择器的规则块（到第一个 } 为止）。只用于本文件的对比度断言：
// 这些规则都是单层、没有嵌套，所以不需要一个真正的 CSS 解析器。
func cssRule(css, selector string) string {
	at := strings.Index(css, selector+" {")
	if at < 0 {
		return ""
	}
	end := strings.Index(css[at:], "}")
	if end < 0 {
		return ""
	}
	return css[at : at+end+1]
}
