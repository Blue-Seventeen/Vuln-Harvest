// 本文件是**知识中心页面的源码级守卫**：它钉住"这一页是真的"——六个书架、二级目录、筛选、
// 列表、详情都在，而且没有假按钮、没有手抄的数字、没有把导入知识渲染成 HTML 的注入面。
//
// 为什么要有这么一组"读源码"的测试：知识中心从一张"诚实空态"页变成了两层真页面（/kb 总览 +
// /kb/<kind> 六个书架），而页面的形状容易在后续改动里悄悄退化（少一个书架、多一个 disabled
// 按钮、把正文塞进 innerHTML）。浏览器实测由 scripts/ui-audit.mjs 负责；这里只保证"源码里
// 不存在那几种已知的错误形状"。
package httpapi

import (
	"regexp"
	"strings"
	"testing"
)

// kbShelves 是六个书架的 id 与名字，与 app.js 的 KB_SHELVES 一致。
var kbShelves = []struct{ id, label string }{
	{"dictionary", "字典库"},
	{"fingerprint", "指纹库"},
	{"vulnerability", "漏洞库"},
	{"skill", "技能库"},
	{"playbook", "流程库"},
	{"tool", "工具库"},
}

// kbBootBlock 取出 app.js 里 bootKb 的源码片段（到下一页的注释边界为止）。
func kbBootBlock(t *testing.T, js string) string {
	t.Helper()
	start := strings.Index(js, "async function bootKb")
	if start < 0 {
		t.Fatal("app.js 里没有 bootKb：知识中心页的逻辑不见了")
	}
	end := strings.Index(js[start:], "// ---------------------------------------------------------------- 页面：为什么文本框")
	if end < 0 {
		t.Fatal("找不到 bootKb 的结束边界：下面的检查会读错范围")
	}
	return js[start : start+end]
}

// TestKbSixShelvesAreTheirOwnURLs 钉住"六个库是六个地址"。
//
// 这是用户直接提的那个要求：知识中心左侧要有二级目录，每个库单独成一项。判据不是"页面上有
// 六个可点的东西"，而是 **pages.go 里真的有六个地址**且都由 kb.html 承载、app.js 的二级目录
// 表与之一一对应。把库塞回 /kb?kind=… 会让这条测试红。
func TestKbSixShelvesAreTheirOwnURLs(t *testing.T) {
	if len(kbPages) != len(kbShelves) {
		t.Fatalf("pages.go 声明了 %d 个书架地址，want %d", len(kbPages), len(kbShelves))
	}
	pages := pageSources(t)
	js := pages["app.js"]

	for _, shelf := range kbShelves {
		url := "/kb/" + shelf.id
		if name, ok := kbPages[url]; !ok {
			t.Errorf("pages.go 没有 %s：每个库都该有自己的地址", url)
		} else if name != "kb.html" {
			t.Errorf("%s 用的是 %s：六个书架应当共用一份页面文件，否则同一份布局有六个副本可漂", url, name)
		}
		if !strings.Contains(js, "'"+shelf.id+"', '"+shelf.label+"'") {
			t.Errorf("app.js 的 KB_SHELVES 里没有 %s（%s）", shelf.id, shelf.label)
		}
	}
	// 六个书架的地址必须真的进了 pageFiles（守卫与路由共用一份清单）。
	for _, shelf := range kbShelves {
		if _, ok := pageFiles["/kb/"+shelf.id]; !ok {
			t.Errorf("pageFiles 里没有 /kb/%s：新页面不会自动进入页面守卫", shelf.id)
		}
	}
	// 总览仍在 /kb 上（不是 /kb/all 之类）。
	if kbPages["/kb"] != "" {
		t.Error("/kb 不该在 kbPages 里：它由 globalPages 承载，是这一层的落点")
	}
}

// TestKbRailHasSecondLevel 钉住左栏确实画了二级目录，并且只在知识中心这一层里画。
func TestKbRailHasSecondLevel(t *testing.T) {
	pages := pageSources(t)
	js := pages["app.js"]

	if !strings.Contains(js, "function railSubList()") {
		t.Fatal("app.js 没有 railSubList：左栏没有二级目录")
	}
	if !strings.Contains(js, "kbSectionActive()") {
		t.Error("renderRail 没有用 kbSectionActive 判断是否展开二级目录：六个书架会出现在别的页面上")
	}
	if !strings.Contains(js, "if (page.path === '/kb' && kbSectionActive())") {
		t.Error("renderRail 没有把二级目录挂在 /kb 这一项下面")
	}
	// 二级目录的每一项都要有真实地址，不能是 href="#" 的摆设。
	if !strings.Contains(js, "a.href = '/kb/' + id;") {
		t.Error("railSubList 没有给每一项真实地址")
	}
	if !strings.Contains(js, "aria-current") {
		t.Error("二级目录没有标记当前项（aria-current）")
	}
}

// TestKbShelfComesFromTheURL 钉住"在哪个书架"只从地址读。
//
// 书架是"我在哪"，不是页面上一个筛选器状态：存进 JS 变量，刷新、后退、贴链接之后就与地址栏
// 说的不一致，而界面会继续按变量画——这是这一版在项目层修过的同一个错误。
func TestKbShelfComesFromTheURL(t *testing.T) {
	js := pageSources(t)["app.js"]
	if !strings.Contains(js, "function kbShelf()") {
		t.Fatal("app.js 没有 kbShelf：书架不是从地址解析的")
	}
	block := kbBootBlock(t, js)
	if !strings.Contains(block, "const shelf = kbShelf();") {
		t.Error("bootKb 没有从地址读当前书架")
	}
	// 两种形态由 hidden 切换，而不是靠两个不同的页面文件。
	for _, want := range []string{"$('kb-overview'), !isShelf", "$('kb-list'), isShelf"} {
		if !strings.Contains(block, want) {
			t.Errorf("bootKb 没有按地址切换区块：缺 %q", want)
		}
	}
}

// TestKbOverviewIsRealContent 钉住总览页是有内容的一层，不是一个空壳。
//
// "一个界面太水" 是用户对这一页的原话。总览的判据：六张卡、每张卡有名字/条数/说明/条目预览，
// 而且卡片是真的链接到 /kb/<kind>。
func TestKbOverviewIsRealContent(t *testing.T) {
	src := pageSources(t)["kb.html"]
	for _, want := range []string{`id="kb-overview"`, `id="kb-cards"`, `id="kb-shelf-tools"`, `id="kb-list"`} {
		if !strings.Contains(src, want) {
			t.Errorf("kb.html 缺少 %s", want)
		}
	}
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)
	for _, want := range []string{"function renderCards", "kb-card-name", "kb-card-n", "kb-card-blurb", "kb-card-list"} {
		if !strings.Contains(block, want) && !strings.Contains(js, want) {
			t.Errorf("总览卡片缺少 %q", want)
		}
	}
	if !strings.Contains(block, "card.href = '/kb/' + id;") {
		t.Error("总览卡片没有链接到各自的库")
	}
}

// TestKbPageShowsNoHandwrittenCounts 钉住"数字来自接口"。
//
// 页面上凡是计数/路径都必须是占位符，由 app.js 从 /api/kb/* 填入；源码里写死一个数字，就会变成
// "库里 0 条时页面写着 12 条"这种谎。
func TestKbPageShowsNoHandwrittenCounts(t *testing.T) {
	pages := pageSources(t)
	src := pages["kb.html"]
	js := pages["app.js"]

	if !strings.Contains(src, `id="kb-count">共 — 条`) {
		t.Error("kb.html 的总数应当是占位符「共 — 条」，等接口填")
	}
	// 左栏的六个计数也必须是占位符：railSubList 里写死数字同样会撒谎。
	if !strings.Contains(js, "const k = el('span', 'k none', '—');") {
		t.Error("二级目录的计数应当先写 —，由 /api/kb/summary 填真值")
	}
	for _, bad := range []string{"共 0 条", "共 12 条"} {
		if strings.Contains(src, bad) {
			t.Errorf("kb.html 手写了一个计数 %q：数字只能来自接口", bad)
		}
	}
}

// TestKbDetailDoesNotRenderKnowledgeAsHTML 钉住注入面。
//
// 知识正文是导入来的、不受信的文本。用 innerHTML 渲染它，等于把"导入一条知识"变成"在界面上
// 执行一段 HTML"。整个 app.js 一律 textContent，这里针对知识块再钉一次——这一块最容易被
// "正文是 Markdown，渲染一下更好看"的念头改掉。
func TestKbDetailDoesNotRenderKnowledgeAsHTML(t *testing.T) {
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)

	for _, banned := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML", "document.write"} {
		if strings.Contains(block, banned) {
			t.Errorf("bootKb 用了 %s：知识正文是导入来的不可信文本，只能 textContent", banned)
		}
	}
	if !strings.Contains(block, "pre.textContent = data.body") {
		t.Error("bootKb 没有把正文以纯文本写进 <pre>：原样显示 Markdown 源文本是这里唯一的实现")
	}
}

// TestKbPageAppliesRealFilters 钉住三个筛选维度都真的发到接口上，并且用满三条端点。
func TestKbPageAppliesRealFilters(t *testing.T) {
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)

	for _, want := range []string{"kind", "query", "include_draft", "include_old"} {
		if !strings.Contains(block, want) {
			t.Errorf("bootKb 没有把 %q 发到接口：筛选必须在服务端做", want)
		}
	}
	for _, endpoint := range []string{"/api/kb/summary", "/api/kb/entries", "/api/kb/entry"} {
		if !strings.Contains(block, endpoint) {
			t.Errorf("bootKb 没有用上 %s", endpoint)
		}
	}
	if !strings.Contains(block, "e.path") || !strings.Contains(block, "e.error") {
		t.Error("bootKb 没有把坏文件的路径与原因都显示出来")
	}
}

// TestKbShelfRouting 钉住路由行为：六个书架各自 200，走错的 /kb/<x> 是 404。
//
// 悄悄退回总览会让一个打错的地址看起来像"这个库是空的"。
func TestKbShelfRouting(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, shelf := range kbShelves {
		rec := getPath(t, srv, "/kb/"+shelf.id)
		if rec.Code != 200 {
			t.Errorf("GET /kb/%s = %d, want 200", shelf.id, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `data-page="kb"`) {
			t.Errorf("/kb/%s 返回的不是知识中心那一页", shelf.id)
		}
	}
	if rec := getPath(t, srv, "/kb"); rec.Code != 200 {
		t.Errorf("GET /kb = %d, want 200", rec.Code)
	}
	// 尾斜杠是同一页（handlePage 统一去掉尾斜杠），不是走错的书架。
	if rec := getPath(t, srv, "/kb/"); rec.Code != 200 {
		t.Errorf("GET /kb/ = %d, want 200（与 /kb 是同一页）", rec.Code)
	}
	for _, bad := range []string{"/kb/nope", "/kb/dictionary/extra"} {
		rec := getPath(t, srv, bad)
		if rec.Code != 404 {
			t.Errorf("GET %s = %d, want 404（走错的书架不该悄悄退回总览）", bad, rec.Code)
		}
	}
}

// TestKbHiddenSectionsAreReallyHidden 钉住"hidden 属性真的藏得住"。
//
// 起因是一次真实事故：值表在总览页上也画了出来。原因是 .page-fill 声明了 display:flex，
// 而 `hidden` 只是 UA 样式表里一条低优先级的 display:none —— 类选择器赢，元素照画。
// 修法是在 CSS 里对每个这样的区块写 `#id[hidden] { display:none !important }`。
//
// 这条测试守的是"名单别漏"：app.js 里那个显示/隐藏数组每加一项，CSS 里就必须有一项。
// 漏了不会报错，只会在某个页面上多出一个空表格 —— 而空表格看起来像"加载失败"，不像"不该显示"。
func TestKbHiddenSectionsAreReallyHidden(t *testing.T) {
	// 用现成的 pageSources（它读的是真的 embed FS，不是磁盘上的文件），
	// 这样"测试读的东西"和"服务发出去的东西"是同一份。
	sources := pageSources(t)
	script, style := sources["app.js"], sources["app.css"]

	// 从 app.js 的 `for (const [node, show] of [[$(...), ...], ...])` 里抠出所有 $('kb-...')。
	block := regexp.MustCompile(`(?s)for \(const \[node, show\] of \[(.*?)\]\)`).FindStringSubmatch(script)
	if block == nil {
		t.Fatal("没找到 app.js 里那个显示/隐藏数组：这条测试的锚点变了，先修测试锚点再信它的结果")
	}
	ids := regexp.MustCompile(`\$\('(kb-[a-z-]+)'\)`).FindAllStringSubmatch(block[1], -1)
	if len(ids) < 5 {
		t.Fatalf("只抠出 %d 个 id，明显不对（那个数组现在应该有 5 项以上）", len(ids))
	}

	for _, m := range ids {
		id := m[1]
		rule := "#" + id + "[hidden]"
		if !strings.Contains(style, rule) {
			t.Errorf("app.js 会切换 #%s 的 hidden，但 app.css 里没有 `%s { display:none !important }`：\n"+
				"\t这个区块自己可能声明了 display，于是 hidden 压不过它，元素照画。", id, rule)
		}
	}
}
