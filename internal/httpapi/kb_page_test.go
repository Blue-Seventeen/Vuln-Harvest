// 本文件是**知识中心页面的源码级守卫**：它钉住"这一页是真的"——六个书架、筛选、列表、详情
// 都在，而且没有假按钮、没有手抄的数字、没有把导入知识渲染成 HTML 的注入面。
//
// 为什么要有这么一组"读源码"的测试：知识中心从一张"诚实空态"页变成了真页面，而页面的形状
// 是容易在后续改动里悄悄退化回去的（少一个页签、多一个 disabled 按钮、把正文塞进 innerHTML）。
// 浏览器实测由 scripts/ui-audit.mjs 负责；这里只保证"源码里不存在那几种已知的错误形状"。
package httpapi

import (
	"strings"
	"testing"
)

// kbKindsOrder 是页面里六个书架的出现顺序，与 internal/kb.Kinds 一致。
var kbKindsOrder = []string{"dictionary", "fingerprint", "vulnerability", "skill", "playbook", "tool"}

// TestKbPageIsARealPage 钉住这一页有真内容：六类页签、搜索框、状态筛选、列表、详情栏。
func TestKbPageIsARealPage(t *testing.T) {
	pages := pageSources(t)
	src := pages["kb.html"]

	for _, kind := range kbKindsOrder {
		if !strings.Contains(src, `data-kind="`+kind+`"`) {
			t.Errorf("kb.html 缺少 %q 的页签：六个书架是这一页的主结构", kind)
		}
	}
	// 页签顺序必须与 kb.Kinds 一致：书架的顺序是固定的，不该因为文件顺序而变。
	last := -1
	for _, kind := range kbKindsOrder {
		at := strings.Index(src, `data-kind="`+kind+`"`)
		if at < 0 {
			continue
		}
		if at < last {
			t.Errorf("kb.html 的页签顺序与 kb.Kinds 不一致（%s 出现得太早）", kind)
		}
		last = at
	}

	for _, want := range []string{
		`id="kb-search"`,      // 搜索
		`id="kb-status"`,      // 状态筛选
		`id="kb-rows"`,        // 列表体
		`id="kb-statusline"`,  // 状态行（显示 N / 共 M）
		`id="kb-problems"`,    // 坏文件块
		`id="kb-detail-body"`, // 详情
		`id="kb-reload"`,      // 刷新
	} {
		if !strings.Contains(src, want) {
			t.Errorf("kb.html 缺少 %s", want)
		}
	}

	// 旧的"诚实空态"内容必须消失：四张未建表的名字是内容表形状，与"文件为源"冲突。
	for _, banned := range []string{"kb_fingerprint", "kb_rule", "kb_template", "kb_wordlist", "四张缺失的表"} {
		if strings.Contains(src, banned) {
			t.Errorf("kb.html 仍然写着旧的未建表 %q：知识库以文件为源，不再按内容表描述", banned)
		}
	}

	// 灰按钮：要么能做事，要么不存在。
	if strings.Contains(src, "disabled") {
		t.Error("kb.html 里有 disabled 按钮：这一页的控件要么真的能用，要么不该出现")
	}
}

// TestKbPageShowsNoHandwrittenCounts 钉住"数字来自接口"这件事。
//
// 页面上凡是计数/路径都必须是占位符（—），由 app.js 从 /api/kb/* 填入；源码里写死一个数字，
// 就会变成"库里 0 条时页面写着 12 条"这种谎。
func TestKbPageShowsNoHandwrittenCounts(t *testing.T) {
	pages := pageSources(t)
	src := pages["kb.html"]

	if n := strings.Count(src, ">—<"); n < 7 {
		t.Errorf("kb.html 里的占位符只有 %d 个：六类计数与总数都应当是 —，等接口填", n)
	}
	for _, bad := range []string{"共 0 条", "共 12 条", "条知识</span>"} {
		if strings.Contains(src, bad) {
			t.Errorf("kb.html 手写了一个计数 %q：数字只能来自接口", bad)
		}
	}
}

// TestKbDetailDoesNotRenderKnowledgeAsHTML 钉住注入面。
//
// 知识正文是导入来的、不受信的文本。页面里用 innerHTML 渲染它，等于把"导入一条知识"变成
// "在界面上执行一段 HTML"。整个 app.js 一律 textContent，这里只针对知识相关的标识再钉一次，
// 因为这一块最容易被"正文是 Markdown，渲染一下更好看"的念头改掉。
func TestKbDetailDoesNotRenderKnowledgeAsHTML(t *testing.T) {
	pages := pageSources(t)
	js := pages["app.js"]

	if !strings.Contains(js, "async function bootKb") {
		t.Fatal("app.js 里没有 bootKb：知识中心页的逻辑不见了")
	}
	start := strings.Index(js, "async function bootKb")
	end := strings.Index(js[start:], "// ---------------------------------------------------------------- 页面：为什么文本框")
	if end < 0 {
		t.Fatal("找不到 bootKb 的结束边界：下面的检查会读错范围")
	}
	block := js[start : start+end]

	for _, banned := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML", "document.write"} {
		if strings.Contains(block, banned) {
			t.Errorf("bootKb 用了 %s：知识正文是导入来的不可信文本，只能 textContent", banned)
		}
	}
	// 正文必须以 <pre> 的 textContent 显示（Markdown 源文本），不是被渲染成 HTML。
	if !strings.Contains(block, "pre.textContent = data.body") {
		t.Error("bootKb 没有把正文以纯文本写进 <pre>：原样显示 Markdown 源文本是这里唯一的实现")
	}
}

// TestKbPageAppliesRealFilters 钉住三个筛选维度（类别 / 关键词 / 状态）都真的发到接口上。
//
// 只在页面里过滤已经拿到的那一批，是这一版在别处踩过的坑（"共 N 条"变成"显示的那几条里
// 有多少条"）。这三个参数必须进查询串。
func TestKbPageAppliesRealFilters(t *testing.T) {
	pages := pageSources(t)
	js := pages["app.js"]
	start := strings.Index(js, "async function bootKb")
	end := strings.Index(js[start:], "// ---------------------------------------------------------------- 页面：为什么文本框")
	block := js[start : start+end]

	for _, want := range []string{"kind", "query", "include_draft", "include_old"} {
		if !strings.Contains(block, want) {
			t.Errorf("bootKb 没有把 %q 发到接口：筛选必须在服务端做", want)
		}
	}
	if !strings.Contains(block, "/api/kb/summary") || !strings.Contains(block, "/api/kb/entries") ||
		!strings.Contains(block, "/api/kb/entry") {
		t.Error("bootKb 没有同时用上三条知识端点（摘要 / 列表 / 详情）")
	}
	// 坏文件必须逐个列出，不能只写"有 N 个读不动"。
	if !strings.Contains(block, "e.path") || !strings.Contains(block, "e.error") {
		t.Error("bootKb 没有把坏文件的路径与原因都显示出来")
	}
}
