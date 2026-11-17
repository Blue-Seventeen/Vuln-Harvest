package httpapi

import (
	"strings"
	"testing"
)

// 本文件是 A4 的机械守卫：三张内嵌页面必须能把"空"与"失败"说成两句不同的话。
//
// 它们是纯 HTML + 极少的 JS（spec C7：零构建、无框架），所以这里没有可以在 Go 里跑的单元
// 测试——能机械检查的是**源码形状**：每一次 fetch 都在 try/catch 里、每一次响应都先看
// res.ok、每一条失败分支都有话说、列表页报告它**真的收到**了多少条。这比"肉眼看一遍"
// 强得多：它会在有人把 data.items || [] 写回来的时候变红。
//
// 它不是浏览器测试，也不假装是：真正渲染出来的行为仍要人打开页面看一次（见报告里的
// "未验证路径"）。

// pageSources 读出三张内嵌页面的源码，并要求"扫到了东西"，否则这个守卫什么都不证明。
func pageSources(t *testing.T) map[string]string {
	t.Helper()
	want := []string{"index.html", "requests.html", "findings.html"}
	out := make(map[string]string, len(want))
	for _, name := range want {
		b, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			t.Fatalf("read embedded page %s: %v", name, err)
		}
		if len(b) == 0 {
			t.Fatalf("embedded page %s is empty", name)
		}
		out[name] = string(b)
	}
	if len(out) != len(want) {
		t.Fatalf("scanned %d pages, want %d", len(out), len(want))
	}
	return out
}

// TestPagesDoNotTurnFailuresIntoEmptyResults 是这条守卫的主体。
func TestPagesDoNotTurnFailuresIntoEmptyResults(t *testing.T) {
	pages := pageSources(t)

	// 每张页面都必须把 fetch 包在 try/catch 里，并且都有一句"失败"用的话：
	// 一个没被 catch 的 fetch 会让页面停在上一句话上，"连接断了"与"没有数据"从此同形。
	for name, src := range pages {
		for _, want := range []string{"try {", "catch", "fetch("} {
			if !strings.Contains(src, want) {
				t.Errorf("%s: missing %q (every fetch must be caught and every branch must speak)", name, want)
			}
		}
	}

	// 列表页：读状态码、区分"空"与"失败"、报告实际收到的条数。
	for _, name := range []string{"requests.html", "findings.html"} {
		src := pages[name]
		for _, want := range []string{
			"res.ok",            // 非 2xx 是失败，不是"0 条"
			"加载失败",              // 失败要有话说
			"data.items.length", // 报告的条数必须来自真正收到的那一份
			"Array.isArray",     // 200 但形状不对同样是失败
		} {
			if !strings.Contains(src, want) {
				t.Errorf("%s: missing %q: a list page must distinguish \"empty\" from \"failed\" in words", name, want)
			}
		}
		// 这条是原先的缺陷本身：`data.items || []` 把"响应里没有 items"和"确实 0 条"
		// 折成同一个空列表，然后打印长度。
		if strings.Contains(src, "data.items || []") {
			t.Errorf("%s still folds a malformed response into an empty list (`data.items || []`)", name)
		}
	}

	// 首页：导入的失败分支与"用了哪个解析器"都必须可见。
	index := pages["index.html"]
	for _, want := range []string{"导入失败", "data.parser", "res.ok"} {
		if !strings.Contains(index, want) {
			t.Errorf("index.html: missing %q (the page must show which parser read the input, and say why an import failed)", want)
		}
	}
	// 文本通道的有损性必须写在用户看得见的地方，而不是只写在 Go 注释里。
	if !strings.Contains(index, "resp_body_b64") {
		t.Error("index.html does not mention resp_body_b64: the page still implies the text box is byte-faithful")
	}
}

// TestPagesWriteTextNotHTML 钉住"用 textContent 而不是 innerHTML"：标题、路径、主机都来自
// 被扫目标（攻击者能影响的文本），把它们塞进 innerHTML 等于在操作者浏览器里执行目标的脚本。
func TestPagesWriteTextNotHTML(t *testing.T) {
	for name, src := range pageSources(t) {
		if strings.Contains(src, "innerHTML") {
			t.Errorf("%s uses innerHTML: every value rendered there comes from a captured packet", name)
		}
	}
}
