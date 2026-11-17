package httpapi

import (
	"strings"
	"testing"
)

// 本文件是 A4 的机械守卫：三张内嵌页面必须能把"空"与"失败"说成两句不同的话。
//
// 它们是纯 HTML + 极少的 JS（spec C7：零构建、无框架），所以这里没有可以在 Go 里跑的单元
// 测试——能机械检查的是**源码形状**：每一个 fetch **调用点**都在 try/catch 里、每一次响应
// 都先看 res.ok、每一条失败分支都有话说、列表页报告它**真的收到**了多少条。这比"肉眼看一遍"
// 强得多：它会在有人加第二个没包 try 的 fetch、或者把缺失的 items 折成空列表的时候变红。
//
// 它不是浏览器测试，也不假装是：真正渲染出来的行为仍要人打开页面看一次（见报告里的
// "未验证路径"）。

// unguardedFetches 返回所有**没有被 try/catch 包住**的 fetch 调用点（字节下标）。
//
// 判据是逐个调用点，而不是"文件里出现过 try 与 catch"：后者对一个页面里**第二个**没被包住的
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

	// 每一个 fetch **调用点**都必须包在 try/catch 里：一个没被 catch 的 fetch 会让页面停在
	// 上一句话上，"连接断了"与"没有数据"从此同形。
	for name, src := range pages {
		if !strings.Contains(src, "fetch(") {
			t.Errorf("%s: no fetch call at all, so there is nothing to guard (and this check is vacuous)", name)
			continue
		}
		for _, at := range unguardedFetches(src) {
			line := 1 + strings.Count(src[:at], "\n")
			t.Errorf("%s:%d has a fetch that is not inside try/catch: an unguarded fetch leaves the page "+
				"frozen on the previous message", name, line)
		}
	}

	// 探测器自己的下限：一段"第二个 fetch 没包 try"的源码必须被抓到，否则上面那句"全部包住了"
	// 只说明探测器瞎了。
	const sample = `async function a() {
  try { await fetch('/x'); } catch (e) { report(e); }
  await fetch('/y');
}`
	if got := unguardedFetches(sample); len(got) != 1 {
		t.Fatalf("the fetch guard found %d unguarded call sites in a sample with exactly one: %v", len(got), got)
	}

	// 列表页：读状态码、区分"空"与"失败"、报告实际收到的条数。
	for _, name := range []string{"requests.html", "findings.html"} {
		src := pages[name]
		for _, want := range []string{
			"res.ok",            // 非 2xx 是失败，不是"0 条"
			"加载失败",              // 失败要有话说
			"data.items.length", // 报告的条数必须来自真正收到的那一份
			"Array.isArray",     // 200 但形状不对同样是失败
			// W3-2：条数必须说"显示 N / 共 M"。data.total 来自服务端（store.NewListPage），
			// 不是 len(items)；truncated 说明列表被上限截过。少了这两个词，页面会重新把
			// 显示出来的那 N 条当成整批——那正是"LIMIT 200 当成总数"的界面版本。
			"data.total",
			"truncated",
			"共 ",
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
		// describe 必须以 total 为分母：直接拿 len(items) 当总数的写法会在这里被抓到。
		if strings.Contains(src, "'已加载 ' + data.items.length") {
			t.Errorf("%s still prints len(items) as the total", name)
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

// TestListPageMessagesSurviveARefresh 钉住一个真实的交互缺陷（复盘 item 11）。
//
// 两个消息互相覆盖：分析器列表加载失败被写进 #out，紧接着 load() 把自己的"加载中…/已加载 N 条"
// 写进同一个元素，于是那条失败消息通常一闪而过，留下的只是一个空下拉框；而分析完成的消息
// 也被 analyze() 末尾的 load() 覆盖，用户永远看不到"分析出了几条"。
//
// 判据只能到源码形状这一层（没有 JS 运行时）：
//   - 分析器列表的失败必须有自己的落点（#anerr），不写 #out；
//   - 分析结果必须在 load() 之后拼上去，而不是之前；
//   - 没有可选分析器时不要发那个注定 400 的请求。
func TestListPageMessagesSurviveARefresh(t *testing.T) {
	src := pageSources(t)["requests.html"]

	if !strings.Contains(src, `id="anerr"`) || !strings.Contains(src, "$('anerr').textContent") {
		t.Error("requests.html: the analyzer-list failure needs its own sink (#anerr); writing it to #out " +
			"means load() overwrites it in the same tick")
	}
	if strings.Contains(src, "$('out').textContent = '分析器列表加载失败") {
		t.Error("requests.html still writes the analyzer-list failure into #out, which load() overwrites")
	}
	if !strings.Contains(src, "if (analyzer === '')") {
		t.Error("requests.html posts analyzer: \"\" when the dropdown is empty, which produces an unrelated 400")
	}

	resultAt := strings.Index(src, "const resultMsg")
	loadAt := strings.Index(src, "await load();")
	composeAt := strings.Index(src, "resultMsg + ")
	if resultAt < 0 || loadAt < 0 || composeAt < 0 {
		t.Fatalf("requests.html no longer builds/refreshes/composes the analyze result (resultMsg=%d load=%d compose=%d)",
			resultAt, loadAt, composeAt)
	}
	if !(resultAt < loadAt && loadAt < composeAt) {
		t.Errorf("the analyze result must be composed **after** load() refreshes the list; otherwise "+
			"load() overwrites it and the user never sees the outcome (resultMsg=%d, await load=%d, compose=%d)",
			resultAt, loadAt, composeAt)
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
