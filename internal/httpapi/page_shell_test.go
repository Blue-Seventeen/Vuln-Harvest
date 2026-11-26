// 页面外壳不变量守卫。
//
// 背景：用户裁决「<main> 内的内容划分给模块」（docs/dev/page-boundaries.md）。
// 于是页面 HTML 被切成三段：外壳前缀（head + 顶栏 + 左栏容器）、模块区（<main> + .side）、
// 外壳后缀（关 .body 的 </div> + footer + 全部 <script>）。前缀与后缀只有集成者能改。
//
// 为什么不比 golden 哈希：实测它对两边都失效——模块在自己地盘里加一个
// <footer class="asset-card-foot"> 会让"到第一个 <footer 为止"的切分点前移（假红）；
// 而模块删掉外壳那个 </div> 反而检测不到（假绿）。而且"集成者每次改顶栏就更新 golden"
// 是常规动作，常规动作会被习惯性更新，最后只剩一个绿灯。
//
// 所以这里断言的是六条**承重不变量**，不依赖任何 baseline 文件。

package httpapi

import (
	"regexp"
	"strings"
	"testing"
)

// pageShellSplit 按 docs/dev/page-boundaries.md §1 把页面切成三段。
// 结束哨兵用 id="statusbar"（15 个文件唯一，且被 hud_test.go 钉住），不用 <footer>。
func pageShellSplit(src string) (prefix, region, suffix string, ok bool) {
	mainIdx := strings.Index(src, "<main")
	statusIdx := strings.Index(src, `id="statusbar"`)
	if mainIdx < 0 || statusIdx < 0 || mainIdx > statusIdx {
		return "", "", "", false
	}
	// 模块区 = <main …> 到 .side 的 </aside>（若存在）或 </main> 为止。
	regionEnd := -1
	if asideIdx := strings.Index(src, `<aside class="side`); asideIdx >= 0 && asideIdx > mainIdx {
		if closeIdx := strings.Index(src[asideIdx:], "</aside>"); closeIdx >= 0 {
			regionEnd = asideIdx + closeIdx + len("</aside>")
		}
	}
	if regionEnd < 0 {
		if closeIdx := strings.Index(src[mainIdx:], "</main>"); closeIdx >= 0 {
			regionEnd = mainIdx + closeIdx + len("</main>")
		}
	}
	if regionEnd < 0 || regionEnd > statusIdx {
		return "", "", "", false
	}
	// 后缀从关闭 .body 的那个 </div> 开始：模块区之后第一个 "</div>"。
	divIdx := strings.Index(src[regionEnd:], "</div>")
	if divIdx < 0 {
		return "", "", "", false
	}
	suffixStart := regionEnd + divIdx
	return src[:mainIdx], src[mainIdx:suffixStart], src[suffixStart:], true
}

// htmlCommentRe 匹配 HTML 注释。守卫检查前要先剥掉它们：
// 注释里可以合法地提到 `<script` / `<div` / `data-page=` 这些字样（比如在讲"不要写这些"），
// 那不构成违规。不剥的话，写一句说明就把自己弄红了——这种守卫最后一定会被人删掉。
var htmlCommentRe = regexp.MustCompile(`(?s)<!--.*?-->`)

// allPageNames 是全部页面 HTML，**含 404.html**（它不在 pageFiles 里，pages.go 单独用它）。
func allPageNames(t *testing.T) []string {
	t.Helper()
	sources := pageSources(t)
	names := make([]string, 0, len(sources))
	for name := range sources {
		if strings.HasSuffix(name, ".html") {
			names = append(names, name)
		}
	}
	if len(names) < 15 {
		t.Fatalf("只找到 %d 个页面 HTML，明显不对（现在有 15 个）：锚点可能失效了", len(names))
	}
	return names
}

// TestPageShellInvariants 一次性守住六条，失败信息里写明是哪条。
func TestPageShellInvariants(t *testing.T) {
	sources := pageSources(t)
	pages := allPageNames(t)

	// app.js 必须在该页任何 module-*.js 之前。
	moduleScriptRe := regexp.MustCompile(`<script src="/static/(module-[a-z]+\.js)"`)

	for _, name := range pages {
		src := sources[name]

		// 1. 恰好一个 <main class="main">、恰好一个 id="statusbar"，且 main 在前。
		if n := strings.Count(src, "<main"); n != 1 {
			t.Errorf("%s: <main 出现 %d 次（必须恰好 1 次）", name, n)
		}
		if n := strings.Count(src, `id="statusbar"`); n != 1 {
			t.Errorf("%s: id=\"statusbar\" 出现 %d 次（必须恰好 1 次）", name, n)
		}

		prefix, region, suffix, ok := pageShellSplit(src)
		if !ok {
			t.Errorf("%s: 切不出外壳三段（<main / .side / id=\"statusbar\" 结构变了）。"+
				"先看 docs/dev/page-boundaries.md §1，别改哨兵", name)
			continue
		}

		// 2. 模块区里不许出现外壳的东西（先剥注释：注释里提到这些字样是合法的说明文字）。
		regionCode := htmlCommentRe.ReplaceAllString(region, "")
		for _, banned := range []string{`id="statusbar"`, "data-page=", "<script", "<link"} {
			if strings.Contains(regionCode, banned) {
				t.Errorf("%s: 模块区里出现了外壳标记 %q —— 它属于前缀或后缀", name, banned)
			}
		}

		// 3. <div 与 </div> 数量相等。这条抓"模块把外壳的 </div> 删了/加了"。
		// 同样剥注释：注释里写 `<div` 不构成不平衡。
		srcCode := htmlCommentRe.ReplaceAllString(src, "")
		if open, close := strings.Count(srcCode, "<div"), strings.Count(srcCode, "</div>"); open != close {
			t.Errorf("%s: <div %d 个但 </div> %d 个 —— 外壳的 .body 闭合被改坏了", name, open, close)
		}

		// 4a. app.css 必须在所有 <link rel="stylesheet"> 的最前面。
		links := regexp.MustCompile(`<link rel="stylesheet" href="/static/([^"]+)"`).
			FindAllStringSubmatch(src, -1)
		if len(links) == 0 {
			t.Errorf("%s: 没有任何 <link rel=\"stylesheet\">", name)
		} else if links[0][1] != "app.css" {
			t.Errorf("%s: 第一个样式表是 %s，必须是 app.css（模块样式要在它之后才能覆盖）",
				name, links[0][1])
		}

		// 4b. data-page 必须存在（值不在这里校验：kb 的值由 kb_page_test.go 单独钉）。
		if !strings.Contains(prefix, "data-page=") {
			t.Errorf("%s: 外壳前缀里没有 data-page 属性", name)
		}

		// 4c. app.js 必须在该页任何 module-*.js 之前。
		appIdx := strings.Index(suffix, `<script src="/static/app.js"`)
		if appIdx < 0 {
			t.Errorf("%s: 后缀里没有 app.js 的 <script> —— 脚本加载顺序是承重的", name)
		} else {
			for _, m := range moduleScriptRe.FindAllStringSubmatchIndex(suffix, -1) {
				if m[0] < appIdx {
					t.Errorf("%s: %s 加载在 app.js 之前 —— 那时 window.VHK 还不存在",
						name, suffix[m[2]:m[3]])
				}
			}
		}
	}
}

// TestPageShellSplitFindsBodyClose 守 pageShellSplit 自己：模块区必须**不含**关闭 .body 的 </div>。
// 第一版把结束哨兵定成 "<footer"，结果模块区里混着外壳的 </div>；这条钉住修正后的行为。
func TestPageShellSplitFindsBodyClose(t *testing.T) {
	sources := pageSources(t)
	for _, name := range allPageNames(t) {
		src := sources[name]
		_, region, suffix, ok := pageShellSplit(src)
		if !ok {
			t.Errorf("%s: 切不出三段", name)
			continue
		}
		if strings.HasSuffix(strings.TrimSpace(htmlCommentRe.ReplaceAllString(region, "")), "</div>") {
			t.Errorf("%s: 模块区以 </div> 结尾 —— 那是外壳 .body 的闭合，应属后缀", name)
		}
		if !strings.HasPrefix(strings.TrimSpace(htmlCommentRe.ReplaceAllString(suffix, "")), "</div>") {
			t.Errorf("%s: 后缀没有以 </div> 开头（实际开头：%.40q）", name,
				strings.TrimSpace(htmlCommentRe.ReplaceAllString(suffix, "")))
		}
	}
}
