package httpapi

import (
	"regexp"
	"strings"
	"testing"
)

// 本文件把 V9 紫色 HUD 的**设计基准**变成机械守卫。
//
// 为什么这些要写进测试而不是只写在交付报告里：界面这一层没有浏览器可跑（零构建、无 npm），
// 能机械检查的只有源码形状；而"配色被改回浅色""外链字体悄悄加回来""状态栏高度被改掉"
// 这类回退恰好都是源码形状。设计基准是 mockups/design-reference.html：
//   - 深紫黑底 #070610 / 面板 #0f0b1c / 分割线 #221a3a · #332a55
//   - 主色紫 #b98cff / 辅色青 #40e0ff / 危险粉红 #ff4d7d
//   - 系统字体栈必须含 "Microsoft YaHei" / "PingFang SC"
//   - 46px 顶栏 / 1fr 主体 / 26px 状态栏；196px 左栏 / 1fr 中列 / 330px 右栏
//   - 页面本身不滚动，滚动只发生在面板内部
//   - 发光只给活的东西：led.run、.scan 扫描线；静态内容平涂
//   - prefers-reduced-motion 停脉动与扫描线；焦点环必须可见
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
		"--bg: #070610",
		"--panel: #0f0b1c",
		"--line: #221a3a",
		"--line-2: #332a55",
		"--amber: #b98cff",
		"--teal: #40e0ff",
		"--red: #ff4d7d",
		`"Microsoft YaHei"`,
		`"PingFang SC"`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("app.css is missing %q: the V9 tokens are the single source of the palette", want)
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
			`class="side"`,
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
	for _, want := range []string{".led.run", ".scan i"} {
		if !strings.Contains(reduced, want) {
			t.Errorf("the reduced-motion block does not stop %q: pulsing/scanline must stop", want)
		}
	}
	// 扫描线与 LED 的动画在正常模式下必须真的存在（否则"停掉"是空话）。
	if !strings.Contains(css, "animation: pulse") || !strings.Contains(css, "animation: sweep") {
		t.Error("app.css has no pulse/sweep animation: the reduced-motion rule would be vacuous")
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
// 标签是用户定的：四个汉字，两层各四条/六条。改一个字都会让这一页在别人的书签/截图里
// 变成另一样东西，所以它是数据，不是文案。
func TestHUDPageLabelsAreTheUsersFourCharacterNames(t *testing.T) {
	js := pageSources(t)["app.js"]
	for _, label := range []string{
		"项目管理", "插件管理", "模型管理", "知识中心",
		"项目概览", "目标范围", "资产侦察", "请求记录", "漏洞发现", "报告导出",
	} {
		if !strings.Contains(js, "label: '"+label+"'") {
			t.Errorf("app.js lost the nav label %q", label)
		}
	}
}
