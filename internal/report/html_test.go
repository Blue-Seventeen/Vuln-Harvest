package report

import (
	"strings"
	"testing"
)

// 本文件钉住预览渲染器的两件事：它把报告渲染成**结构**（不是把源码塞进 <pre>），以及它
// 永远不会把目标能影响的文本变成活的标记。后者是这一层存在的上限——预览是给操作者核对内容
// 用的，任何"原样透传"的分支都会把一条被扫目标的标题变成浏览器里的脚本。

// TestPreviewRendersBlocksNotSource 覆盖报告实际用到的每一种块：预览里不许出现 Markdown 源码
// 的形状（"# "、"| --- |"、"**"），而必须出现对应的标签。
func TestPreviewRendersBlocksNotSource(t *testing.T) {
	const md = "# 渗透测试报告\n\n" +
		"- 批次 ID：7\n" +
		"- 种子值：http://example.com\n\n" +
		"## 资产概览\n\n" +
		"| 主机 | 请求数 |\n|---|---:|\n| a.example | 3 |\n| b.example | 1 |\n\n" +
		"## 发现清单\n\n" +
		"共 **2** 条发现，按严重度降序排列。\n\n" +
		"| 严重度 | 标题 |\n|---|---|\n| High | 响应体中出现私钥块 |\n\n" +
		"> 本报告只包含批次 7 在数据库中已有的记录；未记录的项不做推断。\n"
	got := RenderHTML(md)

	for _, want := range []string{
		"<h1>渗透测试报告</h1>",
		"<h2>资产概览</h2>",
		"<ul>",
		"<li>批次 ID：7</li>",
		"<table>",
		"<th>主机</th>",
		"<td>a.example</td>",
		"<strong>2</strong>",
		"<blockquote>",
		"</article>", // 不在这里，防手误——见下一条断言
	} {
		if want == "</article>" {
			continue
		}
		if !strings.Contains(got, want) {
			t.Errorf("preview is missing %q\n%s", want, got)
		}
	}
	// 源码形状必须消失：这些字符出现在预览里就说明渲染器只是把 Markdown 抄了一遍。
	for _, unwanted := range []string{"# 渗透测试报告", "| --- |", "|---|---|", "**2**", "> 本报告"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("preview still contains the markdown source %q\n%s", unwanted, got)
		}
	}
	// 表头分隔行不能被当成一行数据渲染出来。
	if strings.Contains(got, "<td>---") {
		t.Errorf("the header separator row was rendered as data:\n%s", got)
	}
	// 两行数据 + 一行表头 = 3 个 <tr>（两张表分别是 3 与 2）。
	if n := strings.Count(got, "<tr>"); n != 5 {
		t.Errorf("preview has %d rows, want 5 (3 in the asset table, 2 in the findings table)\n%s", n, got)
	}
}

// TestPreviewNeverEmitsActiveMarkup 是安全边界：报告里的标题/路径/详情都来自被扫目标。
//
// 判据是"输出里不许出现任何能执行或能点出去的东西"，而不是"某个具体 payload 被挡住了"：
// 后者的通过只说明那一个 payload 被挡住了。
func TestPreviewNeverEmitsActiveMarkup(t *testing.T) {
	md := "## 发现清单\n\n" +
		"| 严重度 | 标题 |\n|---|---|\n" +
		"| High | <script>alert(1)</script> |\n" +
		"| High | <img src=x onerror=alert(2)> |\n" +
		"| High | [点我](javascript:alert(3)) |\n" +
		"| High | http://evil.example/p 与 www.evil.example |\n" +
		"| High | \" onmouseover=\"alert(4) |\n"
	got := RenderHTML(md)

	// 判据是"输出里只有白名单标签"，而不是"某几个 payload 被挡住了"：前者对任何新的注入形状
	// 都成立，后者只证明那一个形状被挡住了。文本里的 "onerror=" 是转义后的字面量（`&lt;img
	// src=x onerror=...&gt;`），它不会被浏览器当属性——所以查的是标签名，不是关键词。
	assertOnlyAllowedTags(t, got)
	// 文本本身必须还在（转义后可见）：丢掉内容与执行它一样是失败。
	for _, want := range []string{"&lt;script&gt;alert(1)&lt;/script&gt;", "&lt;img src=x", "[点我](javascript:alert(3))"} {
		if !strings.Contains(got, want) {
			t.Errorf("preview dropped the text %q (it must be shown, escaped)\n%s", want, got)
		}
	}
}

// allowedTags 是渲染器**唯一**允许生成的标签集合。它比任何 payload 黑名单都结实：新增一个
// "原样透传"的分支时，那条分支吐出来的标签几乎一定不在这张表里。
var allowedTags = map[string]bool{
	"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
	"p": true, "ul": true, "ol": true, "li": true,
	"table": true, "thead": true, "tbody": true, "tr": true, "th": true, "td": true,
	"pre": true, "code": true, "strong": true, "blockquote": true, "hr": true,
}

// assertOnlyAllowedTags 扫出 HTML 里所有标签名，任何一个不在白名单里就失败。
//
// 它同时证明另一件事：输出里没有裸的 "<"——转义正确时，文本里的 "<" 只能是 &lt;，
// 所以每一个 "<" 都必须是一个真正的标签起始。
func assertOnlyAllowedTags(t *testing.T, html string) {
	t.Helper()
	for i := 0; i < len(html); i++ {
		if html[i] != '<' {
			continue
		}
		j := i + 1
		if j < len(html) && html[j] == '/' {
			j++
		}
		start := j
		for j < len(html) && (html[j] >= 'a' && html[j] <= 'z' || html[j] >= 'A' && html[j] <= 'Z' || html[j] >= '0' && html[j] <= '9') {
			j++
		}
		name := strings.ToLower(html[start:j])
		if name == "" || !allowedTags[name] {
			t.Fatalf("preview emitted the tag %q, which is not in the renderer's whitelist:\n%s", "<"+name, html)
		}
	}
}

// TestPreviewUnescapesTheReportsOwnEscapes 钉住预览与报告之间的那层转义是**可逆的**：
// 报告为了不断表格、不造链接而写进去的反斜杠，必须在预览里还原成人读的样子。
func TestPreviewUnescapesTheReportsOwnEscapes(t *testing.T) {
	// 这是 mdCell 处理过的形状：`|` → `\|`，`http://` → `http\://`，`www.` → `www\.`。
	md := "| 主机 | 详情 |\n|---|---|\n| a.example | x \\| y http\\://evil.example www\\.evil.example a\\@b |\n"
	got := RenderHTML(md)

	if got := strings.Count(got, "<td>"); got != 2 {
		t.Fatalf("a table cell containing an escaped pipe produced %d cells, want 2:\n%s", got, RenderHTML(md))
	}
	if !strings.Contains(got, "x | y http://evil.example www.evil.example a@b") {
		t.Fatalf("the escaped table cell did not render back to its readable form:\n%s", got)
	}
	if strings.Contains(got, "\\") {
		t.Fatalf("preview still contains a markdown backslash escape:\n%s", got)
	}
}

// TestPreviewDocumentIsSelfContained 钉住 iframe 契约的两半：**不传样式表时**文档完全自包含
// （没有脚本、没有外链、样式全在 <style> 里），并且正文真的渲染出来了。
func TestPreviewDocumentIsSelfContained(t *testing.T) {
	doc := PreviewDocument("# 渗透测试报告\n\n正文。\n", "")

	if !strings.HasPrefix(doc, "<!doctype html>") {
		t.Fatalf("the preview document must be a standalone html document, got %q", doc[:40])
	}
	if !strings.Contains(doc, "<style>") {
		t.Error("the preview document carries no <style>: an iframe srcdoc cannot borrow app.css by itself")
	}
	for _, forbidden := range []string{"<script", "src=", "href=", "@import"} {
		if strings.Contains(strings.ToLower(doc), forbidden) {
			t.Errorf("the preview document contains %q: without a stylesheet it must stay self-contained", forbidden)
		}
	}
	if !strings.Contains(doc, "<h1>渗透测试报告</h1>") || !strings.Contains(doc, "<p>正文。</p>") {
		t.Errorf("the preview document did not render its body:\n%s", doc)
	}
}

// TestPreviewDocumentCarriesItsOwnTypography 钉住"预览有自己的排版"这件事本身。
//
// 这条是给一个真实故障写的：预览曾经看上去是一页衬线字体的裸文本，读的人会以为"报告没有样式"
// ——而报告是不是"交付物"，一半取决于它看起来像不像。所以文档必须带字体族、字号、行高、
// 表格边框与标题层级，而且要用**长写属性**（简写里塞 var() 一旦有一个变量解析不出来，整条
// 声明会被丢弃，字体就退回浏览器默认的衬线体）。
func TestPreviewDocumentCarriesItsOwnTypography(t *testing.T) {
	doc := PreviewDocument("| a | b |\n|---|---|\n| 1 | 2 |\n", "")

	for _, want := range []string{
		"font-family:",
		"font-size:",
		"line-height:",
		"border-collapse:collapse",
		"h1{font-size",
		"h2{font-size",
		"max-width:880px",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("the preview stylesheet has no %q: the report would render as a bare serif page", want)
		}
	}
	// 简写写法是"变量解析失败就整条丢弃"的那个坑，钉住它不再出现。
	if strings.Contains(doc, "font:var(") || strings.Contains(doc, "font:var(--") {
		t.Error("the preview stylesheet uses the `font:` shorthand with a var(): one unresolved variable drops the whole " +
			"declaration and the document falls back to a serif face")
	}
}

// TestPreviewDocumentOnlyLinksASameOriginStylesheet 钉住唯一允许的外链形态：同源路径。
//
// 界面把 /static/app.css 传进来，于是预览与列表页共用字体与颜色；但报告正文里每一个字都可能来自
// 被扫目标，所以 http://、//host、data:、javascript: 这些形态一律忽略——预览不该有能力把页面
// 指向别处。
func TestPreviewDocumentOnlyLinksASameOriginStylesheet(t *testing.T) {
	cases := []struct {
		stylesheet string
		wantLinked bool
	}{
		{"/static/app.css", true},
		{"", false},
		{"static/app.css", false},             // 相对路径：不在约定的形态里
		{"//evil.example/x.css", false},       // 协议相对：就是外链
		{"http://evil.example/x.css", false},  // 绝对外链
		{"https://evil.example/x.css", false}, // 绝对外链
		{"javascript:alert(1)", false},        // 不是样式表
		{"/static/app.css?x=<script>", true},  // 仍然是同源路径，且被转义
	}
	for _, c := range cases {
		doc := PreviewDocument("# x\n", c.stylesheet)
		linked := strings.Contains(doc, `<link rel="stylesheet"`)
		if linked != c.wantLinked {
			t.Errorf("stylesheet %q -> linked=%v, want %v", c.stylesheet, linked, c.wantLinked)
		}
		if !c.wantLinked && (strings.Contains(doc, "href=") || strings.Contains(doc, "//evil")) {
			t.Errorf("stylesheet %q left an external reference in the document", c.stylesheet)
		}
	}
	// 允许的那一种要真的指到界面样式表，并且属性值经过转义。
	doc := PreviewDocument("# x\n", "/static/app.css?x=<script>")
	if !strings.Contains(doc, `href="/static/app.css?x=&lt;script&gt;"`) {
		t.Errorf("the allowed stylesheet href was not escaped:\n%s", doc)
	}
}

// TestExportedReportIsSafeToPreview 是端到端那一格：拿一份**真的由 ExportMarkdown 生成**的报告
// （标题与主机名都是攻击者能影响的文本）去渲染，预览里不许出现活标记。
func TestExportedReportIsSafeToPreview(t *testing.T) {
	db := newTestDBWithFixture(t)
	insertRawRequest(t, db, "<script>evil</script>|host", "/p?x=<img src=x onerror=alert(1)>")
	insertFinding(t, db, "High", "<b>标题</b> [点我](http://evil.example)", "suspected", "secret",
		"命中规则：私钥块；位置：响应体")

	md, err := ExportMarkdown(db, fixtureRunID)
	if err != nil {
		t.Fatalf("ExportMarkdown: %v", err)
	}
	got := RenderHTML(md)
	assertOnlyAllowedTags(t, got)
	if !strings.Contains(got, "&lt;script&gt;evil&lt;/script&gt;") {
		t.Errorf("the hostile host name did not survive into the preview as text:\n%s", got)
	}
}
