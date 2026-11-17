// 本文件把**本包自己产出的** Markdown 渲染成一份可预览的 HTML。
//
// 为什么不是引入一个 Markdown 库：唯一第三方依赖是 sqlite（spec §4 D10 与硬约束），而报告用到的
// 语法极小——标题、两级列表、表格、引用块、分隔线、行内代码与加粗。为这点语法引一个依赖，代价
// 是一次供应链与 30 MB 体积预算的讨论，收益是"预览和 GitHub 逐字节一致"——那件事本来也不是
// 本产品承诺的。
//
// # 安全边界（这是本文件最要紧的部分）
//
// 报告的每一个字都可能来自被扫目标（标题、路径、主机名、详情），所以渲染器按**白名单**工作：
//   - 只生成本文件里写死的那几个标签（h1-h6、p、ul、ol、li、table、thead、tbody、tr、th、td、
//     pre、code、strong、blockquote、hr、article）；
//   - 所有文本一律 html.EscapeString，**没有任何"原样透传"的分支**：不认内联 HTML、不认链接、
//     不认图片、不认 bare URL 自动链接。报告里的 `[x](y)` 已经是转义形态，这里也不给它机会
//     变成可点的东西——预览是给人核对内容的，不是给人点出去的；
//   - 输出因此不含 <a>、<img>、<script>、<style> 之外的任何注入面，也不含任何属性值拼接。
//
// 预览放在一个 sandbox="" 的 iframe 里显示（见 static/report.html）：即使这里的转义有缺口，
// 也拿不到父页面的 DOM。
package report

import (
	"fmt"
	"html"
	"strings"
)

// PreviewDocument 把 ExportMarkdown 的输出包成一份**自包含**的 HTML 文档。
// PreviewDocument 把 ExportMarkdown 的输出包成一份可以放进 iframe 的 HTML 文档。
//
// stylesheet 是**界面样式表的同源路径**（界面传 "/static/app.css"）：它由调用方给，因为这个包
// 不该知道 HTTP 路由长什么样。传空串（或任何不以 "/" 开头的值）就得到一份完全自包含的文档。
//
// 样式分两层，两层都写在文档里：
//   - 一层是"和应用同一套变量"：字体、字号、行高、前景/边框色全部取 app.css 的同名变量
//     （`var(--sans, …)` 这种写法带兜底值），于是预览与列表页是同一副面孔；
//   - 一层是"交付物该有的样子"：白纸、正文宽度、标题层级、表格边框、引用块。
//
// 为什么两层都要：只有链接就够了的前提是那份样式表一定加载得到；只有内联就够了的前提是不在乎
// 与应用一致。预览是给人核对内容的地方，排版坏了会让人以为报告本身有问题——所以宁可多写一份
// 兜底，也不要让"样式表没生效"变成"衬线字体的报告"。
func PreviewDocument(markdown, stylesheet string) string {
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\">")
	b.WriteString("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
	b.WriteString("<title>渗透测试报告</title>")
	if href := sameOriginStylesheet(stylesheet); href != "" {
		b.WriteString(`<link rel="stylesheet" href="` + html.EscapeString(href) + `">`)
	}
	b.WriteString("<style>")
	b.WriteString(previewCSS)
	b.WriteString("</style></head><body><article class=\"report\">")
	b.WriteString(RenderHTML(markdown))
	b.WriteString("</article></body></html>\n")
	return b.String()
}

// sameOriginStylesheet 只接受"同源路径"形态的样式表位置（以单个 "/" 开头）。
//
// 报告正文里每一个字都可能来自被扫目标，而这份文档会进 iframe；外链（http://、//host、data:、
// javascript:）在这里没有正当用途，一律忽略——预览不该有能力把页面指向别处。
func sameOriginStylesheet(href string) string {
	h := strings.TrimSpace(href)
	if !strings.HasPrefix(h, "/") || strings.HasPrefix(h, "//") {
		return ""
	}
	return h
}

// previewCSS 是预览文档自己的样式。
//
// 用长写属性（font-family / font-size / line-height）而不是 font 简写：简写里塞 var() 时，一旦
// 某一个变量没解析出来，整条声明会被丢弃，字体就退回浏览器的默认衬线体——那正是"预览看起来
// 像网页源码"的样子。长写属性各自带兜底，坏一条不会连累排版。
const previewCSS = `:root{color-scheme:light}
html{background:#fff}
body{margin:0;background:#fff;color:var(--ink,#1f2328);
font-family:var(--sans,"Segoe UI",system-ui,-apple-system,"Microsoft YaHei","PingFang SC",sans-serif);
font-size:var(--fs,13px);line-height:var(--lh,1.55);-webkit-font-smoothing:antialiased}
.report{max-width:880px;margin:0 auto;padding:24px 32px 48px}
h1{font-size:21px;line-height:1.3;margin:0 0 16px;padding-bottom:8px;border-bottom:1px solid var(--line,#d8dee4)}
h2{font-size:15px;line-height:1.4;margin:26px 0 10px;color:var(--accent,#0b5fbf)}
h3,h4,h5,h6{font-size:13px;line-height:1.4;margin:18px 0 6px}
p{margin:6px 0}
ul,ol{margin:6px 0;padding-left:22px}
li{margin:2px 0}
table{border-collapse:collapse;width:100%;margin:10px 0 16px;font-size:var(--fs-sm,12px)}
th,td{border:1px solid var(--line,#d8dee4);padding:5px 8px;text-align:left;vertical-align:top}
th{background:var(--surface-2,#f7f9fb);font-weight:600;white-space:nowrap}
tbody tr:nth-child(even) td{background:#fbfcfd}
code{font-family:var(--mono,"Cascadia Mono",Consolas,"Courier New",monospace);background:var(--surface-2,#f7f9fb);padding:0 3px;border-radius:var(--radius,3px)}
pre{background:var(--surface-2,#f7f9fb);padding:8px 10px;overflow:auto}
blockquote{margin:12px 0;padding:6px 12px;border-left:3px solid var(--line-strong,#b9c1ca);
background:var(--surface-2,#f7f9fb);color:var(--ink-soft,#57606a);font-size:var(--fs-sm,12px)}
hr{border:0;border-top:1px solid var(--line,#d8dee4);margin:16px 0}`

// RenderHTML 是渲染本体：按块解析，块内再按行内语法处理。
//
// 解析器只认"本包能产出的形状"：这不是一个通用 Markdown 实现，也不假装是。遇到不认识的写法，
// 它退化成段落（把原文显示出来），而不是丢掉——预览的职责是让人核对内容，丢字比排版难看严重。
func RenderHTML(markdown string) string {
	lines := strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n")
	var b strings.Builder
	for i := 0; i < len(lines); {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		switch {
		case trimmed == "":
			i++

		case strings.HasPrefix(trimmed, "```"):
			// 围栏代码块：内容逐字（转义后）放进 <pre>。
			i++
			var code []string
			for i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "```") {
				code = append(code, lines[i])
				i++
			}
			if i < len(lines) {
				i++ // 收尾的围栏
			}
			fmt.Fprintf(&b, "<pre><code>%s</code></pre>\n", html.EscapeString(strings.Join(code, "\n")))

		case headingLevel(trimmed) > 0:
			level := headingLevel(trimmed)
			text := strings.TrimSpace(trimmed[level:])
			fmt.Fprintf(&b, "<h%d>%s</h%d>\n", level, renderInline(text), level)
			i++

		case isTableRow(trimmed):
			var rows []string
			for i < len(lines) && isTableRow(strings.TrimSpace(lines[i])) {
				rows = append(rows, strings.TrimSpace(lines[i]))
				i++
			}
			b.WriteString(renderTable(rows))

		case strings.HasPrefix(trimmed, ">"):
			var quote []string
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">") {
				quote = append(quote, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[i]), ">")))
				i++
			}
			fmt.Fprintf(&b, "<blockquote><p>%s</p></blockquote>\n", renderInline(strings.Join(quote, " ")))

		case isListItem(trimmed):
			b.WriteString(renderList(lines, &i))

		case isRule(trimmed):
			b.WriteString("<hr>\n")
			i++

		default:
			var para []string
			for i < len(lines) && !startsBlock(strings.TrimSpace(lines[i])) && strings.TrimSpace(lines[i]) != "" {
				para = append(para, strings.TrimSpace(lines[i]))
				i++
			}
			if len(para) == 0 { // 防御：至少吃掉这一行，避免死循环
				para = append(para, trimmed)
				i++
			}
			fmt.Fprintf(&b, "<p>%s</p>\n", renderInline(strings.Join(para, " ")))
		}
	}
	return b.String()
}

// startsBlock 报告一行是不是某个块的开始（段落遇到它就要收尾）。
func startsBlock(trimmed string) bool {
	return trimmed == "" || headingLevel(trimmed) > 0 || isTableRow(trimmed) ||
		strings.HasPrefix(trimmed, ">") || strings.HasPrefix(trimmed, "```") ||
		isListItem(trimmed) || isRule(trimmed)
}

// headingLevel 返回 "#" 的个数（1..6），不是标题时返回 0。
func headingLevel(trimmed string) int {
	n := 0
	for n < len(trimmed) && trimmed[n] == '#' {
		n++
	}
	if n == 0 || n > 6 || n >= len(trimmed) || trimmed[n] != ' ' {
		return 0
	}
	return n
}

// isRule 认分隔线（--- / *** / ___，三个以上）。
func isRule(trimmed string) bool {
	if len(trimmed) < 3 {
		return false
	}
	c := trimmed[0]
	if c != '-' && c != '*' && c != '_' {
		return false
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] != c {
			return false
		}
	}
	return true
}

// isListItem 认无序（- / *）与有序（1. / 1)）列表项。`---` 是分隔线，不是列表项。
func isListItem(trimmed string) bool {
	if isRule(trimmed) {
		return false
	}
	if strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* ") {
		return true
	}
	i := 0
	for i < len(trimmed) && trimmed[i] >= '0' && trimmed[i] <= '9' {
		i++
	}
	return i > 0 && i+1 < len(trimmed) && (trimmed[i] == '.' || trimmed[i] == ')') && trimmed[i+1] == ' '
}

// renderList 连续读同一类列表项，输出一个 <ul>/<ol>。
func renderList(lines []string, i *int) string {
	ordered := !(strings.HasPrefix(strings.TrimSpace(lines[*i]), "- ") ||
		strings.HasPrefix(strings.TrimSpace(lines[*i]), "* "))
	tag := "ul"
	if ordered {
		tag = "ol"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<%s>\n", tag)
	for *i < len(lines) {
		trimmed := strings.TrimSpace(lines[*i])
		if !isListItem(trimmed) {
			break
		}
		var text string
		if ordered {
			dot := strings.IndexAny(trimmed, ".)")
			text = strings.TrimSpace(trimmed[dot+1:])
		} else {
			text = strings.TrimSpace(trimmed[2:])
		}
		fmt.Fprintf(&b, "<li>%s</li>\n", renderInline(text))
		*i++
	}
	fmt.Fprintf(&b, "</%s>\n", tag)
	return b.String()
}

// isTableRow 认 "| a | b |" 形状的一行。
func isTableRow(trimmed string) bool {
	return strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") && len(trimmed) > 2
}

// renderTable 渲染一张表：第一行是表头，第二行是分隔行（丢弃），其余是数据行。
//
// 分隔行（|---|---:|）决定对齐，而本产品的报告不用对齐语法，所以直接丢掉它——但必须**认出来**
// 再丢：把它当数据行会渲染出一行 "---" 的假数据。
func renderTable(rows []string) string {
	if len(rows) == 0 {
		return ""
	}
	var b strings.Builder
	header := splitTableRow(rows[0])
	body := rows[1:]
	if len(body) > 0 && isSeparatorRow(splitTableRow(body[0])) {
		body = body[1:]
	}
	b.WriteString("<table>\n<thead><tr>")
	for _, c := range header {
		fmt.Fprintf(&b, "<th>%s</th>", renderInline(c))
	}
	b.WriteString("</tr></thead>\n<tbody>\n")
	for _, row := range body {
		b.WriteString("<tr>")
		for _, c := range splitTableRow(row) {
			fmt.Fprintf(&b, "<td>%s</td>", renderInline(c))
		}
		b.WriteString("</tr>\n")
	}
	b.WriteString("</tbody>\n</table>\n")
	return b.String()
}

// isSeparatorRow 报告这一行是不是表头分隔行。
func isSeparatorRow(cells []string) bool {
	nonEmpty := 0
	for _, c := range cells {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		nonEmpty++
		core := strings.TrimSuffix(strings.TrimPrefix(c, ":"), ":")
		if core == "" {
			return false
		}
		for i := 0; i < len(core); i++ {
			if core[i] != '-' {
				return false
			}
		}
	}
	return nonEmpty > 0
}

// splitTableRow 按未转义的 `|` 拆一格一行。
//
// mdCell 把目标文本里的 `|` 写成 `\|`（否则一条标题能把表格撑开），所以拆的时候必须尊重
// 反斜杠：`\|` 不是分隔符。拆出来的格子里保留那个反斜杠，交给 renderInline 统一反转义。
func splitTableRow(line string) []string {
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	var (
		cells []string
		cur   strings.Builder
	)
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == '|' {
			cells = append(cells, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	cells = append(cells, strings.TrimSpace(cur.String()))
	return cells
}

// renderInline 处理行内语法：反斜杠转义、实体还原、行内代码、加粗。**没有链接。**
func renderInline(s string) string {
	s = unescapeMarkdown(s)
	// mdCell 把 `<` `>` 写成实体（避免报告被粘进 HTML 渲染器时活过来）。预览里它们该显示成
	// 字符，所以先还原、随后统一转义——顺序不能反，否则会还原出可执行的标签。
	s = strings.ReplaceAll(s, "&lt;", "<")
	s = strings.ReplaceAll(s, "&gt;", ">")

	var b strings.Builder
	for {
		open := strings.IndexByte(s, '`')
		if open < 0 {
			b.WriteString(renderBold(s))
			break
		}
		closeAt := strings.IndexByte(s[open+1:], '`')
		if closeAt < 0 { // 没有配对的反引号：当普通字符
			b.WriteString(renderBold(s))
			break
		}
		b.WriteString(renderBold(s[:open]))
		fmt.Fprintf(&b, "<code>%s</code>", html.EscapeString(s[open+1:open+1+closeAt]))
		s = s[open+1+closeAt+1:]
	}
	return b.String()
}

// renderBold 只处理 **加粗**，其余部分一律转义。
//
// 刻意不支持 *斜体*：报告不用它，而把 * 当语法会让路径里的 `*`（`/a/*.js`）显示错。
func renderBold(s string) string {
	var b strings.Builder
	for {
		open := strings.Index(s, "**")
		if open < 0 {
			b.WriteString(html.EscapeString(s))
			break
		}
		closeAt := strings.Index(s[open+2:], "**")
		if closeAt < 0 {
			b.WriteString(html.EscapeString(s))
			break
		}
		b.WriteString(html.EscapeString(s[:open]))
		fmt.Fprintf(&b, "<strong>%s</strong>", html.EscapeString(s[open+2:open+2+closeAt]))
		s = s[open+2+closeAt+2:]
	}
	return b.String()
}

// unescapeMarkdown 去掉 CommonMark 的反斜杠转义（`\:`、`\.`、`\|` …）。
//
// 报告用反斜杠去活化链接与表格分隔符；预览是给人读的，所以把它们还原成字符——这与任何
// Markdown 渲染器的显示结果一致（`\:` 显示为 `:`）。
func unescapeMarkdown(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && isASCIIPunctuation(s[i+1]) {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// isASCIIPunctuation 是 CommonMark 的可转义字符集合（ASCII 标点）。
func isASCIIPunctuation(c byte) bool {
	return (c >= '!' && c <= '/') || (c >= ':' && c <= '@') || (c >= '[' && c <= '`') || (c >= '{' && c <= '~')
}
