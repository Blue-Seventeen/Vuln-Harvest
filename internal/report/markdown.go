// Package report 把一次 run 的数据渲染成 Markdown 报告。
//
// 这一层**只渲染**：读行归 internal/store 的 loader（LoadHosts / LoadFindings），严重度的
// 词汇表（显示形态与排序权重）也归那里。报告、MCP 的查询工具与 HTTP 的列表端点是同一条读
// 路径的三个出口，所以"报告里的数字"与"界面上/AI 看到的数字"不可能因为两段 SQL 各自演化
// 而分叉——这句话由 store 的单一实现保证，不是由这里的注释保证。
//
// 本层没有 HTTP、没有当前时间、没有随机量。同样的库内容导出两次必须逐字节相同（报告是要能
// diff 的），所以里面唯一的时间是 run.started_at——它对同一个 run 是常量，而不是"导出时刻"。
//
// 报告的读者往往不是跑工具的那个人：标题、详情、路径、主机名都来自被扫目标，也就是**攻击者
// 能影响的文本**。因此每一个插值都过 mdCell（规则见其注释），没有例外。
//
// 报告只陈述库里已有的记录：不推断、不总结、不写"已清理 / 无残留 / 风险评分"这类工具没有
// 观测到、也就无法背书的东西。
package report

import (
	"database/sql"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// mdCell 把任意字符串变成表格里安全的一格。
//
// 规则（Task 8 纠正 1）：**任何目标能影响的值都必须走 mdCell，没有例外**——host_key、path、
// title、detail、analyzer、verdict、severity、seed_value 全部来自报文或目标响应。
//
//   - `\`、`|`、`[`、`]`、反引号 前各加一个反斜杠：`|` 会当场断开表格（多切出几格，甚至伪造出一行）；
//     `[文字](地址)` 会在**收报告的人**那里变成一个可点的链接——标题来自响应体，攻击者能
//     控制它，于是"导出报告"就成了钓鱼投递；`[` `]` 不加保护还会被当成任务列表/脚注的起始；
//   - 方案式自动链接（autolink literal）：`:` 后面紧跟 `//` 时在冒号前加反斜杠
//     （`http\://x`）；`www.` 前缀里的点同样加反斜杠（`www\.x`）；`@` 一律加反斜杠
//     （`a\@x`）。理由同上一条但入口不同：GFM 不需要 `[x](y)` 语法，裸的 `http://x`、
//     `www.x`、`a@x` 会被直接渲染成 `<a href>`，于是"报告里的一段目标文本"照样能让人点出去。
//     报告是交给**别人**的，不能要求收报告的人先去怀疑报告里的每一个链接。
//     这三个字符都是 ASCII 标点、都在 CommonMark 的可转义集合里，所以加反斜杠后渲染结果
//     与原文逐字符相同（`\:` 显示为 `:`、`\.` 为 `.`、`\@` 为 `@`）——列表、细节、路径
//     照常可读，变化只发生在 Markdown **源码**里；
//   - `<` `>` 换成 `&lt;` `&gt;`：报告会被粘进支持 HTML 的渲染器，原文里的标签不能活着过去；
//   - CR/LF 折成**一个**空格：多行标题在表格里会另起一行（或把表格从中间截断），在表格外
//     则会变成新的块，两种情况下报告显示的内容都和数据不一致。连续换行（含 `\r\n`）只压成
//     一个空格，否则 `\r\n` 会变成两个空格。U+2028/U+2029 一并按换行处理：它们不是
//     CommonMark 的换行，但客户端把它们归一成 `\n` 就会造出新行，代价只是压平一个空格。
//
// 刻意不做的两件事：`*` `_` 之类只影响字形、不造行也不造链接，转了只会让原文多出可见噪声；
// 裸 `&` 在 Markdown 里既起不了标签也断不了表格，不转义——代价是原文里本来就写着 `&lt;`
// 的字符串会显示成 `<`，这是唯一的内容失真，且不会造成结构或脚本注入。
func mdCell(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	prevBreak := false
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == '\r' || r == '\n' || r == '\u2028' || r == '\u2029' {
			if !prevBreak {
				b.WriteByte(' ')
			}
			prevBreak = true
			i += size
			continue
		}
		prevBreak = false
		rest := s[i+size:] // 后面那段：自动链接的两条规则要看下一个字符
		switch {
		case r == '\\', r == '|', r == '[', r == ']', r == '`', r == '@':
			// 表格分隔、链接/任务列表/脚注的起始、代码跨度，以及邮箱自动链接的 @。
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == ':' && strings.HasPrefix(rest, "//"):
			// 断在冒号上：`http://`、`ftp://`、`file://` 一并失效。
			b.WriteString(`\:`)
		case r == '.' && endsWithWWW(s[:i]):
			// 断在 www 后面那个点上。
			b.WriteString(`\.`)
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// endsWithWWW 判断这个点前面紧邻的三个字节是不是 www（大小写都算）：GFM 的自动链接把
// `www.` 开头的裸域名当成 URL，断掉这个点它就不起火。多断几个（例如 `abcwww.x`）无害——
// 转义后的渲染结果与原文相同，只是源码里多一个反斜杠。
func endsWithWWW(before string) bool {
	return len(before) >= 3 && strings.EqualFold(before[len(before)-3:], "www")
}

// runRow 是报告头需要的 run 元数据。
type runRow struct {
	id        int64
	seedKind  string
	seedValue string
	startedAt string
	status    string
}

// ExportMarkdown 生成 run 维度的 Markdown 报告。
//
// run 不存在时返回错误（里面是 sql.ErrNoRows）：导出"某个不存在的批次"没有正确答案，
// 静默返回一篇空报告会让调用方以为那个批次真的是空的。
func ExportMarkdown(db *sql.DB, runID int64) (string, error) {
	run, err := loadRun(db, runID)
	if err != nil {
		return "", err
	}
	hosts, err := store.LoadHosts(db, runID)
	if err != nil {
		return "", err
	}
	findings, err := store.LoadFindings(db, runID)
	if err != nil {
		return "", err
	}
	return render(run, hosts, findings), nil
}

func loadRun(db *sql.DB, runID int64) (runRow, error) {
	var r runRow
	err := db.QueryRow(
		`SELECT id, seed_kind, seed_value, started_at, status FROM run WHERE id=?`, runID,
	).Scan(&r.id, &r.seedKind, &r.seedValue, &r.startedAt, &r.status)
	if err != nil {
		return runRow{}, fmt.Errorf("load run %d: %w", runID, err)
	}
	return r, nil
}

// HostRow 与 FindingRow 的定义在 internal/store：它们是"一个 run 的读模型"，报告只是它的
// 一个渲染器。这里的别名让本文件的签名读起来仍是报告的语言，而不引入第二份结构体。
type (
	HostRow    = store.HostRow
	FindingRow = store.FindingRow
)

// EmptyMarkdown 是一份"库里一个采集批次都没有"时的报告。
//
// 它存在，是因为导出的调用方（HTTP 的 GET /api/report.md、MCP 的 report.export）在库里没有
// 批次时必须能**说出这件事**，而不是 404、也不是一篇假装成"这个批次是空的"的报告。写它的人
// 不能顺手先把批次建出来：一次导出不是一次采集，它不该在取证库里留下任何一行（更糟的后果是
// 一个空白批次被记住成"本进程的批次"，之后每次导入都挂到它下面，报告从此永远说"未指定"）。
//
// 每一格都写"没有"而不是留空：空格子读起来像"报告忘了"，而事实是"没有可导出的批次"。
func EmptyMarkdown() string {
	var sb strings.Builder
	sb.WriteString("# 渗透测试报告\n\n")
	sb.WriteString("- 批次 ID：无（这个数据库里还没有任何采集批次）\n")
	sb.WriteString("- 批次开始时间（UTC）：未知（没有批次）\n")
	sb.WriteString("- 种子类型：无\n")
	sb.WriteString("- 种子值：无\n")
	sb.WriteString("- 批次状态：无\n")
	sb.WriteString("\n## 资产概览\n\n")
	sb.WriteString("本批次未采集到请求。\n")
	sb.WriteString("\n## 发现清单\n\n")
	sb.WriteString("本批次未产出发现。\n")
	sb.WriteString("\n> 这份报告是在库里没有任何批次时导出的；导出动作本身不会创建批次。" +
		"导入一条请求之后再导出，这里才会有内容。\n")
	return sb.String()
}

// render 把已读出的数据拼成 Markdown。纯函数：不碰库、不看时钟，所以两次调用的输出必然相同。
func render(run runRow, hosts []HostRow, findings []FindingRow) string {
	var sb strings.Builder

	// 溯源信息只放"对一个 run 恒定"的值：导出时刻会让两次导出的字节不同，报告就没法 diff 了。
	sb.WriteString("# 渗透测试报告\n\n")
	fmt.Fprintf(&sb, "- 批次 ID：%d\n", run.id)
	fmt.Fprintf(&sb, "- 批次开始时间（UTC）：%s\n", mdCell(run.startedAt))
	fmt.Fprintf(&sb, "- 种子类型：%s\n", mdCell(run.seedKind))
	fmt.Fprintf(&sb, "- 种子值：%s\n", seedValueText(run.seedValue))
	fmt.Fprintf(&sb, "- 批次状态：%s\n", mdCell(run.status))

	sb.WriteString("\n## 资产概览\n\n")
	if len(hosts) == 0 {
		// 空表读起来像"工具忘了"，不像"确实没有"。
		sb.WriteString("本批次未采集到请求。\n")
	} else {
		sb.WriteString("| 主机 | 请求数 |\n|---|---:|\n")
		for _, h := range hosts {
			fmt.Fprintf(&sb, "| %s | %d |\n", mdCell(h.HostKey), h.Requests)
		}
	}

	sb.WriteString("\n## 发现清单\n\n")
	if len(findings) == 0 {
		sb.WriteString("本批次未产出发现。\n")
	} else {
		fmt.Fprintf(&sb, "共 %d 条发现，按严重度降序排列。\n\n", len(findings))
		sb.WriteString("| 严重度 | 标题 | 结论 | 分析器 | 位置 | 详情 |\n|---|---|---|---|---|---|\n")
		for _, f := range findings {
			// f.Severity 已经是显示形态（LoadFindings 折过），这里只做表格转义。
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(f.Severity),
				mdCell(f.Title),
				mdCell(f.Verdict),
				mdCell(f.Analyzer),
				mdCell(location(f)),
				mdCell(f.Detail),
			)
		}
	}

	// 报告的边界要说清：工具只知道自己记下了什么。
	fmt.Fprintf(&sb, "\n> 本报告只包含批次 %d 在数据库中已有的记录；未记录的项不做推断。\n", run.id)
	return sb.String()
}

// location 拼出"这条结论出自哪条请求"：host 与 path 都是目标能影响的文本，拼接后整串交给
// mdCell（拼接不会让各自的转义失效：转义是逐字符的）。
//
// 后面那个"（请求 #id）"不是装饰：path 列存的是**解码后**的路径，于是被捕获为 `/a%2Fb` 与
// `/a/b` 的两条 request（wave 1 刻意把它们拆成两行）在报告里会显示成同一个位置。请求 id 是
// 这一格里唯一能区分"哪一包"的东西，读者可以顺着它回到库里的那一行。
// （这一行没有 raw_ref 可翻：本 build 把每一行的 raw_ref 都写成常量 "inline"，见
// store.RawRefInline——它不是一条能翻到原文的路径。）
// 括号里的字符全部由本函数生成（十进制整数），不来自目标，所以不需要转义；整串仍然过 mdCell。
func location(f FindingRow) string {
	where := f.HostKey
	if f.Path != "" {
		where += f.Path
	}
	return fmt.Sprintf("%s（请求 #%d）", where, f.RequestID)
}

// seedValueText 是种子值的显示形态。空种子（例如报告比首次导入先被请求）不能显示成一个空的
// 冒号结尾——那看起来像"目标丢失了"，而事实是"这个批次还没有种子值"。
func seedValueText(seedValue string) string {
	if strings.TrimSpace(seedValue) == "" {
		return "（未指定）"
	}
	return mdCell(seedValue)
}
