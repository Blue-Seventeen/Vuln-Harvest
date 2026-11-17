// Package report 把一次 run 的数据渲染成 Markdown 报告。
//
// 这一层只读库、只出字符串：没有 HTTP、没有当前时间、没有随机量。同样的库内容导出两次必须
// 逐字节相同（报告是要能 diff 的），所以里面唯一的时间是 run.started_at——它对同一个 run
// 是常量，而不是"导出时刻"。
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
	"sort"
	"strings"
	"unicode/utf8"
)

// rankUnknown 是认不出的严重度的权重，与显式的 "Unknown" 同档。
//
// severityRank 直接引用它，而不是各自写一个 0：两处各写一份字面量，改一处就会让"写着
// unknown 的行"和"认不出的行"排进不同档位，而这种偏差在报告里看不出来。
const rankUnknown = 0

// severityRank 是严重度的**显式**排序权重：数字越大越严重。
//
// 不用字符串比较，也不用库里出现的顺序：severity 是 TEXT，字典序会把 Critical 排在 High
// 后面（'C' < 'H'），而漏一个等级的权重会让排序悄悄退化成"按 id"——两者都不是
// "严重度降序"。认不出来的写法落到 rankUnknown 同一档，按 id 升序，于是顺序永远确定。
var severityRank = map[string]int{
	"critical": 5,
	"high":     4,
	"medium":   3,
	"low":      2,
	"info":     1,
	"unknown":  rankUnknown,
}

// severityWeight 把库里的严重度折成权重：大小写与首尾空白不影响判定。
func severityWeight(severity string) int {
	if w, ok := severityRank[strings.ToLower(strings.TrimSpace(severity))]; ok {
		return w
	}
	return rankUnknown
}

// severityText 是表格里显示的严重度。库里空着就写 Unknown：一个空格子读起来像"报告忘了"，
// 而 severity 列虽然 NOT NULL、却没有枚举校验，所以"空"这件事只有写法能表达。
func severityText(severity string) string {
	severity = strings.TrimSpace(severity)
	if severity == "" {
		return "Unknown"
	}
	return severity
}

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

// HostRow 是资产概览的一行：一个 host_key 与它在本 run 下的请求数。
//
// 字段导出、并带 json 标签：这是本包对"一个 run 的资产"的读模型，两个读侧
// （Markdown 报告与 MCP 的 query.assets）直接用它，谁也不维护自己的镜像结构——镜像结构
// 就是"两段 SQL 各自演化"的入口。
type HostRow struct {
	HostKey  string `json:"host_key"`
	Requests int64  `json:"requests"`
}

// FindingRow 是发现清单的一行，也是 MCP 的 query.findings 返回的形状。
//
// Severity 存的是**显示形态**（首尾空白已去掉、空值折成 Unknown），所以两个读侧的严重度
// 排序与显示不可能各说一套。HostKey/Path 指回这条结论挂着的请求：读者必须能复核结论出自
// 哪条报文，否则"可回溯"只是口号。
//
// RequestID 是**这条结论挂在哪一条请求上**，也是"两条发现看起来一样、其实来自不同的包"
// 时唯一能把它们分开的东西：path 列存的是解码后的路径，于是被捕获为 `/a%2Fb` 与 `/a/b`
// 的两条 request 会显示成同一个位置（wave 1 把它们正确地拆成了两行，报告却分不出来）。
// 有了 request id，读者可以顺着它回到库里的那一行（以及它的 raw_ref）。
type FindingRow struct {
	ID        int64  `json:"id"`
	RequestID int64  `json:"request_id"`
	Severity  string `json:"severity"`
	Title     string `json:"title"`
	Verdict   string `json:"verdict"`
	Analyzer  string `json:"analyzer"`
	HostKey   string `json:"host_key"`
	Path      string `json:"path"`
	Detail    string `json:"detail"`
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
	hosts, err := LoadHosts(db, runID)
	if err != nil {
		return "", err
	}
	findings, err := LoadFindings(db, runID)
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

// LoadHosts 按 host_key 分组统计请求数。
//
// 导出它是因为报告不是唯一的读者：MCP 的 query.assets 必须看到同一批数字。两个读侧共用
// 这一句分组，而不是各自抄一遍——抄一遍之后，给报告加一个过滤条件（例如只统计带响应的
// 请求）就会让"AI 看到的资产"与"人看到的资产"从此不同，而这在两边都看不出异常。
//
// 排序写在 SQL 里：分组的输出顺序本来就不保证，而资产表的行序必须是确定的（报告要能 diff），
// BINARY collation 的字节序就是 Go 的字节序。
func LoadHosts(db *sql.DB, runID int64) ([]HostRow, error) {
	rows, err := db.Query(
		`SELECT host_key, COUNT(*) FROM request WHERE run_id=? GROUP BY host_key ORDER BY host_key`, runID)
	if err != nil {
		return nil, fmt.Errorf("query hosts of run %d: %w", runID, err)
	}
	defer rows.Close()
	// 预分配 len 0：空集合必须编成 []，不能是 null（"有，且为零"与"没有这个字段"是两件事）。
	out := make([]HostRow, 0, 16)
	for rows.Next() {
		var h HostRow
		if err := rows.Scan(&h.HostKey, &h.Requests); err != nil {
			return nil, fmt.Errorf("scan host: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hosts: %w", err)
	}
	return out, nil
}

// LoadFindings 读本 run 的结论并按 (严重度降序, id 升序) 排序。
//
// 与 LoadHosts 同理：报告与 MCP 的 query.findings 读的是同一份行、同一份排序、同一份显示
// 口径（见 FindingRow.Severity）。给报告加一个"只列未判定结论"的过滤，就等于让 AI 看到
// 人看不到的结论——共用这一处读入路径之后，这种事不可能悄悄发生。
//
// 比较器是**全序**（id 唯一），不依赖 sort.Slice 的稳定性，也不需要 SQL 参与排序：
// 严重度是文本，排序规则在 Go 这一层的 severityRank 里，一处定义、一处维护。
func LoadFindings(db *sql.DB, runID int64) ([]FindingRow, error) {
	rows, err := db.Query(
		`SELECT f.id, f.request_id, f.severity, f.title, f.verdict, f.analyzer, f.detail, r.host_key, r.path
		 FROM finding f JOIN request r ON r.id = f.request_id
		 WHERE f.run_id = ?
		 ORDER BY f.id`, runID)
	if err != nil {
		return nil, fmt.Errorf("query findings of run %d: %w", runID, err)
	}
	defer rows.Close()
	out := make([]FindingRow, 0, 16)
	for rows.Next() {
		var f FindingRow
		var severityInDB string
		if err := rows.Scan(&f.ID, &f.RequestID, &severityInDB, &f.Title, &f.Verdict, &f.Analyzer, &f.Detail, &f.HostKey, &f.Path); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		f.Severity = severityText(severityInDB)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		wi, wj := severityWeight(out[i].Severity), severityWeight(out[j].Severity)
		if wi != wj {
			return wi > wj // 严重度降序
		}
		return out[i].ID < out[j].ID // 同一档按 id 升序
	})
	return out, nil
}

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
// 这一格里唯一能区分"哪一包"的东西，读者可以顺着它回到库里那一行（进而回到 raw_ref）。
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
