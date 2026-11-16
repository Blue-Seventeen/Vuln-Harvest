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
)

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
	"unknown":  0,
}

// rankUnknown 是认不出的严重度的权重，与显式的 "Unknown" 同档。
const rankUnknown = 0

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
//   - `<` `>` 换成 `&lt;` `&gt;`：报告会被粘进支持 HTML 的渲染器，原文里的标签不能活着过去；
//   - CR/LF 折成**一个**空格：多行标题在表格里会另起一行（或把表格从中间截断），在表格外
//     则会变成新的块，两种情况下报告显示的内容都和数据不一致。连续换行（含 `\r\n`）只压成
//     一个空格，否则 `\r\n` 会变成两个空格。
//
// 刻意不做的两件事：`*` `_` 之类只影响字形、不造行也不造链接，转了只会让原文多出可见噪声；
// 裸 `&` 在 Markdown 里既起不了标签也断不了表格，不转义——代价是原文里本来就写着 `&lt;`
// 的字符串会显示成 `<`，这是唯一的内容失真，且不会造成结构或脚本注入。
func mdCell(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	prevBreak := false
	for _, r := range s {
		if r == '\r' || r == '\n' {
			if !prevBreak {
				b.WriteByte(' ')
			}
			prevBreak = true
			continue
		}
		prevBreak = false
		switch r {
		case '\\', '|', '[', ']', '`':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// runRow 是报告头需要的 run 元数据。
type runRow struct {
	id        int64
	seedKind  string
	seedValue string
	startedAt string
	status    string
}

// hostRow 是资产概览的一行：一个 host_key 与它在本 run 下的请求数。
type hostRow struct {
	host     string
	requests int64
}

// findingRow 是发现清单的一行。
//
// host/path 来自这条结论挂着的 request：报告必须说明"结论出自哪条请求"，否则读者无法复核。
// 两者也是目标能影响的文本，输出时同样过 mdCell。
type findingRow struct {
	id       int64
	severity string
	title    string
	verdict  string
	analyzer string
	detail   string
	host     string
	path     string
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
	hosts, err := loadHosts(db, runID)
	if err != nil {
		return "", err
	}
	findings, err := loadFindings(db, runID)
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

// loadHosts 按 host_key 分组统计请求数。排序写在 SQL 里：分组的输出顺序本来就不保证，
// 而资产表的行序必须是确定的（报告要能 diff），BINARY collation 的字节序就是 Go 的字节序。
func loadHosts(db *sql.DB, runID int64) ([]hostRow, error) {
	rows, err := db.Query(
		`SELECT host_key, COUNT(*) FROM request WHERE run_id=? GROUP BY host_key ORDER BY host_key`, runID)
	if err != nil {
		return nil, fmt.Errorf("query hosts of run %d: %w", runID, err)
	}
	defer rows.Close()
	out := make([]hostRow, 0, 16)
	for rows.Next() {
		var h hostRow
		if err := rows.Scan(&h.host, &h.requests); err != nil {
			return nil, fmt.Errorf("scan host: %w", err)
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate hosts: %w", err)
	}
	return out, nil
}

// loadFindings 读本 run 的结论并按 (严重度降序, id 升序) 排序。
//
// 比较器是**全序**（id 唯一），不依赖 sort.Slice 的稳定性，也不需要 SQL 参与排序：
// 严重度是文本，排序规则在 Go 这一层的 severityRank 里，一处定义、一处维护。
func loadFindings(db *sql.DB, runID int64) ([]findingRow, error) {
	rows, err := db.Query(
		`SELECT f.id, f.severity, f.title, f.verdict, f.analyzer, f.detail, r.host_key, r.path
		 FROM finding f JOIN request r ON r.id = f.request_id
		 WHERE f.run_id = ?
		 ORDER BY f.id`, runID)
	if err != nil {
		return nil, fmt.Errorf("query findings of run %d: %w", runID, err)
	}
	defer rows.Close()
	out := make([]findingRow, 0, 16)
	for rows.Next() {
		var f findingRow
		if err := rows.Scan(&f.id, &f.severity, &f.title, &f.verdict, &f.analyzer, &f.detail, &f.host, &f.path); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		wi, wj := severityWeight(out[i].severity), severityWeight(out[j].severity)
		if wi != wj {
			return wi > wj // 严重度降序
		}
		return out[i].id < out[j].id // 同一档按 id 升序
	})
	return out, nil
}

// render 把已读出的数据拼成 Markdown。纯函数：不碰库、不看时钟，所以两次调用的输出必然相同。
func render(run runRow, hosts []hostRow, findings []findingRow) string {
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
			fmt.Fprintf(&sb, "| %s | %d |\n", mdCell(h.host), h.requests)
		}
	}

	sb.WriteString("\n## 发现清单\n\n")
	if len(findings) == 0 {
		sb.WriteString("本批次未产出发现。\n")
	} else {
		fmt.Fprintf(&sb, "共 %d 条发现，按严重度降序排列。\n\n", len(findings))
		sb.WriteString("| 严重度 | 标题 | 结论 | 分析器 | 位置 | 详情 |\n|---|---|---|---|---|---|\n")
		for _, f := range findings {
			fmt.Fprintf(&sb, "| %s | %s | %s | %s | %s | %s |\n",
				mdCell(severityText(f.severity)),
				mdCell(f.title),
				mdCell(f.verdict),
				mdCell(f.analyzer),
				mdCell(location(f.host, f.path)),
				mdCell(f.detail),
			)
		}
	}

	// 报告的边界要说清：工具只知道自己记下了什么。
	fmt.Fprintf(&sb, "\n> 本报告只包含批次 %d 在数据库中已有的记录；未记录的项不做推断。\n", run.id)
	return sb.String()
}

// location 拼出"这条结论出自哪条请求"：host 与 path 都是目标能影响的文本，拼接后整串交给
// mdCell（拼接不会让各自的转义失效：转义是逐字符的）。
func location(host, path string) string {
	if path == "" {
		return host
	}
	return host + path
}

// seedValueText 是种子值的显示形态。空种子（例如报告比首次导入先被请求）不能显示成一个空的
// 冒号结尾——那看起来像"目标丢失了"，而事实是"这个批次还没有种子值"。
func seedValueText(seedValue string) string {
	if strings.TrimSpace(seedValue) == "" {
		return "（未指定）"
	}
	return mdCell(seedValue)
}
