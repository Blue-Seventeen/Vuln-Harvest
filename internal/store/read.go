package store

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// 本文件是读侧的**唯一**实现：报告渲染、MCP 的查询工具、HTTP 的列表端点都从这里取行。
//
// 以前这些行有两份来源：report 里的 LoadHosts/LoadFindings 喂报告与 MCP，而 HTTP 的两个列表
// 端点各自写自己的 SQL（不按批次过滤、把 LIMIT 200 当成总数、排序也与报告不同）。后果是可见
// 的：serve 重启一次之后界面上是两批数据、报告里只有一批，人看到三条发现、交付的报告说
// 「本批次未产出发现」。现在 SQL、范围、排序、严重度的词汇表都在这里，三条读路径没有第二份。
//
// 一条读规则也只有一份：`runID` 由调用方给（HTTP 列表用 store.LatestRunID，报告与 MCP 的默认
// 范围也是它），所以"默认读哪一批"不可能是两个答案。

// SeverityUnknown 是"库里没有严重度"的显示形态。报告、MCP、界面渲染的都是这同一个字符串。
const SeverityUnknown = "Unknown"

// rankUnknown 是认不出的严重度的权重，与显式的 "Unknown" 同档。
//
// SeverityRank 直接引用它，而不是各自写一个 0：两处各写一份字面量，改一处就会让"写着
// unknown 的行"和"认不出的行"排进不同档位，而这种偏差在报告里看不出来。
const rankUnknown = 0

// severityRank 是严重度的**显式**排序权重：数字越大越严重。
//
// 不用字符串比较，也不用库里出现的顺序：severity 是 TEXT，字典序会把 Critical 排在 High
// 后面（'C' < 'H'），而漏一个等级的权重会让排序悄悄退化成"按 id"——两者都不是
// "严重度降序"。认不出来的写法落到 rankUnknown 同一档，再按 id 升序，于是顺序永远确定。
var severityRank = map[string]int{
	"critical": 5,
	"high":     4,
	"medium":   3,
	"low":      2,
	"info":     1,
	"unknown":  rankUnknown,
}

// SeverityText 是严重度的显示形态：去掉首尾空白，空值折成 SeverityUnknown。
//
// 一个空格子读起来像"报告忘了"，而 severity 列虽然 NOT NULL、却没有枚举校验，所以"空"这件事
// 只有写法能表达。**三处读者共用这一个函数**（报告的表格、MCP 的 JSON、界面的列表）：MCP 以前
// 返回原始列、界面渲染成一个空白格，于是同一批结论在三个地方有三种样子。
func SeverityText(severity string) string {
	severity = strings.TrimSpace(severity)
	if severity == "" {
		return SeverityUnknown
	}
	return severity
}

// SeverityRank 把严重度折成权重：大小写与首尾空白不影响判定，认不出的写法与 Unknown 同档。
func SeverityRank(severity string) int {
	if w, ok := severityRank[strings.ToLower(strings.TrimSpace(severity))]; ok {
		return w
	}
	return rankUnknown
}

// HostRow 是资产概览的一行：一个 host_key 与它在本 run 下的请求数。
//
// 字段导出、并带 json 标签：这是"一个 run 的资产"的读模型，Markdown 报告与 MCP 的
// query.assets 直接用它，谁也不维护自己的镜像结构——镜像结构就是"两段 SQL 各自演化"的入口。
type HostRow struct {
	HostKey  string `json:"host_key"`
	Requests int64  `json:"requests"`
}

// FindingRow 是发现清单的一行，也是 MCP 的 query.findings 返回的形状。
//
// Severity 存的是**显示形态**（SeverityText 折过），所以三个读侧的严重度显示与排序不可能
// 各说一套。HostKey/Path 指回这条结论挂着的请求：读者必须能复核结论出自哪条报文，否则
// "可回溯"只是口号。
//
// RequestID 是**这条结论挂在哪一条请求上**，也是"两条发现看起来一样、其实来自不同的包"
// 时唯一能把它们分开的东西：path 列存的是解码后的路径，于是被捕获为 `/a%2Fb` 与 `/a/b`
// 的两条 request 会显示成同一个位置（wave 1 把它们正确地拆成了两行，报告却分不出来）。
// 有了 request id，读者可以顺着它回到库里的那一行。它的 raw_ref 在本 build 里对每一行都是
// 常量 "inline"（没有外部原文归档，见 store.RawRefInline），所以那不是一条可追的路径。
type FindingRow struct {
	ID         int64  `json:"id"`
	RequestID  int64  `json:"request_id"`
	Severity   string `json:"severity"`
	Title      string `json:"title"`
	Verdict    string `json:"verdict"`
	Analyzer   string `json:"analyzer"`
	Confidence int64  `json:"confidence"`
	HostKey    string `json:"host_key"`
	Path       string `json:"path"`
	Detail     string `json:"detail"`
}

// RequestRow 是请求列表的一行。字段名与 HTTP 列表端点的 JSON 键一致（id/method/host/path/
// status/hits/last_seen）：这个形状存在是为了让端点不用再写自己的 SELECT，而不是为了改协议。
type RequestRow struct {
	ID       int64  `json:"id"`
	Method   string `json:"method"`
	Host     string `json:"host"`
	Path     string `json:"path"`
	Status   int64  `json:"status"`
	Hits     int64  `json:"hits"`
	LastSeen string `json:"last_seen"`
}

// ListLimit 是 HTTP 列表端点一次最多显示多少行。
//
// 它不再是"没有上限"的替代品：超出的部分由 ListPage.Truncated 说出来，页面写"显示 N / 共 M"。
// 以前 LIMIT 200 被当成总数的来源，于是"还有 57 条没显示"变成了一句看不见的话。
const ListLimit = 200

// ListPage 是列表端点的响应形状：这一次显示的行、这个批次真正有多少行、以及有没有被截断。
//
// 三个数在一处算出来，是刻意的：total 与 len(Items) 如果能各算一次，迟早会出现"页面说 200
// 条、其实是 257 条"这种一句谎话——而它恰好是最容易被当成"库是空的"而忽略的那种。
type ListPage[T any] struct {
	RunID     int64 `json:"run_id"`
	Items     []T   `json:"items"`
	Total     int   `json:"total"`
	Truncated bool  `json:"truncated"`
}

// NewListPage 把已经排好序的行裁到 limit 并计算 total/truncated。
//
// 没有行时 Items 是长度 0 的切片而不是 nil：JSON 里 [] 与 null 的区别是"有，且为零"与
// "没有这个字段"，而页面对这两件事的措辞不同。
func NewListPage[T any](runID int64, rows []T, limit int) ListPage[T] {
	total := len(rows)
	items := rows
	truncated := false
	if limit > 0 && total > limit {
		items = rows[:limit]
		truncated = true
	}
	if items == nil {
		items = []T{}
	}
	return ListPage[T]{RunID: runID, Items: items, Total: total, Truncated: truncated}
}

// LoadHosts 按 host_key 分组统计一个批次的请求数，按 host_key 升序。
//
// 排序写在 SQL 里：分组的输出顺序本来就不保证，而资产表的行序必须是确定的（报告要能 diff），
// BINARY collation 的字节序就是 Go 的字节序。host_key 是分组键，所以这个顺序是**全序**。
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

// LoadFindings 读一个批次的结论并按 (严重度降序, id 升序) 排序。
//
// 报告、MCP 的 query.findings 与 HTTP 的列表端点读的是同一份行、同一份排序、同一份显示口径
// （Severity 是显示形态，见 FindingRow.Severity）。给报告加一个"只列未判定结论"的过滤，
// 就等于让 AI 看到人看不到的结论——共用这一处读入路径之后，这种事不可能悄悄发生。
//
// 比较器是**全序**（id 唯一），不依赖 sort.Slice 的稳定性，也不需要 SQL 参与排序：
// 严重度是文本，排序规则在 Go 这一层的 severityRank 里，一处定义、一处维护。
//
// 代价：行全读出来再排（不像 SQL 的 ORDER BY ... LIMIT 那样可以把上限压到库里）。这是
// "排序规则只有一份、截断必须按同一个顺序"换来的——severityRank 是 Go 的 map，SQL 排不出来。
// 所以 ListPage 的截断发生在**排序之后**，页面显示的永远是这条全序的前 N 行。
func LoadFindings(db *sql.DB, runID int64) ([]FindingRow, error) {
	rows, err := db.Query(
		`SELECT f.id, f.request_id, f.severity, f.title, f.verdict, f.analyzer, f.confidence, f.detail, r.host_key, r.path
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
		if err := rows.Scan(&f.ID, &f.RequestID, &severityInDB, &f.Title, &f.Verdict, &f.Analyzer, &f.Confidence, &f.Detail, &f.HostKey, &f.Path); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		f.Severity = SeverityText(severityInDB)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		wi, wj := SeverityRank(out[i].Severity), SeverityRank(out[j].Severity)
		if wi != wj {
			return wi > wj // 严重度降序
		}
		return out[i].ID < out[j].ID // 同一档按 id 升序
	})
	return out, nil
}

// LoadRequests 读一个批次的请求列表，按 id 降序（最近落库的在前）。
//
// 按 run_id 过滤是这一版的重点：以前那句 SELECT 没有范围条件，于是重启之后界面上是两批数据、
// 报告里只有一批。id 唯一，所以这个顺序是全序。
//
// runID == 0（库里一批都没有）时返回空集合而不是错误：一个空库在界面上是"还没有导入"，
// 不是一次读失败。调用方（HTTP 列表端点）靠 store.LatestRunID 拿到这个 0。
//
// **这是读侧的 0，与删除侧的 0 不是一件事。** 删除侧的范围是 store.Scope：它的零值是**无效**
// 范围，而"整库"只能由 store.AllScope() 构造（见 verify.go 上 Scope 的说明）。读侧的 0 是
// "没有这一批"，只读、只影响这一页；把它读成"全部"会让一个空库的列表显示整个库的行。
func LoadRequests(db *sql.DB, runID int64) ([]RequestRow, error) {
	rows, err := db.Query(
		`SELECT id, method, host_key, path, resp_status, hit_count, last_seen
		 FROM request WHERE run_id=? ORDER BY id DESC`, runID)
	if err != nil {
		return nil, fmt.Errorf("query requests of run %d: %w", runID, err)
	}
	defer rows.Close()
	out := make([]RequestRow, 0, 16)
	for rows.Next() {
		var r RequestRow
		if err := rows.Scan(&r.ID, &r.Method, &r.Host, &r.Path, &r.Status, &r.Hits, &r.LastSeen); err != nil {
			return nil, fmt.Errorf("scan request: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate requests: %w", err)
	}
	return out, nil
}
