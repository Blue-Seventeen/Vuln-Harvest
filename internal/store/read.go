package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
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

// severityLabel 是严重度的**中文显示形态**。键与 severityRank 一样是英文枚举（库里的值），
// 值是界面与报告上给人看的字。
//
// 为什么标签在这里、而不是在 CSS 或页面里：界面有三处要显示严重度（发现列表、抽屉、报告），
// 报告又由 Go 渲染。三处各写一份映射，迟早会出现"报告写高危、界面写 High"这种同一批结论两种
// 叫法。库里的枚举不动——MCP 的 JSON、既有的 finding 行、severityRank 都靠它。
var severityLabel = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
	"info":     "信息",
	"unknown":  "未知",
}

// SeverityLabel 返回严重度的中文标签；认不出的写法返回"未知"（与 SeverityRank 同档）。
func SeverityLabel(severity string) string {
	if label, ok := severityLabel[strings.ToLower(strings.TrimSpace(severity))]; ok {
		return label
	}
	return severityLabel["unknown"]
}

// verdictLabel 是判定状态的中文显示形态。
//
// 判定是**人工/AI 的判定链**（finding_event）的当前值，本版本没有任何写入者，所以恒为
// suspected。即便如此它也照实显示——"疑似"是一个真的结论状态，不是占位文案。
var verdictLabel = map[string]string{
	"suspected":      "疑似",
	"confirmed":      "已确认",
	"false_positive": "误报",
}

// VerdictLabel 返回判定状态的中文标签；认不出的写法原样返回（不编一个档）。
//
// 与 SeverityLabel 的差别是刻意的：严重度有确定的档位表（多一个档要同时改排序权重），
// 而判定值是一个开放集合——库里出现一个新值，界面该把它原样显示出来让人看见，而不是折成
// "未知"把它藏起来。
func VerdictLabel(verdict string) string {
	v := strings.TrimSpace(verdict)
	if label, ok := verdictLabel[strings.ToLower(v)]; ok {
		return label
	}
	if v == "" {
		return "未知"
	}
	return v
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
// SeverityLabel 与 VerdictLabel 是**显示标签**（中文），Severity 与 Verdict 是库里的枚举
// （英文）。两样都带着，是因为它们的读者不同：界面与报告要中文，样式与排序要英文键，
// 而 MCP 的 JSON 一直返回英文——三处读的都是这一行，不许各自再映射一次。
type FindingRow struct {
	ID            int64  `json:"id"`
	RequestID     int64  `json:"request_id"`
	Severity      string `json:"severity"`
	SeverityLabel string `json:"severity_label"`
	Title         string `json:"title"`
	Verdict       string `json:"verdict"`
	VerdictLabel  string `json:"verdict_label"`
	Analyzer      string `json:"analyzer"`
	Confidence    int64  `json:"confidence"`
	HostKey       string `json:"host_key"`
	Path          string `json:"path"`
	Detail        string `json:"detail"`
}

// decorateFinding 填上两列的显示形态。两个 loader（整批清单、单条请求）共用它，
// 于是"同一条发现在两处显示成两种叫法"不可能发生。
func decorateFinding(f *FindingRow, severityInDB string) {
	f.Severity = SeverityText(severityInDB)
	f.SeverityLabel = SeverityLabel(severityInDB)
	f.VerdictLabel = VerdictLabel(f.Verdict)
}

// RequestRow 是请求列表的一行。字段名与 HTTP 列表端点的 JSON 键一致（id/method/host/path/
// status/hits/last_seen）：这个形状存在是为了让端点不用再写自己的 SELECT，而不是为了改协议。
//
// 两个 *_text 列是**显示形态**，不是第二份数据：StatusText 把 0 折成 "—"（0 是"没抓到响应"的
// 哨兵，不是状态码），LastSeenText 把库里的 UTC 时间戳折成本地时间。库里的列原样带着，读的人
// 因此能同时看到"存的是什么"与"界面该显示什么"——上一版把这两件事都交给页面，于是"0"与
// "UTC 原样"两个缺陷要在三个页面里各修一次。
type RequestRow struct {
	ID           int64  `json:"id"`
	Method       string `json:"method"`
	Host         string `json:"host"`
	Path         string `json:"path"`
	Status       int64  `json:"status"`
	StatusText   string `json:"status_text"`
	Hits         int64  `json:"hits"`
	LastSeen     string `json:"last_seen"`
	LastSeenText string `json:"last_seen_text"`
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
		decorateFinding(&f, severityInDB)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	sortFindings(out)
	return out, nil
}

// sortFindings 是发现的**唯一**排序：严重度降序，同档按 id 升序。
//
// 它被 LoadFindings（批次清单）与 LoadFindingsOfRequest（一条请求的结论）共用，因为界面上
// 这两处会把同一批结论显示两次（发现页一行、抽屉里一行）。两处各写一个比较器的话，"同一条
// 发现在两个地方排第几"会慢慢分叉，而分叉之后没有任何东西会红。
//
// 比较器是**全序**（id 唯一），不依赖 sort.Slice 的稳定性。
func sortFindings(rows []FindingRow) {
	sort.Slice(rows, func(i, j int) bool {
		wi, wj := SeverityRank(rows[i].Severity), SeverityRank(rows[j].Severity)
		if wi != wj {
			return wi > wj // 严重度降序
		}
		return rows[i].ID < rows[j].ID // 同一档按 id 升序
	})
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
	return loadRequests(db, runID, "")
}

// LoadRequestsOfHost 与 LoadRequests 是**同一条语句**，只多一个 host_key 条件。
//
// 资产侦察页每一行的"看这台的请求"落到 /requests?host=…，它需要的是"这一批里这台主机的请求"。
// 用一条独立的 SELECT 也能做到，但那样两处的列、排序、显示形态会各演化一份——这个包的全部
// 读侧纪律就是"同一件事只有一处实现"，所以这里只有一个共用的 loader，两个入口。
//
// host 为空串时等价于不过滤（调用方不该用它来表达"所有主机"，那是 LoadRequests 的语义）。
func LoadRequestsOfHost(db *sql.DB, runID int64, host string) ([]RequestRow, error) {
	if host == "" {
		return LoadRequests(db, runID)
	}
	return loadRequests(db, runID, host)
}

// loadRequests 是上面两个入口的实现；host 非空时按 host_key 精确过滤（host_key 是归一化后的
// 聚合键，比较它就是按 BINARY collation 比较字节）。
func loadRequests(db *sql.DB, runID int64, host string) ([]RequestRow, error) {
	query := `SELECT id, method, host_key, path, resp_status, hit_count, last_seen
		 FROM request WHERE run_id=?`
	args := []any{runID}
	if host != "" {
		query += ` AND host_key=?`
		args = append(args, host)
	}
	query += ` ORDER BY id DESC`
	rows, err := db.Query(query, args...)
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
		r.StatusText = StatusText(r.Status)
		r.LastSeenText = LocalTimeText(r.LastSeen)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate requests: %w", err)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// 界面读模型：项目、批次、请求详情、以及两处"0 与空不是一回事"的显示形态。
//
// 与上面的 loader 一样，这些函数**只读**而且只有一份实现：界面上的列表、详情抽屉、范围条
// 都从这里取行，报告与 MCP 用的是同一批表上的另一组 loader。任何"页面自己拼一段 SQL"的写法
// 都会让同一批数据在两个出口给出不同答案——那正是本文件开头说的那件事。
// ---------------------------------------------------------------------------

// StatusText 是 HTTP 状态码的显示形态：0 表示**没有抓到响应**，显示成 "—"。
//
// 0 不是状态码（HTTP 没有 0 号状态，schema 里 0 是"这次观测没抓到响应"的哨兵），把它原样
// 打出来会被读成一个真的状态码 "0"。这与 SeverityText 是同一类函数：显示形态只在一处定义，
// 列表、详情抽屉、MCP 的 JSON 都用它，谁也不许自己写一遍 String(int)。
func StatusText(status int64) string {
	if status == 0 {
		return "—"
	}
	return strconv.FormatInt(status, 10)
}

// LocalTimeText 把库里的 UTC 时间戳（RFC3339，见 now()）折成本地时间 "2006-01-02 15:04"。
//
// **库里仍然存 UTC**：时间列是 TEXT，同一格式的 UTC 串按字典序比较即等于按时间比较（报告要能
// diff），所以显示层的折算是只读的、发生在读出来之后。以前界面把这一格原样打出来，操作者读到
// 的是比本地时间早八小时的时刻，而"这条请求是什么时候抓的"恰恰是取证里最常被问的那一格。
//
// 解析失败时**原样返回**：一个认不出的时间戳不该被显示成一个看起来正常的时刻（那会让人以为
// 数据是好的），也不该显示成空（那会让人以为没记录）。
func LocalTimeText(utc string) string {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(utc))
	if err != nil {
		return utc
	}
	return t.In(time.Local).Format("2006-01-02 15:04")
}

// LocalDateText 与 LocalTimeText 同一条规则，只到日：批次下拉里的"第 N 批 · 日期"用它。
func LocalDateText(utc string) string {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(utc))
	if err != nil {
		return utc
	}
	return t.In(time.Local).Format("2006-01-02")
}

// ProjectRow 是一个项目在界面上的样子。
//
// Batches 是它的采集批次数：一个项目下什么都没有时，这个 0 是真的 0（项目刚建出来），
// 而不是"没查"。
type ProjectRow struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Status        string `json:"status"`
	CreatedAt     string `json:"created_at"`
	CreatedAtText string `json:"created_at_text"`
	Notes         string `json:"notes"`
	Batches       int64  `json:"batches"`
}

// LoadProjects 按 id 升序读全部项目。
func LoadProjects(db *sql.DB) ([]ProjectRow, error) {
	rows, err := db.Query(
		`SELECT p.id, p.name, p.status, p.created_at, p.notes,
		        (SELECT COUNT(*) FROM run WHERE project_id = p.id)
		 FROM project p ORDER BY p.id`)
	if err != nil {
		return nil, fmt.Errorf("query projects: %w", err)
	}
	defer rows.Close()
	out := make([]ProjectRow, 0, 4)
	for rows.Next() {
		var p ProjectRow
		if err := rows.Scan(&p.ID, &p.Name, &p.Status, &p.CreatedAt, &p.Notes, &p.Batches); err != nil {
			return nil, fmt.Errorf("scan project: %w", err)
		}
		p.CreatedAtText = LocalTimeText(p.CreatedAt)
		out = append(out, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate projects: %w", err)
	}
	return out, nil
}

// LoadProjectScopeJSON 读一个项目的授权范围原文（不做任何解释）。
//
// 原样返回是刻意的：界面上的"目标范围"页要**显示这一格里到底存着什么**，包括它还是 '{}'
// 这件事。解析归 ReadAuthorization，两件事分开才能各自说清。
func LoadProjectScopeJSON(db *sql.DB, projectID int64) (string, error) {
	var scope string
	err := db.QueryRow(`SELECT scope_json FROM project WHERE id=?`, projectID).Scan(&scope)
	if err != nil {
		return "", fmt.Errorf("read scope_json of project %d: %w", projectID, err)
	}
	return scope, nil
}

// BatchRow 是一个采集批次在范围条里的样子。
//
// Seq 是**项目内的序号**（第 1 批、第 2 批……），不是 run.id：id 是全局自增的，删过批次之后
// 直接拿它当"第 N 批"会跳号。Requests 是这个批次里有多少条请求。
type BatchRow struct {
	RunID     int64  `json:"run_id"`
	Seq       int64  `json:"seq"`
	Label     string `json:"label"`
	StartedAt string `json:"started_at"`
	Status    string `json:"status"`
	Requests  int64  `json:"requests"`
}

// LoadBatches 读一个项目的全部批次，按 started_at、id 升序编号。
//
// 排序用 (started_at, id)：started_at 是秒级 UTC 文本，同一秒内可以有两个批次（两次导入），
// 所以 id 是第二个键——不然"第几批"会随查询计划变化。编号在 Go 这一侧算：窗口函数能写，
// 但"第几批"是一个**显示**概念，和 SeverityText 一样属于这一层。
func LoadBatches(db *sql.DB, projectID int64) ([]BatchRow, error) {
	rows, err := db.Query(
		`SELECT r.id, r.started_at, r.status, (SELECT COUNT(*) FROM request WHERE run_id = r.id)
		 FROM run r WHERE r.project_id = ? ORDER BY r.started_at, r.id`, projectID)
	if err != nil {
		return nil, fmt.Errorf("query batches of project %d: %w", projectID, err)
	}
	defer rows.Close()
	out := make([]BatchRow, 0, 8)
	for rows.Next() {
		var b BatchRow
		if err := rows.Scan(&b.RunID, &b.StartedAt, &b.Status, &b.Requests); err != nil {
			return nil, fmt.Errorf("scan batch: %w", err)
		}
		out = append(out, b)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate batches: %w", err)
	}
	for i := range out {
		out[i].Seq = int64(i + 1)
		// 标签在服务端拼：序号是"项目内"的概念，日期用本地时间（见 LocalDateText）。
		// 页面只负责把 Label 放进 <option>，不再自己算一遍。
		out[i].Label = fmt.Sprintf("第 %d 批 · %s", out[i].Seq, LocalDateText(out[i].StartedAt))
	}
	return out, nil
}

// LatestRunOfProject 返回一个项目最近那一批的 id；这个项目还没有批次时返回 0。
//
// 与 LatestRunID 的关系：后者是**整库**最近一批（报告导出、MCP 的默认范围用它），前者是范围条
// 上"当前项目"的默认批次。只有一个项目的 M1 里两者通常是同一个值，但规则不同——所以是两个函数，
// 而不是给 LatestRunID 加一个"顺便按项目过滤"的参数。
func LatestRunOfProject(db *sql.DB, projectID int64) (int64, error) {
	var id int64
	err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM run WHERE project_id=?`, projectID).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("read the latest run of project %d: %w", projectID, err)
	}
	return id, nil
}

// RunBelongsToProject 报告某一批是否属于这个项目。
//
// 它守的是**跨项目读写**这件事本身：界面上点名 ?run=N 时，一个属于另一个项目的批次必须被拒
// （404），而不是"读出来的行看起来没问题"。以前这条判断只写在 handleScope 里（范围条自己的
// 一致性），列表端点完全没有它——`/api/requests?run=<B 的批次>&project=A` 会安静地返回 B 的
// 数据，而页面上写着 A 的名字。
func RunBelongsToProject(db *sql.DB, runID, projectID int64) (bool, error) {
	var one int
	err := db.QueryRow(`SELECT 1 FROM run WHERE id=? AND project_id=?`, runID, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up whether run %d belongs to project %d: %w", runID, projectID, err)
	}
	return true, nil
}

// RequestBelongsToProject 报告一条请求是否（经由它的批次）属于这个项目。
//
// 详情抽屉与单条请求的分析用得到它：`/api/requests/{id}?project=B` 里的 id 属于项目 A 时，
// 正确的回答是 404——"B 项目里没有这一条"，而不是把 A 的证据显示在 B 的页面里。
func RequestBelongsToProject(db *sql.DB, requestID, projectID int64) (bool, error) {
	var one int
	err := db.QueryRow(
		`SELECT 1 FROM request q JOIN run r ON q.run_id = r.id WHERE q.id=? AND r.project_id=?`,
		requestID, projectID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("look up whether request %d belongs to project %d: %w", requestID, projectID, err)
	}
	return true, nil
}

// Authorization 是项目授权范围的显示形态（"授权剩 N 天"）。
//
// 它只在 scope_json 里**真的写了** authorized_until 时才存在：没有这个键的项目返回 nil，
// 界面因此不显示这一格。不显示与"剩余 0 天"是两件不同的事——后者是一句断言，前者是"不知道"。
type Authorization struct {
	Until    string `json:"until"`     // YYYY-MM-DD，本地日期
	DaysLeft int    `json:"days_left"` // 负数表示已经过期；0 表示今天到期
}

// scopeAuthorizedUntil 是 scope_json 里目前唯一被解释的键。
const scopeAuthorizedUntil = "authorized_until"

// ReadAuthorization 从 scope_json 里读授权截止日。
//
// 三种结局都说得清：
//   - 没有这个键（包括 '{}'、空串）：返回 (nil, nil) —— "没有授权信息"，界面不显示；
//   - 有这个键但格式不是 YYYY-MM-DD：返回错误（这是一条坏数据，不该被静默当成"没有"）；
//   - 有且合法：返回截止日与"从 today 所在的那一天到截止日还有几天"，过期是负数。
//
// now 由调用方给：这层不看时钟，于是"同一份数据在同一秒里读两次得到同一个答案"这件事可以被
// 单元测试钉住。
func ReadAuthorization(scopeJSON string, now time.Time) (*Authorization, error) {
	trimmed := strings.TrimSpace(scopeJSON)
	if trimmed == "" || trimmed == "{}" {
		return nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &fields); err != nil {
		return nil, fmt.Errorf("project.scope_json is not a JSON object: %w", err)
	}
	raw, ok := fields[scopeAuthorizedUntil]
	if !ok {
		return nil, nil
	}
	var until string
	if err := json.Unmarshal(raw, &until); err != nil || strings.TrimSpace(until) == "" {
		return nil, fmt.Errorf("project.scope_json has %s but it is not a non-empty string", scopeAuthorizedUntil)
	}
	day, err := time.ParseInLocation("2006-01-02", strings.TrimSpace(until), now.Location())
	if err != nil {
		return nil, fmt.Errorf("project.scope_json %s=%q is not a YYYY-MM-DD date: %w",
			scopeAuthorizedUntil, until, err)
	}
	return &Authorization{Until: day.Format("2006-01-02"), DaysLeft: daysBetween(now, day)}, nil
}

// daysBetween 返回从 now 所在的那一天到 day 所在的那一天相差几个日历日（可能为负）。
//
// 用两个"当天零点"相减再四舍五入：直接除 24 小时的话，夏令时切换那天会差一个小时，于是
// 截断成整数就少一天——"授权剩 0 天"与"还剩 1 天"是两种完全不同的判断。
func daysBetween(now, day time.Time) int {
	y, m, d := now.In(now.Location()).Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	target := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, now.Location())
	return int(math.Round(target.Sub(today).Hours() / 24))
}

// RequestDetail 是一条请求的**全量证据**，供界面的详情抽屉使用。
//
// 六个证据列原样返回（url_raw / request_line / req_headers / req_body / resp_headers /
// resp_body），不做任何重新渲染：抽屉里给人看的就是库里那几格。体部用 *string：null 表示
// "没抓到"（BLOB 是 NULL），"" 表示"抓到了、就是空的"——这两种意思在 schema 里就是分开的
// （见 schema_v2.sql 里 resp_body 的注释），显示层不许把它们折成一个。
//
// ReqBodyIsUTF8 / RespBodyIsUTF8 说明这一格能不能当文本显示：抓到的字节可能是 GBK 或二进制，
// 严格 UTF-8 解码会把它变成 U+FFFD。false 时界面要显示字节数与"不是 UTF-8"这件事，而不是
// 一段替换字符——那会让人以为证据坏了。
type RequestDetail struct {
	ID             int64   `json:"id"`
	RunID          int64   `json:"run_id"`
	Source         string  `json:"source"`
	Method         string  `json:"method"`
	Scheme         string  `json:"scheme"`
	HostKey        string  `json:"host_key"`
	Path           string  `json:"path"`
	URLRaw         string  `json:"url_raw"`
	RequestLine    string  `json:"request_line"`
	ReqHeaders     string  `json:"req_headers"`
	ReqBody        *string `json:"req_body"`
	ReqBodyBytes   int64   `json:"req_body_bytes"`
	ReqBodyIsUTF8  bool    `json:"req_body_is_utf8"`
	RespStatus     int64   `json:"resp_status"`
	RespStatusText string  `json:"resp_status_text"`
	RespHeaders    string  `json:"resp_headers"`
	RespBody       *string `json:"resp_body"`
	RespBodyBytes  int64   `json:"resp_body_bytes"`
	RespBodyIsUTF8 bool    `json:"resp_body_is_utf8"`
	HitCount       int64   `json:"hit_count"`
	FirstSeen      string  `json:"first_seen"`
	FirstSeenText  string  `json:"first_seen_text"`
	LastSeen       string  `json:"last_seen"`
	LastSeenText   string  `json:"last_seen_text"`
	RawRef         string  `json:"raw_ref"`
}

// LoadRequestDetail 按 id 读一条请求的全部证据列；不存在时返回 sql.ErrNoRows（由调用方折成 404）。
//
// 它读的是同一张 request 表、同一批列，与 LoadRequests 的区别只在"多少列"：
// 列表只要七列，抽屉要全部。两处都不写自己的 SQL 谓词以外的东西。
func LoadRequestDetail(db *sql.DB, requestID int64) (RequestDetail, error) {
	var d RequestDetail
	// 两个体部扫进 sql.NullString：它能把 SQL NULL（没抓到）与零长 BLOB（抓到了、是空的）
	// 分开，而 string 与 []byte 都不能（前者把 NULL 读成空串，后者把空 BLOB 读成 nil）。
	var reqNull, respNull sql.NullString
	err := db.QueryRow(
		`SELECT id, run_id, source, method, scheme, host_key, path, url_raw, request_line,
		        req_headers, req_body, resp_status, resp_headers, resp_body,
		        hit_count, first_seen, last_seen, raw_ref
		 FROM request WHERE id=?`, requestID,
	).Scan(&d.ID, &d.RunID, &d.Source, &d.Method, &d.Scheme, &d.HostKey, &d.Path, &d.URLRaw,
		&d.RequestLine, &d.ReqHeaders, &reqNull, &d.RespStatus, &d.RespHeaders, &respNull,
		&d.HitCount, &d.FirstSeen, &d.LastSeen, &d.RawRef)
	if err != nil {
		return RequestDetail{}, fmt.Errorf("load request %d: %w", requestID, err)
	}
	if reqNull.Valid {
		text := reqNull.String
		d.ReqBody = &text
		d.ReqBodyBytes = int64(len(text))
		d.ReqBodyIsUTF8 = utf8.ValidString(text)
	}
	if respNull.Valid {
		text := respNull.String
		d.RespBody = &text
		d.RespBodyBytes = int64(len(text))
		d.RespBodyIsUTF8 = utf8.ValidString(text)
	}
	d.RespStatusText = StatusText(d.RespStatus)
	d.FirstSeenText = LocalTimeText(d.FirstSeen)
	d.LastSeenText = LocalTimeText(d.LastSeen)
	return d, nil
}

// LoadFindingsOfRequest 读挂在某一条请求上的全部发现，排序与 LoadFindings 相同。
//
// 抽屉里"这条请求产生了什么结论"与发现页的清单必须是同一份行：同一份 SQL 列、同一个
// sortFindings。它不按 run 过滤——request_id 已经是全序里的唯一一行。
func LoadFindingsOfRequest(db *sql.DB, requestID int64) ([]FindingRow, error) {
	rows, err := db.Query(
		`SELECT f.id, f.request_id, f.severity, f.title, f.verdict, f.analyzer, f.confidence, f.detail, r.host_key, r.path
		 FROM finding f JOIN request r ON r.id = f.request_id
		 WHERE f.request_id = ?
		 ORDER BY f.id`, requestID)
	if err != nil {
		return nil, fmt.Errorf("query findings of request %d: %w", requestID, err)
	}
	defer rows.Close()
	out := make([]FindingRow, 0, 4)
	for rows.Next() {
		var f FindingRow
		var severityInDB string
		if err := rows.Scan(&f.ID, &f.RequestID, &severityInDB, &f.Title, &f.Verdict, &f.Analyzer, &f.Confidence, &f.Detail, &f.HostKey, &f.Path); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		decorateFinding(&f, severityInDB)
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	sortFindings(out)
	return out, nil
}

// ---------------------------------------------------------------------------
// 批次统计：报告头的那几个数字。
//
// 它们以前**不是**算出来的，而是直接印 run 上的三列：seed_kind、seed_value、status。
// 那三列在本 build 里没有写入者——seed_kind 永远是写的 'session'，seed_value 永远是空串，
// status 永远是 schema 的默认值 'running'。报告因此印着"种子类型：session / 种子值：（未指定）/
// 批次状态：running"三句没有任何东西支撑的话。一个"看起来像状态"的常量列，比空着更糟：读的人
// 会以为它有意义。
//
// 现在报告头只说**能从行里算出来的事实**：请求数、主机数、发现数、时间范围、严重度分布。
// ---------------------------------------------------------------------------

// SeverityCount 是严重度分布的一格。
//
// 三个字段各有各的读者：Severity 是库里的枚举（样式与排序用），Label 是中文标签（显示用），
// Count 是数。SeverityLabel 与它同一份映射（见 SeverityLabel），所以报告与界面不可能各叫一套。
type SeverityCount struct {
	Severity string `json:"severity"`
	Label    string `json:"label"`
	Count    int64  `json:"count"`
}

// RunStats 是一个批次的统计事实。
//
// 两个时间都带两份：FirstSeen/LastSeen 是库里的 UTC 原值（可 diff 的证据），*Text 是本地时间
// （给人看）。时间范围为空串表示"这个批次没有请求"——不是"时间是 0"。
type RunStats struct {
	Requests      int64           `json:"requests"`
	Hosts         int64           `json:"hosts"`
	Findings      int64           `json:"findings"`
	FirstSeen     string          `json:"first_seen"`
	LastSeen      string          `json:"last_seen"`
	FirstSeenText string          `json:"first_seen_text"`
	LastSeenText  string          `json:"last_seen_text"`
	Severities    []SeverityCount `json:"severities"`
}

// LoadRunStats 算出一个批次的统计数字。
//
// 全部是聚合查询，没有一行是"再数一遍别的 loader 的结果"：报告与界面（概览页）因此读的是同一
// 组定义。严重度分布按 severityRank 降序（认不出的档与"未知"同档），同档按标签升序——与
// sortFindings 的严重度口径是同一个 map。
func LoadRunStats(db *sql.DB, runID int64) (RunStats, error) {
	var s RunStats
	var first, last sql.NullString
	if err := db.QueryRow(
		`SELECT COUNT(*), COUNT(DISTINCT host_key), COALESCE(MIN(first_seen),''), COALESCE(MAX(last_seen),'')
		 FROM request WHERE run_id=?`, runID,
	).Scan(&s.Requests, &s.Hosts, &first, &last); err != nil {
		return RunStats{}, fmt.Errorf("count requests of run %d: %w", runID, err)
	}
	s.FirstSeen, s.LastSeen = first.String, last.String
	s.FirstSeenText, s.LastSeenText = LocalTimeText(s.FirstSeen), LocalTimeText(s.LastSeen)

	if err := db.QueryRow(`SELECT COUNT(*) FROM finding WHERE run_id=?`, runID).Scan(&s.Findings); err != nil {
		return RunStats{}, fmt.Errorf("count findings of run %d: %w", runID, err)
	}

	rows, err := db.Query(`SELECT severity, COUNT(*) FROM finding WHERE run_id=? GROUP BY severity`, runID)
	if err != nil {
		return RunStats{}, fmt.Errorf("count severities of run %d: %w", runID, err)
	}
	defer rows.Close()
	counts := make([]SeverityCount, 0, 6)
	for rows.Next() {
		var raw string
		var n int64
		if err := rows.Scan(&raw, &n); err != nil {
			return RunStats{}, fmt.Errorf("scan severity count: %w", err)
		}
		counts = append(counts, SeverityCount{Severity: SeverityText(raw), Label: SeverityLabel(raw), Count: n})
	}
	if err := rows.Err(); err != nil {
		return RunStats{}, fmt.Errorf("iterate severity counts: %w", err)
	}
	sort.Slice(counts, func(i, j int) bool {
		wi, wj := SeverityRank(counts[i].Severity), SeverityRank(counts[j].Severity)
		if wi != wj {
			return wi > wj
		}
		return counts[i].Label < counts[j].Label
	})
	s.Severities = counts
	return s, nil
}
