package report

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// fixtureRunID 是 newTestDBWithFixture 建出来的那个 run 的 id：新库里第一条 run 就是 1。
const fixtureRunID int64 = 1

// newTestDBWithFixture 造一个库：一个 run + 一条请求（example.com /a）。
func newTestDBWithFixture(t *testing.T) *sql.DB {
	t.Helper()
	db := newTestDBWithRun(t)
	addRequest(t, db, "example.com", "/a")
	return db
}

// newTestDBWithRun 造一个只有 run（fixtureRunID）、还没有请求的库。需要"第一条请求就带恶意
// host/path"的测试用它——insertFinding 挂的正是第一条请求。
func newTestDBWithRun(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, err := store.EnsureRun(db, "url", "http://example.com"); err != nil {
		t.Fatalf("run: %v", err)
	}
	return db
}

// insertRawRequest 直接写一条 request 行。host/path 里要带表格字符时不能走 store：
// store 的写路径会校验证据形状（url_raw 必须是抓到的 target、scheme/host_key 必须已派生），
// 而它**不校验 host_key 的内容**——validateEvidence 只要求 scheme/host_key 非空，一个
// `host_key = "evil|host.example"` 的记录照样能落库（实测）。所以这条直写不是"绕过守卫"，
// 而是**构造报告这一层真正要处理的输入**：主机名与路径都来自被扫目标，报告必须自己转义。
// 报告只读这几列（run_id、host_key、path），直写是诚实的构造方式。
//
// dedup_key 带上当前行数：两条 host+path 相同的请求（解码后同形、抓到的 target 不同）在
// ux_request_dedup 下必须各有各的键，否则第二行会被唯一索引拒绝。
func insertRawRequest(t *testing.T, db *sql.DB, host, path string) int64 {
	t.Helper()
	const ts = "2026-11-16T00:00:00Z"
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request`).Scan(&n); err != nil {
		t.Fatalf("count requests: %v", err)
	}
	res, err := db.Exec(
		`INSERT INTO request(run_id, source, method, scheme, host_key, path, url_raw, dedup_key, first_seen, last_seen)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		fixtureRunID, "import", "GET", "http", host, path, "http://evil.example/a",
		fmt.Sprintf("raw-%s%s-%d", host, path, n), ts, ts,
	)
	if err != nil {
		t.Fatalf("insert raw request %q%q: %v", host, path, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("request id: %v", err)
	}
	return id
}

// addRequest 往 fixture 的 run 里再加一条请求（资产表按 host_key 分组，两个主机才看得出排序）。
func addRequest(t *testing.T, db *sql.DB, host, path string) {
	t.Helper()
	target := "http://" + host + path
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: path,
		URLRaw: httpreq.Slice([]byte(target), 0, len(target)),
	}
	if _, _, err := store.InsertOrMergeRequest(db, fixtureRunID, "import", rec, "inline"); err != nil {
		t.Fatalf("insert request %s%s: %v", host, path, err)
	}
}

// firstRequestID 返回 fixture 里那条请求的 id。
func firstRequestID(t *testing.T, db *sql.DB) int64 {
	t.Helper()
	var id int64
	if err := db.QueryRow(`SELECT id FROM request ORDER BY id LIMIT 1`).Scan(&id); err != nil {
		t.Fatalf("first request id: %v", err)
	}
	return id
}

// insertFinding 直接写一条 finding：store 目前没有对外写入函数（finding 由 pipeline 写），
// 报告是只读的，所以测试从 SQL 这一层种数据。结论挂在第一条请求上。
func insertFinding(t *testing.T, db *sql.DB, sev, title, verdict, analyzer, detail string) int64 {
	t.Helper()
	return insertFindingOn(t, db, firstRequestID(t, db), sev, title, verdict, analyzer, detail)
}

// insertFindingOn 把一条 finding 挂到指定的请求上（C4 的用例需要两条不同的请求各挂一条）。
func insertFindingOn(t *testing.T, db *sql.DB, requestID int64, sev, title, verdict, analyzer, detail string) int64 {
	t.Helper()
	res, err := db.Exec(
		`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
		 VALUES(?,?,?,?,?,?,?,?,?,?)`,
		fixtureRunID, requestID, analyzer, title, verdict, 60, sev, detail,
		"2026-11-16T00:00:00Z", "2026-11-16T00:00:00Z",
	)
	if err != nil {
		t.Fatalf("insert finding %q: %v", title, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("finding id: %v", err)
	}
	return id
}

// section 取出某个二级标题下的正文（到下一个二级标题为止）。测试按节断言，而不是在整篇里
// 找子串——否则"这句话出现在别的节里"也会让断言通过。
func section(t *testing.T, md, heading string) string {
	t.Helper()
	start := strings.Index(md, heading)
	if start < 0 {
		t.Fatalf("report has no %q heading:\n%s", heading, md)
	}
	rest := md[start+len(heading):]
	if end := strings.Index(rest, "\n## "); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// rowCount 按 "\n|" 数表格行：表头 + 分隔行 + 每条数据各占一行。
func rowCount(sec string) int { return strings.Count(sec, "\n|") }

// rowLine 返回包含 marker 的那一行（不带换行）。对"某一格"做断言必须按行取，
// 对整篇查子串会把别处的字符也算进来。
func rowLine(t *testing.T, sec, marker string) string {
	t.Helper()
	for _, line := range strings.Split(sec, "\n") {
		if strings.Contains(line, marker) {
			return line
		}
	}
	t.Fatalf("no line contains %q:\n%s", marker, sec)
	return ""
}

// unescapedCount 数一行里没有反斜杠保护的 ch：`\|` 不算 `|`，`\\` 只保护紧跟的那一个字符。
func unescapedCount(s string, ch byte) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++ // 跳过被转义的那个字符
			continue
		}
		if s[i] == ch {
			n++
		}
	}
	return n
}

// unescapedHas 判断 s 里是否**存在**一处没有反斜杠保护的 marker（多字符标记用，例如 "://"）：
// 只要有一处裸的就算有，全部被保护才算没有。
func unescapedHas(s, marker string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], marker)
		if j < 0 {
			return false
		}
		j += i
		if j == 0 || s[j-1] != '\\' {
			return true
		}
		i = j + len(marker)
	}
}

func mustExport(t *testing.T, db *sql.DB, runID int64) string {
	t.Helper()
	md, err := ExportMarkdown(db, runID)
	if err != nil {
		t.Fatalf("export run %d: %v", runID, err)
	}
	return md
}

func TestExportMarkdownContainsSections(t *testing.T) {
	db := newTestDBWithFixture(t)
	md := mustExport(t, db, fixtureRunID)
	for _, want := range []string{"# 渗透测试报告", "## 资产概览", "## 发现清单", "example.com"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

// 报告只陈述库里有的记录。任何"应该已经怎样了"的措辞都是工具在替目标背书。
func TestExportMarkdownNeverClaimsCleanupDone(t *testing.T) {
	db := newTestDBWithFixture(t)
	insertFinding(t, db, "High", "响应或请求头中出现私钥块", "suspected", "secret", "命中规则：私钥块；位置：响应体")
	md := mustExport(t, db, fixtureRunID)
	for _, forbidden := range []string{"应该已", "已清理", "无残留", "已修复", "风险评分", "风险评估得分"} {
		if strings.Contains(md, forbidden) {
			t.Fatalf("forbidden wording %q in report:\n%s", forbidden, md)
		}
	}
}

// mdCell 的规则逐条钉住：断开表格的、造出链接的、带原始 HTML 的、带换行的，都必须变形。
func TestMDCellEscapesTableDangerousCharacters(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain 文本", "plain 文本"},
		{"a|b", `a\|b`},
		{"[点我](http://evil.example)", `\[点我\](http\://evil.example)`},
		{"`cmd`", "\\`cmd\\`"},
		{`C:\temp`, `C:\\temp`},
		{"<b>x</b>", "&lt;b&gt;x&lt;/b&gt;"},
		{"a\r\nb", "a b"},
		{"a\n\nb", "a b"},
		{"a\rb", "a b"},
		// GFM 的 autolink literal：裸 URL / 裸 www 域名 / 邮箱会被直接渲染成可点的 <a href>。
		{"http://evil.example", `http\://evil.example`},
		{"https://evil.example/x", `https\://evil.example/x`},
		{"ftp://files.example", `ftp\://files.example`},
		{"www.evil.example", `www\.evil.example`},
		{"WWW.evil.example", `WWW\.evil.example`},
		{"a@evil.example", `a\@evil.example`},
		{"see http://x and www.y.example or a@z.example",
			`see http\://x and www\.y.example or a\@z.example`},
		// 不构成 autolink 的形态必须原样保留：转义不能把正常文本一起改形。
		{"time 12:30", "time 12:30"},
		{"example.com", "example.com"},
		{"user, pw", "user, pw"},
		// U+2028/U+2029 不是 CommonMark 的换行，但客户端把它们归一成 \n 就会造出新行。
		{"a\u2028b", "a b"},
		{"a\u2029b", "a b"},
		{"a\r\u2028\nb", "a b"},
	}
	for _, c := range cases {
		if got := mdCell(c.in); got != c.want {
			t.Errorf("mdCell(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 目标的响应体可以控制标题。标题里的 `|` 会断开表格，`[x](url)` 会在收报告的人那里变成
// 一个可点的链接，`<b>` 是一段能活到渲染器的原始 HTML。这里同时断言"注入没有多造出表格行"。
func TestExportMarkdownEscapesTargetControlledText(t *testing.T) {
	cleanDB := newTestDBWithFixture(t)
	insertFinding(t, cleanDB, "High", "普通标题", "suspected", "secret", "普通详情")

	nastyDB := newTestDBWithFixture(t)
	nasty := "a|b[c](http://evil.example)`<b>x</b>\\"
	insertFinding(t, nastyDB, "High", nasty, "suspected", "secret", "普通详情")

	cleanSec := section(t, mustExport(t, cleanDB, fixtureRunID), "## 发现清单")
	nastySec := section(t, mustExport(t, nastyDB, fixtureRunID), "## 发现清单")

	// 表头 + 分隔行 + 一条发现：注入的 `|` 或换行不得改变行的数量。
	if got, want := rowCount(cleanSec), 3; got != want {
		t.Fatalf("clean report findings rows = %d, want %d:\n%s", got, want, cleanSec)
	}
	if got := rowCount(nastySec); got != rowCount(cleanSec) {
		t.Fatalf("injected title changed findings row count: %d vs %d:\n%s",
			got, rowCount(cleanSec), nastySec)
	}

	row := rowLine(t, nastySec, `a\|b`)
	// 6 列 → 7 个分隔符。多出来的任何一个都是单元格里的裸 `|`（转义的那个不算分隔符）。
	if got, want := unescapedCount(row, '|'), 8; got != want {
		t.Fatalf("row has %d unescaped pipes, want %d (%d cells + 1 - the findings table now carries 置信度 as its own column):\n%s", got, want, 7, row)
	}
	for _, ch := range []byte{'[', ']', '`'} {
		if got := unescapedCount(row, ch); got != 0 {
			t.Fatalf("row has %d unescaped %q, want 0:\n%s", got, string(ch), row)
		}
	}
	if strings.Contains(nastySec, "<b>") {
		t.Fatalf("raw HTML <b> survived into the report:\n%s", nastySec)
	}
	if !strings.Contains(row, "&lt;b&gt;x&lt;/b&gt;") {
		t.Fatalf("title was not HTML-escaped as expected:\n%s", row)
	}
	if !strings.Contains(row, `\[c\](http\://evil.example)`) {
		t.Fatalf("brackets/scheme were not escaped as expected:\n%s", row)
	}
	// 标题以反斜杠结尾，转义后不能顺手把后面的单元格分隔符也吃掉。
	if !strings.Contains(row, `\\`) {
		t.Fatalf("trailing backslash was not escaped:\n%s", row)
	}
}

// GFM 的 autolink literal 会把**裸**的 `http://x`、`www.x`、`a@x` 直接渲染成可点的 <a href>，
// 不需要方括号语法。所以只转义 `[`/`]` 是不够的：收报告的人不该被要求先怀疑报告里的链接。
// 断言的是**发出去的源码**：`:://` 前面必须有反斜杠，而不是"渲染结果看起来没问题"。
func TestExportMarkdownDefangsAutolinkShapedValues(t *testing.T) {
	db := newTestDBWithFixture(t)
	insertFinding(t, db, "High", "响应里出现 http://evil.example/via", "suspected", "secret",
		"线索：www.evil.example 或者 a@evil.example")
	sec := section(t, mustExport(t, db, fixtureRunID), "## 发现清单")

	// 行用"去掉方案也还在"的标记定位：定位词自己不能依赖被修的那一处，否则规则一坏，
	// 测试会死在"找不到行"上，而不是死在那条安全断言上。
	row := rowLine(t, sec, "evil.example/via")
	if unescapedHas(row, "://") {
		t.Fatalf("the row still contains an unescaped :// (autolink would fire):\n%s", row)
	}
	if !strings.Contains(row, `http\://evil.example/via`) {
		t.Fatalf("the emitted source should carry http\\://evil.example/via:\n%s", row)
	}
	if unescapedHas(sec, "www.") {
		t.Fatalf("the section still contains an unescaped www. (autolink would fire):\n%s", sec)
	}
	if !strings.Contains(sec, `www\.evil.example`) {
		t.Fatalf("www. prefix was not defanged:\n%s", sec)
	}
	if unescapedHas(sec, "@") {
		t.Fatalf("the section still contains an unescaped @ (email autolink would fire):\n%s", sec)
	}
	if !strings.Contains(sec, `a\@evil.example`) {
		t.Fatalf("@ was not defanged:\n%s", sec)
	}
	// 三条新规则不能顺手破坏表格结构。
	if got := unescapedCount(row, '|'); got != 8 {
		t.Fatalf("row has %d unescaped pipes, want 8 (7 cells + 1):\n%s", got, row)
	}
}

// "没有例外"这条不变式之前只被 title/detail 钉住：analyzer、verdict、host、path 的 fixture 全是
// 良民，所以把 mdCell 从 f.analyzer / f.verdict / location(...) 上摘掉，套件依然全绿。
// 这里让一行里的**四列同时恶意**，任何一处漏转义都会让"零个未转义字符"的断言当场变红。
func TestExportMarkdownEscapesEveryColumnNotJustTitle(t *testing.T) {
	hostileHost := "evil.example|[x](http://e)"
	hostilePath := "/a|b"

	db := newTestDBWithRun(t)
	insertRawRequest(t, db, hostileHost, hostilePath)
	insertFinding(t, db, "High", "标题普通", "su|spected", "ev`il", "详情普通")

	md := mustExport(t, db, fixtureRunID)

	findings := section(t, md, "## 发现清单")
	row := rowLine(t, findings, "标题普通") // 用没被转义影响的标记定位，否则规则一坏就死在"找不到行"上
	if got, want := unescapedCount(row, '|'), 8; got != want {
		t.Fatalf("findings row has %d unescaped pipes, want %d (7 cells + 1):\n%s", got, want, row)
	}
	for _, ch := range []byte{'[', ']', '`'} {
		if got := unescapedCount(row, ch); got != 0 {
			t.Fatalf("findings row has %d unescaped %q, want 0:\n%s", got, string(ch), row)
		}
	}
	// 三列各自的转义形态必须真的出现（否则"零未转义"可能只是这一列根本没被渲染）。
	if !strings.Contains(row, "ev\\`il") {
		t.Fatalf("analyzer cell was not escaped:\n%s", row)
	}
	if !strings.Contains(row, `su\|spected`) {
		t.Fatalf("verdict cell was not escaped:\n%s", row)
	}
	if !strings.Contains(row, `evil.example\|\[x\](http\://e)/a\|b`) {
		t.Fatalf("location cell (host+path) was not escaped:\n%s", row)
	}

	// 资产表的 host 列来自同一份恶意输入，必须同样干净（2 列 → 3 个分隔符）。
	assets := section(t, md, "## 资产概览")
	assetRow := rowLine(t, assets, "evil.example")
	if got, want := unescapedCount(assetRow, '|'), 3; got != want {
		t.Fatalf("asset row has %d unescaped pipes, want %d (2 cells + 1):\n%s", got, want, assetRow)
	}
	for _, ch := range []byte{'[', ']', '`'} {
		if got := unescapedCount(assetRow, ch); got != 0 {
			t.Fatalf("asset row has %d unescaped %q, want 0:\n%s", got, string(ch), assetRow)
		}
	}
}

// 一条带 CRLF 的 detail 必须仍留在同一行里：折行要么另起一行（多一条假发现），
// 要么把表格从中间截断。U+2028/U+2029 不是 CommonMark 的换行，但客户端把它们归一成 \n
// 就会造出新行，所以按同一规则压平。
func TestExportMarkdownKeepsMultilineDetailInOneRow(t *testing.T) {
	db := newTestDBWithFixture(t)
	insertFinding(t, db, "High", "多行详情", "suspected", "secret", "第一行\r\n第二行\u2028第三行\u2029第四行")
	sec := section(t, mustExport(t, db, fixtureRunID), "## 发现清单")

	if !strings.Contains(sec, "第一行 第二行 第三行 第四行") {
		t.Fatalf("CRLF/U+2028/U+2029 were not collapsed to single spaces:\n%s", sec)
	}
	if got, want := rowCount(sec), 3; got != want {
		t.Fatalf("findings rows = %d, want %d (a line break created a second row):\n%s", got, want, sec)
	}
	if strings.Contains(sec, "第四行\n") {
		t.Fatalf("the detail broke out of its row:\n%s", sec)
	}
	if strings.ContainsAny(sec, "\u2028\u2029") {
		t.Fatalf("a Unicode line separator survived into the report:\n%q", sec)
	}
}

// 报告要能 diff：同样的库内容导出两次，必须逐字节相同（所以里面不能有导出时刻）。
func TestExportMarkdownIsDeterministic(t *testing.T) {
	db := newTestDBWithFixture(t)
	addRequest(t, db, "A.example", "/z")
	addRequest(t, db, "b.example", "/y")
	insertFinding(t, db, "Info", "信息级", "suspected", "secret", "详情一")
	insertFinding(t, db, "Critical", "严重级", "confirmed", "secret", "详情二")
	insertFinding(t, db, "High", "高危级", "suspected", "secret", "详情三")

	first := mustExport(t, db, fixtureRunID)
	second := mustExport(t, db, fixtureRunID)
	if first != second {
		t.Fatalf("two exports of unchanged data differ:\n--- first ---\n%s\n--- second ---\n%s", first, second)
	}
}

// 严重度降序是显式等级，不是字典序（字典序会把 Critical 排在 High 后面），也不是 id 序。
func TestExportMarkdownOrdersFindingsBySeverity(t *testing.T) {
	db := newTestDBWithFixture(t)
	insertFinding(t, db, "Info", "第一条-信息", "suspected", "secret", "")
	insertFinding(t, db, "Critical", "第二条-严重", "suspected", "secret", "")
	insertFinding(t, db, "High", "第三条-高危", "suspected", "secret", "")

	sec := section(t, mustExport(t, db, fixtureRunID), "## 发现清单")
	idxCritical := strings.Index(sec, "第二条-严重")
	idxHigh := strings.Index(sec, "第三条-高危")
	idxInfo := strings.Index(sec, "第一条-信息")
	if idxCritical < 0 || idxHigh < 0 || idxInfo < 0 {
		t.Fatalf("a finding is missing from the report:\n%s", sec)
	}
	if !(idxCritical < idxHigh && idxHigh < idxInfo) {
		t.Fatalf("findings not ordered Critical > High > Info (offsets %d/%d/%d):\n%s",
			idxCritical, idxHigh, idxInfo, sec)
	}
}

// 资产表按 host_key 排序：行序不能跟着分组输出的偶然顺序走，否则报告没法 diff。
// 断言用的是字节序（A.example < example.com < z.example），也就是 SQL 的 BINARY collation。
func TestExportMarkdownOrdersAssetsByHost(t *testing.T) {
	db := newTestDBWithFixture(t) // 已经有一条 example.com /a
	addRequest(t, db, "z.example", "/y")
	addRequest(t, db, "A.example", "/z")

	sec := section(t, mustExport(t, db, fixtureRunID), "## 资产概览")
	iA := strings.Index(sec, "| A.example")
	iE := strings.Index(sec, "| example.com")
	iZ := strings.Index(sec, "| z.example")
	if iA < 0 || iE < 0 || iZ < 0 {
		t.Fatalf("asset table is missing a host:\n%s", sec)
	}
	if !(iA < iE && iE < iZ) {
		t.Fatalf("asset rows not ordered by host_key (offsets A=%d example=%d z=%d):\n%s", iA, iE, iZ, sec)
	}
}

// 空表读起来像"工具忘了"，不像"确实没有"。两种空状态都要用文字说出来。
func TestExportMarkdownEmptyRunSaysSoInWords(t *testing.T) {
	db := newTestDBWithFixture(t)
	md := mustExport(t, db, fixtureRunID)
	for _, want := range []string{"## 资产概览", "## 发现清单", "本批次未产出发现。"} {
		if !strings.Contains(md, want) {
			t.Fatalf("empty report missing %q:\n%s", want, md)
		}
	}
	// 有请求但没发现：资产表里那一行还得在，不能因为发现为空就把资产也吞了。
	if !strings.Contains(section(t, md, "## 资产概览"), "example.com") {
		t.Fatalf("asset table lost the host of an empty-findings run:\n%s", md)
	}

	emptyRunID, err := store.EnsureRun(db, "url", "http://empty.example")
	if err != nil {
		t.Fatalf("empty run: %v", err)
	}
	emptyMD := mustExport(t, db, emptyRunID)
	for _, want := range []string{"## 资产概览", "## 发现清单", "本批次未采集到请求。", "本批次未产出发现。"} {
		if !strings.Contains(emptyMD, want) {
			t.Fatalf("report of a run without requests missing %q:\n%s", want, emptyMD)
		}
	}
}

// TestExportMarkdownNamesTheRequestBehindEachFinding 是 C4 的第二半：报告必须能说清一条结论
// 出自哪一**包**，而不只是"哪个路径看起来一样"。
//
// 背景：wave 1 让 `/a%2Fb` 与 `/a/b` 成为两条 request（去重键用转义形态），而 path 列存的是
// **解码后**的路径——于是两条不同的报文在"位置"这一格里显示成同一个字符串。以前那两行发现
// 逐字相同，读者无法判断它们是不是同一条请求的重复结论。
//
// 现在位置格里带请求 id。这里构造的正是那个形状：两条 request 的 host 与 path 列相同（模拟
// 解码后的同一个路径），各挂一条结论，断言两行的位置格互不相同、且各自等于自己那条请求的 id。
func TestExportMarkdownNamesTheRequestBehindEachFinding(t *testing.T) {
	db := newTestDBWithRun(t)
	// 两条不同的 request，解码后的 path 列相同——正是 /a%2Fb 与 /a/b 在库里的样子。
	escaped := insertRawRequest(t, db, "example.com", "/a/b")
	plain := insertRawRequest(t, db, "example.com", "/a/b")
	if escaped == plain {
		t.Fatalf("fixture: both findings hang on request %d", escaped)
	}
	insertFindingOn(t, db, escaped, "High", "结论一", "suspected", "secret", "详情")
	insertFindingOn(t, db, plain, "High", "结论二", "suspected", "secret", "详情")

	sec := section(t, mustExport(t, db, fixtureRunID), "## 发现清单")
	rowA := rowLine(t, sec, "结论一")
	rowB := rowLine(t, sec, "结论二")
	if rowA == rowB {
		t.Fatalf("two findings on different requests render to the same line:\n%s", rowA)
	}
	for _, c := range []struct {
		row string
		id  int64
	}{{rowA, escaped}, {rowB, plain}} {
		want := fmt.Sprintf("（请求 #%d）", c.id)
		if !strings.Contains(c.row, want) {
			t.Fatalf("the location cell must name %q:\n%s", want, c.row)
		}
	}
	// 位置格仍然只有 6 列（转义没被新加的后缀弄坏）。
	if got := unescapedCount(rowA, '|'); got != 8 {
		t.Fatalf("row has %d unescaped pipes, want 8 (7 cells + 1):\n%s", got, rowA)
	}
}

// 导出不存在的批次是错误：静默返回一篇空报告会让调用方以为那个批次是空的。
// TestReportHeaderIsComputedAndCarriesNoDeadRunColumns 钉住报告头这一刀的两个要求。
//
// 一、头五项必须是**算出来的**：请求数、主机数、发现数、时间范围、严重度分布。
// 二、run 上那三列（seed_kind / seed_value / status）不许再出现在报告里——它们在本 build 里
// 没有写入者，印出来就是"写了但没有任何东西支撑它"：seed_kind 恒为 'session'、seed_value
// 恒为空、status 恒为 schema 默认值 'running'。
//
// 判据里同时钉了"旧的三句真的走了"：只要有人把它们加回去（哪怕只是加一句），这条用例会红。
func TestReportHeaderIsComputedAndCarriesNoDeadRunColumns(t *testing.T) {
	db := newTestDBWithRun(t)
	first := insertRawRequest(t, db, "a.example", "/x")
	second := insertRawRequest(t, db, "b.example", "/y")
	// 两条请求的时间不同，报告要写成一个区间；本地时间与库里 UTC 都出现。
	if _, err := db.Exec(`UPDATE request SET first_seen=?, last_seen=? WHERE id=?`,
		"2026-11-17T09:22:15Z", "2026-11-17T09:22:40Z", first); err != nil {
		t.Fatalf("set times: %v", err)
	}
	if _, err := db.Exec(`UPDATE request SET first_seen=?, last_seen=? WHERE id=?`,
		"2026-11-17T09:22:40Z", "2026-11-17T09:22:40Z", second); err != nil {
		t.Fatalf("set times: %v", err)
	}
	insertFindingOn(t, db, first, "High", "高危级", "suspected", "secret", "详情一")
	insertFindingOn(t, db, second, "Medium", "中危级", "suspected", "secret", "详情二")

	md, err := ExportMarkdown(db, fixtureRunID)
	if err != nil {
		t.Fatalf("ExportMarkdown: %v", err)
	}
	for _, want := range []string{
		"- 请求数：2\n",
		"- 主机数：2\n",
		"- 发现数：2\n",
		"- 严重度分布：高危 1 / 中危 1\n", // 降序：高危在前
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report header is missing %q:\n%s", want, md)
		}
	}

	// 时间范围：同一天只写一次日期，括号里给库里的 UTC 原值（报告是证据，要能对上库里的行）。
	firstText := store.LocalTimeText("2026-11-17T09:22:15Z")
	lastText := store.LocalTimeText("2026-11-17T09:22:40Z")
	wantRange := fmt.Sprintf("- 时间范围：%s ~ %s（本地时间；库里记录 2026-11-17T09:22:15Z ~ 2026-11-17T09:22:40Z）",
		firstText, lastText[11:])
	if !strings.Contains(md, wantRange) {
		t.Errorf("the time range is not\n  %s\n%s", wantRange, md)
	}

	// 三句死字段必须一句都不剩。
	for _, dead := range []string{"种子类型", "种子值", "批次状态", "running", "session", "（未指定）"} {
		if strings.Contains(md, dead) {
			t.Errorf("the report still prints %q, a run column no writer maintains:\n%s", dead, md)
		}
	}
}

// TestReportHeaderSaysNoneWhenThereIsNothingToCount 钉住空批次那一格：算不出来就说"无"，
// 不写 0 冒充"查过了都是 0"，也不留空白让人以为报告忘了。
func TestReportHeaderSaysNoneWhenThereIsNothingToCount(t *testing.T) {
	db := newTestDBWithRun(t) // run 存在，但没有请求
	md, err := ExportMarkdown(db, fixtureRunID)
	if err != nil {
		t.Fatalf("ExportMarkdown: %v", err)
	}
	for _, want := range []string{
		"- 请求数：0\n",
		"- 主机数：0\n",
		"- 发现数：0\n",
		"- 时间范围：无（这个批次没有请求）\n",
		"- 严重度分布：无（这个批次没有发现）\n",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report header is missing %q:\n%s", want, md)
		}
	}
}

// TestReportUsesTheChineseSeverityAndVerdictLabels 钉住枚举的显示形态。
//
// 库里的枚举（High / suspected）不动——MCP 的 JSON、排序权重、既有数据都靠它；变的是**显示**：
// 报告里的严重度写"高危"、判定写"疑似"。映射只有一份（store.SeverityLabel / store.VerdictLabel），
// 报告、发现列表、抽屉读的都是它算出来的字段，所以这条用例红了就说明显示映射断了。
func TestReportUsesTheChineseSeverityAndVerdictLabels(t *testing.T) {
	db := newTestDBWithRun(t)
	insertRawRequest(t, db, "a.example", "/x")
	insertFinding(t, db, "Critical", "严重级结论", "false_positive", "secret", "详情")

	md, err := ExportMarkdown(db, fixtureRunID)
	if err != nil {
		t.Fatalf("ExportMarkdown: %v", err)
	}
	for _, want := range []string{"| 严重 |", "| 误报 |", "- 严重度分布：严重 1\n"} {
		if !strings.Contains(md, want) {
			t.Errorf("the report does not show %q:\n%s", want, md)
		}
	}
	for _, unwanted := range []string{"| Critical |", "| false_positive |", "| Critical", "false_positive"} {
		if strings.Contains(md, unwanted) {
			t.Errorf("the report still shows the raw enum %q:\n%s", unwanted, md)
		}
	}
}
func TestExportMarkdownUnknownRunIsAnError(t *testing.T) {
	db := newTestDBWithFixture(t)
	if _, err := ExportMarkdown(db, 424242); err == nil {
		t.Fatal("ExportMarkdown on a missing run returned no error")
	}
}
