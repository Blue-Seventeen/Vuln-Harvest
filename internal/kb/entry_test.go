package kb

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// marshalJSON 是测试用的 JSON 编码器；条目头本来就用标准库解，测试也用同一份实现编码。
func marshalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// entryFile 生成一个条目文件的内容：JSON 头 + 正文。
func entryFile(t *testing.T, header map[string]any, body string) []byte {
	t.Helper()
	raw, err := marshalJSON(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	return []byte("---json\n" + string(raw) + "\n---\n" + body)
}

func validHeader() map[string]any {
	return map[string]any{
		"schema":     1,
		"id":         "vulnerability/weblogic-file-upload",
		"kind":       "vulnerability",
		"title":      "WebLogic 任意文件上传",
		"summary":    "wls-wsat 组件未授权上传，可直接拿 shell",
		"created_at": "2026-11-19T10:00:00+08:00",
		"updated_at": "2026-11-19T11:00:00+08:00",
	}
}

func TestParseEntryHappyPath(t *testing.T) {
	raw := entryFile(t, validHeader(), "# 介绍\n\n正文第一段。\n")
	e, err := ParseEntry(raw, "entries/vulnerability/weblogic-file-upload.md")
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if e.ID != "vulnerability/weblogic-file-upload" || e.Kind != "vulnerability" {
		t.Fatalf("id/kind = %q/%q", e.ID, e.Kind)
	}
	if e.Title != "WebLogic 任意文件上传" {
		t.Errorf("title = %q", e.Title)
	}
	if e.Status != "active" {
		t.Errorf("status = %q, want active（空值按 active）", e.Status)
	}
	if !strings.Contains(e.Body, "# 介绍") || !strings.Contains(e.Body, "正文第一段。") {
		t.Errorf("body = %q", e.Body)
	}
	if e.SHA256 == "" || len(e.SHA256) != 64 {
		t.Errorf("sha256 = %q", e.SHA256)
	}
	if e.Header["title"] != "WebLogic 任意文件上传" {
		t.Errorf("header 丢了原始字段: %v", e.Header)
	}
}

func TestParseEntryBodyMayContainSeparatorLines(t *testing.T) {
	// 正文里的 `---` 是 Markdown 分隔线，不能被当成头的闭合行。
	raw := entryFile(t, validHeader(), "第一段\n\n---\n\n第二段\n")
	e, err := ParseEntry(raw, "entries/vulnerability/weblogic-file-upload.md")
	if err != nil {
		t.Fatalf("ParseEntry: %v", err)
	}
	if !strings.Contains(e.Body, "---") || !strings.Contains(e.Body, "第二段") {
		t.Fatalf("body 被截断: %q", e.Body)
	}
}

func TestParseEntryAcceptsCRLFAndBOM(t *testing.T) {
	raw := entryFile(t, validHeader(), "正文\n")
	crlf := strings.ReplaceAll(string(raw), "\n", "\r\n")
	withBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte(crlf)...)

	e, err := ParseEntry(withBOM, "entries/vulnerability/weblogic-file-upload.md")
	if err != nil {
		t.Fatalf("ParseEntry with BOM+CRLF: %v", err)
	}
	if e.ID != "vulnerability/weblogic-file-upload" {
		t.Fatalf("id = %q", e.ID)
	}
	if !strings.Contains(e.Body, "正文") {
		t.Fatalf("body = %q", e.Body)
	}
}

func TestParseEntryErrors(t *testing.T) {
	mutate := func(f func(h map[string]any)) map[string]any {
		h := validHeader()
		f(h)
		return h
	}
	good := "entries/vulnerability/weblogic-file-upload.md"

	cases := []struct {
		name string
		raw  []byte
		path string
		want error
	}{
		{name: "no header", raw: []byte("正文\n"), path: good, want: ErrNoHeader},
		{name: "header marker is not whole line", raw: []byte("---json5\n{}\n---\n"), path: good, want: ErrNoHeader},
		{name: "unterminated", raw: []byte("---json\n{\"a\":1}\n"), path: good, want: ErrHeaderUnterminated},
		{name: "bad json", raw: []byte("---json\n{nope}\n---\n"), path: good, want: ErrHeaderJSON},
		{name: "id missing kind prefix", raw: entryFile(t, mutate(func(h map[string]any) { h["id"] = "weblogic" }), ""), path: good, want: ErrInvalidEntry},
		{name: "unknown kind prefix", raw: entryFile(t, mutate(func(h map[string]any) { h["id"] = "exploit/x"; h["kind"] = "exploit" }), ""), path: good, want: ErrInvalidEntry},
		{name: "kind mismatch", raw: entryFile(t, mutate(func(h map[string]any) { h["kind"] = "tool" }), ""), path: good, want: ErrInvalidEntry},
		{name: "path mismatch", raw: entryFile(t, validHeader(), ""), path: "entries/vulnerability/other.md", want: ErrPathMismatch},
		{name: "path outside entries", raw: entryFile(t, validHeader(), ""), path: "vulnerability/weblogic-file-upload.md", want: ErrPathMismatch},
		{name: "schema wrong", raw: entryFile(t, mutate(func(h map[string]any) { h["schema"] = 2 }), ""), path: good, want: ErrInvalidEntry},
		{name: "empty title", raw: entryFile(t, mutate(func(h map[string]any) { h["title"] = "" }), ""), path: good, want: ErrInvalidEntry},
		{name: "title too long", raw: entryFile(t, mutate(func(h map[string]any) { h["title"] = strings.Repeat("标", MaxTitleRunes+1) }), ""), path: good, want: ErrInvalidEntry},
		{name: "summary too long", raw: entryFile(t, mutate(func(h map[string]any) { h["summary"] = strings.Repeat("字", MaxSummaryRunes+1) }), ""), path: good, want: ErrInvalidEntry},
		{name: "when_to_use too long", raw: entryFile(t, mutate(func(h map[string]any) { h["when_to_use"] = strings.Repeat("字", MaxWhenToUseRunes+1) }), ""), path: good, want: ErrInvalidEntry},
		{name: "status unknown", raw: entryFile(t, mutate(func(h map[string]any) { h["status"] = "archived" }), ""), path: good, want: ErrInvalidEntry},
		{name: "risk unknown", raw: entryFile(t, mutate(func(h map[string]any) { h["risk"] = "nuclear" }), ""), path: good, want: ErrInvalidEntry},
		{name: "created_at missing", raw: entryFile(t, mutate(func(h map[string]any) { delete(h, "created_at") }), ""), path: good, want: ErrInvalidEntry},
		{name: "created_at not rfc3339", raw: entryFile(t, mutate(func(h map[string]any) { h["created_at"] = "2026-11-19" }), ""), path: good, want: ErrInvalidEntry},
		{name: "updated_at not rfc3339", raw: entryFile(t, mutate(func(h map[string]any) { h["updated_at"] = "昨天" }), ""), path: good, want: ErrInvalidEntry},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseEntry(tc.raw, tc.path)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestParseEntryRejectsRetiredKinds 钉住"搬走的 kind 不再被接受"。
//
// tool 曾经在这里（2026-11-25 搬去资源中心 →「POC 与脚本」），skill 也曾经在这里（搬去模型管理
// → Skills）。两个都一样处理：**从 Kinds 里删掉，而不是"保留数据、界面过滤"**——保留会让一个
// 已经不该存在的 kind 继续能通过校验，于是它会悄悄活下来，而界面上看不到它。
//
// 这条测试还顺带钉住"删干净"：tool 曾有一条"必须写 risk"的专属规则，那条规则随它一起消失，
// 不是挂到别的 kind 上（凭空给参考知识要求 risk，只会让每条都填个占位值）。
func TestParseEntryRejectsRetiredKinds(t *testing.T) {
	for _, retired := range []string{"tool", "skill"} {
		h := map[string]any{
			"schema": 1, "id": retired + "/legacy", "kind": retired,
			"title": "老条目", "summary": "这个 kind 已经不在了",
			"created_at": "2026-11-19T10:00:00+08:00",
		}
		_, err := ParseEntry(entryFile(t, h, ""), "entries/"+retired+"/legacy.md")
		if !errors.Is(err, ErrInvalidEntry) {
			t.Errorf("%s 已经不是本包的 kind，应当被拒，实际 err=%v", retired, err)
		}
	}
}

func TestParseEntryEvasionRequiresThreeFields(t *testing.T) {
	// 对抗库的三条必填各挡一种"退化成 payload 清单"的形状：
	//   applies_to   缺了 → 不知道它在打谁，条目无法被检索，也无法挂到资产视图的 WAF 指纹上；
	//   why_it_works 缺了 → 只剩"这么写就过了"，那是字典库里的值，不是知识；
	//   status       缺了 → "从资料抄的"会被 default 成 active，冒充"已在真实目标验证过"。
	//
	// 三条分别验一次，是因为它们压的是三种不同的谎，不是同一条规则的三个副本。
	base := func() map[string]any {
		return map[string]any{
			"schema": 1, "id": "evasion/bt-waf-comment-v2", "kind": "evasion",
			"title":        "宝塔 WAF 用版本注释吞关键字",
			"summary":      "关键字被拦时，把 SQL 关键字塞进版本条件注释里",
			"status":       "draft",
			"applies_to":   "宝塔 WAF 3.x",
			"why_it_works": "MySQL 把 /*!50000x*/ 里的内容按版本条件执行，而 WAF 的正则不认识这段语法",
			"created_at":   "2026-11-24T10:00:00+08:00",
		}
	}

	if _, err := ParseEntry(entryFile(t, base(), "步骤…"), "entries/evasion/bt-waf-comment-v2.md"); err != nil {
		t.Fatalf("三个字段齐了应当通过: %v", err)
	}

	for _, missing := range []string{"applies_to", "why_it_works", "status"} {
		h := base()
		delete(h, missing)
		_, err := ParseEntry(entryFile(t, h, ""), "entries/evasion/bt-waf-comment-v2.md")
		if !errors.Is(err, ErrInvalidEntry) {
			t.Errorf("evasion 缺 %s 应当被拒，得到 %v", missing, err)
			continue
		}
		// 报错要点名是哪个字段缺了：写条目的人正卡在那一步，一句"字段不合法"帮不上忙。
		if !strings.Contains(err.Error(), missing) {
			t.Errorf("缺 %s 的报错里没有提到它: %v", missing, err)
		}
	}
}

func TestParseEntryEvasionOnlyChecksEvasion(t *testing.T) {
	// 反向：这三条只压在 evasion 上。别的 kind 不写 applies_to 照样能过——否则这一改动会
	// 悄悄把已有五类的条目全变成"不合法"。
	raw := entryFile(t, validHeader(), "")
	if _, err := ParseEntry(raw, "entries/vulnerability/weblogic-file-upload.md"); err != nil {
		t.Fatalf("vulnerability 不该被 evasion 的必填牵连: %v", err)
	}
}

func TestSplitIDRejectsBadSlugs(t *testing.T) {
	cases := []string{
		"tool/SQL-Blind",    // 大写
		"tool/sql blind",    // 空格
		"tool/sql_blind",    // 下划线
		"tool/-leading",     // 以短横线开头
		"tool/trailing-",    // 以短横线结尾
		"tool/a",            // 太短
		"tool/con",          // Windows 保留名
		"tool/nul",          // Windows 保留名
		"tool/com1",         // Windows 保留名
		"tool/x/y",          // 双层
		"tool/",             // 空 slug
		"/sql-blind",        // 空 kind
		"unknown/sql-blind", // 未知 kind
	}
	for _, id := range cases {
		t.Run(id, func(t *testing.T) {
			if _, _, err := splitID(id); err == nil {
				t.Fatalf("splitID(%q) 应当失败", id)
			}
		})
	}
	if _, slug, err := splitID("playbook/sql-blind"); err != nil || slug != "sql-blind" {
		t.Fatalf("合法 id 被拒: slug=%q err=%v", slug, err)
	}
	// tool 曾经是合法前缀，现在必须是"未知 kind"。它不是口误，是一条搬走的 kind 必须真的走干净：
	// 留在前缀白名单里，会让旧条目继续能被解析，而界面上已经没有那一页了。
	if _, _, err := splitID("tool/sqlmap"); err == nil {
		t.Fatal("tool 已经不在这五个 kind 里，splitID 却仍然接受它")
	}
}

func TestEffectiveUpdatedAtTakesTheLater(t *testing.T) {
	h := validHeader()
	h["updated_at"] = "2026-11-19T11:00:00+08:00"
	e, err := ParseEntry(entryFile(t, h, ""), "entries/vulnerability/weblogic-file-upload.md")
	if err != nil {
		t.Fatal(err)
	}
	beforeHead := e.EffectiveUpdatedAt()

	e.ModTime = e.EffectiveUpdatedAt().Add(48 * 3600 * 1e9)
	if !e.EffectiveUpdatedAt().Equal(e.ModTime) {
		t.Fatalf("mtime 更晚时应当取 mtime")
	}
	e.ModTime = beforeHead.Add(-48 * 3600 * 1e9)
	if !e.EffectiveUpdatedAt().Equal(beforeHead) {
		t.Fatalf("头更晚时应当取头")
	}
}

// ---------------------------------------------------------------- 扫描

func writeEntry(t *testing.T, root, relPath string, raw []byte) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(abs, raw, 0o644); err != nil {
		t.Fatalf("write %s: %v", relPath, err)
	}
}

func vulnHeader(id, title string) map[string]any {
	h := validHeader()
	h["id"] = id
	h["kind"] = "vulnerability"
	h["title"] = title
	return h
}

func TestScanRootMissingDirectoryIsNotAnError(t *testing.T) {
	res := ScanRoot(filepath.Join(t.TempDir(), "nope"))
	if res.Exists {
		t.Fatal("不存在的根目录不该被标记为存在")
	}
	if len(res.Errors) != 0 {
		t.Fatalf("不存在的根目录不是错误: %v", res.Errors)
	}
	if len(res.Entries) != 0 {
		t.Fatalf("不该有条目: %d", len(res.Entries))
	}
}

func TestScanRootReadsValidFilesAndReportsBrokenOnes(t *testing.T) {
	root := t.TempDir()
	writeEntry(t, root, "entries/vulnerability/weblogic-file-upload.md", entryFile(t, vulnHeader("vulnerability/weblogic-file-upload", "WebLogic 任意文件上传"), "正文"))
	writeEntry(t, root, "entries/fingerprint/weblogic.md", entryFile(t, map[string]any{
		"schema": 1, "id": "fingerprint/weblogic", "kind": "fingerprint",
		"title": "WebLogic", "summary": "认 WebLogic 的响应头",
		"created_at": "2026-11-19T09:00:00+08:00",
	}, "匹配规则"))
	writeEntry(t, root, "entries/fingerprint/broken.md", []byte("没有头\n"))
	writeEntry(t, root, "entries/vulnerability/README.md.txt", []byte("不是 md，应当被忽略\n"))
	writeEntry(t, root, "entries/fingerprint/notes.txt", []byte("也不是 md\n"))
	writeEntry(t, root, "entries/fingerprint/nested/deep.md", entryFile(t, map[string]any{}, ""))

	res := ScanRoot(root)
	if !res.Exists {
		t.Fatal("存在")
	}
	if len(res.Entries) != 2 {
		t.Fatalf("条目数 = %d, want 2: %v", len(res.Entries), res.Errors)
	}
	if res.Counts["vulnerability"] != 1 || res.Counts["fingerprint"] != 1 {
		t.Fatalf("counts = %v", res.Counts)
	}
	if len(res.Errors) != 2 {
		t.Fatalf("坏文件数 = %d, want 2（broken.md 与 nested 目录）: %v", len(res.Errors), res.Errors)
	}
	if res.Errors[0].Path != "entries/fingerprint/broken.md" {
		t.Errorf("errors 未按路径排序: %v", res.Errors)
	}
	// 坏文件不进 counts：一个读不动的文件不能被算成"这里有一条知识"。
	sum := res.Summarize()
	if sum.Total != 2 {
		t.Fatalf("summary total = %d", sum.Total)
	}
	if len(sum.Errors) != 2 {
		t.Fatalf("summary errors = %v", sum.Errors)
	}
}

// TestScanRootIgnoresDictionaryEntryDirectory 钉住"字典库没有条目层"（spec §17.5 J）。
//
// 字典库的值在 dictionary.db 里，不在文件里。那个目录下的 .md 既不是这一版的输入，也不再
// 是"旧版遗留、请你删掉"的通知对象（用户 2026-11-21 明确要求去掉那条提示，文件也已删）。
//
// 守的是两件容易一起坏掉的事：
//  1. 目录里躺着文件时，扫描**不报错**——否则每打开一次页面就有一条红字，而那些文件根本不
//     影响任何东西；
//  2. 那些文件**不计入条目数**——否则字典库会在左栏显示一个它根本没有的计数。
//
// 反向验证：去掉 scanRoot 里 `if kind == "dictionary" { continue }`，这些文件会被当条目解析，
// 报出一堆"id 前缀与 kind 不一致"，这条测试立刻变红。
func TestScanRootIgnoresDictionaryEntryDirectory(t *testing.T) {
	root := t.TempDir()
	// 一份**故意不合法**的 md：放进别的目录一定会被报成坏文件（没有头、没有 id）。
	writeEntry(t, root, "entries/dictionary/old-thing.md", []byte("---json\n{}\n---\n# x\n"))
	// 一份合法条目：用来证明扫描本身是工作的，不是整段停摆。
	h := validHeader()
	h["id"] = "vulnerability/keep-me"
	writeEntry(t, root, "entries/vulnerability/keep-me.md",
		entryFile(t, h, "正文"))

	res := ScanRoot(root)
	if len(res.Errors) != 0 {
		t.Fatalf("字典目录下的文件被报成错误了：%v", res.Errors)
	}
	if res.Counts["dictionary"] != 0 {
		t.Fatalf("字典库计数 = %d, want 0（字典库没有条目，值在库里）", res.Counts["dictionary"])
	}
	for _, e := range res.Entries {
		if strings.HasPrefix(e.Path, "entries/dictionary/") {
			t.Fatalf("字典目录下的文件被当条目读了：%s", e.Path)
		}
	}
	if res.Counts["vulnerability"] != 1 {
		t.Fatalf("其它书架的条目计数 = %d, want 1（扫描不该整段停摆）", res.Counts["vulnerability"])
	}
}

func TestScanRootTruncationIsMarked(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 3; i++ {
		slug := fmt.Sprintf("t-%d", i)
		writeEntry(t, root, "entries/playbook/"+slug+".md", entryFile(t, map[string]any{
			"schema": 1, "id": "playbook/" + slug, "kind": "playbook",
			"title": "流程", "summary": "摘要", "created_at": "2026-11-19T09:00:00+08:00",
		}, ""))
	}
	res := scanRoot(root, 2)
	if !res.Truncated {
		t.Fatalf("到上限时应当标记 truncated（读到 %d 条）", len(res.Entries))
	}
	if len(res.Entries) != 2 {
		t.Fatalf("条目数 = %d", len(res.Entries))
	}
	if sum := res.Summarize(); !sum.Truncated || sum.Max != 2 {
		t.Fatalf("summary 未透出截断: %+v", sum)
	}
}

func TestFilterEntries(t *testing.T) {
	root := t.TempDir()
	add := func(id, kind, title, status string, tags []string) {
		h := map[string]any{
			"schema": 1, "id": id, "kind": kind, "title": title, "summary": title + " 的摘要",
			"status": status, "created_at": "2026-11-19T09:00:00+08:00",
		}

		if tags != nil {
			h["tags"] = tags
		}
		parts := strings.SplitN(id, "/", 2)
		writeEntry(t, root, "entries/"+parts[0]+"/"+parts[1]+".md", entryFile(t, h, ""))
	}
	add("vulnerability/sqli-bool", "vulnerability", "布尔盲注", "active", []string{"sql"})
	add("vulnerability/xss", "vulnerability", "反射型 XSS", "draft", nil)
	add("playbook/sqli", "playbook", "SQL 注入流程", "active", []string{"sql"})
	add("playbook/old-trick", "playbook", "老流程", "deprecated", nil)

	res := ScanRoot(root)

	if got := len(res.FilterEntries(Filter{})); got != 2 {
		t.Fatalf("默认（不含 draft/deprecated） = %d, want 2", got)
	}
	if got := len(res.FilterEntries(Filter{IncludeDraft: true})); got != 3 {
		t.Fatalf("含 draft = %d, want 3（deprecated 仍排除）", got)
	}
	if got := len(res.FilterEntries(Filter{IncludeDraft: true, IncludeOld: true})); got != 4 {
		t.Fatalf("全含 = %d, want 4", got)
	}
	if got := len(res.FilterEntries(Filter{Kind: "playbook"})); got != 1 {
		t.Fatalf("按 kind = %d, want 1", got)
	}
	if got := len(res.FilterEntries(Filter{Query: "sql"})); got != 2 {
		t.Fatalf("按 query sql = %d, want 2", got)
	}
	if got := len(res.FilterEntries(Filter{Query: "XSS"})); got != 0 {
		t.Fatalf("draft 不该被搜出来（默认排除）= %d", got)
	}
	if got := len(res.FilterEntries(Filter{Query: "xss", IncludeDraft: true})); got != 1 {
		t.Fatalf("大小写不敏感搜索 = %d, want 1", got)
	}
	if got := len(res.FilterEntries(Filter{Status: "deprecated", IncludeDraft: true})); got != 0 {
		t.Fatalf("显式 status=deprecated 仍要求 IncludeOld = %d", got)
	}
	if got := len(res.FilterEntries(Filter{Status: "deprecated", IncludeDraft: true, IncludeOld: true})); got != 1 {
		t.Fatalf("显式 status 应生效 = %d", got)
	}
}

func TestFindReturnsNilForMissing(t *testing.T) {
	root := t.TempDir()
	writeEntry(t, root, "entries/vulnerability/weblogic-file-upload.md",
		entryFile(t, vulnHeader("vulnerability/weblogic-file-upload", "t"), ""))
	res := ScanRoot(root)
	if res.Find("vulnerability/weblogic-file-upload") == nil {
		t.Fatal("应当找到")
	}
	if res.Find("vulnerability/nope") != nil {
		t.Fatal("不该找到")
	}
}
