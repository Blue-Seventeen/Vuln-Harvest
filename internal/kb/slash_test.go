// 本文件守的是「路径类值不带前导斜杠」这条规则（spec §17.5 Q）。
//
// 规则只有三句话，但每一句都有一种"做错了也不会有人发现"的做法：
//
//	① 只在前导位置去掉斜杠  → 写成 TrimPrefix(v, "/") 会把 //admin 变成 /admin，一次不够；
//	                         写成 strings.ReplaceAll 会把 /a/b 的中间斜杠也吃掉，那是改 payload。
//	② 只对路径类生效        → 漏一个判断，「凭据 · 密码」里的 /admin 也会被改（它可能真的是个口令）。
//	③ 合并撞车时计数相加    → 若把 occurrences 覆盖成 1，"/admin 与 admin 各写一次"会被记成
//	                          "只出现过一次"，来源表的数字从此对不上文件。
//
// 所以这里不只测"能去掉"，还逐条测这些"做错了也跑得通"的写法。
package kb

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStripLeadingSlashes(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		removed int
		why     string
	}{
		{"admin", "admin", 0, "不带斜杠原样"},
		{"/admin", "admin", 1, "一个前导斜杠"},
		{"//admin", "admin", 2, "连写两个：只去一个会留下 /admin，仍然违规"},
		{"///admin", "admin", 3, "连续三个"},
		{"/admin/upload", "admin/upload", 1, "中间斜杠必须保留（它是路径结构）"},
		{"admin/", "admin/", 0, "尾斜杠保留：目录与文件是两个请求"},
		{"/admin/", "admin/", 1, "前导去掉、尾部保留"},
		{"/a/b/c", "a/b/c", 1, "多级路径"},
		{"a/b", "a/b", 0, "中间斜杠不动"},
		{" /admin", " /admin", 0, "前导空格：斜杠不在开头，不动（空格是 payload 的一部分）"},
		{`\admin`, `\admin`, 0, "反斜杠不在规则范围内"},
		{"／admin", "／admin", 0, "全角斜杠是值的一部分，不动"},
		{"/", "", 1, "只有一条斜杠：去掉之后是空（调用方据此拒绝）"},
	}
	for _, c := range cases {
		got, n := StripLeadingSlashes(c.in)
		if got != c.want || n != c.removed {
			t.Errorf("StripLeadingSlashes(%q) = (%q, %d)，want (%q, %d)：%s",
				c.in, got, n, c.want, c.removed, c.why)
		}
	}
}

func TestIsPathCategory(t *testing.T) {
	for _, name := range []string{"接口路径", " 接口路径 "} {
		if !IsPathCategory(name) {
			t.Errorf("%q 应该算路径类", name)
		}
	}
	// `网站路径` 是旧词，已按"系统未发布、不留双线"删掉（用户 2026-11-21）。
	// 它必须**不再**被认作路径类：留着它，就等于留着一条"同一个概念两个名字"的暗线，
	// 而那条暗线正是当初 /admin 与 admin 分成两行的成因之一。
	for _, name := range []string{"接口参数", "凭据 · 密码", "攻击载荷", "漏洞路径", "网站路径", "路径", ""} {
		if IsPathCategory(name) {
			t.Errorf("%q 不该算路径类：范围放大之后，「凭据 · 密码」里的 /admin 也会被改", name)
		}
	}
}

func TestApplyPathSlashRule(t *testing.T) {
	t.Run("逐条去掉前导斜杠并保序", func(t *testing.T) {
		values := []string{"/admin", "robots.txt", "/admin/upload"}
		got, occ, rep, err := applyPathSlashRule(values, map[string]int{"/admin": 1, "robots.txt": 1, "/admin/upload": 1})
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"admin", "robots.txt", "admin/upload"}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Fatalf("values = %v, want %v（顺序必须按文件顺序，否则「原始顺序」排序会乱）", got, want)
		}
		if rep.Changed != 2 || len(rep.Changes) != 2 || !rep.Applied {
			t.Fatalf("report = %+v，want Applied、Changed=2、两条明细", rep)
		}
		if rep.Changes[0].From != "/admin" || rep.Changes[0].To != "admin" || rep.Changes[0].Removed != 1 {
			t.Errorf("第一条明细 = %+v", rep.Changes[0])
		}
		if occ["admin"] != 1 {
			t.Errorf("admin 的出现次数 = %d, want 1", occ["admin"])
		}
	})

	t.Run("撞车时计数相加、位置取第一次出现", func(t *testing.T) {
		// 一份文件里既写了 /admin（两次）又写了 admin（一次）。
		values := []string{"/admin", "other", "admin"}
		occ := map[string]int{"/admin": 2, "other": 1, "admin": 1}
		got, outOcc, rep, err := applyPathSlashRule(values, occ)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, "|") != "admin|other" {
			t.Fatalf("values = %v, want [admin other]（撞车后只剩一条，位置在第一次出现处）", got)
		}
		// 2 + 1：它确实是同一条目标被写了三次。覆盖成 1 会让"文件里有几次"变成假话。
		if outOcc["admin"] != 3 {
			t.Fatalf("admin 的出现次数 = %d, want 3（/admin 两次 + admin 一次）", outOcc["admin"])
		}
		if rep.Merged != 1 {
			t.Fatalf("Merged = %d, want 1（一组）", rep.Merged)
		}
		// Changed 只数**被改动过**的原值：`admin` 本来就没有斜杠，它是被合并进去的那一个，
		// 不是被改动的那一个。把它算进来会让人以为规则动了不该动的值。
		if rep.Changed != 1 {
			t.Fatalf("Changed = %d, want 1（只有 /admin 被改动；admin 是原样被合并的）", rep.Changed)
		}
	})

	t.Run("三合一算一组", func(t *testing.T) {
		values := []string{"/x", "//x", "x"}
		got, outOcc, rep, err := applyPathSlashRule(values, map[string]int{"/x": 1, "//x": 1, "x": 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != "x" {
			t.Fatalf("values = %v, want [x]", got)
		}
		if outOcc["x"] != 3 {
			t.Fatalf("出现次数 = %d, want 3", outOcc["x"])
		}
		if rep.Merged != 1 {
			t.Fatalf("Merged = %d, want 1（三条撞成一个目标仍是**一组**）", rep.Merged)
		}
	})

	t.Run("去掉之后是空值则拒绝", func(t *testing.T) {
		_, _, _, err := applyPathSlashRule([]string{"/"}, map[string]int{"/": 1})
		if err == nil {
			t.Fatal("值 「/」 去掉斜杠后为空，必须拒绝——静默丢弃会让「文件有 100 条、入库 99 条」")
		}
		if !strings.Contains(err.Error(), "不能是空") {
			t.Errorf("错误信息没说清为什么：%v", err)
		}
	})

	t.Run("明细有上限但不是悄悄截断", func(t *testing.T) {
		values := make([]string, 0, 30)
		occ := map[string]int{}
		for i := 0; i < 30; i++ {
			v := "/v" + string(rune('a'+i%26)) + string(rune('a'+i/26))
			values = append(values, v)
			occ[v] = 1
		}
		_, _, rep, err := applyPathSlashRule(values, occ)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Changes) != MaxSlashReportChanges || !rep.Truncated {
			t.Fatalf("Changes=%d Truncated=%v，want %d 条 + Truncated=true",
				len(rep.Changes), rep.Truncated, MaxSlashReportChanges)
		}
		if rep.Changed != 30 {
			t.Fatalf("Changed = %d, want 30（截断只影响明细，不影响总数）", rep.Changed)
		}
	})
}

// writePathValuesFile 在 KB 根下写一份值文件。
func writePathValuesFile(t *testing.T, root, rel, content string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestImportPathRuleEndToEnd(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	db, err := OpenDictDB(filepath.Join(root, DictDBName))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	rel := "dictionaries/paths/values.txt"
	writePathValuesFile(t, root, rel, "/admin\n/login\n/admin\n/admin/\n")

	// 预览：不带分类时显示文件的**原样**（因为规则不该生效）。
	p0, err := PreviewImport(root, rel, nil, db)
	if err != nil {
		t.Fatal(err)
	}
	if p0.PathSlash.Applied {
		t.Error("没给路径分类，规则却被 applied 了：「凭据 · 密码」里的 /admin 也会被改")
	}
	if len(p0.Sample) == 0 || p0.Sample[0] != "/admin" {
		t.Fatalf("不带分类的预览 sample = %v，want 原样的 /admin", p0.Sample)
	}

	// 预览：带路径分类时，显示的是**入库之后的样子**。
	p1, err := PreviewImport(root, rel, []string{"接口路径"}, db)
	if err != nil {
		t.Fatal(err)
	}
	if !p1.PathSlash.Applied || p1.PathSlash.Changed != 3 {
		t.Fatalf("path_slash = %+v，want Applied 且 Changed=3（/admin、/login、/admin/）", p1.PathSlash)
	}
	if p1.Sample[0] != "admin" {
		t.Fatalf("带分类的预览 sample[0] = %q，want admin（预览必须显示入库之后的样子）", p1.Sample[0])
	}
	if p1.Values != 3 {
		t.Fatalf("预览条数 = %d，want 3（/admin 出现两次只算一条；/admin/ → admin/ 是另一条）", p1.Values)
	}

	// 导入：与预览一致。
	res, err := ApplyImport(ctx, db, rel, mustReadFile(t, root, rel), p1.ValuesSHA256,
		[]string{"接口路径"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome.Inserted != 3 {
		t.Fatalf("inserted = %d, want 3", res.Outcome.Inserted)
	}

	page, err := db.QueryValues(ctx, DefaultWeightRule(), DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range page.Items {
		got = append(got, it.Value)
	}
	if strings.Join(got, "|") != "admin|admin/|login" {
		t.Fatalf("池里的值 = %v，want [admin admin/ login]：前导斜杠必须都没了", got)
	}
	// /admin 出现两次 + admin/ 一次 → occurrences 分别是 2 和 1。
	for _, it := range page.Items {
		if it.Value == "admin" && it.HintCount != 1 {
			t.Errorf("admin 的 hint_count = %d, want 1（被一份文件收录）", it.HintCount)
		}
	}

	// 非路径分类**不该动值**：密码字典里 /admin 可能真的是一个密码。
	// （没有这一条时，"任何分类都当路径"这种写法在导入侧不会被抓到。）
	relPw := "dictionaries/pw/values.txt"
	writePathValuesFile(t, root, relPw, "/admin\n/secret\n")
	pw, err := PreviewImport(root, relPw, []string{"凭据 · 密码"}, db)
	if err != nil {
		t.Fatal(err)
	}
	if pw.PathSlash.Applied {
		t.Fatal("分类是「凭据 · 密码」，规则却被 applied 了：密码里的前导斜杠是值本身")
	}
	if pw.Sample[0] != "/admin" {
		t.Fatalf("密码分类的预览 sample[0] = %q，want 原样的 /admin", pw.Sample[0])
	}
	if _, err := ApplyImport(ctx, db, relPw, mustReadFile(t, root, relPw), pw.ValuesSHA256,
		[]string{"凭据 · 密码"}, nil); err != nil {
		t.Fatal(err)
	}
	page2, err := db.QueryValues(ctx, DefaultWeightRule(), DictFilter{Query: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page2.Items) != 1 || page2.Items[0].Value != "/secret" {
		t.Fatalf("密码分类导入后 = %v，want 原样的 /secret（非路径类不该动值）", page2.Items)
	}

	// 对账：哈希按**文件内容**算，导完之后仍然一致。
	st, err := InspectImportFromFile(ctx, db, root, rel)
	if err != nil {
		t.Fatal(err)
	}
	if !st.InSync {
		t.Fatalf("导完之后对账 = %+v，want InSync：哈希若按规则后的值算，这里会永远报不一致", st)
	}
}

func mustReadFile(t *testing.T, root, rel string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestUpdateValuePathRule 钉住编辑侧的强制：把值归到路径类之后，前导斜杠必须消失。
func TestUpdateValuePathRule(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)

	// 两个独立的值：一个带斜杠、一个不带（用来测撞车）。
	if _, err := db.ImportValues(ctx, "dictionaries/p/values.txt",
		[]string{"/admin", "login"}, map[string]int{"/admin": 1, "login": 1}); err != nil {
		t.Fatal(err)
	}
	var slashID, plainID int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = '/admin'`).Scan(&slashID); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = 'login'`).Scan(&plainID); err != nil {
		t.Fatal(err)
	}

	// ① 归到路径类 → 值被改成 admin（不撞车）。
	paths := []string{"接口路径"}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: slashID, Categories: &paths}); err != nil {
		t.Fatalf("UpdateValue: %v", err)
	}
	v, err := db.GetValue(ctx, DefaultWeightRule(), slashID)
	if err != nil {
		t.Fatal(err)
	}
	if v.Value != "admin" {
		t.Fatalf("值 = %q，want admin：归到路径类之后前导斜杠必须消失", v.Value)
	}

	// ② 归到**非**路径类 → 值不动（口令字典里的 /admin 是合法的）。
	if _, err := db.ImportValues(ctx, "dictionaries/q/values.txt",
		[]string{"/secret"}, map[string]int{"/secret": 1}); err != nil {
		t.Fatal(err)
	}
	var otherID int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = '/secret'`).Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	pw := []string{"凭据 · 密码"}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: otherID, Categories: &pw}); err != nil {
		t.Fatal(err)
	}
	v2, err := db.GetValue(ctx, DefaultWeightRule(), otherID)
	if err != nil {
		t.Fatal(err)
	}
	if v2.Value != "/secret" {
		t.Fatalf("值 = %q，want 原样的 /secret（非路径类不该动值）", v2.Value)
	}

	// ③ 撞车 → 拒绝，并且明确告诉人下一步怎么做（不自动合并）。
	if _, err := db.ImportValues(ctx, "dictionaries/r/values.txt",
		[]string{"login"}, map[string]int{"login": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/s/values.txt",
		[]string{"/login"}, map[string]int{"/login": 1}); err != nil {
		t.Fatal(err)
	}
	var dupID int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = '/login'`).Scan(&dupID); err != nil {
		t.Fatal(err)
	}
	err = db.UpdateValue(ctx, ValueEdit{ValueID: dupID, Categories: &paths})
	if err == nil {
		t.Fatal("把 /login 归到路径类会与已存在的 login 合并，必须拒绝而不是悄悄合并")
	}
	if !strings.Contains(err.Error(), "已经有值") {
		t.Errorf("错误信息没指出撞的是哪个值：%v", err)
	}
	// 拒绝之后**什么都没写**：值还是 /login，分类也没挂上。
	v3, err := db.GetValue(ctx, DefaultWeightRule(), dupID)
	if err != nil {
		t.Fatal(err)
	}
	if v3.Value != "/login" {
		t.Fatalf("拒绝之后值被改成了 %q：拒绝必须是无副作用的", v3.Value)
	}
	if len(v3.Categories) != 0 {
		t.Fatalf("拒绝之后分类被挂上了 %v：拒绝必须是无副作用的", v3.Categories)
	}
}
