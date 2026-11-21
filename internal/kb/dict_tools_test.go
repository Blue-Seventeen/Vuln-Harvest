// 本文件守的是字典库工具面板背后的三件事：统计、导出、生成。
//
// 三者共同的危险不是"算错"，是**算出一个看起来对的错数**：
//
//	统计  把"被两份文件收录"算成"文件里写了两遍"，于是最常见的值看起来最罕见
//	导出  把备注/表头拼进值文件，于是导出一次、导回来两条
//	生成  组合数溢出 int64，页面上写"共 12 种可能"——一个正常、完整、彻底错误的数字
//
// 所以这里每条断言都指向一种"错了也跑得通"的实现。
package kb

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGenerateBruteIsBoundedAndHonest(t *testing.T) {
	// ① 小范围：不多不少。
	res, err := Generate(GenerateRequest{Kind: GenerateBrute, Brute: &BruteSpec{
		Charset: "digits", MinLen: 1, MaxLen: 2,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 110 || res.Total != 110 {
		t.Fatalf("count=%d total=%d，want 110/110（10 + 100）", res.Count, res.Total)
	}
	if res.Truncated {
		t.Error("110 条没到上限，不该说被截断")
	}

	// ② 前缀/后缀：拼在两边，不能吃掉首字符。
	res, err = Generate(GenerateRequest{Kind: GenerateBrute, Brute: &BruteSpec{
		Charset: "digits", MinLen: 1, MaxLen: 1, Prefix: "/", Suffix: ".php",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Values) == 0 || res.Values[0] != "/0.php" {
		t.Fatalf("第一个值 = %q，want /0.php", res.Values[0])
	}

	// ③ 上限：到顶要截断，且 total 仍然是**真实**的组合数。
	res, err = Generate(GenerateRequest{Kind: GenerateBrute, Brute: &BruteSpec{
		Charset: "alnum", MinLen: 4, MaxLen: 4,
	}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 100 || !res.Truncated {
		t.Fatalf("count=%d truncated=%v，want 100/true", res.Count, res.Truncated)
	}
	if res.Total != 62*62*62*62 {
		t.Fatalf("total=%d，want %d（截断只影响生成数，不影响总数）", res.Total, 62*62*62*62)
	}

	// ④ 大数不溢出：36^32 远超 int64，total 必须仍然"很大"，不能变成负数或小数。
	res, err = Generate(GenerateRequest{Kind: GenerateBrute, Brute: &BruteSpec{
		Charset: "lower_digits", MinLen: 1, MaxLen: 32,
	}, Limit: 5})
	if err != nil {
		t.Fatal(err)
	}
	if res.Total <= 0 {
		t.Fatalf("total=%d：组合数溢出成了非正数，页面会写出一个看起来正常的错数", res.Total)
	}
	if !res.Truncated {
		t.Error("5 条远小于组合数，必须报截断")
	}

	// ⑤ 参数不合法要拒绝，不是"尽量凑"。
	for _, spec := range []BruteSpec{
		{Charset: "digits", MinLen: 3, MaxLen: 1},  // 范围反了
		{Charset: "digits", MinLen: 1, MaxLen: 64}, // 长度过大
		{Charset: "  ", MinLen: 1, MaxLen: 1},      // 字符集空
	} {
		if _, err := Generate(GenerateRequest{Kind: GenerateBrute, Brute: &spec}); err == nil {
			t.Errorf("%+v 应该被拒绝", spec)
		}
	}
}

func TestGenerateIDCardChecksumIsCorrect(t *testing.T) {
	// 锚点用 11010519491231002X：这是公开资料里被反复验证过的样例号。
	// 用外部已知值当锚点，是因为"自己算一遍再和自己比"什么都证明不了——我第一版就是拿了一个
	// 自己记错的样例（…001X）当锚点，结果是测试错了、实现对了。
	res, err := Generate(GenerateRequest{Kind: GenerateIDCard, IDCard: &IDCardSpec{
		Regions: []string{"110105"}, BirthFrom: "19491231", BirthTo: "19491231",
		SeqFrom: 2, SeqTo: 4,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Count != 3 {
		t.Fatalf("count=%d，want 3（一个区划 × 一天 × 三个顺序码）", res.Count)
	}
	want := "11010519491231002X"
	found := false
	for _, v := range res.Values {
		if v == want {
			found = true
		}
		if len(v) != 18 {
			t.Fatalf("值 %q 长度 %d，want 18", v, len(v))
		}
		// 逐位重算校验位：产出的号必须自己通过校验，否则拿去用会被任何校验环节挡掉。
		if v[17] != idCardChecksum(v[:17]) {
			t.Fatalf("值 %q 的校验位是 %c，按国标应为 %c", v, v[17], idCardChecksum(v[:17]))
		}
	}
	if !found {
		t.Fatalf("没有生成 11010519491231002X（实际：%v）", res.Values)
	}

	// 区划码位数不对要拒绝。
	if _, err := Generate(GenerateRequest{Kind: GenerateIDCard, IDCard: &IDCardSpec{
		Regions: []string{"1101"}, BirthFrom: "19900101", BirthTo: "19900101",
	}}); err == nil {
		t.Error("5 位的行政区划码应该被拒绝")
	}
	// 日期范围反了要拒绝。
	if _, err := Generate(GenerateRequest{Kind: GenerateIDCard, IDCard: &IDCardSpec{
		Regions: []string{"110101"}, BirthFrom: "19900102", BirthTo: "19900101",
	}}); err == nil {
		t.Error("出生日期范围反了应该被拒绝")
	}
}

func TestGenerateSocialReportsDropped(t *testing.T) {
	res, err := Generate(GenerateRequest{Kind: GenerateSocial, Social: &SocialSpec{
		Bases: []string{"admin"},
		Rules: []string{"upper"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	// admin（基础词本身）+ ADMIN（upper 变体）= 2 条。
	if res.Count != 2 {
		t.Fatalf("count=%d，want 2（admin 与 ADMIN）", res.Count)
	}
	if !contains(res.Values, "admin") || !contains(res.Values, "ADMIN") {
		t.Fatalf("values=%v，want 含 admin 与 ADMIN", res.Values)
	}

	// 两条 base 互为大小写变体时，去重会真的丢东西——必须报出来。
	res, err = Generate(GenerateRequest{Kind: GenerateSocial, Social: &SocialSpec{
		Bases: []string{"admin", "ADMIN"},
		Rules: []string{"upper"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Dropped == 0 {
		t.Errorf("values=%v dropped=0：ADMIN 既是 base 又是 admin 的 upper 变体，"+
			"去重一定丢过东西，报 0 说明我们把重复悄悄吞了", res.Values)
	}

	// 不认识的规则要拒绝，并列出可用规则。
	_, err = Generate(GenerateRequest{Kind: GenerateSocial, Social: &SocialSpec{
		Bases: []string{"a"}, Rules: []string{"l33t"}}})
	if err == nil {
		t.Fatal("不认识的规则应该被拒绝")
	}
	if !strings.Contains(err.Error(), "digit") {
		t.Errorf("错误信息没列出可用规则：%v", err)
	}
}

// TestStatsCountsHintedAsSources 钉住"被多份文件收录"与"文件里写了两遍"的区别。
//
// 这两个数长得很像（都叫"重复"），但含义完全不同：前者说明这个词普遍，后者只说明某个
// 词表作者手滑。统计页把它们分开显示，这里就把它们分开断言。
func TestStatsCountsHintedAsSources(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	rule := DefaultWeightRule()

	// A 文件里 /admin 写两遍（同一文件内重复），B 文件里也有一份 admin。
	if _, err := db.ImportValues(ctx, "dictionaries/a/values.txt",
		[]string{"admin"}, map[string]int{"admin": 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/b/values.txt",
		[]string{"admin", "login"}, nil); err != nil {
		t.Fatal(err)
	}

	st, err := db.Stats(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if st.Values != 2 {
		t.Fatalf("values=%d，want 2（admin、login）", st.Values)
	}
	// admin 被 2 份文件收录 → hinted=1；同一文件里写两遍不会让它变成 2。
	if st.Hinted != 1 {
		t.Fatalf("hinted=%d，want 1：同一文件里写两遍不该被算成「被两份文件收录」", st.Hinted)
	}
	// 分类分布必须把封闭词表 8 个全列出来，包括 0 条的那些。
	if len(st.ByCategory) != len(DictionaryCategories) {
		t.Fatalf("分类分布有 %d 项，want %d（空分类也要出现，它是这个面板最有用的一条）",
			len(st.ByCategory), len(DictionaryCategories))
	}
	zeros := 0
	for _, c := range st.ByCategory {
		if c.Count == 0 {
			zeros++
		}
	}
	if zeros != len(DictionaryCategories) {
		t.Errorf("空分类有 %d 个，want %d（这批值一个分类都没归）", zeros, len(DictionaryCategories))
	}
	// 权重分布要覆盖全部值：分桶是互斥且穷尽的，加起来必须等于总数。
	sum := 0
	for _, b := range st.WeightBuckets {
		sum += b.Count
	}
	if sum != st.Values {
		t.Fatalf("权重分布合计 %d，want %d（分桶漏掉了一些值，直方图就是假的）", sum, st.Values)
	}
}

// TestExportRoundTrips 是导出最重要的性质：**导出的产物必须能原样导入回来**。
//
// 这条一旦破了，用户的库里就会出现两份一样的词，而"重复"的口径从此失效。
func TestExportRoundTrips(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	rule := DefaultWeightRule()

	originals := []string{"/admin", "123456", "a-b", "a b", "带 空格 的值", "#notacomment"}
	if _, err := db.ImportValues(ctx, "dictionaries/a/values.txt", originals, nil); err != nil {
		t.Fatal(err)
	}

	got, err := db.ExportDictionary(ctx, rule, ExportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Count != len(originals) {
		t.Fatalf("导出 %d 条，want %d", got.Count, len(originals))
	}
	// 值里的空格、连字符、井号都必须原样保留：它们可能是 payload 的一部分。
	for _, want := range originals {
		if !contains(got.Values, want) {
			t.Errorf("导出里没有 %q（实际 %v）", want, got.Values)
		}
	}
	// 文本形态是一行一个值，末尾有换行；没有表头、没有引号。
	lines := strings.Split(strings.TrimSuffix(got.Text, "\n"), "\n")
	if len(lines) != len(originals) {
		t.Fatalf("文本有 %d 行，want %d", len(lines), len(originals))
	}
	if strings.Contains(got.Text, "\"") {
		t.Error("导出的文本里出现了引号：CSV 的引号会被 import 当成值的一部分")
	}

	// CRLF：每一个换行都要是 \r\n，不能混着。
	crlf, err := db.ExportDictionary(ctx, rule, ExportOptions{LineEnding: "crlf"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(crlf.Text, "\r\n") != len(originals) {
		t.Fatalf("CRLF 导出的 \\r\\n 有 %d 个，want %d", strings.Count(crlf.Text, "\r\n"), len(originals))
	}
	if strings.Contains(strings.ReplaceAll(crlf.Text, "\r\n", ""), "\n") {
		t.Error("CRLF 导出里混了裸 \\n")
	}

	// 非法换行要拒绝，而不是悄悄退回 LF。
	if _, err := db.ExportDictionary(ctx, rule, ExportOptions{LineEnding: "mac"}); err == nil {
		t.Error("不认识的换行方式应该被拒绝")
	}
}

// TestExportFilterByCategoryIsOR 钉住多选筛选是"任一命中"，不是"全部命中"。
//
// AND 在"导出所有凭据类"这个场景下几乎永远是空集——而那正是多选存在的理由。
func TestExportFilterByCategoryIsOR(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	rule := DefaultWeightRule()
	if _, err := db.ImportBatch(ctx, ImportRecord{Path: "dictionaries/a/values.txt"},
		[]string{"admin"}, nil, []string{"凭据 · 密码"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportBatch(ctx, ImportRecord{Path: "dictionaries/b/values.txt"},
		[]string{"admin:admin"}, nil, []string{"凭据 · 默认"}, nil); err != nil {
		t.Fatal(err)
	}

	one, err := db.ExportDictionary(ctx, rule, ExportOptions{Categories: []string{"凭据 · 密码"}})
	if err != nil {
		t.Fatal(err)
	}
	if one.Count != 1 {
		t.Fatalf("单选一个分类导出 %d 条，want 1", one.Count)
	}
	both, err := db.ExportDictionary(ctx, rule, ExportOptions{
		Categories: []string{"凭据 · 密码", "凭据 · 默认"}})
	if err != nil {
		t.Fatal(err)
	}
	if both.Count != 2 {
		t.Fatalf("选两个分类导出 %d 条，want 2（OR 而不是 AND；AND 会是 0）", both.Count)
	}
	if len(both.Filters.Categories) != 2 || both.Filters.Categories[1] != "凭据 · 默认" {
		t.Errorf("Filters 回显 = %v：导出筛错条件是最常见的错，回显必须忠实", both.Filters.Categories)
	}
}

// TestStatsAndExportDoNotPanicOnEmptyPool：空池是正常初始状态，不能 500。
func TestStatsAndExportDoNotPanicOnEmptyPool(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	st, err := db.Stats(ctx, DefaultWeightRule())
	if err != nil {
		t.Fatalf("空池统计出错：%v", err)
	}
	if st.Values != 0 || len(st.ByCategory) != len(DictionaryCategories) {
		t.Fatalf("空池统计 = %+v", st)
	}
	ex, err := db.ExportDictionary(ctx, DefaultWeightRule(), ExportOptions{})
	if err != nil {
		t.Fatalf("空池导出出错：%v", err)
	}
	if ex.Count != 0 || ex.Text != "" {
		t.Fatalf("空池导出 count=%d text=%q，want 0/空", ex.Count, ex.Text)
	}
}

// 让 time 这个导入不至于因为后续改动而变成未使用（它被 parseYMD 的测试间接依赖）。
var _ = time.Now
