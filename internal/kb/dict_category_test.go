// 本文件守的是**分类的封闭词表**（spec §17.5 R）。
//
// 封闭词表的价值不在"有一个列表"，而在**表外的东西进不来**。所以这里测的重点不是那 8 个名字
// 对不对，而是各种"看起来像分类"的写法会不会被悄悄收下：
//
//	凭据·账号     少了两侧空格 → 会被当成第 9 个词建进库，从此库里有两套写法
//	接口路径       末尾多个空格 → 同上
//	后台路径       一个标签名     → 分类与标签混用，筛选就废了
//
// 这些都不该通过。允许它们通过的时代，库里长出了 `网站路径` 与 `后台路径` 两个近义词，
// 于是"找路径类的值"要在两个下拉框里各勾一次。
package kb

import (
	"context"
	"strings"
	"testing"
)

func TestDictionaryCategoriesAreTheEight(t *testing.T) {
	want := []string{
		"接口路径", "接口参数", "子域名", "文件扩展名",
		"凭据 · 账号", "凭据 · 密码", "凭据 · 默认", "攻击载荷",
	}
	if len(DictionaryCategories) != len(want) {
		t.Fatalf("分类有 %d 个，want %d：%v", len(DictionaryCategories), len(want), DictionaryCategories)
	}
	for i, w := range want {
		if DictionaryCategories[i] != w {
			t.Errorf("第 %d 个 = %q，want %q（顺序即界面顺序，也要固定）", i, DictionaryCategories[i], w)
		}
	}
	// 每个名字都得被认，且只有这 8 个。
	for _, c := range want {
		if !IsKnownCategory(c) {
			t.Errorf("%q 应该在词表里", c)
		}
	}
	// 旧词必须不再被认——包括上一版用来兼容的 `网站路径`。
	for _, old := range []string{"网站路径", "路径", "参数名", "口令", "用户名", "默认凭据", "子域", "扩展名", "弱口令", "Top100"} {
		if IsKnownCategory(old) {
			t.Errorf("%q 是旧词/别名，不该再被认作分类：留着它就是留着第二条线", old)
		}
	}
}

func TestValidateCategoriesRejectsNearMisses(t *testing.T) {
	ok := [][]string{
		nil,
		{},
		{"接口路径"},
		{"凭据 · 密码", "接口路径"},
		{"接口路径", "接口路径"}, // 重复不算错，CanonicalCategories 会去重
	}
	for _, c := range ok {
		if err := ValidateCategories(c); err != nil {
			t.Errorf("ValidateCategories(%v) = %v，want ok", c, err)
		}
	}

	bad := [][]string{
		{"凭据·账号"},     // 少了空格：最像"对的"的错法
		{"凭据  ·  账号"}, // 空格数量不对
		{"后台路径"},      // 是个标签名，不是分类
		{"接口路径", "随便写的"},
		{"Path"},
		{"接口路径"}, // 下面单独说明：这个其实合法，占位防止误删
	}
	for _, c := range bad[:5] {
		if err := ValidateCategories(c); err == nil {
			t.Errorf("ValidateCategories(%v) 应该拒绝：它会被当成第 9 个词建进库", c)
		}
	}
	// 首尾空白是**允许**的：它不是"另一个名字"，而是同一名字的多余空白，trim 之后就是它。
	// 这一条单独写出来，是因为"末尾空格也拒绝"看起来更严格，但那只会让作者莫名其妙。
	if err := ValidateCategories([]string{"接口路径 "}); err != nil {
		t.Errorf("首尾空白应该被 trim 而不是拒绝：%v", err)
	}

	// 错误信息必须列出合法取值，否则作者只能猜。
	err := ValidateCategories([]string{"凭据·账号"})
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	for _, want := range []string{"凭据·账号", "接口路径", "攻击载荷"} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误信息里没有 %q（作者要能照着改）：%s", want, msg)
		}
	}
}

func TestCanonicalCategoriesSortsByVocabulary(t *testing.T) {
	// 输入顺序与词表顺序相反：输出必须按**词表**顺序，否则同样两个分类在两个值上顺序不同，
	// 看起来像"分类不一样"。
	got := CanonicalCategories([]string{"攻击载荷", "接口路径", "接口路径"})
	want := []string{"接口路径", "攻击载荷"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("CanonicalCategories = %v, want %v（按词表顺序去重）", got, want)
	}
	// 词表外的名字排在最后，而不是被丢掉：丢掉等于静默改数据。
	got = CanonicalCategories([]string{"未知词", "接口路径"})
	if len(got) != 2 || got[0] != "接口路径" || got[1] != "未知词" {
		t.Fatalf("CanonicalCategories = %v，want [接口路径 未知词]（表外的排在后面，不丢）", got)
	}
}

// TestImportRejectsUnknownCategory 钉住导入侧的拒绝。
//
// 它在**建任何东西之前**就该拒绝：一次导入会建词、建来源、写批次记录。让一个拼错的分类名
// 走完全程才失败，用户看到的是"导入失败"，而不是"你写的分类不存在"。
func TestImportRejectsUnknownCategory(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	_, err := db.ImportBatch(ctx, ImportRecord{Path: "dictionaries/p/values.txt"},
		[]string{"admin"}, nil, []string{"凭据·账号"}, nil)
	if err == nil {
		t.Fatal("导入时拼错的分类名必须被拒绝")
	}
	if !strings.Contains(err.Error(), "不在词表里") {
		t.Errorf("错误信息没说清是分类的问题：%v", err)
	}
	// 拒绝必须是无副作用的：值、分类、批次，一个都不该被建出来。
	page, err := db.QueryValues(ctx, DefaultWeightRule(), DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 0 {
		t.Fatalf("拒绝之后池里有 %d 个值：拒绝必须是零副作用", len(page.Items))
	}
	words, err := db.VocabList(ctx, "category")
	if err != nil {
		t.Fatal(err)
	}
	if len(words) != 0 {
		t.Fatalf("拒绝之后分类词表里多了 %v：拼错的名字不该被建进库", words)
	}
}

// TestImportAcceptsClosedCategories 正向：合法分类能导进去，且顺序被规范成词表顺序。
func TestImportAcceptsClosedCategories(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	if _, err := db.ImportBatch(ctx, ImportRecord{Path: "dictionaries/p/values.txt"},
		[]string{"admin", "123456"}, nil,
		[]string{"凭据 · 密码", "接口路径"}, []string{"弱"}); err != nil {
		t.Fatalf("合法分类被拒：%v", err)
	}
	page, err := db.QueryValues(ctx, DefaultWeightRule(), DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range page.Items {
		if strings.Join(it.Categories, "|") != "接口路径|凭据 · 密码" {
			t.Errorf("值 %q 的分类 = %v，want 按词表顺序 [接口路径 凭据 · 密码]", it.Value, it.Categories)
		}
	}
}

// TestUpdateValueRejectsUnknownCategory 编辑侧同样受封闭词表约束。
func TestUpdateValueRejectsUnknownCategory(t *testing.T) {
	ctx := context.Background()
	db := newTestDict(t)
	if _, err := db.ImportValues(ctx, "dictionaries/p/values.txt", []string{"admin"}, nil); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = 'admin'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	bad := []string{"后台路径"} // 这是个标签名，不是分类
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: id, Categories: &bad}); err == nil {
		t.Fatal("把标签名当分类写进去必须被拒绝")
	}
	good := []string{"接口路径", "攻击载荷"}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: id, Categories: &good}); err != nil {
		t.Fatalf("合法分类被拒：%v", err)
	}
	v, err := db.GetValue(ctx, DefaultWeightRule(), id)
	if err != nil {
		t.Fatal(err)
	}
	if v.Value != "admin" {
		t.Fatalf("值被改成了 %q：`admin` 本来就没有前导斜杠，路径规则不该动它", v.Value)
	}
	if strings.Join(v.Categories, "|") != "接口路径|攻击载荷" {
		t.Fatalf("分类 = %v，want 按词表顺序", v.Categories)
	}
}
