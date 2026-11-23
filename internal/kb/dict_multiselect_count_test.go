package kb

import (
	"context"
	"path/filepath"
	"testing"
)

// TestQueryValuesTotalMatchesItemsUnderMultiSelect 钉住"共 N 条"与列表行数的一致性。
//
// 这条守的是一个**静默错**：QueryValues 的 COUNT 有一条"便宜路"——给了字典时直接数
// dict_value_source，因为值↔字典是一对一。可它当初的判据只排除了单选（Category==""、
// Tag==""），没排除多选（Categories / Tags 非空）。于是"字典 + 多选筛选"时：
//
//	COUNT 数出整份字典的条数，items 只有命中筛选的那几行。
//
// 页面显示「筛选后 4 / 全份 4」，列表里却只有 2 行——两者都不报错，也没人会发现。
// 多选是表头漏斗引入的入口，这条把那个组合钉死。
func TestQueryValuesTotalMatchesItemsUnderMultiSelect(t *testing.T) {
	dir := t.TempDir()
	db, err := OpenDictDB(filepath.Join(dir, "dictionary.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	ctx := context.Background()
	rule := DefaultWeightRule()

	const path = "dictionaries/t/values.txt"
	if _, err := db.ImportValues(ctx, path, []string{"a", "b", "c", "d"}, nil); err != nil {
		t.Fatalf("import: %v", err)
	}
	catID, err := db.EnsureCategories(ctx, []string{"接口路径", "接口参数"})
	if err != nil {
		t.Fatalf("ensure categories: %v", err)
	}

	idOf := func(want string) int64 {
		page, err := db.QueryValues(ctx, rule, DictFilter{ImportPath: path, Query: want, Limit: 10})
		if err != nil {
			t.Fatalf("query %s: %v", want, err)
		}
		for _, it := range page.Items {
			if it.Value == want {
				return it.ID
			}
		}
		t.Fatalf("value %q not found", want)
		return 0
	}
	// a、b 挂接口路径；c 挂接口参数；d 两个都挂。
	link := func(value string, category string) {
		if _, err := db.db.ExecContext(ctx,
			`INSERT OR IGNORE INTO dict_value_category (value_id, category_id) VALUES (?,?)`,
			idOf(value), catID[category]); err != nil {
			t.Fatalf("link %s→%s: %v", value, category, err)
		}
	}
	link("a", "接口路径")
	link("b", "接口路径")
	link("c", "接口参数")
	link("d", "接口路径")
	link("d", "接口参数")

	// 便宜路：字典 + 多选。修复前 total 会是整份字典的 4。
	page, err := db.QueryValues(ctx, rule, DictFilter{
		ImportPath: path,
		Categories: []string{"接口参数"},
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("query 多选: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("items = %d, want 2（c 与 d 命中接口参数）", len(page.Items))
	}
	if page.Total != len(page.Items) {
		t.Fatalf("total = %d, items = %d：便宜路把 COUNT 算成了整份字典", page.Total, len(page.Items))
	}

	// 多选两个分类：并集 4 个。
	page2, err := db.QueryValues(ctx, rule, DictFilter{
		ImportPath: path,
		Categories: []string{"接口路径", "接口参数"},
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("query 并集: %v", err)
	}
	if len(page2.Items) != 4 || page2.Total != 4 {
		t.Fatalf("并集 total=%d items=%d, want 4/4", page2.Total, len(page2.Items))
	}

	// 多选 + 标签同时给：两个条件都得生效。
	if _, err := db.EnsureTags(ctx, []string{"可爆破"}); err != nil {
		t.Fatalf("ensure tags: %v", err)
	}
	tagID, err := db.EnsureTags(ctx, []string{"可爆破"})
	if err != nil {
		t.Fatalf("ensure tags 2: %v", err)
	}
	if _, err := db.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO dict_value_tag (value_id, tag_id) VALUES (?,?)`,
		idOf("c"), tagID["可爆破"]); err != nil {
		t.Fatalf("link tag: %v", err)
	}
	page3, err := db.QueryValues(ctx, rule, DictFilter{
		ImportPath: path,
		Categories: []string{"接口路径", "接口参数"},
		Tags:       []string{"可爆破"},
		Limit:      50,
	})
	if err != nil {
		t.Fatalf("query cat+tag: %v", err)
	}
	if len(page3.Items) != 1 || page3.Total != 1 {
		t.Fatalf("分类+标签 total=%d items=%d, want 1/1（只剩 c）", page3.Total, len(page3.Items))
	}

	// 无筛选时便宜路仍然生效（数来源行），total 必须还是 4。
	all, err := db.QueryValues(ctx, rule, DictFilter{ImportPath: path, Limit: 50})
	if err != nil {
		t.Fatalf("query all: %v", err)
	}
	if all.Total != 4 || len(all.Items) != 4 {
		t.Fatalf("无筛选时 total=%d items=%d, want 4/4", all.Total, len(all.Items))
	}
}