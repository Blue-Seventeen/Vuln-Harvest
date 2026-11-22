// 本文件守"列表里能看见关联"这件事。
//
// 关联在 dict_association 表里只存一行，但语义是双向的：admin : login 这一条，对 admin
// 是"它配 login"，对 login 同样是"它配 admin"。列表页要把这条摘要带给两端，否则表格里
// 有关联和没关联长得一模一样——这正是 2026-11-22 提的问题。
package kb

import (
	"context"
	"testing"
)

func TestQueryValuesCarriesAssociationSummary(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	a := insertValue(t, db, "/admin")
	b := insertValue(t, db, "/login")

	// 建关联之前：两个值都没有摘要，且字段必须是"空"而不是"0 个"。
	page, err := db.QueryValues(ctx, rule, DictFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	for _, it := range page.Items {
		if it.AssociationCount != 0 || firstAssoc(it) != "" {
			t.Fatalf("%q 还没建关联就有了摘要: %d / %q", it.Value, it.AssociationCount, firstAssoc(it))
		}
	}

	if err := db.AddAssociation(ctx, a, b, "一起用"); err != nil {
		t.Fatalf("AddAssociation: %v", err)
	}

	page, err = db.QueryValues(ctx, rule, DictFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	got := map[string]DictValue{}
	for _, it := range page.Items {
		got[it.Value] = it
	}

	// 两端都要有，而且各自看到的是**对方**。只给一端是这条功能最容易出的错。
	if v := got["/admin"]; v.AssociationCount != 1 || firstAssoc(v) != "/login" {
		t.Fatalf("/admin 的摘要 = %d / %q, want 1 / \"/login\"", v.AssociationCount, firstAssoc(v))
	}
	if v := got["/login"]; v.AssociationCount != 1 || firstAssoc(v) != "/admin" {
		t.Fatalf("/login 的摘要 = %d / %q, want 1 / \"/admin\"（双向，反向也要看得到）",
			v.AssociationCount, firstAssoc(v))
	}
}

func TestAssociationSummaryCountsEveryLink(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	a := insertValue(t, db, "admin")
	b := insertValue(t, db, "123456")
	c := insertValue(t, db, "admin888")

	for _, pair := range [][2]int64{{a, b}, {a, c}} {
		if err := db.AddAssociation(ctx, pair[0], pair[1], ""); err != nil {
			t.Fatalf("AddAssociation: %v", err)
		}
	}

	page, err := db.QueryValues(ctx, rule, DictFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	for _, it := range page.Items {
		if it.Value != "admin" {
			continue
		}
		if it.AssociationCount != 2 {
			t.Fatalf("admin 的关联数 = %d, want 2", it.AssociationCount)
		}
		// 两条关联都没设排除，第一条只要有值即可——它是最强的那条，
		// 而不是"第一条"（排序由 hint/success 决定）。
		if firstAssoc(it) == "" {
			t.Fatal("有两条关联却没有代表值")
		}
	}
}

// TestAssociationSummaryIgnoresValuesOutsideThePage 钉住"只算这一页"：
// 关联的另一端不在当前页时，这一端仍然要显示摘要（否则翻页就会看到摘要忽有忽无）。
func TestAssociationSummaryIgnoresValuesOutsideThePage(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	a := insertValue(t, db, "aaa")
	b := insertValue(t, db, "zzz")
	if err := db.AddAssociation(ctx, a, b, ""); err != nil {
		t.Fatalf("AddAssociation: %v", err)
	}

	// 只取 aaa 那一页：zzz 不在页内，但 aaa 的摘要仍应指向 zzz。
	page, err := db.QueryValues(ctx, rule, DictFilter{Query: "aaa", Limit: 10})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("页内应有 1 条，实际 %d", len(page.Items))
	}
	if got := page.Items[0]; got.AssociationCount != 1 || firstAssoc(got) != "zzz" {
		t.Fatalf("摘要 = %d / %q, want 1 / \"zzz\"", got.AssociationCount, firstAssoc(got))
	}
}

// firstAssoc 取第一条关联（列表按强度排序，第一条就是最强的）。
func firstAssoc(v DictValue) string {
	if len(v.Associations) == 0 {
		return ""
	}
	return v.Associations[0]
}

// TestAssociationSummaryKeepsEveryLink 守"一个值可以有多个关联，而且**全都要**出现"。
//
// 这条是用户报上来的：123456 同时配 admin 和 whoami，表格里只显示 admin，另一条只有
// tooltip 里一句"共 2 个"。根因不是渲染——后端当时只返回"最强的那个"。
//
// 只返回一个的诱惑在于"表格地方不够"，但那是**显示**问题，该在前端折叠成 +N，不该让
// 后端丢数据：把信息的丢失放在数据层，前端再怎么改都补不回来。
func TestAssociationSummaryKeepsEveryLink(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	hub := insertValue(t, db, "123456")
	for _, name := range []string{"admin", "root", "whoami"} {
		other := insertValue(t, db, name)
		if err := db.AddAssociation(ctx, hub, other, ""); err != nil {
			t.Fatalf("AddAssociation(%s): %v", name, err)
		}
	}

	page, err := db.QueryValues(ctx, rule, DictFilter{Limit: 10})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	var got *DictValue
	for i := range page.Items {
		if page.Items[i].Value == "123456" {
			got = &page.Items[i]
		}
	}
	if got == nil {
		t.Fatal("列表里没有 123456")
	}
	if len(got.Associations) != 3 {
		t.Fatalf("123456 只带回 %d 条关联 %v，应当是全部 3 条", len(got.Associations), got.Associations)
	}
	if got.AssociationCount != 3 {
		t.Fatalf("AssociationCount = %d, want 3", got.AssociationCount)
	}
	// 另一端各自只看到 123456 一条。
	for _, name := range []string{"admin", "root", "whoami"} {
		for _, it := range page.Items {
			if it.Value != name {
				continue
			}
			if len(it.Associations) != 1 || it.Associations[0] != "123456" {
				t.Fatalf("%s 的关联 = %v, want [\"123456\"]", name, it.Associations)
			}
		}
	}
}
