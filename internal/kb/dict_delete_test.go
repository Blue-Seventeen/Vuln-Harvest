// 本文件守"删除一个值"这件事，因为它是这个库里**唯一不可撤销**的动作。
//
// 为什么它值得单独一个文件：备份能救回"改错了备注"，救不回"删错了行"——除非有人记得
// 导出过。所以这里的断言比别处更细：删掉的必须真没了，**不该被牵连的必须还在**。
package kb

import (
	"context"
	"testing"
)

func TestDeleteValueRemovesRowAndCascades(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()

	victim := insertValue(t, db, "victim")
	partner := insertValue(t, db, "partner")
	bystander := insertValue(t, db, "bystander")

	if err := db.AddAssociation(ctx, victim, partner, "配对啊"); err != nil {
		t.Fatalf("AddAssociation: %v", err)
	}
	if err := db.AddAssociation(ctx, bystander, partner, "旁观者也有份"); err != nil {
		t.Fatalf("AddAssociation: %v", err)
	}

	ok, err := db.DeleteValue(ctx, victim)
	if err != nil {
		t.Fatalf("DeleteValue: %v", err)
	}
	if !ok {
		t.Fatal("DeleteValue 说没有这一行，但它刚建出来")
	}

	// ① 值本身没了。
	got, err := db.GetValue(ctx, DefaultWeightRule(), victim)
	if err != nil {
		t.Fatalf("DeleteValue 之后 GetValue 报错: %v", err)
	}
	if got != nil {
		t.Fatalf("删过之后还能读到 %q", got.Value)
	}

	// ② 它的关联被级联清掉，而**另一端还在**。
	//    只清一半是这条最典型的错法：victim 的关联没了，partner 那边还挂着一条指向空的行。
	assoc, err := db.AssociationsOf(ctx, partner)
	if err != nil {
		t.Fatalf("AssociationsOf: %v", err)
	}
	for _, a := range assoc {
		if a.ValueID == victim || a.AssociatedID == victim {
			t.Fatalf("victim 的关联还在: %+v", a)
		}
	}

	// ③ 旁观的那条关联原封不动。级联不能连坐——删一个值把别人的关联一起带走，
	//    是这个动作最坏的失败方式，而且很难在事后发现"少了什么"。
	var stillThere bool
	for _, a := range assoc {
		if a.ValueID == bystander && a.AssociatedID == partner {
			stillThere = true
		}
		// 保留的那条备注也要在：CASCADE 不该顺手改内容。
		if a.Comment != "旁观者也有份" {
			t.Fatalf("剩下那条关联的备注变了: %q", a.Comment)
		}
	}
	if !stillThere {
		t.Fatalf("删 victim 时把旁观者的关联也删了：%+v", assoc)
	}

	// ④ 删第二次要老实说"没有这一行"，而不是假装成功。
	ok, err = db.DeleteValue(ctx, victim)
	if err != nil {
		t.Fatalf("第二次 DeleteValue 报错: %v", err)
	}
	if ok {
		t.Fatal("第二次删同一个 id 仍返回 true")
	}
}

// TestDeleteValueLeavesSourceRowsOfOthers 守"删值只清它自己的来源行"。
//
// 来源行说明"这个值是从哪份文件的第几行进来的"。删 A 不能减少 B 的 hint_count——那会让
// 一个没被碰过的值突然掉权重，而页面上看不出原因。
func TestDeleteValueLeavesSourceRowsOfOthers(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	a := insertValue(t, db, "aaa")
	b := insertValue(t, db, "bbb")
	if _, err := db.ImportValues(ctx, "dictionaries/x/values.txt",
		[]string{"aaa", "bbb"}, map[string]int{"aaa": 1, "bbb": 1}); err != nil {
		t.Fatalf("ImportValues: %v", err)
	}
	// 删之前记下两边的收录次数。
	beforeB, err := db.GetValue(ctx, rule, b)
	if err != nil || beforeB == nil {
		t.Fatalf("GetValue b: %v %v", beforeB, err)
	}

	if _, err := db.DeleteValue(ctx, a); err != nil {
		t.Fatalf("DeleteValue: %v", err)
	}

	afterB, err := db.GetValue(ctx, rule, b)
	if err != nil || afterB == nil {
		t.Fatalf("删 aaa 之后 bbb 读不到了: %v %v", afterB, err)
	}
	if afterB.HintCount != beforeB.HintCount {
		t.Fatalf("删 aaa 让 bbb 的收录数从 %d 变成 %d", beforeB.HintCount, afterB.HintCount)
	}
}
