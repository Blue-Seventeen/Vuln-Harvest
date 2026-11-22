// 本文件守"记录一次实战命中"：计数 +1、时刻落库、权重跟着变。
//
// 为什么这些断言值得写：`success_count` 在本次改动之前**没有任何写入点**，所以权重里那
// 90 分从来没被挣过一分——线上所有值的权重都只由"被几份文件收录"决定，最高不到 10 分。
// 这个功能是那 90 分唯一的来源，它错了整个权重体系就是装饰。
package kb

import (
	"context"
	"testing"
	"time"
)

// insertValue 直接插一行，绕开导入：这些用例只关心成功计数，与来源无关。
func insertValue(t *testing.T, db *DictDB, value string) int64 {
	t.Helper()
	res, err := db.db.Exec(`INSERT INTO dict_value (value) VALUES (?)`, value)
	if err != nil {
		t.Fatalf("insert %q: %v", value, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		t.Fatalf("last insert id: %v", err)
	}
	return id
}

func TestRecordHitCountsStampsAndRaisesWeight(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()
	id := insertValue(t, db, "admin")

	before, err := db.GetValue(ctx, rule, id)
	if err != nil || before == nil {
		t.Fatalf("GetValue before: %v %v", before, err)
	}
	if before.SuccessCount != 0 || before.LastHitAt != "" {
		t.Fatalf("新值应当是 0 次命中、没有时刻，实际 %d / %q",
			before.SuccessCount, before.LastHitAt)
	}

	now := time.Date(2026, 11, 22, 9, 30, 0, 0, time.UTC)
	after, err := db.RecordHit(ctx, rule, id, 1, now)
	if err != nil || after == nil {
		t.Fatalf("RecordHit: %v %v", after, err)
	}
	if after.SuccessCount != 1 {
		t.Fatalf("命中次数 = %d, want 1", after.SuccessCount)
	}
	// 时刻必须是 UTC RFC3339 且能被解析回来——将来时间衰减就是按它算年龄的。
	if after.LastHitAt != "2026-11-22T09:30:00Z" {
		t.Fatalf("last_hit_at = %q, want 2026-11-22T09:30:00Z", after.LastHitAt)
	}
	if _, err := time.Parse(time.RFC3339, after.LastHitAt); err != nil {
		t.Fatalf("last_hit_at 不是合法的 RFC3339: %v", err)
	}
	// 权重必须真的变大：这是"命中能换来分数"这件事的最小证明。
	if !(after.Weight > before.Weight) {
		t.Fatalf("记了命中但权重没变：%v → %v", before.Weight, after.Weight)
	}
	// 1 次命中 = 90·1/21 ≈ 4.286 分（hint=0 时总分就是它）。
	if want := 90.0 / 21; after.Weight < want-1e-9 || after.Weight > want+1e-9 {
		t.Fatalf("1 次命中后权重 = %v, want %v", after.Weight, want)
	}
}

func TestRecordHitAccumulatesAndMovesTimestamp(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()
	id := insertValue(t, db, "backup")

	early := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	late := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if _, err := db.RecordHit(ctx, rule, id, 3, early); err != nil {
		t.Fatalf("第一次: %v", err)
	}
	v, err := db.RecordHit(ctx, rule, id, 2, late)
	if err != nil {
		t.Fatalf("第二次: %v", err)
	}
	if v.SuccessCount != 5 {
		t.Fatalf("命中次数 = %d, want 5（3+2 累加，不是覆盖）", v.SuccessCount)
	}
	if v.LastHitAt != "2026-06-01T12:00:00Z" {
		t.Fatalf("last_hit_at = %q, want 最后一次的时间", v.LastHitAt)
	}
}

func TestRecordHitDeltaBounds(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	// delta ≤ 0 按 1 处理：请求形状不合法不该变成"记了 0 次"这种静默失败。
	zero := insertValue(t, db, "zero")
	v, err := db.RecordHit(ctx, rule, zero, 0, time.Now())
	if err != nil {
		t.Fatalf("delta=0: %v", err)
	}
	if v.SuccessCount != 1 {
		t.Fatalf("delta=0 之后命中次数 = %d, want 1", v.SuccessCount)
	}
	neg := insertValue(t, db, "neg")
	v, err = db.RecordHit(ctx, rule, neg, -7, time.Now())
	if err != nil {
		t.Fatalf("delta=-7: %v", err)
	}
	if v.SuccessCount != 1 {
		t.Fatalf("delta=-7 之后命中次数 = %d, want 1（负数不能被当成扣分）", v.SuccessCount)
	}

	// 超过上限报错，而不是悄悄截断成上限——截断会让"我记了 500 次"变成谎话。
	big := insertValue(t, db, "big")
	if _, err := db.RecordHit(ctx, rule, big, MaxHitDelta+1, time.Now()); err == nil {
		t.Fatalf("delta=%d 应当报错", MaxHitDelta+1)
	}
	if v, err := db.GetValue(ctx, rule, big); err != nil || v.SuccessCount != 0 {
		t.Fatalf("越界的那次不该写进库：%d / %v", v.SuccessCount, err)
	}
}

func TestRecordHitUnknownValue(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	v, err := db.RecordHit(ctx, DefaultWeightRule(), 999999, 1, time.Now())
	if err != nil {
		t.Fatalf("不存在的 id 不该是内部错误: %v", err)
	}
	if v != nil {
		t.Fatalf("不存在的 id 应当返回 nil，实际 %+v", v)
	}
}

// TestDictSchemaIsV7 钉住版本号：v7 是"加了 last_hit_at"的那一版。版本号写错会让
// migrate 跳过加列，而 v6 的库里那一列不存在 → 所有读取 last_hit_at 的查询直接报错。
func TestDictSchemaIsV7(t *testing.T) {
	db := newTestDict(t)
	v, err := db.SchemaVersion()
	if err != nil {
		t.Fatal(err)
	}
	if v != "7" || DictSchemaVersion != "7" {
		t.Fatalf("schema 版本 = %q（常量 %q），want 7", v, DictSchemaVersion)
	}
	var hasColumn bool
	rows, err := db.db.Query(`SELECT name FROM pragma_table_info('dict_value')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name == "last_hit_at" {
			hasColumn = true
		}
	}
	if !hasColumn {
		t.Fatal("dict_value 上找不到 last_hit_at 列")
	}
}
