// 记录一次实战命中（success_count +1），并把时刻写进 last_hit_at。
//
// # 为什么这是"命中"唯一该走的路
//
// 权重里那 90 分只能靠这个计数挣：`90·success/(success+20)`。在它之前，`success_count`
// 在产品里没有任何写入点，线上恒为 0——所以权重实际只由"被几份文件收录"决定，最高不到 10 分。
// 这个入口落地之后，命中才第一次可能发生。
//
// # 为什么时间存 UTC、而且和计数同一条 UPDATE
//
// 分成两句写就会出现"计数加了、时间没加"的中间态，而时间原本就是给将来的衰减用的：缺了它
// 衰减会把这条算成"从没命中"，等于把刚记的战果丢掉。一条 UPDATE 是最小的原子单位。
//
// 存 UTC 是因为它要参与跨时区比较；给人看的时候由页面和服务端各自折成本地时间。
package kb

import (
	"context"
	"fmt"
	"time"
)

// MaxHitDelta 是一次调用最多加几次。
//
// 存在的意义不是防溢出，是防"误按着不放"和"脚本一次刷一万次"。刷分本身没有意义——权重只
// 影响排序——但一次刷满会让整库的相对顺序失去参考价值，而这个库的价值就在于顺序。
const MaxHitDelta = 100

// RecordHit 给一个值加 delta 次命中（delta ≤ 0 时按 1 处理，超过 MaxHitDelta 报错）。
//
// 返回更新后的值（含新权重）；id 不存在时返回 (nil, nil)——由调用方翻成 404，而不是把
// "没这个值"当成内部错误。
//
// now 由调用方给，不在函数里取 time.Now()：测试要能钉住时间，否则断言只能写成"大概是今天"。
func (d *DictDB) RecordHit(ctx context.Context, rule WeightRule, id int64, delta int, now time.Time) (*DictValue, error) {
	if delta <= 0 {
		delta = 1
	}
	if delta > MaxHitDelta {
		return nil, fmt.Errorf("kb: 一次最多记 %d 次命中，收到 %d", MaxHitDelta, delta)
	}
	if now.IsZero() {
		now = time.Now()
	}
	stamp := now.UTC().Format(time.RFC3339)

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("kb: begin record hit: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx,
		`UPDATE dict_value SET success_count = success_count + ?, last_hit_at = ? WHERE id = ?`,
		delta, stamp, id)
	if err != nil {
		return nil, fmt.Errorf("kb: record hit %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("kb: record hit %d: %w", id, err)
	}
	if n == 0 {
		// 没有这一行。不回滚也行（什么都没改），但显式 rollback 让意图清楚。
		return nil, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("kb: commit record hit: %w", err)
	}
	// 用命中自己的时刻算权重，而不是 time.Now()：刚写进去的战果不该立刻背上几秒的衰减。
	return d.GetValueAt(ctx, rule, id, now)
}
