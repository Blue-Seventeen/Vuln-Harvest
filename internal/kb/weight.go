// 权重公式的唯一实现（spec §3.3，2026-11-22 重定）。
//
//	weight = 10·hint/(hint+hintHalf) + 90·success/(success+successHalf)
//
// 两个输入各有**预算**：收录（hint_count，被几份值文件收录）最多 10 分，实战命中
// （success_count）最多 90 分。每一项都是 n/(n+half) 的形状——头几次最值钱，往后越来越
// 不值，永远拿不满。
//
// # 为什么不再用 min(系数×次数, 上限)
//
// 旧式 `min(hint*0.5, 10) + min(success*3, 60)` 的硬上限把"达到上限"和"远超上限"算成
// 同一个数，于是数据一多，所有有价值的值被压到同一条线上，按权重排序等于没排。合成库
// 实测（10 万条、hint 重尾分布）：
//
//	旧式：8975 条（占全库 9.0%）精确并列在 10.0，"前 20 名"只是这 8975 条按字母序取的
//	      20 条；数据放大 10 倍后有 369 条并列在同一个分数。
//	本式：最大同分组为 1 条。
//
// 渐近式还自带通胀刹车：刷 1000 次命中到 87 分，再刷 100 万次也只是 89.99，谁也到不了 100。
// 所以"用得越多、所有值一起冲向满分"不会发生。
//
// # 两个常数的含义
//
// hintHalf / successHalf 是"拿到一半预算所需的次数"：hint=20 → 5.0 分（预算 10 的一半），
// success=20 → 45.0 分（预算 90 的一半）。这两个数是可辩论的业务判断，所以放 kb.json。
//
// # 换算关系（用来判断公式是否符合直觉）
//
//	1 次实战命中 ≈ 被 15 份值文件收录
//	3 次实战命中（11.7 分）高于任何收录数（上限不到 10 分）
//
// 即"被 200 份字典抄来抄去、从没打中"（9.09 分）压不过"只被 1 份收录、打中 3 次"
// （12.22 分）。字典高度同源，收录数衡量的是复制传播，不是有效性。
//
// # 边界
//
// 恒在 [0, 100) 内。输入为负按 0 处理（SQL 侧列上有 CHECK(>=0)，正常数据到不了）。
package kb

import "math"

// 两项的预算。和恒等于 100，但两项都只能无限逼近，所以总分永远 < 100。
const (
	weightHintBudget    = 10.0
	weightSuccessBudget = 90.0
)

// WeightSQL 是算权重的 SQL 表达式，占位符 ?1 = HintHalf、?2 = SuccessHalf。
//
// **新增/修改任何一处权重查询都必须用这个常量**，不要在别处再抄一遍公式。这条公式曾经在
// 六处各有一份副本（两处生产 SQL、一处统计 SQL、三处 bench），改一次要记得六处。
//
// 两个具体的坑：
//
//   - **必须写 10.0 / 90.0 与 + ?1 这类浮点形态。** hint_count 是 INTEGER 列，写成
//     `10*hint_count/(hint_count+20)` 会走 SQLite 的**整数除法**：hint=1 时得 0 而不是
//     0.476。整条曲线被截成几十个整数台阶，而且不报错、不崩、不给 Inf——只是静默换了个
//     函数。本项目真实数据的 hint 全落在 1–5，正是截断最狠的地段。
//   - MIN / MAX 在这里是**两参数标量函数**，不是聚合。写成一个参数会把整表聚成一行。
//
// 最外层的 MIN 是防御而不是必需：int64 极限输入下两项同时贴住预算，和恰好等于 100.0，
// 而"权重 < 100"是页面刻度条与分桶合计的前提。
const WeightSQL = `MIN(99.99999999999999,
		MAX(0.0,
			10.0 * hint_count / (hint_count + ?1)
			+ 90.0 * success_count / (success_count + ?2)))`

// WeightArgs 是 WeightSQL 的绑定参数，顺序与 ?1 ?2 一致。
//
// 权重参数必须紧挨着放在参数表**最前面**，因为表达式出现在 SELECT 列表里（在 WHERE 之前）。
// 这里踩过一次：COUNT 查询没有权重占位符，却被绑了权重参数，于是第一个 `?`（import_path）
// 被绑成系数，筛选永远匹配不到、页面显示"共 0 条"而列表里明明有行。
func WeightArgs(rule WeightRule) []any {
	rule = rule.WithDefaults()
	return []any{rule.HintHalf, rule.SuccessHalf}
}

// Weight 是 WeightSQL 的 Go 实现，逐位等价（有测试钉住）。
//
// 为什么要两份实现：排序与分页走 SQL（要按它 ORDER BY），详情页、统计、测试与门禁走 Go。
// 两边不一致的症状是"同一行在两个地方两个分数"，所以必须钉死。
//
// 返回值**不四舍五入**：显示层负责保留一位小数（app.js），保留精度在这里会让排序和
// 分桶失去分辨率——真实数据域（hint 0..50 × success 0..20）里 86% 的格点会在一位小数上
// 撞成同一个数字。
func (r WeightRule) Weight(hint, success int) float64 {
	r = r.WithDefaults()
	h, s := float64(hint), float64(success)
	// 负数按 0：SQL 侧列上有 CHECK，正常数据到不了；这里防的是调用方传错。
	if h < 0 {
		h = 0
	}
	if s < 0 {
		s = 0
	}
	w := weightHintBudget*h/(h+r.HintHalf) + weightSuccessBudget*s/(s+r.SuccessHalf)
	if math.IsNaN(w) || w < 0 {
		return 0
	}
	if w >= 100 {
		return math.Nextafter(100, 0)
	}
	return w
}
