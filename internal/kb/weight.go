// 权重公式的唯一实现（spec §3.3，2026-11-22 重定；同日加时间衰减）。
//
//	weight = 10·hint/(hint+hintHalf) + 90·success/(success+successHalf)·decay
//	decay  = 0.5^(距上次命中的天数 / 半衰期天数)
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
// # 时间衰减：为什么乘在命中项上，而不是整体
//
// 衰减的是**证据的时效性**。被多少份字典收录是"它存在过"的事实，不会因为时间流逝变成假的；
// 而"上个月打中过"到明年还能不能打中，才是真会过期的信息。所以 10:90 里只有 90 那部分带
// 衰减，收录项不衰减——否则一份抄来抄去的老字典会整体归零，连"它被人收着"这个信息也丢了。
//
// 没命中过（last_hit_at 为空）时 decay = 1.0。这看起来反直觉（"从没打中"不该拿满分），
// 但命中项此时本来就是 `90·0/(0+20) = 0`，乘 1 乘 0 都是 0。给它 1.0 是为了让"未命中"
// 这个状态在数学上是**中性元**，而不是让 decay 这个量去表达两件事。
//
// 半衰期默认 180 天（spec U-8）。这个数的判据：字典里的通用值（admin、backup）有效性以年
// 计，而一次演练里打中的具体路径往往几周就失效；180 天让"半年前打过"的信度掉一半，又不至于
// 让季度的复测结果一文不值。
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
// 未来时间戳（时钟回拨）也按 0 天算——衰减只能扣分，不能因为时钟倒退而凭空加分。
package kb

import (
	"math"
	"time"
)

// 两项的预算。和恒等于 100，但两项都只能无限逼近，所以总分永远 < 100。
const (
	weightHintBudget    = 10.0
	weightSuccessBudget = 90.0
)

// daysPerSecond 把秒差换算成天。写成常量而不是现算，是为了让 SQL 与 Go 两边用同一个字面量：
// 两边各写一个 86400 也许多少年都不会不一样，但"能不一样"这件事本身就是隐患。
const secondsPerDay = 86400.0

// WeightSQL 是算权重的 SQL 表达式。
//
// 占位符（**顺序固定，WeightArgs 负责绑定**）：
//
//	?1 = HintHalf（份）
//	?2 = SuccessHalf（次）
//	?3 = DecayHalfLifeDays（天）
//	?4 = 参考时刻的 Unix 秒（整数）
//
// **新增/修改任何一处权重查询都必须用这个常量**，不要在别处再抄一遍公式。这条公式曾经在
// 六处各有一份副本（两处生产 SQL、一处统计 SQL、三处 bench），改一次要记得六处。
//
// 四个具体的坑：
//
//   - **必须写 10.0 / 90.0 与 + ?1 这类浮点形态。** hint_count 是 INTEGER 列，写成
//     `10*hint_count/(hint_count+20)` 会走 SQLite 的**整数除法**：hint=1 时得 0 而不是
//     0.476。整条曲线被截成几十个整数台阶，而且不报错、不崩、不给 Inf——只是静默换了个
//     函数。本项目真实数据的 hint 全落在 1–5，正是截断最狠的地段。
//   - MIN / MAX 在这里是**两参数标量函数**，不是聚合。写成一个参数会把整表聚成一行。
//   - 时间差用**整数秒**（?4 减 strftime('%s')），不用 julianday。儒略日是两个 ~2.46e6 的
//     大数相减，float64 只剩约 9 位有效小数，天差精度止于微秒级，和 Go 侧永远差一点点；
//     整数秒相减是精确的，除法只有一次舍入。pow 本身两边逐位一致（实测相对误差 0）。
//   - 时间戳解析不出来时 COALESCE 回 ?4（= 0 天），与 Go 侧"解析失败按未命中处理"对齐。
//     少了这一层，脏数据会让 pow 得到 NULL，整个权重列变 NULL，Scan 直接报错。
const WeightSQL = `MIN(99.99999999999999,
		MAX(0.0,
			10.0 * hint_count / (hint_count + ?1)
			+ 90.0 * success_count / (success_count + ?2)
				* CASE WHEN last_hit_at = '' THEN 1.0
					ELSE pow(0.5, MAX(0.0, ?4 - COALESCE(CAST(strftime('%s', last_hit_at) AS INTEGER), ?4)) / ` +
	// 注意：这个 86400.0 必须与 Go 侧的 secondsPerDay 是同一个值。
	`86400.0 / ?3)
				  END))`

// WeightArgsAt 是 WeightSQL 的绑定参数，参考时刻由调用方给定。
//
// 为什么参考时刻要**绑成参数**而不是用 SQL 里的 'now'：一次查询里 'now' 是查询开始时刻，
// 而 Go 侧算同一个权重用的是它自己的 time.Now()，两者差几微秒，衰减系数就差一点，SQL 与 Go
// 的等价测试再也对不上。绑参数之后两边共享同一个瞬间，测试也能把时刻钉死。
//
// 权重参数必须紧挨着放在参数表**最前面**，因为表达式出现在 SELECT 列表里（在 WHERE 之前）。
// 这里踩过一次：COUNT 查询没有权重占位符，却被绑了权重参数，于是第一个 `?`（import_path）
// 被绑成系数，筛选永远匹配不到、页面显示"共 0 条"而列表里明明有行。
func WeightArgsAt(rule WeightRule, now time.Time) []any {
	rule = rule.WithDefaults()
	return []any{rule.HintHalf, rule.SuccessHalf, rule.DecayHalfLifeDays, now.Unix()}
}

// WeightArgs 用"此刻"作为参考时刻。生产查询用这个。
func WeightArgs(rule WeightRule) []any {
	return WeightArgsAt(rule, time.Now())
}

// Decay 是时间衰减系数，与 WeightSQL 里那一段逐位等价。
//
// 返回值落在 (0, 1]：从没命中过、或时间戳解析不出来，都是 1.0（中性元，见文件头）。
func (r WeightRule) Decay(lastHitAt string, now time.Time) float64 {
	r = r.WithDefaults()
	if lastHitAt == "" {
		return 1
	}
	hit, err := time.Parse(time.RFC3339, lastHitAt)
	if err != nil {
		// 脏数据按"未命中"处理而不是按"很久以前"：后者会让这个值的分数无缘无故掉到接近 0，
		// 而人看到的是一个看不出原因的低分。
		return 1
	}
	diff := now.Unix() - hit.Unix()
	if diff < 0 {
		diff = 0 // 时钟回拨：衰减只能扣分，不能加分
	}
	return math.Pow(0.5, float64(diff)/secondsPerDay/float64(r.DecayHalfLifeDays))
}

// DecayAgeDays 返回距上次命中的天数（未命中返回 -1）。显示层要用它解释"为什么这个值掉了分"。
func DecayAgeDays(lastHitAt string, now time.Time) (float64, bool) {
	if lastHitAt == "" {
		return 0, false
	}
	hit, err := time.Parse(time.RFC3339, lastHitAt)
	if err != nil {
		return 0, false
	}
	diff := now.Unix() - hit.Unix()
	if diff < 0 {
		diff = 0
	}
	return float64(diff) / secondsPerDay, true
}

// Weight 是 WeightSQL 的 Go 实现，逐位等价（有测试钉住）。
//
// 为什么要两份实现：排序与分页走 SQL（要按它 ORDER BY），详情页、统计、测试与门禁走 Go。
// 两边不一致的症状是"同一行在两个地方两个分数"，所以必须钉死。
//
// 返回值**不四舍五入**：显示层负责保留一位小数（app.js），保留精度在这里会让排序和
// 分桶失去分辨率——真实数据域（hint 0..50 × success 0..20）里 86% 的格点会在一位小数上
// 撞成同一个数字。
func (r WeightRule) Weight(hint, success int, lastHitAt string, now time.Time) float64 {
	r = r.WithDefaults()
	h, s := float64(hint), float64(success)
	// 负数按 0：SQL 侧列上有 CHECK，正常数据到不了；这里防的是调用方传错。
	if h < 0 {
		h = 0
	}
	if s < 0 {
		s = 0
	}
	w := weightHintBudget*h/(h+r.HintHalf) +
		weightSuccessBudget*s/(s+r.SuccessHalf)*r.Decay(lastHitAt, now)
	if math.IsNaN(w) || w < 0 {
		return 0
	}
	if w >= 100 {
		return math.Nextafter(100, 0)
	}
	return w
}
