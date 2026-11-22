// 本文件是字典库的**统计**（手册「字典统计」）。纯读，不写任何东西。
//
// # 为什么统计单独存在
//
// 管理页回答"这个值是什么"，统计回答"我这批字典整体像什么"：哪些分类是空的、重复度集中在
// 哪、"重复"高的值是不是真的常用。没有它，作者只能一页页翻——而池子的意义正是"不用翻"。
//
// # 为什么不给"平均权重"这种数
//
// 权重是 `min(重复×0.5,10) + min(命中×3,60)`，两个分段的 min 让它的平均值没有意义（绝大多数
// 值落在 0.5–2 之间，平均值只会稳定地告诉人"差不多是 1"）。所以这里给**分布**（按区间计数），
// 那才是能拿来做判断的形状。
package kb

import (
	"context"
	"fmt"
)

// CategoryCount 是一个分类有多少个值。
type CategoryCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// TagCount 是一个标签有多少个值。
type TagCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// WeightBucket 是权重落在一个区间里的值有多少个。
type WeightBucket struct {
	// Label 是给人看的区间，如 `0`、`1–25`。左闭右开。
	Label string `json:"label"`
	Count int    `json:"count"`
}

// DictStats 是统计页要的全部数字。
//
// 每个字段都直接对应面板上的一行：没有"留着以后用"的字段——那种字段最终会变成永远为 0
// 的一行字，而用户会以为功能坏了。
type DictStats struct {
	// Values 是池里的值总数；Sources 是"收录关系"总数（一个值被 3 份文件收录就是 3 条）。
	Values  int `json:"values"`
	Sources int `json:"sources"`
	// Files 是有过导入记录的值文件数；Batches 是导入批次数（同一文件重导会新增批次）。
	Files   int `json:"files"`
	Batches int `json:"batches"`
	// Orphans 是没有任何来源的值（手工加的、或来源文件被删了）。
	Orphans int `json:"orphans"`
	// Hinted 是被 ≥2 份文件收录的值数。这些才是"真的常见"，单个文件里写两遍不算。
	Hinted int `json:"hinted"`
	// Categorized / Tagged 是被归了类 / 打了标签的值数。用来暴露"分类还没整理完"。
	Categorized int `json:"categorized"`
	Tagged      int `json:"tagged"`

	ByCategory    []CategoryCount `json:"by_category"`
	TopTags       []TagCount      `json:"top_tags"`
	WeightBuckets []WeightBucket  `json:"weight_buckets"`
	// TopValues 是权重最高的前几个值。权重相同则按重复次数、再按值排，避免每次刷新顺序乱跳。
	TopValues []DictValue `json:"top_values"`

	// GeneratedAtText 是"这次统计是什么时候算的"，**由服务端折成本地时间**。
	//
	// 不由页面自己 new Date()：本项目有一条明确的规矩——时间的显示形态归服务端（见
	// static_pages_test.go 的守卫）。页面上如果有第二个时间来源，两个时间就一定会在某个
	// 时区/夏令时边界上打架。kb 包不管格式化，这个字段由 httpapi 填。
	GeneratedAtText string `json:"generated_at_text"`
}

// MaxTopTags / MaxTopValues 是统计页里两张小名单的长度。
//
// 它们不是分页：统计页回答"整体形状"，给它一百行就变成了另一个列表页。要看完整个标签表，
// 管理页有筛选下拉。
const (
	MaxTopTags   = 12
	MaxTopValues = 5
)

// Stats 算出统计页要的数字。
//
// rule 是权重规则：区间分布要用它算权重，所以调用方传进来的那份必须与页面显示的一致——
// 否则"页面说权重 3"和"统计说落在 1–25"会互相矛盾。
func (d *DictDB) Stats(ctx context.Context, rule WeightRule) (*DictStats, error) {
	out := &DictStats{
		ByCategory:    make([]CategoryCount, 0, len(DictionaryCategories)),
		TopTags:       []TagCount{},
		WeightBuckets: []WeightBucket{},
		TopValues:     []DictValue{},
	}

	// ① 一行拿到四个标量。分开查四次会让"总数"和"孤儿数"来自两个时刻——虽然本产品没有
	// 并发写入的常见场景，但一行 SQL 换来的是不必解释这件事。
	if err := d.db.QueryRowContext(ctx, `
		SELECT COUNT(*),
		       COALESCE(SUM(hint_count), 0),
		       COALESCE(SUM(CASE WHEN hint_count >= 2 THEN 1 ELSE 0 END), 0),
		       COALESCE(SUM(CASE WHEN hint_count = 0 THEN 1 ELSE 0 END), 0)
		  FROM dict_value`).
		Scan(&out.Values, &out.Sources, &out.Hinted, &out.Orphans); err != nil {
		return nil, fmt.Errorf("kb: stats totals: %w", err)
	}

	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_import`).Scan(&out.Batches); err != nil {
		return nil, fmt.Errorf("kb: stats batches: %w", err)
	}
	if err := d.db.QueryRowContext(ctx, `SELECT COUNT(DISTINCT path) FROM dict_import`).Scan(&out.Files); err != nil {
		return nil, fmt.Errorf("kb: stats files: %w", err)
	}
	if err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value WHERE id IN (SELECT value_id FROM dict_value_category)`).
		Scan(&out.Categorized); err != nil {
		return nil, fmt.Errorf("kb: stats categorized: %w", err)
	}
	if err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value WHERE id IN (SELECT value_id FROM dict_value_tag)`).
		Scan(&out.Tagged); err != nil {
		return nil, fmt.Errorf("kb: stats tagged: %w", err)
	}

	// ② 分类分布：**封闭词表的 8 个全列出来，包括 0 条的那些**。
	//
	// 只列"有值的分类"会让空分类凭空消失，而这个面板最有用的一句话恰恰是"接口路径还是 0 条"。
	counts := map[string]int{}
	rows, err := d.db.QueryContext(ctx, `
		SELECT c.name, COUNT(vc.value_id) FROM dict_category c
		  LEFT JOIN dict_value_category vc ON vc.category_id = c.id
		 GROUP BY c.id`)
	if err != nil {
		return nil, fmt.Errorf("kb: stats by category: %w", err)
	}
	for rows.Next() {
		var name string
		var n int
		if err := rows.Scan(&name, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("kb: scan stats by category: %w", err)
		}
		counts[name] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: stats by category: %w", err)
	}
	for _, name := range DictionaryCategories {
		out.ByCategory = append(out.ByCategory, CategoryCount{Name: name, Count: counts[name]})
	}

	// ③ 标签：只列出现过的，按次数降序。标签是开放词表，把上万个标签全列出来没有意义。
	trows, err := d.db.QueryContext(ctx, `
		SELECT t.name, COUNT(vt.value_id) AS n FROM dict_tag t
		  JOIN dict_value_tag vt ON vt.tag_id = t.id
		 GROUP BY t.id ORDER BY n DESC, t.name ASC LIMIT ?`, MaxTopTags)
	if err != nil {
		return nil, fmt.Errorf("kb: stats tags: %w", err)
	}
	for trows.Next() {
		var tc TagCount
		if err := trows.Scan(&tc.Name, &tc.Count); err != nil {
			trows.Close()
			return nil, fmt.Errorf("kb: scan stats tags: %w", err)
		}
		out.TopTags = append(out.TopTags, tc)
	}
	trows.Close()
	if err := trows.Err(); err != nil {
		return nil, fmt.Errorf("kb: stats tags: %w", err)
	}

	// ④ 权重分布。左闭右开，最后一个区间闭。
	//
	// 为什么不直接用 SQL 的 CASE 分组：权重表达式带占位参数，塞进子查询再分组会让参数编号与
	// 分组字段纠缠；在 Go 里分桶只是几行，且区间定义与页面文案在同一个地方。
	//
	// **区间为什么改成 0–0.5 / 0.5–1 / 1–2 / 2–4 / 4–10 / 10–100**：旧区间（0–1/1–5/5–25/
	// 25–50/50–100）是按"满分 100"设计的，但库里没有命中数据时（success 恒为 0）全池最高分
	// 只有 10 分左右，后两个桶结构性恒为 0——永远空着的桶不是信息，是装饰。新区间在同一个
	// 库上只剩 1 个空桶，且 0–0.5 这个桶有明确含义：正是"只被 1 份文件收录、从没命中"
	// （hint=1 → 0.476）。10–100 是"有真实战果"的桶，空着是合理的。
	weights, err := d.allWeights(ctx, rule)
	if err != nil {
		return nil, err
	}
	edges := []struct {
		lo, hi float64
		label  string
	}{
		{0, 0.5, "0–0.5"},
		{0.5, 1, "0.5–1"},
		{1, 2, "1–2"},
		{2, 4, "2–4"},
		{4, 10, "4–10"},
		{10, 100, "10–100"},
	}
	for _, e := range edges {
		n := 0
		for _, w := range weights {
			if w >= e.lo && w < e.hi {
				n++
			}
		}
		out.WeightBuckets = append(out.WeightBuckets, WeightBucket{Label: e.label, Count: n})
	}

	// ⑤ 权重最高的几个值。借用列表查询，保证与页面上"排序=权重"看到的是同一批、同一个顺序。
	page, err := d.QueryValues(ctx, rule, DictFilter{Sort: "weight", Limit: MaxTopValues})
	if err != nil {
		return nil, err
	}
	out.TopValues = page.Items
	return out, nil
}

// allWeights 读出全池的权重。只取一列，不做别的。
func (d *DictDB) allWeights(ctx context.Context, rule WeightRule) ([]float64, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT `+WeightSQL+` FROM dict_value`,
		WeightArgs(rule)...)
	if err != nil {
		return nil, fmt.Errorf("kb: stats weights: %w", err)
	}
	defer rows.Close()
	var out []float64
	for rows.Next() {
		var w float64
		if err := rows.Scan(&w); err != nil {
			return nil, fmt.Errorf("kb: scan stats weight: %w", err)
		}
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: stats weights: %w", err)
	}
	return out, nil
}
