// 本文件是字典值的**读侧**：按值搜索、按分类/标签筛选、按权重排序、分页。
//
// 读侧不写任何东西（与 internal/httpapi/lists.go 同一条纪律）。它自己不算权重——权重由
// WeightRule 在 SQL 里一次算出来，于是"排序"与"显示"用的必然是同一个数；在 Go 里再算一遍
// 迟早会与 SQL 的顺序对不上（浮点、clamp 边界），表现为"第 2 页里有个数比第 1 页的大"。
package kb

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// DictValue 是列表里的一行值。
//
// Weight 是算出来的（WeightRule），AuthorWeight 是作者填的；两个都返回，因为页面上
// "为什么它排第一"必须能回答——只看 Weight 看不出是作者标的还是打出来的。
type DictValue struct {
	ID           int64    `json:"id"`
	Value        string   `json:"value"`
	SortIndex    int      `json:"sort_index"`
	AuthorWeight int      `json:"author_weight"`
	HintCount    int      `json:"hint_count"`
	SuccessCount int      `json:"success_count"`
	Comment      string   `json:"comment"`
	Weight       float64  `json:"weight"`
	Categories   []string `json:"categories"`
	Tags         []string `json:"tags"`
}

// DictSortKeys 是允许的排序键。**白名单而不是拼字符串**：ORDER BY 后面拼用户输入是注入面，
// 而且拼错时 SQLite 会静默按别的列排，页面看起来"排序没生效"。
var DictSortKeys = map[string]string{
	"weight":  "weight",
	"author":  "author_weight",
	"hint":    "hint_count",
	"success": "success_count",
	"value":   "value",
	"index":   "sort_index",
}

// DictFilter 是列表查询条件。零值有意义：EntryID 为空时返回全部字典的值。
type DictFilter struct {
	EntryID  string
	Query    string // 在 value 与 comment 上做子串匹配
	Category string // 受控分类名；空 = 不筛
	Tag      string // 受控标签名；空 = 不筛
	Sort     string // DictSortKeys 的键；缺省 weight
	// Desc 是三态：nil = 按这个排序键的默认方向（权重/命中类倒序，值/原始顺序正序），
	// true/false = 调用方明确要求的方向。
	//
	// 用指针而不是 bool，是因为"没给方向"与"要正序"是两件事：权重缺省要看最高的先试，
	// 而 bool 的零值会让"客户端显式传了 sort 但没传方向"退化成正序——页面于是把最没用的
	// 值排在最前，看起来像排序坏了（实测踩过）。
	Desc   *bool
	Limit  int // 0 → DefaultDictPageSize
	Offset int
}

// DefaultDictPageSize / MaxDictPageSize 是分页边界。上限存在的理由不是性能，是"一次返回
// 20 万行"会让页面卡死，而用户以为它坏了。
const (
	DefaultDictPageSize = 50
	MaxDictPageSize     = 500
)

// DictPage 是一页值与分页事实。Total 是**筛选后**的总数（不是全库），
// AllValues 是这个条目在库里的全部值数——两个数分开，页面上"显示 50 / 共 2000"才说得清。
type DictPage struct {
	Items     []DictValue `json:"items"`
	Total     int         `json:"total"`
	AllValues int         `json:"all_values"`
	Limit     int         `json:"limit"`
	Offset    int         `json:"offset"`
	Sort      string      `json:"sort"`
	Desc      bool        `json:"desc"`
}

// QueryValues 按条件读一页值。
func (d *DictDB) QueryValues(ctx context.Context, rule WeightRule, f DictFilter) (*DictPage, error) {
	if rule == (WeightRule{}) {
		rule = DefaultWeightRule()
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultDictPageSize
	}
	if limit > MaxDictPageSize {
		limit = MaxDictPageSize
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	sortKey, ok := DictSortKeys[f.Sort]
	if !ok {
		sortKey, f.Sort = "weight", "weight"
	}
	// 方向：调用方给了就听调用方的，没给就按排序键的默认方向。
	desc := descByDefault(sortKey)
	if f.Desc != nil {
		desc = *f.Desc
	}
	direction := "ASC"
	if desc {
		direction = "DESC"
	}

	// 权重表达式：两次标量 min（不是聚合）、一次 clamp。参数顺序必须与问号一致。
	const weightExpr = `MIN(100.0, MAX(0.0, (author_weight * 1.0) + MIN(hint_count * ?1, ?2) + MIN(success_count * ?3, ?4)))`

	where := []string{"v.entry_id = ?5"}
	args := []any{rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap, f.EntryID}
	if f.EntryID == "" {
		// 不限定条目时，entry_id 条件退化成恒真——用同一份 SQL 形状，避免两条几乎一样的
		// 查询在筛选条件上漂开。
		where[0] = "?5 = '' OR v.entry_id = ?5"
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		where = append(where, `(v.value LIKE ? ESCAPE '\' OR v.comment LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(q) + "%"
		args = append(args, pattern, pattern)
	}
	if f.Category != "" {
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_category vc
			JOIN dict_category c ON c.id = vc.category_id
			WHERE vc.value_id = v.id AND c.name = ?)`)
		args = append(args, f.Category)
	}
	if f.Tag != "" {
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_tag vt
			JOIN dict_tag t ON t.id = vt.tag_id
			WHERE vt.value_id = v.id AND t.name = ?)`)
		args = append(args, f.Tag)
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")

	var total int
	if err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value v`+whereSQL, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("kb: count dictionary values: %w", err)
	}

	allValues, err := d.ValueCount(ctx, f.EntryID)
	if err != nil {
		return nil, err
	}

	// 排序键决定"并列时按什么再来一次"：没有稳定的第二排序键，同样权重的一页在两次刷新之间
	// 顺序会变，翻页时就会看到重复或漏掉的行。
	tiebreak := "v.sort_index ASC, v.id ASC"
	if sortKey == "value" {
		tiebreak = "v.sort_index ASC, v.id ASC"
	}
	q := `SELECT v.id, v.value, v.sort_index, v.author_weight, v.hint_count, v.success_count,
	             v.comment, ` + weightExpr + ` AS weight
	      FROM dict_value v` + whereSQL + `
	      ORDER BY ` + sortKey + ` ` + direction + `, ` + tiebreak + `
	      LIMIT ? OFFSET ?`
	rows, err := d.db.QueryContext(ctx, q, append(args, limit, offset)...)
	if err != nil {
		return nil, fmt.Errorf("kb: query dictionary values: %w", err)
	}
	defer rows.Close()

	items := make([]DictValue, 0, limit)
	ids := make([]int64, 0, limit)
	for rows.Next() {
		var v DictValue
		if err := rows.Scan(&v.ID, &v.Value, &v.SortIndex, &v.AuthorWeight,
			&v.HintCount, &v.SuccessCount, &v.Comment, &v.Weight); err != nil {
			return nil, fmt.Errorf("kb: scan dictionary value: %w", err)
		}
		v.Categories = []string{}
		v.Tags = []string{}
		items = append(items, v)
		ids = append(ids, v.ID)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: query dictionary values: %w", err)
	}

	// 分类与标签批量取：按需查一次，而不是每行一次（50 行就是 100 次查询）。
	cats, tags, err := d.vocabForValues(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		if c, ok := cats[items[i].ID]; ok {
			items[i].Categories = c
		}
		if t, ok := tags[items[i].ID]; ok {
			items[i].Tags = t
		}
	}

	return &DictPage{Items: items, Total: total, AllValues: allValues,
		Limit: limit, Offset: offset, Sort: f.Sort, Desc: desc}, nil
}

// descByDefault 报告一个排序键在**没显式给方向**时该不该倒序。
//
// 三个"越大越有用"的计数类键倒序；value 与 index（字典原文顺序）正序——把 a→z 反过来没有任何
// 意义，而 index 正序才是"这份字典原本的样子"。
func descByDefault(sortKey string) bool {
	switch sortKey {
	case "weight", "author", "hint", "success":
		return true
	}
	return false
}

// vocabForValues 批量读一批值的分类与标签。
func (d *DictDB) vocabForValues(ctx context.Context, ids []int64) (map[int64][]string, map[int64][]string, error) {
	cats := map[int64][]string{}
	tags := map[int64][]string{}
	if len(ids) == 0 {
		return cats, tags, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}

	collect := func(query string, dst map[int64][]string) error {
		rows, err := d.db.QueryContext(ctx, query, args...)
		if err != nil {
			return fmt.Errorf("kb: read value vocabulary: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var name string
			if err := rows.Scan(&id, &name); err != nil {
				return fmt.Errorf("kb: scan value vocabulary: %w", err)
			}
			dst[id] = append(dst[id], name)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("kb: read value vocabulary: %w", err)
		}
		return nil
	}
	if err := collect(`SELECT vc.value_id, c.name FROM dict_value_category vc
		JOIN dict_category c ON c.id = vc.category_id
		WHERE vc.value_id IN (`+placeholders+`) ORDER BY c.name`, cats); err != nil {
		return nil, nil, err
	}
	if err := collect(`SELECT vt.value_id, t.name FROM dict_value_tag vt
		JOIN dict_tag t ON t.id = vt.tag_id
		WHERE vt.value_id IN (`+placeholders+`) ORDER BY t.name`, tags); err != nil {
		return nil, nil, err
	}
	return cats, tags, nil
}

// GetValue 按 id 读一个值（含分类/标签/关联）。
func (d *DictDB) GetValue(ctx context.Context, rule WeightRule, id int64) (*DictValue, error) {
	if rule == (WeightRule{}) {
		rule = DefaultWeightRule()
	}
	var v DictValue
	err := d.db.QueryRowContext(ctx, `SELECT id, value, sort_index, author_weight,
		hint_count, success_count, comment,
		MIN(100.0, MAX(0.0, (author_weight * 1.0) + MIN(hint_count * ?1, ?2) + MIN(success_count * ?3, ?4))) AS weight
		FROM dict_value WHERE id = ?5`,
		rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap, id).
		Scan(&v.ID, &v.Value, &v.SortIndex, &v.AuthorWeight, &v.HintCount, &v.SuccessCount, &v.Comment, &v.Weight)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("kb: read dictionary value %d: %w", id, err)
	}
	cats, tags, err := d.vocabForValues(ctx, []int64{id})
	if err != nil {
		return nil, err
	}
	v.Categories = cats[id]
	v.Tags = tags[id]
	if v.Categories == nil {
		v.Categories = []string{}
	}
	if v.Tags == nil {
		v.Tags = []string{}
	}
	return &v, nil
}

// Association 是一条"admin : 123456"这样的配套关系。
type Association struct {
	ValueID         int64  `json:"value_id"`
	Value           string `json:"value"`
	AssociatedID    int64  `json:"associated_id"`
	AssociatedValue string `json:"associated_value"`
	HintCount       int    `json:"hint_count"`
	SuccessCount    int    `json:"success_count"`
	Comment         string `json:"comment"`
}

// AssociationsOf 读一个值的全部关联（双向：它关联谁、谁关联它）。
//
// 双向是原始文档那张表的自然读法——`value_id → associated_id` 存一次，但问"admin 跟谁配对"
// 时两个方向都得看，否则只配了一半关系。
func (d *DictDB) AssociationsOf(ctx context.Context, valueID int64) ([]Association, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT a.value_id, v1.value, a.associated_id, v2.value, a.hint_count, a.success_count, a.comment
		FROM dict_association a
		JOIN dict_value v1 ON v1.id = a.value_id
		JOIN dict_value v2 ON v2.id = a.associated_id
		WHERE a.value_id = ?1 OR a.associated_id = ?1
		ORDER BY a.value_id, a.associated_id`, valueID)
	if err != nil {
		return nil, fmt.Errorf("kb: read associations of value %d: %w", valueID, err)
	}
	defer rows.Close()
	out := []Association{}
	for rows.Next() {
		var a Association
		if err := rows.Scan(&a.ValueID, &a.Value, &a.AssociatedID, &a.AssociatedValue,
			&a.HintCount, &a.SuccessCount, &a.Comment); err != nil {
			return nil, fmt.Errorf("kb: scan association: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read associations of value %d: %w", valueID, err)
	}
	return out, nil
}

// escapeLike 转义 LIKE 的通配符，让"搜索 admin"只匹配字面 admin。
//
// 不转义的话，搜索 `%` 会匹配全部值——用户看到"搜 % 出来两万条"，会以为搜索坏了（确实坏了）。
func escapeLike(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for _, r := range s {
		switch r {
		case '\\', '%', '_':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
