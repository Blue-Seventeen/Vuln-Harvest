// 本文件是字典值的**读侧**：按值搜索、按分类/标签筛选、按权重排序、分页。
//
// 读侧不写任何东西（与 internal/httpapi/lists.go 同一条纪律）。它自己不算权重——权重由
// WeightRule 在 SQL 里一次算出来，于是"排序"与"显示"用的必然是同一个数；在 Go 里再算一遍
// 迟早会与 SQL 的顺序对不上（浮点、clamp 边界），表现为"第 2 页里有个数比第 1 页的大"。
//
// 单池（D13）之后多了一个维度：**按字典筛**。值属于池，`import_path` 只在来源表上，所以
// "这份字典里有哪些值"是一次 EXISTS 子查询，而不是值表里的一列。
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
//
// HintCount 在单池下是**跨字典**的：这个值被所有字典收录的总次数（含同一文件内重复）。
type DictValue struct {
	ID           int64    `json:"id"`
	Value        string   `json:"value"`
	AuthorWeight int      `json:"author_weight"`
	HintCount    int      `json:"hint_count"`
	SuccessCount int      `json:"success_count"`
	Comment      string   `json:"comment"`
	Weight       float64  `json:"weight"`
	Categories   []string `json:"categories"`
	Tags         []string `json:"tags"`
	// Sources 是这个值被哪些字典收录（import_path → 在该字典里的行号）。列表页只填
	// SourceCount，详情页才填全量——一页 50 行各带一串来源是没必要的负担。
	SourceCount int      `json:"source_count"`
	Sources     []Source `json:"sources,omitempty"`
}

// Source 是"这个值被某份字典收录"这一事实。
type Source struct {
	ImportPath     string `json:"import_path"`
	SortIndex   int    `json:"sort_index"`
	Occurrences int    `json:"occurrences"`
}

// DictSortKeys 是允许的排序键。**白名单而不是拼字符串**：ORDER BY 后面拼用户输入是注入面，
// 而且拼错时 SQLite 会静默按别的列排，页面看起来"排序没生效"。
var DictSortKeys = map[string]string{
	"weight":  "weight",
	"author":  "author_weight",
	"hint":    "hint_count",
	"success": "success_count",
	"value":   "value",
	// index = 这份字典里的原始行号。它是**来源**的属性，不是值的属性（单池 D13），
	// 所以只在给了 import_path 时有意义；没给字典时退化成按值排（见 QueryValues）。
	"index": "index",
}

// DictFilter 是列表查询条件。零值有意义：ImportPath 为空时返回池里的全部值。
type DictFilter struct {
	// ImportPath 非空时只返回**这份字典收录的**值（来源表 EXISTS）。
	ImportPath  string
	Query    string // 在 value 与 comment 上做子串匹配
	Category string // 受控分类名；空 = 不筛
	Tag      string // 受控标签名；空 = 不筛
	Sort     string // DictSortKeys 的键；缺省 weight
	// Desc 是三态：nil = 按这个排序键的默认方向（权重/命中类倒序，值正序），
	// true/false = 调用方明确要求的方向。
	//
	// 用指针而不是 bool，是因为"没给方向"与"要正序"是两件事：权重缺省要看最高的先试，
	// 而 bool 的零值会让"客户端显式传了 sort 但没传方向"退化成正序——页面于是把最没用的
	// 值排在最前，看起来像排序坏了（实测踩过）。
	Desc   *bool
	Limit  int // 0 → DefaultDictPageSize
	Offset int
	// OrphansOnly 只返回**没有任何来源**的值（单池下删掉一份字典之后会出现这种值）。
	OrphansOnly bool
}

// DefaultDictPageSize / MaxDictPageSize 是分页边界。上限存在的理由不是性能，是"一次返回
// 20 万行"会让页面卡死，而用户以为它坏了。
const (
	DefaultDictPageSize = 50
	MaxDictPageSize     = 500
)

// DictPage 是一页值与分页事实。
//
// Total 是**筛选后**的条数；AllValues 是"筛选范围"的总数（给了 ImportPath 就是这份字典收录
// 多少值，否则是整个池有多少值）。两个数分开，页面才写得出"显示 50 / 共 2000（筛选后 137）"。
type DictPage struct {
	Items     []DictValue `json:"items"`
	Total     int         `json:"total"`
	AllValues int         `json:"all_values"`
	Limit     int         `json:"limit"`
	Offset    int         `json:"offset"`
	Sort      string      `json:"sort"`
	Desc      bool        `json:"desc"`
	// Orphans 是池里没有任何来源的值的总条数（与筛选无关，永远报全量）。
	Orphans int `json:"orphans"`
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

	// index（原始行号）是来源的属性：order 表达式要用到 import_path，而 import_path 同时也出现在
	// WHERE 里。用**命名参数**单独喂它，避免与"权重占位符在 SELECT、筛选占位符在 WHERE"那套
	// 位置编号纠缠（那里已经踩过一次：COUNT 查询没有 ?1..?4，却被绑了权重参数）。
	orderExpr := sortKey
	orderArgs := []any{}
	if sortKey == "index" {
		if f.ImportPath == "" {
			// 没有字典就没有"原始顺序"：退化成按值排，而不是排成随机顺序。
			orderExpr, f.Sort = "value", "value"
		} else {
			orderExpr = `(SELECT s.sort_index FROM dict_value_source s
				WHERE s.value_id = v.id AND s.import_path = :sort_entry)`
			orderArgs = append(orderArgs, sqlNamed("sort_entry", f.ImportPath))
		}
	}

	// 权重表达式：两次标量 min（不是聚合）、一次 clamp。参数顺序必须与问号一致。
	const weightExpr = `MIN(100.0, MAX(0.0, (author_weight * 1.0) + MIN(hint_count * ?1, ?2) + MIN(success_count * ?3, ?4)))`

	// v 直接是 dict_value：hint_count 已经是物化列（spec §3.2，schema v3），
	// 所以这里不再有视图，也不再每次查询做一次全来源的 GROUP BY。
	//
	// **两套参数分开**：权重表达式的 ?1..?4 只出现在主查询的 SELECT 列表里，COUNT 查询没有
	// 那四个占位符。曾经把一套参数同时喂给两条 SQL，于是 COUNT 的第一个 `?`（import_path）
	// 被绑成了 hit_per（0.5）——筛选永远匹配不到，页面上"共 0 条"而列表里明明有行。
	// 这个 bug 只在"计数与明细不是同一条 SQL"时才出现，测出来的方式是 total 与 len(items) 不一致。
	weightArgs := []any{rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap}
	var whereArgs []any
	where := []string{"1 = 1"}
	if f.ImportPath != "" {
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_source s
			WHERE s.value_id = v.id AND s.import_path = ?)`)
		whereArgs = append(whereArgs, f.ImportPath)
	}
	if f.OrphansOnly {
		where = append(where, `NOT EXISTS (SELECT 1 FROM dict_value_source s WHERE s.value_id = v.id)`)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		where = append(where, `(v.value LIKE ? ESCAPE '\' OR v.comment LIKE ? ESCAPE '\')`)
		pattern := "%" + escapeLike(q) + "%"
		whereArgs = append(whereArgs, pattern, pattern)
	}
	if f.Category != "" {
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_category vc
			JOIN dict_category c ON c.id = vc.category_id
			WHERE vc.value_id = v.id AND c.name = ?)`)
		whereArgs = append(whereArgs, f.Category)
	}
	if f.Tag != "" {
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_tag vt
			JOIN dict_tag t ON t.id = vt.tag_id
			WHERE vt.value_id = v.id AND t.name = ?)`)
		whereArgs = append(whereArgs, f.Tag)
	}
	whereSQL := " WHERE " + strings.Join(where, " AND ")

	// COUNT 也要挑便宜的路。
	//
	// 没有任何筛选条件时，"有多少个值"用不着走视图（那会在 20 万值 × 40 万来源上做一次
	// GROUP BY）：直接数池子就行。给了字典（entry）时，值 ↔ 字典是唯一的一对一来源行，
	// 所以"这份字典收录多少值"= 数来源行。
	var total int
	switch {
	case len(whereArgs) == 0:
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_value`).Scan(&total); err != nil {
			return nil, fmt.Errorf("kb: count pool values: %w", err)
		}
	case f.ImportPath != "" && strings.TrimSpace(f.Query) == "" && f.Category == "" && f.Tag == "" && !f.OrphansOnly:
		if err := d.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM dict_value_source WHERE import_path = ?`, f.ImportPath).Scan(&total); err != nil {
			return nil, fmt.Errorf("kb: count values of %s: %w", f.ImportPath, err)
		}
	default:
		if err := d.db.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM dict_value v`+whereSQL, whereArgs...).Scan(&total); err != nil {
			return nil, fmt.Errorf("kb: count dictionary values: %w", err)
		}
	}

	// AllValues 是"筛选范围有多大"：给了 ImportPath 就是这份字典收录多少值，
	// 否则是池里有多少值。它**不受** query/category/tag 影响（那是筛选，不是范围）。
	allValues := 0
	if f.ImportPath != "" {
		n, err := d.ValueCount(ctx, f.ImportPath)
		if err != nil {
			return nil, err
		}
		allValues = n
	} else if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_value`).Scan(&allValues); err != nil {
		return nil, fmt.Errorf("kb: count pool values: %w", err)
	}

	orphans, err := d.OrphanValueCount(ctx)
	if err != nil {
		return nil, err
	}

	// 排序键决定"并列时按什么再来一次"：没有稳定的第二排序键，同样权重的一页在两次刷新之间
	// 顺序会变，翻页时就会看到重复或漏掉的行。
	const tiebreak = "v.value ASC, v.id ASC"
	// 注意这里**没有** `(SELECT COUNT(*) FROM dict_value_source WHERE value_id = v.id)`。
	// 那个写法会对池里**每一行**求值一次（20 万行 = 20 万个相关子查询），而结果只用到一页 50 行。
	// 实测它是"打开一页要 3 秒"的主要来源之一。改成翻页之后按 id 批量查一次。
	q := `SELECT v.id, v.value, v.author_weight, v.hint_count, v.success_count,
	             v.comment, ` + weightExpr + ` AS weight
	      FROM dict_value v` + whereSQL + `
	      ORDER BY ` + orderExpr + ` ` + direction + `, ` + tiebreak + `
	      LIMIT ? OFFSET ?`
	all := append(append(weightArgs, whereArgs...), orderArgs...)
	all = append(all, limit, offset)
	rows, err := d.db.QueryContext(ctx, q, all...)
	if err != nil {
		return nil, fmt.Errorf("kb: query dictionary values: %w", err)
	}
	defer rows.Close()

	items := make([]DictValue, 0, limit)
	ids := make([]int64, 0, limit)
	for rows.Next() {
		var v DictValue
		if err := rows.Scan(&v.ID, &v.Value, &v.AuthorWeight, &v.HintCount,
			&v.SuccessCount, &v.Comment, &v.Weight); err != nil {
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

	// 来源数：只对这一页的 id 算（与分类/标签同一批思路）。
	sourceCounts, err := d.sourceCountsForValues(ctx, ids)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].SourceCount = sourceCounts[items[i].ID]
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
		Limit: limit, Offset: offset, Sort: f.Sort, Desc: desc, Orphans: orphans}, nil
}

// sqlNamed 是 sql.Named 的一层薄封装，只为让调用点读起来是想表达什么
// （"这个参数按名字绑，别跟位置编号混"）。
func sqlNamed(name string, value any) any { return sql.Named(name, value) }

// descByDefault 报告一个排序键在**没显式给方向**时该不该倒序。
//
// 三个"越大越有用"的计数类键倒序；value 正序——把 a→z 反过来没有任何意义。
func descByDefault(sortKey string) bool {
	switch sortKey {
	case "weight", "author", "hint", "success":
		return true
	}
	return false
}

// sourceCountsForValues 批量读一批值"被几份字典收录"。
//
// 单独一条 IN 查询，而不是塞进主查询的相关子查询：主查询会对池里每一行求值，而这里只对
// 当前页的几十个 id 求值。同一条 SQL 写在不同的位置，代价差三四个数量级。
func (d *DictDB) sourceCountsForValues(ctx context.Context, ids []int64) (map[int64]int, error) {
	out := map[int64]int{}
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := d.db.QueryContext(ctx,
		`SELECT value_id, COUNT(*) FROM dict_value_source
		 WHERE value_id IN (`+placeholders+`) GROUP BY value_id`, args...)
	if err != nil {
		return nil, fmt.Errorf("kb: count sources per value: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("kb: scan source count: %w", err)
		}
		out[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: count sources per value: %w", err)
	}
	return out, nil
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

// GetValue 按 id 读一个值（含分类/标签/来源/关联）。
func (d *DictDB) GetValue(ctx context.Context, rule WeightRule, id int64) (*DictValue, error) {
	if rule == (WeightRule{}) {
		rule = DefaultWeightRule()
	}
	var v DictValue
	err := d.db.QueryRowContext(ctx, `SELECT id, value, author_weight, hint_count, success_count, comment,
		MIN(100.0, MAX(0.0, (author_weight * 1.0) + MIN(hint_count * ?1, ?2) + MIN(success_count * ?3, ?4))) AS weight
		FROM dict_value WHERE id = ?5`,
		rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap, id).
		Scan(&v.ID, &v.Value, &v.AuthorWeight, &v.HintCount, &v.SuccessCount, &v.Comment, &v.Weight)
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
	sources, err := d.SourcesOf(ctx, id)
	if err != nil {
		return nil, err
	}
	v.Sources = sources
	v.SourceCount = len(sources)
	return &v, nil
}

// SourcesOf 读一个值被哪些字典收录（按 import_path 排序）。
//
// 详情页要显示它：单池之下同一个值可能来自多份字典，读者得知道"这个 admin 是从哪几份字典
// 进来、在那份字典里出现几次"，否则看不懂 hint_count 是哪来的。
func (d *DictDB) SourcesOf(ctx context.Context, valueID int64) ([]Source, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT import_path, sort_index, occurrences
		FROM dict_value_source WHERE value_id = ? ORDER BY import_path`, valueID)
	if err != nil {
		return nil, fmt.Errorf("kb: read sources of value %d: %w", valueID, err)
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		var s Source
		if err := rows.Scan(&s.ImportPath, &s.SortIndex, &s.Occurrences); err != nil {
			return nil, fmt.Errorf("kb: scan source: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read sources of value %d: %w", valueID, err)
	}
	return out, nil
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
