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
	"time"
)

// DictValue 是列表里的一行值。
//
// Weight 是算出来的（WeightRule）：两个计数按系数加权后夹在 0–100。v6 起没有"作者分"，
// 所以页面上"为什么它排第一"只有一种解释——它被更多值文件收录，或它被打中过更多次。
//
// HintCount 在单池下是**跨文件**的：这个值被几个值文件收录（同一文件内写多遍只算一次）。
type DictValue struct {
	ID           int64  `json:"id"`
	Value        string `json:"value"`
	HintCount    int    `json:"hint_count"`
	SuccessCount int    `json:"success_count"`
	// LastHitAt 是最近一次实战命中的时刻（UTC RFC3339）。空串 = 从没记录过。
	// 只有详情查询取它（列表页不需要，也不该为它多扫一列），所以 omitempty。
	LastHitAt  string   `json:"last_hit_at,omitempty"`
	Comment    string   `json:"comment"`
	Weight     float64  `json:"weight"`
	Categories []string `json:"categories"`
	Tags       []string `json:"tags"`
	// Sources 是这个值被哪些值文件收录（路径 → 在那份文件里的行号）。
	//
	// 列表页**不填**（一页 50 行各带一串来源是没必要的负担），详情页才填全量。
	// "被几个文件收录"这个数就是 HintCount —— 2026-11-21 起两者是同一个东西（spec §17.5 N），
	// 所以这里不再有单独的 source_count。两个数长得一样、名字不同，是纯粹的读错机会。
	Sources []Source `json:"sources,omitempty"`
	// AssociationCount / TopAssociation 是这一页里该值的关联摘要（**双向**算）：
	// 有几个关联、最强的那一个叫什么。
	//
	// 为什么只给摘要不给完整列表：列表一页最多 500 行，逐行查关联是 N+1 次查询，而表格里
	// 只需要回答"它有没有配套值、最该配哪个"。完整列表留在详情里，那里只有一行要查。
	AssociationCount int `json:"association_count,omitempty"`
	// Associations 是这一页里该值的**全部**关联（双向算，按强度排序）。
	//
	// 只给"最强的那一个"是不够的：一个密码值和 admin、root、whoami 都配得上，只显示 admin
	// 会让用户以为它只配了一个。关联本身很少（一个值通常 1-4 条），一次全取比"再查一次"简单。
	Associations []string `json:"associations,omitempty"`
}

// Source 是"这个值被某份字典收录"这一事实。
type Source struct {
	ImportPath  string `json:"import_path"`
	SortIndex   int    `json:"sort_index"`
	Occurrences int    `json:"occurrences"`
}

// DictSortKeys 是允许的排序键。**白名单而不是拼字符串**：ORDER BY 后面拼用户输入是注入面，
// 而且拼错时 SQLite 会静默按别的列排，页面看起来"排序没生效"。
var DictSortKeys = map[string]string{
	"weight":  "weight",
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
	ImportPath string
	Query      string // 在 value 与 comment 上做子串匹配
	Category   string // 受控分类名；空 = 不筛
	Tag        string // 受控标签名；空 = 不筛
	// Categories / Tags 是**多选**，任一命中（OR）。非空时优先于 Category / Tag。
	//
	// 导出要用它：想导"所有跟凭据有关的"值，得同时勾三种凭据。单选下拉做不到这件事，
	// 而"导三次再手动拼起来"正是导出功能该消灭的手工活。
	Categories []string
	Tags       []string
	Sort       string // DictSortKeys 的键；缺省 weight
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
	// IDs 只返回这几个 id（导出"勾选的那几条"用）。空 = 不按 id 筛。
	//
	// 与其它筛选条件是 AND：勾选之后仍然受分类/标签/搜索约束——否则"我只勾了三条"
	// 会绕开用户眼前的筛选，导出一批他在列表上看不见的值。
	IDs []int64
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

	// 权重表达式来自 weight.go 的单一实现（公式、浮点除法、clamp 的理由都写在那里）。
	// 只有两个输入（v6 起没有"作者分"）：被几份值文件收录、实战命中几次。
	const weightExpr = WeightSQL

	// v 直接是 dict_value：hint_count 已经是物化列（spec §3.2，schema v3），
	// 所以这里不再有视图，也不再每次查询做一次全来源的 GROUP BY。
	//
	// **两套参数分开**：权重表达式的 ?1 ?2 只出现在主查询的 SELECT 列表里，COUNT 查询没有
	// 那两个占位符。曾经把一套参数同时喂给两条 SQL，于是 COUNT 的第一个 `?`（import_path）
	// 被绑成了系数（0.5）——筛选永远匹配不到，页面上"共 0 条"而列表里明明有行。
	// 这个 bug 只在"计数与明细不是同一条 SQL"时才出现，测出来的方式是 total 与 len(items) 不一致。
	weightArgs := WeightArgs(rule)
	var whereArgs []any
	where := []string{"1 = 1"}
	if len(f.IDs) > 0 {
		// 占位符逐个拼，不用 IN (?) 配数组——database/sql 不会展开切片。
		marks := make([]string, len(f.IDs))
		for i, id := range f.IDs {
			marks[i] = "?"
			whereArgs = append(whereArgs, id)
		}
		where = append(where, "v.id IN ("+strings.Join(marks, ", ")+")")
	}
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
	// 多选：命中任一即可（OR）。占位符按名字个数拼，参数照顺序喂。
	if len(f.Categories) > 0 {
		marks := strings.TrimSuffix(strings.Repeat("?,", len(f.Categories)), ",")
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_category vc
			JOIN dict_category c ON c.id = vc.category_id
			WHERE vc.value_id = v.id AND c.name IN (`+marks+`))`)
		for _, c := range f.Categories {
			whereArgs = append(whereArgs, c)
		}
	}
	if len(f.Tags) > 0 {
		marks := strings.TrimSuffix(strings.Repeat("?,", len(f.Tags)), ",")
		where = append(where, `EXISTS (SELECT 1 FROM dict_value_tag vt
			JOIN dict_tag t ON t.id = vt.tag_id
			WHERE vt.value_id = v.id AND t.name IN (`+marks+`))`)
		for _, t := range f.Tags {
			whereArgs = append(whereArgs, t)
		}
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
	// 多选（Categories / Tags）也必须算进"没有别的筛选"的判据。
	// 漏掉它们的后果是 total 数出整份字典、items 只有命中筛选的几行——
	// 页面上"共 N 条"与列表行数对不上，而两者都不报错。
	case f.ImportPath != "" && strings.TrimSpace(f.Query) == "" && f.Category == "" && f.Tag == "" &&
		len(f.Categories) == 0 && len(f.Tags) == 0 && !f.OrphansOnly:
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
	q := `SELECT v.id, v.value, v.hint_count, v.success_count,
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
		if err := rows.Scan(&v.ID, &v.Value, &v.HintCount,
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

	// 关联摘要：**每页一次查询**，不是每行一次。50 行 × 每次一个 JOIN = 51 次往返，
	// 而这只是一张可能上百行的表。
	if err := d.attachAssociationSummaries(ctx, items); err != nil {
		return nil, err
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
	// 分类按**词表顺序**排，而不是 SQL 的按名字排（码位序）。
	//
	// 词表是有意排过的：先"找得到"（路径/参数/子域/扩展名），再"进得去"（三种凭据），最后
	// "打得穿"（攻击载荷）。按码位排会把 `凭据 · 密码` 排在 `接口路径` 前面——读起来像按笔画
	// 排的，而作者关心的是作业顺序。标签不排：它是开放词表，没有既定顺序，按名字排即可。
	for id, list := range cats {
		cats[id] = CanonicalCategories(list)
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
	return d.GetValueAt(ctx, rule, id, time.Now())
}

// GetValueAt 是 GetValue 的"参考时刻由调用方给定"版。
//
// 为什么需要它：RecordHit 把命中时刻写进 last_hit_at，紧接着要返回新权重。如果那里用
// time.Now() 算，权重就是从"调用时刻"衰减的，而命中的语义时刻是它自己写的那个时间戳——
// 两者差几秒，刚记下的战果就已经掉了一点点分，测试也只能写成"大概等于"。同一条命中，
// 写入时刻与算分时刻必须是同一个。
func (d *DictDB) GetValueAt(ctx context.Context, rule WeightRule, id int64, now time.Time) (*DictValue, error) {
	if rule == (WeightRule{}) {
		rule = DefaultWeightRule()
	}
	var v DictValue
	// 占位符编号跟着参数个数走：权重用掉 ?1..?4，所以 id 是 ?5。
	// 这个编号**不能手懒**——漏改一处，参数就会错位，报错信息看着像类型问题，实际是 id 被
	// 当成衰减半衰期绑进去了。
	// 漏改这一处不会报错——会把 id 绑到系数上、把系数绑到 id 上，然后返回一行错误的数据。
	args := append(WeightArgsAt(rule, now), id)
	err := d.db.QueryRowContext(ctx, `SELECT id, value, hint_count, success_count, comment,
		last_hit_at, `+WeightSQL+` AS weight
		FROM dict_value WHERE id = ?5`, args...).
		Scan(&v.ID, &v.Value, &v.HintCount, &v.SuccessCount, &v.Comment, &v.LastHitAt, &v.Weight)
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

// attachAssociationSummaries 给一页值补上"关联几个、最强的是谁"。
//
// 一次查询算完：把这一页所有 id 的关联（双向）一次取出，再在 Go 里聚合。比"每行查一次"
// 少几十倍往返；也没把两个相关子查询塞进 SELECT——那是为省一次往返把复杂度推进 SQL。
func (d *DictDB) attachAssociationSummaries(ctx context.Context, vals []DictValue) error {
	if len(vals) == 0 {
		return nil
	}
	marks := make([]string, len(vals))
	args := make([]any, 0, len(vals)*2)
	index := make(map[int64]int, len(vals))
	for i := range vals {
		marks[i] = "?"
		args = append(args, vals[i].ID)
		index[vals[i].ID] = i
	}
	args = append(args, args...) // 两个 IN 各要一份

	in := "(" + strings.Join(marks, ", ") + ")"
	rows, err := d.db.QueryContext(ctx, `
		SELECT a.value_id, a.associated_id, v1.value, v2.value
		FROM dict_association a
		JOIN dict_value v1 ON v1.id = a.value_id
		JOIN dict_value v2 ON v2.id = a.associated_id
		WHERE a.value_id IN `+in+` OR a.associated_id IN `+in+`
		ORDER BY a.hint_count DESC, a.success_count DESC, a.associated_id`, args...)
	if err != nil {
		return fmt.Errorf("kb: read association summaries: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var valueID, assocID int64
		var valueText, assocText string
		if err := rows.Scan(&valueID, &assocID, &valueText, &assocText); err != nil {
			return fmt.Errorf("kb: scan association summary: %w", err)
		}
		// 一条关联对**两端**都算数（表里只存一行，双向查）。每一端都要挑出"另一端"当配套。
		// 用 append 而不是"只留第一条"：ROW 的排序已经按强度排好，所以先来的就是最强的，
		// 而代价只是多存几个字符串。
		if i, ok := index[valueID]; ok {
			vals[i].Associations = append(vals[i].Associations, assocText)
			vals[i].AssociationCount++
		}
		if i, ok := index[assocID]; ok {
			vals[i].Associations = append(vals[i].Associations, valueText)
			vals[i].AssociationCount++
		}
	}
	return rows.Err()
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
