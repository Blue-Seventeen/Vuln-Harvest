// 本文件是字典值的**HTTP 读侧**：值列表与值详情。
//
// 与 kb.go 的分工：kb.go 管"条目"（文件），本文件管"值"（kb.db）。两条链路各自只碰自己的
// 权威，于是"页面看不到值"这类错误不会再出现——值有它自己的端点和自己的分页语义。
//
// 只读：这一层不导入、不删值。导入在 kb_dict_write.go 里（读写分离，见 reads_test.go）。
package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
)

// dictDBIfPresent 打开**已存在**的字典库；不存在时返回 nil, nil。
//
// 读端点（值列表、值详情）与预览都用它，理由是一条硬纪律：**GET 不许有副作用**。
// 用会建库的 kb.OpenDictDB，一次"看看这个字典有什么值"就会 CREATE TABLE + 写
// schema_version——那是个写操作，只不过发生在一个读请求里。reads_test.go 的守卫抓到过这一条
// （kb_dict.go 调 kb.OpenDictDB 被判成读侧写库），它不是误报。
func (s *Server) dictDBIfPresent() (*kb.DictDB, error) {
	root := s.kbRoot()
	if root == "" {
		return nil, errors.New("没有数据目录")
	}
	return kb.OpenDictDBExistingReadOnly(kb.DictDBPath(root))
}

// weightRule 读 kb.json 里的权重规则；文件缺失或字段缺失时退回默认值。
//
// **不因为配置读不动就让端点失败**：权重的默认规则是完好的、可解释的，而"字典列表打不开"
// 会让整个书架变空。读失败时把原因写到响应的 weight_rule_source 里，页面照样显示数字，
// 但能说出"这是默认系数"。
func (s *Server) weightRule() (kb.WeightRule, string) {
	rule := kb.DefaultWeightRule()
	root := s.kbRoot()
	if root == "" {
		return rule, "default"
	}
	cfg, err := kb.LoadConfig(root)
	if err != nil {
		return rule, "default"
	}
	if cfg.DictionaryWeight == nil {
		return rule, "default"
	}
	return cfg.DictionaryWeight.WithDefaults(), "kb.json"
}

// dictValueRow 是值列表里的一行。字段名与 kb.DictValue 一致，只是多了一个"分类/标签都要给
// 空数组而不是 null"的保证——页面按 `for of` 遍历时 null 会炸。
type dictValueRow struct {
	ID           int64    `json:"id"`
	Value        string   `json:"value"`
	HintCount    int      `json:"hint_count"`
	SuccessCount int      `json:"success_count"`
	Comment      string   `json:"comment"`
	Weight       float64  `json:"weight"`
	Categories   []string `json:"categories"`
	Tags         []string `json:"tags"`
	// AssociationCount / TopAssociation 是关联摘要（双向算）。有关联才出现，
	// 没关联时被 omitempty 去掉——表格因此能"有关联才画那个小元素"。
	AssociationCount int `json:"association_count,omitempty"`
	// Associations 是**全部**关联（按强度排序）。前端拿它画"第一个 + +N"，点开看全部。
	Associations []string `json:"associations,omitempty"`
	// LastHitAt 只在详情里填：列表用不到，但页面要拿它算时间衰减。
	//
	// 这个字段**又是**在这一层被漏掉的——和关联摘要那次同一个原因。所以 detail 的映射
	// 现在有测试盯着（见 kb_dict_decay_test.go），不是靠人记。
	LastHitAt string `json:"last_hit_at,omitempty"`
}

// dictListResponse 是 GET /api/kb/values 的响应。
//
// total 是**筛选后**的条数，all_values 是这个条目在库里的全部值数；两个数都要，
// 页面才写得出"显示 50 / 共 2000（筛选后 137）"。
type dictListResponse struct {
	File           string          `json:"file"`
	Items          []dictValueRow  `json:"items"`
	Total          int             `json:"total"`
	AllValues      int             `json:"all_values"`
	Limit          int             `json:"limit"`
	Offset         int             `json:"offset"`
	Sort           string          `json:"sort"`
	Desc           bool            `json:"desc"`
	WeightRule     kb.WeightRule   `json:"weight_rule"`
	WeightRuleFrom string          `json:"weight_rule_source"`
	State          *kb.ImportState `json:"state,omitempty"`
	// Orphans 是池里没有任何来源的值的总条数（与筛选无关）。>0 时页面提示"有 N 条值不属于
	// 任何文件"，并给清理入口——它们可能是删掉值文件留下的，也可能是手工加的，不能自动删。
	Orphans int `json:"orphans"`
	// CategoryOptions 是**封闭词表**（8 个，顺序即界面顺序），与池里有没有值无关。
	//
	// 它原来给的是"池里出现过的分类"。封闭词表之后那没有意义了：8 个分类是**已知**的，
	// 一个还没有值的分类也该能被选出来（然后老实显示 0 条），而不是从下拉里消失、让人以为
	// "这个分类不存在"。
	CategoryOptions []string `json:"category_options"`
	// TagOptions 仍是**全池**词表：标签是开放的，只有出现过的才值得列。
	//
	// 不从当前页的值里凑：一页 50 行只带得到它们自己的分类，用户想筛的分类大概率不在这一页，
	// 于是那个下拉看起来"永远只有三个选项"，而库里其实有二十个。
	TagOptions []string `json:"tag_options"`
	Problem    string   `json:"problem,omitempty"`
}

// handleKbValues 返回 GET /api/kb/values?entry=&query=&category=&tag=&sort=&desc=&limit=&offset=
//
// entry 为空时返回全部字典的值（书架总览用得上）。**入口必须先存在**：值属于某个条目，
// 给一个不存在的 entry 返回空列表会让"这个字典是空的"和"这个字典不存在"长得一样。
func (s *Server) handleKbValues(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	q := r.URL.Query()

	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := kb.DictFilter{
		ImportPath: strings.TrimSpace(q.Get("file")),
		Query:      strings.TrimSpace(q.Get("query")),
		Category:   strings.TrimSpace(q.Get("category")),
		Tag:        strings.TrimSpace(q.Get("tag")),
		// 表头的漏斗筛选是**多选**：勾两个分类就是"任一个是"。
		// 单选那对参数（category / tag）留着不动——统计与导出预览还在用它们。
		Categories: splitQueryList(q, "categories"),
		Tags:       splitQueryList(q, "tags"),
		Sort:       strings.TrimSpace(q.Get("sort")),
		Desc:       optionalBool(q),
		Limit:      limit,
		Offset:     offset,
	}
	rule, ruleFrom := s.weightRule()

	out := dictListResponse{File: f.ImportPath, Items: []dictValueRow{}, Sort: f.Sort,
		WeightRule: rule, WeightRuleFrom: ruleFrom}

	db, err := s.dictDBIfPresent()
	if err != nil {
		// 字典库打不开不是 500：数据没坏，是它现在不可用。problem 让页面把这句话说出来。
		out.Problem = err.Error()
		noStore(w)
		writeJSON(w, out)
		return
	}
	defer db.Close()

	if db == nil {
		// 库还不存在 = 还没有任何字典导入过。这不是错误，但也不是"这个字典是空的"。
		out.Problem = "字典库还没有建：先对一份字典做一次导入，值才会出现在这里。"
		noStore(w)
		writeJSON(w, out)
		return
	}

	page, err := db.QueryValues(r.Context(), rule, f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, it := range page.Items {
		out.Items = append(out.Items, dictValueRow{
			ID: it.ID, Value: it.Value,
			HintCount: it.HintCount, SuccessCount: it.SuccessCount,
			Comment: it.Comment, Weight: it.Weight,
			Categories: nonNil(it.Categories), Tags: nonNil(it.Tags),
			// 这两行漏过一次：handler 把 kb.DictValue 重新映射成本地结构，
			// 新加的字段不在这里补一遍就等于没加。后端测试全绿、页面却什么也没有，
			// 就是这个原因。
			AssociationCount: it.AssociationCount,
			Associations:     it.Associations,
		})
	}
	// 词表：小表查询，每次列表都带一份（页面据此填两个下拉）。
	// 分类是封闭词表：直接给那 8 个，不看池里有没有值。
	out.CategoryOptions = append([]string{}, kb.DictionaryCategories...)
	if tags, err := db.VocabList(r.Context(), "tag"); err == nil {
		out.TagOptions = nonNilStrings(tags)
	}
	out.Total = page.Total
	out.AllValues = page.AllValues
	out.Orphans = page.Orphans
	out.Limit = page.Limit
	out.Offset = page.Offset
	out.Sort = page.Sort
	out.Desc = page.Desc

	// 对账：库里的值与磁盘上那份值文件一致吗（只在指明了 file 时做一次）。
	//
	// 比的是**文件当前内容**与批次记录里的哈希，不是条目头（字典库不再有条目）。
	if f.ImportPath != "" {
		if st, err := kb.InspectImportFromFile(r.Context(), db, s.kbRoot(), f.ImportPath); err == nil {
			out.State = st
		}
	}
	noStore(w)
	writeJSON(w, out)
}

// optionalBool 读一个"可缺席"的布尔查询参数：不在场 → nil，在场 → 按它自己的值。
//
// truthy 对"缺失"和"给了 0"都返回 false，两者混在一起就让调用方无法表达"我要正序"。
// 这里把"没给"与"给了 0"分开——它们控制的是同一件事的两个不同要求。
// splitQueryList 读一个**多值**查询参数，返回去重后的列表。
//
// 两种写法都接受：`categories=a,b` 与 `categories=a&categories=b`。前者是页面用的（一个
// 参数、逗号分隔），后者是 curl / 手工调试最自然的写法。只支持一种的话，另一种会**静默
// 被忽略**——筛选没生效但页面不报错，那是最难发现的一类失败。
//
// 空项与纯空白直接丢掉：`categories=a,,b` 不该产生一个叫 "" 的分类条件（那会让 IN 列表
// 永远匹配不到，于是"筛了等于没筛"看起来像筛选坏了）。
//
// 参数类型与 optionalBool 一致（map[string][]string），因为它就是 r.URL.Query() 的类型；
// 单独引入 net/url 只会让同一份文件里出现两个名字不同的同型参数。
func splitQueryList(q map[string][]string, key string) []string {
	raw, ok := q[key]
	if !ok {
		return nil
	}
	var out []string
	seen := make(map[string]bool, len(raw))
	for _, chunk := range raw {
		for _, part := range strings.Split(chunk, ",") {
			v := strings.TrimSpace(part)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func optionalBool(q map[string][]string) *bool {
	vals, ok := q["desc"]
	if !ok || len(vals) == 0 {
		return nil
	}
	v := vals[0] == "1" || vals[0] == "true" || vals[0] == "yes"
	return &v
}

// dictValueDetail 是 GET /api/kb/value?id= 的响应：一行值 + 来源 + 双向关联。
type dictValueDetail struct {
	dictValueRow
	Associations []kb.Association `json:"associations"`
	// Sources 是这个值被哪些字典收录（含在那份字典里的行号与出现次数）。单池之下读者必须
	// 能回答"这个 admin 是从哪几份字典进来的"，否则看不懂 hint_count 是哪来的。
	Sources    []kb.Source   `json:"sources"`
	WeightRule kb.WeightRule `json:"weight_rule"`
	Problem    string        `json:"problem,omitempty"`
}

// nonNilSources 保证页面拿到的是数组而不是 null（JS 里 for...of null 会炸）。
func nonNilSources(in []kb.Source) []kb.Source {
	if in == nil {
		return []kb.Source{}
	}
	return in
}

// handleKbValue 返回一条值的详情（含"admin : 123456"这种配套关系）。
func (s *Server) handleKbValue(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	raw := strings.TrimSpace(r.URL.Query().Get("id"))
	if raw == "" {
		writeErr(w, http.StatusBadRequest, "缺少 id 参数（值的数字 id）")
		return
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "id 必须是正整数："+raw)
		return
	}

	rule, _ := s.weightRule()
	db, err := s.dictDBIfPresent()
	if err != nil {
		noStore(w)
		writeJSON(w, dictValueDetail{
			dictValueRow: dictValueRow{Categories: []string{}, Tags: []string{}},
			WeightRule:   rule, Problem: err.Error(),
			Associations: []kb.Association{},
		})
		return
	}
	if db == nil {
		noStore(w)
		writeJSON(w, dictValueDetail{
			dictValueRow: dictValueRow{Categories: []string{}, Tags: []string{}},
			WeightRule:   rule, Problem: "字典库还没有建，读不到值。",
			Associations: []kb.Association{},
		})
		return
	}
	defer db.Close()

	v, err := db.GetValue(r.Context(), rule, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if v == nil {
		writeErr(w, http.StatusNotFound, "没有 id 为 "+raw+" 的值")
		return
	}
	assoc, err := db.AssociationsOf(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	noStore(w)
	writeJSON(w, dictValueDetail{
		dictValueRow: dictValueRow{
			ID: v.ID, Value: v.Value,
			HintCount: v.HintCount, SuccessCount: v.SuccessCount,
			Comment: v.Comment, Weight: v.Weight,
			Categories: nonNil(v.Categories), Tags: nonNil(v.Tags),
			// 少了这一行，页面的"最后命中"永远是"从未记录命中"——而权重其实已经衰减了，
			// 用户看到的是"分数莫名其妙低了"。重新映射结构体的字段必须逐个点名。
			LastHitAt: v.LastHitAt,
		},
		Associations: assoc, WeightRule: rule, Sources: nonNilSources(v.Sources),
	})
}
