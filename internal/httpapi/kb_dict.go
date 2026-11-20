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
	SortIndex    int      `json:"sort_index"`
	AuthorWeight int      `json:"author_weight"`
	HintCount    int      `json:"hint_count"`
	SuccessCount int      `json:"success_count"`
	Comment      string   `json:"comment"`
	Weight       float64  `json:"weight"`
	Categories   []string `json:"categories"`
	Tags         []string `json:"tags"`
}

// dictListResponse 是 GET /api/kb/values 的响应。
//
// total 是**筛选后**的条数，all_values 是这个条目在库里的全部值数；两个数都要，
// 页面才写得出"显示 50 / 共 2000（筛选后 137）"。
type dictListResponse struct {
	EntryID        string          `json:"entry_id"`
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
	Problem        string          `json:"problem,omitempty"`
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
	entryID := strings.TrimSpace(q.Get("entry"))

	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	f := kb.DictFilter{
		EntryID:  entryID,
		Query:    strings.TrimSpace(q.Get("query")),
		Category: strings.TrimSpace(q.Get("category")),
		Tag:      strings.TrimSpace(q.Get("tag")),
		Sort:     strings.TrimSpace(q.Get("sort")),
		Desc:     optionalBool(q),
		Limit:    limit,
		Offset:   offset,
	}
	rule, ruleFrom := s.weightRule()

	out := dictListResponse{EntryID: entryID, Items: []dictValueRow{}, Sort: f.Sort,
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

	// 条目存在性先查一次：不存在就是 404，而不是"空列表"。
	if entryID != "" {
		res := kb.ScanRoot(s.kbRoot())
		if res.Find(entryID) == nil {
			writeErr(w, http.StatusNotFound, "没有这条字典："+entryID)
			return
		}
	}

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
			ID: it.ID, Value: it.Value, SortIndex: it.SortIndex,
			AuthorWeight: it.AuthorWeight, HintCount: it.HintCount, SuccessCount: it.SuccessCount,
			Comment: it.Comment, Weight: it.Weight,
			Categories: nonNil(it.Categories), Tags: nonNil(it.Tags),
		})
	}
	out.Total = page.Total
	out.AllValues = page.AllValues
	out.Limit = page.Limit
	out.Offset = page.Offset
	out.Sort = page.Sort
	out.Desc = page.Desc

	// 对账：库里的值与磁盘上那份值文件一致吗。页面据此写"值还没入库 / 已入库 / 是旧的"。
	// 比的是**文件当前内容**（见 kb.InspectImport 的注释：本批次不回写条目头，拿头里的哈希
	// 比会永远不相等）。
	if entryID != "" {
		entry := kb.ScanRoot(s.kbRoot()).Find(entryID)
		file := ""
		if entry != nil {
			file = entry.StringField("values_file")
		}
		if st, err := kb.InspectImportFromFile(r.Context(), db, s.kbRoot(), entryID, file); err == nil {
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
func optionalBool(q map[string][]string) *bool {
	vals, ok := q["desc"]
	if !ok || len(vals) == 0 {
		return nil
	}
	v := vals[0] == "1" || vals[0] == "true" || vals[0] == "yes"
	return &v
}

// dictValueDetail 是 GET /api/kb/value?id= 的响应：一行值 + 双向关联 + 对账状态。
type dictValueDetail struct {
	dictValueRow
	EntryID      string           `json:"entry_id"`
	Associations []kb.Association `json:"associations"`
	WeightRule   kb.WeightRule    `json:"weight_rule"`
	Problem      string           `json:"problem,omitempty"`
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
	var entryID string
	if err := db.DB().QueryRowContext(r.Context(),
		`SELECT entry_id FROM dict_value WHERE id = ?`, id).Scan(&entryID); err == nil {
		// entry_id 只用于显示"这个值属于哪份字典"，读失败不影响详情。
	}

	noStore(w)
	writeJSON(w, dictValueDetail{
		dictValueRow: dictValueRow{
			ID: v.ID, Value: v.Value, SortIndex: v.SortIndex,
			AuthorWeight: v.AuthorWeight, HintCount: v.HintCount, SuccessCount: v.SuccessCount,
			Comment: v.Comment, Weight: v.Weight,
			Categories: nonNil(v.Categories), Tags: nonNil(v.Tags),
		},
		EntryID: entryID, Associations: assoc, WeightRule: rule,
	})
}
