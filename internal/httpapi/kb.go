// 本文件是知识中心的 HTTP 读侧：/api/kb 的摘要、列表与详情。
//
// # 为什么是三条端点而不是一条大 JSON
//
// 摘要（每类各几条、根目录在哪、有几个坏文件）与列表（筛选后的条目）是两次独立的读：
// 页面先要摘要填左栏与书架计数，再要列表填表格。合成一条会让"只想刷新列表"变成"重算全部"，
// 也会让摘要里的计数在筛选之后变得含义不明。
//
// # 只读
//
// 这一层只读文件（kb.ScanRoot），不写库、不写文件、不执行任何东西。导入/编辑/删除是后面的
// 批次，且必须走另一条写路径——同一个 handler 同时读写会让"这次 GET 到底有没有改东西"
// 变成需要通读才能回答的问题。
//
// # 坏文件如实上报
//
// 扫描出来的坏条目不会让整个列表 500：它们是数据的一部分（"有 2 个文件读不动"比"加载失败"
// 有用得多）。真正的 500 只留给我们读不动目录本身。
package httpapi

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
)

// kbRoot 是知识库目录：与项目库同属数据目录，但**不属于任何项目**——知识是跨项目共享的。
func (s *Server) kbRoot() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "kb")
}

// handleKbSummary 返回 GET /api/kb/summary：六类计数、根目录、坏文件清单、扫描时刻。
func (s *Server) handleKbSummary(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	root := s.kbRoot()
	if root == "" {
		// 没有数据目录就没有知识库：说清楚，而不是回一个"0 条"让人以为库里是空的。
		noStore(w)
		writeJSON(w, kb.Summary{Counts: map[string]int{}, Errors: []kb.ScanError{}})
		return
	}
	res := kb.ScanRoot(root)
	noStore(w)
	writeJSON(w, res.Summarize())
}

// kbListItem 是列表里的一行：只带列表要显示的东西（正文不上列表）。
type kbListItem struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	KindLabel string   `json:"kind_label"`
	Title     string   `json:"title"`
	Summary   string   `json:"summary"`
	WhenToUse string   `json:"when_to_use"`
	Status    string   `json:"status"`
	Risk      string   `json:"risk"`
	Tags      []string `json:"tags"`
	Stage     []string `json:"stage"`
	Target    []string `json:"target"`
	UpdatedAt string   `json:"updated_at"`
	Pinned    bool     `json:"pinned"`
	Path      string   `json:"path"`
	// ValuesCount 只对 dictionary 有意义：这份字典在 kb.db 里有几个值。
	// 0 有两种含义（"没导入"与"导入了 0 条"），页面用 values_known 区分：
	// values_known=false 表示字典库打不开/不存在，这个数不是 0 而是"不知道"。
	ValuesCount int  `json:"values_count"`
	ValuesKnown bool `json:"values_known"`
}

// kbListResponse 是 GET /api/kb/entries 的响应。
//
// Total 是知识库里**通过校验的条目总数**，Matched 是这次筛选后的条数。两个数分开是因为
// 页面要写"显示 N / 共 M"：把 len(items) 当总数是这一版界面上别处已经修过一次的读错。
type kbListResponse struct {
	Items     []kbListItem   `json:"items"`
	Total     int            `json:"total"`
	Matched   int            `json:"matched"`
	Truncated bool           `json:"truncated"`
	Errors    []kb.ScanError `json:"errors"`
	ScannedAt string         `json:"scanned_at"`
}

// handleKbEntries 返回 GET /api/kb/entries：按 kind/query/status 筛选后的条目列表。
//
// 参数都走查询串（kind/query/status/include_draft/include_old）。未知的 kind 值不是 400，
// 而是**空结果 + 一句原因**：筛选器里出现一个空书架，比一个红框更像"这里没有东西"。
// 但 kind 写错与"这里真没有"要分得开，所以空结果时会带 note。
func (s *Server) handleKbEntries(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	q := r.URL.Query()
	f := kb.Filter{
		Kind:         strings.TrimSpace(q.Get("kind")),
		Query:        strings.TrimSpace(q.Get("query")),
		Status:       strings.TrimSpace(q.Get("status")),
		IncludeDraft: truthy(q.Get("include_draft")),
		IncludeOld:   truthy(q.Get("include_old")),
	}

	var res *kb.ScanResult
	if root := s.kbRoot(); root != "" {
		res = kb.ScanRoot(root)
	} else {
		res = &kb.ScanResult{Counts: map[string]int{}}
	}

	// 字典书架的"值数"列：只读打开 kb.db（不建表、不 create）。打不开时 values_known
	// 保持 false，页面写"—"而不是 0——"这份字典有 0 个值"与"不知道它有几个值"是两件事。
	counts := map[string]int{}
	valuesKnown := false
	if root := s.kbRoot(); root != "" {
		if db, err := kb.OpenDictDBExistingReadOnly(kb.DictDBPath(root)); err == nil && db != nil {
			if byEntry, err := db.CountsByEntry(r.Context()); err == nil {
				counts = byEntry
				valuesKnown = true
			}
			db.Close()
		}
	}

	items := make([]kbListItem, 0, len(res.Entries))
	for _, e := range res.FilterEntries(f) {
		item := kbListItem{
			ID:        e.ID,
			Kind:      e.Kind,
			KindLabel: kb.KindLabels[e.Kind],
			Title:     e.Title,
			Summary:   e.Summary,
			WhenToUse: e.WhenToUse,
			Status:    e.Status,
			Risk:      e.Risk,
			Tags:      nonNil(e.Tags),
			Stage:     nonNil(e.Stage),
			Target:    nonNil(e.Target),
			UpdatedAt: e.EffectiveUpdatedAt().Format("2006-01-02 15:04"),
			Pinned:    e.Header["pinned"] == true,
			Path:      e.Path,
		}
		if e.Kind == "dictionary" && valuesKnown {
			item.ValuesCount = counts[e.ID]
			item.ValuesKnown = true
		}
		items = append(items, item)
	}

	errs := res.Errors
	if errs == nil {
		errs = []kb.ScanError{}
	}
	noStore(w)
	writeJSON(w, kbListResponse{
		Items:     items,
		Total:     len(res.Entries),
		Matched:   len(items),
		Truncated: res.Truncated,
		Errors:    errs,
		ScannedAt: res.ScannedAt.Format("2006-01-02 15:04:05"),
	})
}

// kbDetailResponse 是 GET /api/kb/entry?id= 的响应：头里的全部字段 + 正文。
type kbDetailResponse struct {
	ID        string         `json:"id"`
	Kind      string         `json:"kind"`
	KindLabel string         `json:"kind_label"`
	Title     string         `json:"title"`
	Summary   string         `json:"summary"`
	Status    string         `json:"status"`
	Risk      string         `json:"risk"`
	Header    map[string]any `json:"header"`
	HeaderKV  []kbField      `json:"header_kv"`
	Body      string         `json:"body"`
	Path      string         `json:"path"`
	SHA256    string         `json:"sha256"`
	Size      int64          `json:"size"`
	UpdatedAt string         `json:"updated_at"`
	CreatedAt string         `json:"created_at"`
}

// kbField 是一个"键 → 可读值"的结算结果，供详情页逐项显示。
type kbField struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Value string `json:"value"`
}

// handleKbEntry 返回 GET /api/kb/entry?id=<kind>/<slug>。
//
// 三种失败分开报：没有 id / 没有这条 / 这条在文件里但读不动。第一种是调用方代码错（400），
// 第二种是"你要的东西不存在"（404），第三种是数据本身坏了（422）——把它折成 404 会让一次
// 文件损坏看起来像一次手滑。
func (s *Server) handleKbEntry(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少 id 参数（形如 vulnerability/weblogic-file-upload）")
		return
	}
	root := s.kbRoot()
	if root == "" {
		writeErr(w, http.StatusNotFound, "没有知识库目录")
		return
	}
	res := kb.ScanRoot(root)
	entry := res.Find(id)
	if entry == nil {
		// 找不到有两种原因：这条知识不存在，或者它的文件在但读不动（坏文件没有 id，
		// 因此 Find 命中不了）。后者要说得更准确，否则作者会以为自己没写过这条。
		for _, se := range res.Errors {
			if strings.HasSuffix(filepath.ToSlash(se.Path), "/"+strings.ReplaceAll(id, "/", "/")+".md") {
				writeErr(w, http.StatusUnprocessableEntity,
					"这条知识的文件存在但读不动（"+se.Path+"）："+se.Error)
				return
			}
		}
		writeErr(w, http.StatusNotFound, "没有这条知识："+id)
		return
	}

	kv := make([]kbField, 0, len(entry.Header))
	for _, key := range kbHeaderOrder(entry.Kind) {
		if v, ok := entry.Header[key]; ok {
			kv = append(kv, kbField{Key: key, Label: kbFieldLabel(key), Value: kbValueText(v)})
		}
	}
	noStore(w)
	writeJSON(w, kbDetailResponse{
		ID:        entry.ID,
		Kind:      entry.Kind,
		KindLabel: kb.KindLabels[entry.Kind],
		Title:     entry.Title,
		Summary:   entry.Summary,
		Status:    entry.Status,
		Risk:      entry.Risk,
		Header:    entry.Header,
		HeaderKV:  kv,
		Body:      entry.Body,
		Path:      entry.Path,
		SHA256:    entry.SHA256,
		Size:      entry.Size,
		UpdatedAt: entry.EffectiveUpdatedAt().Format("2006-01-02 15:04"),
		CreatedAt: entry.CreatedAt,
	})
}

// kbHeaderOrder 是详情页显示头的字段顺序：信封在前、kind 专属在后，最后是未知字段（保持
// JSON 的字母序，至少是确定的顺序）。
func kbHeaderOrder(kind string) []string {
	base := []string{"schema", "id", "kind", "title", "summary", "when_to_use", "not_for",
		"status", "risk", "stage", "target", "tags", "source", "pinned", "created_at", "updated_at"}
	specific := map[string][]string{
		"dictionary":    {"values_file", "values_version", "categories"},
		"fingerprint":   {"product_id", "match", "weight", "version_extract", "notes"},
		"vulnerability": {"layer", "parent_id", "class_key", "product_id", "version_constraints", "patch_status", "patch_status_as_of", "source_vuln_id", "cve", "cwe", "owasp", "advisory_urls", "severity_default", "severity_rule", "poc_level", "exp_level", "checks", "report", "overrides", "notes"},
		"skill":         {"prerequisites", "inputs", "outputs", "tool_refs", "vuln_refs", "success_criteria", "failure_modes"},
		"playbook":      {"entry_node", "nodes", "edges", "success_criteria"},
		"tool":          {"tool_key", "command_argv", "args", "stdout_kind", "notes"},
	}
	return append(base, specific[kind]...)
}

// kbFieldLabel 是字段的中文名。没有表时回退到 key 本身：宁可显示一个英文键，
// 也不要显示一个空标签。
func kbFieldLabel(key string) string {
	labels := map[string]string{
		"schema": "格式版本", "id": "编号", "kind": "类型", "title": "名称", "summary": "一句话简介",
		"when_to_use": "什么时候用", "not_for": "什么时候别用", "status": "状态", "risk": "风险",
		"stage": "适用阶段", "target": "适用对象", "tags": "标签", "source": "来源", "pinned": "置顶",
		"created_at": "创建时间", "updated_at": "更新时间",
		"values_file": "字典文件", "values_version": "格式版本（值列表）", "categories": "分类",
		// source_* 三个来源事实与 values_sha256 / metadata_file 都是**历史字段**：
		// 前者只出现在导入预览的响应里（本批次不回写条目文件，落不了盘），后者已经从
		// spec 里删掉（values.meta.jsonl 那套方案没了）。标签留着是为了"有人手写过它们
		// 时显示中文而不是英文 key"，但它们不该再出现在字典专属字段的显示顺序里。
		"source_sha256": "原始文件指纹", "source_encoding": "原始编码",
		"source_line_terminator": "原始换行", "values_sha256": "文件指纹（历史）",
		"metadata_file": "附加说明文件（历史）",
		"product_id":    "产品", "match": "识别特征", "weight": "权重", "version_extract": "版本抽取", "notes": "备注",
		"layer": "层级", "parent_id": "所属类型", "class_key": "漏洞类别", "version_constraints": "影响版本",
		"patch_status": "补丁状态", "patch_status_as_of": "判定日期", "source_vuln_id": "来源编号",
		"cve": "CVE", "cwe": "CWE", "owasp": "OWASP", "advisory_urls": "公告链接",
		"severity_default": "默认等级", "severity_rule": "定级规则", "poc_level": "POC 等级", "exp_level": "EXP 等级",
		"checks": "检查方法", "report": "报告影响 / 修复", "overrides": "覆盖",
		"prerequisites": "前提", "inputs": "输入", "outputs": "输出", "tool_refs": "用到的工具",
		"vuln_refs": "相关漏洞类型", "success_criteria": "成功标准", "failure_modes": "失败模式",
		"entry_node": "入口节点", "nodes": "节点", "edges": "连线",
		"tool_key": "工具代号", "command_argv": "命令数组", "args": "参数", "stdout_kind": "输出类型",
	}
	if s, ok := labels[key]; ok {
		return s
	}
	return key
}

// kbValueText 把 JSON 值压成一行可读文本。
//
// 数组按"、"连接；数组里的对象取它的摘要字段（见 kbObjectBrief）而不是整段 JSON —— 详情页是
// 给人看的，`{"expr":"=12.2.1.3","product_id":"oracle-weblogic"}` 这种一段原始 JSON 在人眼里
// 等于没显示。**没有**摘要字段的对象仍回退到紧凑 JSON：宁可显示得难看，也不要悄悄丢掉字段。
func kbValueText(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		if t {
			return "是"
		}
		return "否"
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case []any:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			if brief, ok := kbObjectBrief(x); ok {
				parts = append(parts, brief)
				continue
			}
			parts = append(parts, kbValueText(x))
		}
		return strings.Join(parts, "、")
	default:
		if brief, ok := kbObjectBrief(v); ok {
			return brief
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return "（无法显示）"
		}
		return string(raw)
	}
}

// kbObjectBrief 把"有名字的复合值"压成一句可读的话：优先用 title/name/expr/id/value/label 之一
// 当主词，其余标量字段按"键=值"跟在后面（最多三个）。
//
// 它只处理 map[string]any；其它形状返回 false，由调用方回退。
func kbObjectBrief(v any) (string, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) == 0 {
		return "", false
	}
	// 主词顺序是有讲究的：`when` 不在这里，因为它在两种复合值里都是**从属**信息
	// （连线的条件、失败回退的时机）；把它当主词会得到"发现可疑入口（to=verify）"这种
	// 读起来主语错误的句子。`from` 在 `when` 之前，`go_to` 在 `from` 之前。
	primary := ""
	for _, key := range []string{"title", "name", "expr", "label", "id", "from", "go_to", "kind", "value"} {
		if s, ok := m[key].(string); ok && s != "" {
			primary = kbPrimaryText(key, s)
			break
		}
	}
	parts := make([]string, 0, 3)
	for _, key := range []string{"to", "when", "note", "reason", "required", "version", "product_id", "value", "expr"} {
		if key == "value" && primary != "" {
			continue
		}
		val, ok := m[key]
		if !ok {
			continue
		}
		text := kbValueText(val)
		if text == "" || text == primary {
			continue
		}
		parts = append(parts, kbFieldLabelOr(key)+"="+text)
		if len(parts) == 3 {
			break
		}
	}
	if primary == "" && len(parts) == 0 {
		return "", false
	}
	if primary == "" {
		return strings.Join(parts, "，"), true
	}
	if len(parts) == 0 {
		return primary, true
	}
	return primary + "（" + strings.Join(parts, "，") + "）", true
}

// kbPrimaryText 把"主词"翻成人话。只有少数几个枚举值有译名（证据类型就是典型的一例：
// `request_replay` 在中文界面里没有意义），其余原样返回——不认识的枚举值宁可露出原值，
// 也不要含糊地写成"某类证据"。
func kbPrimaryText(key, value string) string {
	if key != "kind" {
		return value
	}
	switch value {
	case "response_diff":
		return "响应差异"
	case "signal":
		return "信号命中"
	case "request_replay":
		return "可重放的请求"
	case "out_of_band":
		return "带外回连"
	case "screenshot":
		return "截图"
	case "manual":
		return "人工确认"
	}
	return value
}

// kbFieldLabelOr 只在有中文名时用它，否则回退原始键（复合值里的辅助字段不值得造一批译名）。
func kbFieldLabelOr(key string) string {
	if label := kbFieldLabel(key); label != key {
		return label
	}
	return key
}

// truthy 只认这几个"真"值。空串、缺失、"0"、"false" 都是假——查询串里不带值不等于要开。
func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
