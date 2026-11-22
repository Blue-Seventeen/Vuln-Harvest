// 本文件是字典库**工具面板**的三个只读端点：统计、导出、生成预览。
//
// # 为什么生成预览是"读"
//
// 生成器只算值，不写库也不写盘（见 dict_generate.go 的说明）。把算好的值真正放进池是另一个
// 动作，走导入那条路（写侧，在 kb_dict_write.go）。分开的理由很实际：算 2 万条穷举要几百
// 毫秒，用户往往只想**看看**结果对不对，不想因此多出一份值文件与一条导入批次。
//
// 这也让本文件能待在读侧守卫里：reads_test.go 会扫这个文件，出现任何写库调用就红。
package httpapi

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// handleKbDictStats 返回 GET /api/kb/dict/stats。
func (s *Server) handleKbDictStats(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	db, err := s.dictDBIfPresent()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	if db == nil {
		// 还没有字典库：给一份"全是 0"的统计，而不是 500。
		//
		// 理由与值列表一致：空库是**正常的初始状态**，页面应该显示 0 条并告诉人去导入，
		// 而不是显示一句错误。500 会让人以为功能坏了。
		noStore(w)
		writeJSON(w, emptyDictStats())
		return
	}
	defer db.Close()

	// weightRule 不会失败：读不到 kb.json 就用默认系数（见它的注释）。所以这里没有 error 分支。
	rule, _ := s.weightRule()
	st, err := db.Stats(r.Context(), rule)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// 时间在服务端折好（与请求列表的 *_text 同一套），页面直接显示。
	st.GeneratedAtText = store.LocalTimeText(time.Now().UTC().Format(time.RFC3339))
	noStore(w)
	writeJSON(w, st)
}

// emptyDictStats 是"还没有字典库"时的统计。
//
// 分类分布照样列出 8 项（全 0）：面板上要看得见"这 8 个分类都还没有值"，那是比一句
// "暂无数据"更有用的信息——它同时告诉了人分类词表是什么。
func emptyDictStats() *kb.DictStats {
	st := &kb.DictStats{
		ByCategory:    make([]kb.CategoryCount, 0, len(kb.DictionaryCategories)),
		TopTags:       []kb.TagCount{},
		WeightBuckets: []kb.WeightBucket{},
		TopValues:     []kb.DictValue{},
	}
	for _, c := range kb.DictionaryCategories {
		st.ByCategory = append(st.ByCategory, kb.CategoryCount{Name: c})
	}
	return st
}

// handleKbDictExport 返回 GET /api/kb/dict/export。
//
// 参数：categories / tags（逗号分隔，多选）、q、sort、desc、line_ending（lf|crlf）、
// preview=1（只取前 200 条，用于面板里的预览）。
//
// 同一个函数兼管"预览"与"下载"：两者若各算一遍，预览说 187 条、下载出来 185 条这种差异
// 会永远说不清。区别只在 maxValues。
func (s *Server) handleKbDictExport(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	db, err := s.dictDBIfPresent()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	if db == nil {
		noStore(w)
		writeJSON(w, &kb.ExportResult{
			Values: []string{}, Filters: kb.ExportFilters{
				Categories: []string{}, Tags: []string{},
			},
		})
		return
	}
	defer db.Close()

	// weightRule 不会失败：读不到 kb.json 就用默认系数（见它的注释）。所以这里没有 error 分支。
	rule, _ := s.weightRule()
	q := r.URL.Query()
	ids, idsErr := parseIDs(q.Get("ids"))
	if idsErr != nil {
		writeErr(w, http.StatusBadRequest, idsErr.Error())
		return
	}
	opt := kb.ExportOptions{
		Categories: splitCSV(q.Get("categories")),
		Tags:       splitCSV(q.Get("tags")),
		Query:      q.Get("q"),
		Sort:       q.Get("sort"),
		LineEnding: q.Get("line_ending"),
		IDs:        ids,
	}
	if d := q.Get("desc"); d == "1" || d == "true" {
		yes := true
		opt.Desc = &yes
	} else if d == "0" || d == "false" {
		no := false
		opt.Desc = &no
	}
	if q.Get("preview") == "1" {
		opt.MaxValues = kb.MaxExportPreviewValues
	}
	res, err := db.ExportDictionary(r.Context(), rule, opt)
	if err != nil {
		writeDictWriteError(w, err)
		return
	}
	noStore(w)
	writeJSON(w, res)
}

// handleKbDictExportFile 返回 GET /api/kb/dict/export/file：把导出结果直接当作附件下载。
//
// 为什么不让页面自己拼 Blob：那样两万条会在 JS 里再拼一遍、再占一份内存，而浏览器原生下载
// 有流式与断点。响应头里带文件名，用户点一下就落盘。
func (s *Server) handleKbDictExportFile(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	db, err := s.dictDBIfPresent()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "字典库打不开："+err.Error())
		return
	}
	if db == nil {
		writeErr(w, http.StatusNotFound, "还没有字典库")
		return
	}
	defer db.Close()

	// weightRule 不会失败：读不到 kb.json 就用默认系数（见它的注释）。所以这里没有 error 分支。
	rule, _ := s.weightRule()
	q := r.URL.Query()
	ids, idsErr := parseIDs(q.Get("ids"))
	if idsErr != nil {
		writeErr(w, http.StatusBadRequest, idsErr.Error())
		return
	}
	opt := kb.ExportOptions{
		Categories: splitCSV(q.Get("categories")),
		Tags:       splitCSV(q.Get("tags")),
		Query:      q.Get("q"),
		Sort:       q.Get("sort"),
		LineEnding: q.Get("line_ending"),
		IDs:        ids,
	}
	if d := q.Get("desc"); d == "1" || d == "true" {
		yes := true
		opt.Desc = &yes
	}
	res, err := db.ExportDictionary(r.Context(), rule, opt)
	if err != nil {
		writeDictWriteError(w, err)
		return
	}
	name := exportFilename(res.Filters)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Export-Count", strconv.Itoa(res.Count))
	w.Header().Set("X-Export-Truncated", boolStr(res.Truncated))
	noStore(w)
	_, _ = w.Write([]byte(res.Text))
}

// exportFilename 由筛选条件拼一个能认出来的文件名。
//
// 不用时间戳：同一份筛选条件导出两次应该得到同一个名字，这样"我上次导的那份"能在下载目录里
// 被认出来，而不是变成四十个 values(3).txt。
func exportFilename(f kb.ExportFilters) string {
	parts := []string{"dictionary"}
	if len(f.Categories) == 1 {
		parts = append(parts, slugify(f.Categories[0]))
	} else if len(f.Categories) > 1 {
		parts = append(parts, "multi-category")
	}
	if len(f.Tags) == 1 {
		parts = append(parts, slugify(f.Tags[0]))
	} else if len(f.Tags) > 1 {
		parts = append(parts, "multi-tag")
	}
	if strings.TrimSpace(f.Query) != "" {
		parts = append(parts, "q")
	}
	return strings.Join(parts, "-") + ".txt"
}

// slugify 把分类/标签名变成文件名里安全的一段。
//
// 中文**保留**：Windows 与主流工具都能处理 UTF-8 文件名，把"凭据 · 密码"压成
// `credential-password` 反而让人认不出这是哪一次导出的。
func slugify(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " · ", "-")
	s = strings.ReplaceAll(s, " ", "")
	var b strings.Builder
	for _, c := range s {
		switch {
		case c < 128 && (c == '-' || c == '_' ||
			(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')):
			b.WriteRune(c)
		case c > 127:
			b.WriteRune(c)
		}
	}
	if b.Len() == 0 {
		return "export"
	}
	return b.String()
}

func boolStr(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// handleKbDictGenerate 返回 POST /api/kb/dict/generate（预览，不写库不写盘）。
func (s *Server) handleKbDictGenerate(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in kb.GenerateRequest
	if err := pipeline.DecodeStrict(io.LimitReader(r.Body, maxBodyBytes), &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := kb.Generate(in)
	if err != nil {
		writeDictWriteError(w, err)
		return
	}
	noStore(w)
	writeJSON(w, res)
}

// handleKbDictGenerateMeta 返回 GET /api/kb/dict/generate/meta：三种生成方式的选项。
//
// 单独一个端点，而不是把这些常量写死在 JS 里：字符集与规则名会随实现变化，写两份就会
// 出现"页面给的选项后端不认"（而那正是我在这条规则上刚踩过的坑）。
func (s *Server) handleKbDictGenerateMeta(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	noStore(w)
	writeJSON(w, struct {
		Charsets []string `json:"charsets"`
		Rules    []string `json:"rules"`
		Max      int      `json:"max_values"`
	}{
		Charsets: kb.BruteCharsetNames,
		Rules:    kb.SocialRuleNames,
		Max:      kb.MaxGeneratedValues,
	})
}

// parseIDs 解析 `ids=1,2,3`：导出"勾选的那几条"。
//
// 空串 → nil，表示不按 id 筛（导出当前筛选的全部）。
//
// **坏 id 直接报错，不跳过**。跳过之后剩下的可能为空，而"空 IDs"的含义是"不筛"——
// 于是"我勾了三条"会静默变成"导出全部"，正好是最不该发生的那种失败。
func parseIDs(raw string) ([]int64, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]int64, 0, len(parts))
	seen := make(map[int64]bool, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		id, err := strconv.ParseInt(p, 10, 64)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("ids 里的 %q 不是正整数", p)
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("ids 给了值但没有一个合法 id")
	}
	return out, nil
}

// splitCSV 把 "a,b" 切成 ["a","b"]，去空项。中文逗号也认。
func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := make([]string, 0, 4)
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '、'
	}) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
