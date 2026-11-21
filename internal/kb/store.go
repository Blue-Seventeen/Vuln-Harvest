// 本文件是知识库目录的扫描与索引：把 `<kb>/entries/**/*.md` 读成一份可查询的视图。
//
// # 每次请求都扫，而不是守着一个内存快照
//
// 知识以文件为准（C3）。文件可能被编辑器、git pull、资源管理器直接改动，而界面没有参与
// 那次改动——所以"页面上看到的是几分钟前的索引"等于说谎。这里每次调用 Scan 都重读一遍
// 目录；知识库是几十到几千个小文件，读一遍是毫秒级，换掉一类"界面和磁盘不一致"的故障。
//
// 真的到了几万条再谈缓存，而且那时候缓存必须带 hash/mtime 校验，不能是"进程启动时读一次"。
//
// # 坏文件不跳过
//
// 任何一个文件解析失败都进 ScanResult.Errors，页面把条数与路径显示出来。跳过它会让一条
// 知识凭空消失，而作者以为自己写过。
package kb

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ScanError 是一个读不动的条目文件。Path 是**相对 KB 根**的路径（斜杠分隔），
// 这样错误信息可以直接贴给作者，且不含本机目录结构。
//
// JSON 标签显式写出：这个类型会直接进 /api/kb/* 的响应，没有标签时字段名会是大写的
// Path/Error，与本 API 其余端点的小写蛇形风格不一致——前端读不到，而错在"看起来像没写"。
type ScanError struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

// ScanResult 是一次扫描的完整结果。
type ScanResult struct {
	// Root 是 KB 根目录的绝对路径（页面显示"知识放在哪"，不让人去猜）。
	Root string
	// Exists 说明 KB 根目录是否存在。不存在不是错误：第一次打开就是这样，
	// 页面据此显示"还没有知识库目录"而不是"加载失败"。
	Exists bool
	// Entries 是校验通过的条目，已按 SortEntries 排好。
	Entries []*Entry
	// Errors 是读不动的文件，按路径排序。
	Errors []ScanError
	// Leftovers 是"存在但已经不起作用的文件"（目前只有字典库的旧条目文件）。
	//
	// 它和 Errors 分开：Errors 是"这里本该有东西，但读不动"（需要修），Leftovers 是"这里
	// 有过东西，现在不再读"（可以删）。混在一起会让"我有 3 个坏文件"和"我有 3 个可以删的旧
	// 文件"长得完全一样，而该做的事正相反。
	Leftovers []ScanError
	// Counts 是**通过校验**的条目按 kind 的计数；Errors 不算进去。
	Counts map[string]int
	// ScannedAt 是这次扫描的时刻。
	ScannedAt time.Time
	// MaxEntries 是扫描上限；超过时 Truncated=true，Entries 只含前 MaxEntries 条。
	MaxEntries int
	Truncated  bool
}

// DefaultMaxEntries 是单次扫描的条目上限。到上限时**显式标记截断**，不静默停：
// 一个悄悄只读了一半的列表，会让"共 N 条"变成谎话。
const DefaultMaxEntries = 2000

// ScanRoot 扫描 `<root>/entries` 下的所有条目文件。
//
// 目录布局是 `entries/<kind>/<slug>.md`：只认这一层。更深的层级不扫（它不是合法的条目位置，
// 而递归会让一个被误拷进来的整个仓库变成一个巨大的 KB）。
func ScanRoot(root string) *ScanResult {
	return scanRoot(root, DefaultMaxEntries)
}

// scanRoot 是 ScanRoot 的可限版本：测试要用一个小上限验证"截断是被显式标记的"，
// 而生产路径不该为了一个测试参数改变签名。
func scanRoot(root string, maxEntries int) *ScanResult {
	res := &ScanResult{
		Root:       root,
		Counts:     map[string]int{},
		ScannedAt:  time.Now(),
		MaxEntries: maxEntries,
	}
	entriesDir := filepath.Join(root, "entries")
	info, err := os.Stat(entriesDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return res
		}
		res.Errors = append(res.Errors, ScanError{Path: "entries", Error: err.Error()})
		return res
	}
	if !info.IsDir() {
		res.Errors = append(res.Errors, ScanError{Path: "entries", Error: "entries 不是一个目录"})
		return res
	}
	res.Exists = true

	for _, kind := range Kinds {
		dir := filepath.Join(entriesDir, kind)
		dirEntries, err := os.ReadDir(dir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			res.Errors = append(res.Errors, ScanError{Path: "entries/" + kind, Error: err.Error()})
			continue
		}
		if kind == "dictionary" {
			// 字典库**不再有条目文件**（spec §17.5 J）：它的值是池里的行，靠分类与标签组织。
			// 这一层目录如果还在，只说明用户是从旧版升上来的。
			//
			// 不静默忽略：把每个还留着的文件报出来，并说明它们已经不影响任何东西。一句话就能
			// 讲清的事，让用户自己发现"我改了这些文件却什么都没发生"要好得多。
			for _, de := range dirEntries {
				if de.IsDir() || !strings.HasSuffix(de.Name(), ".md") {
					continue
				}
				res.Leftovers = append(res.Leftovers, ScanError{
					Path: "entries/dictionary/" + de.Name(),
					Error: "字典库不再读条目文件：值存在 dictionary.db 里，靠分类与标签组织。" +
						"这个文件已经不起作用，可以删掉。",
				})
			}
			continue
		}
		for _, de := range dirEntries {
			name := de.Name()
			rel := "entries/" + kind + "/" + name
			if de.IsDir() {
				res.Errors = append(res.Errors, ScanError{Path: rel, Error: "目录里不该再有子目录（条目不递归扫描）"})
				continue
			}
			if !strings.HasSuffix(name, ".md") {
				// 非 .md 文件不是条目：README、.gitkeep、编辑器备份都可能出现在这里。
				continue
			}
			if len(res.Entries) >= res.MaxEntries {
				res.Truncated = true
				break
			}
			entry, err := readEntry(filepath.Join(dir, name), rel)
			if err != nil {
				res.Errors = append(res.Errors, ScanError{Path: rel, Error: err.Error()})
				continue
			}
			res.Entries = append(res.Entries, entry)
			res.Counts[entry.Kind]++
		}
		if res.Truncated {
			break
		}
	}

	SortEntries(res.Entries)
	sort.Slice(res.Errors, func(i, j int) bool { return res.Errors[i].Path < res.Errors[j].Path })
	return res
}

func readEntry(absPath, relPath string) (*Entry, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return nil, err
	}
	entry, err := ParseEntry(raw, relPath)
	if err != nil {
		return nil, err
	}
	entry.Path = relPath
	entry.Size = info.Size()
	entry.ModTime = info.ModTime()
	return entry, nil
}

// Find 按 id 找一条条目。找不到返回 nil；读不动的坏文件不会被 Find 命中（它没有 id）。
func (r *ScanResult) Find(id string) *Entry {
	for _, e := range r.Entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// Filter 是列表的筛选条件。零值 = 不过滤。
type Filter struct {
	Kind         string
	Query        string
	Status       string
	IncludeDraft bool
	IncludeOld   bool // deprecated
}

// FilterEntries 返回满足条件的条目（保持 ScanResult 的顺序）。
//
// 搜索是**大小写不敏感的子串**匹配，落在 title/summary/when_to_use/tags/id 上；这一版没有
// 分词也没有相关度打分，所以不做"相关性排序"——排序仍然是 SortEntries 的那一条，界面按
// 更新时间显示。假装有相关度会让"为什么它在第一条"无法解释。
func (r *ScanResult) FilterEntries(f Filter) []*Entry {
	out := make([]*Entry, 0, len(r.Entries))
	q := strings.ToLower(strings.TrimSpace(f.Query))
	for _, e := range r.Entries {
		if f.Kind != "" && e.Kind != f.Kind {
			continue
		}
		if !f.IncludeDraft && e.Status == "draft" {
			continue
		}
		if !f.IncludeOld && e.Status == "deprecated" {
			continue
		}
		if f.Status != "" && e.Status != f.Status {
			continue
		}
		if q != "" && !matches(e, q) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func matches(e *Entry, loweredQuery string) bool {
	hay := []string{e.ID, e.Title, e.Summary, e.WhenToUse, e.Kind, KindLabels[e.Kind]}
	hay = append(hay, e.Tags...)
	hay = append(hay, e.Stage...)
	hay = append(hay, e.Target...)
	for _, s := range hay {
		if strings.Contains(strings.ToLower(s), loweredQuery) {
			return true
		}
	}
	return false
}

// Summary 把一次扫描压成页面/接口需要的计数事实。
type Summary struct {
	Root      string         `json:"root"`
	Exists    bool           `json:"exists"`
	Total     int            `json:"total"`
	Counts    map[string]int `json:"counts"`
	Errors    []ScanError    `json:"errors"`
	Leftovers []ScanError    `json:"leftovers"`
	// DictionaryValues 是字典库**值池**的大小（不是条目数——字典库没有条目）。
	// 与 Counts["dictionary"]（恒为 0，因为不读条目文件）分开：一个恒为 0 的计数会被读成
	// "字典库是空的"，而它其实可能有十几万个值。
	DictionaryValues int `json:"dictionary_values"`
	// DictionaryKnown=false 表示字典库打不开/还没建，那个数不是 0 而是"不知道"。
	DictionaryKnown bool   `json:"dictionary_known"`
	ScannedAt       string `json:"scanned_at"`
	Truncated       bool   `json:"truncated"`
	Max             int    `json:"max_entries"`
}

// Summarize 生成 ScanResult 的摘要（不含条目本身）。
func (r *ScanResult) Summarize() Summary {
	counts := make(map[string]int, len(Kinds))
	for _, k := range Kinds {
		counts[k] = r.Counts[k]
	}
	errs := r.Errors
	if errs == nil {
		errs = []ScanError{}
	}
	left := r.Leftovers
	if left == nil {
		left = []ScanError{}
	}
	return Summary{
		Root:      r.Root,
		Exists:    r.Exists,
		Total:     len(r.Entries),
		Counts:    counts,
		Errors:    errs,
		Leftovers: left,
		ScannedAt: r.ScannedAt.Format(time.RFC3339),
		Truncated: r.Truncated,
		Max:       r.MaxEntries,
	}
}

// DisplayError 给页面一行可读的"哪个文件、为什么"。
func (e ScanError) DisplayError() string {
	return fmt.Sprintf("%s：%s", e.Path, e.Error)
}
