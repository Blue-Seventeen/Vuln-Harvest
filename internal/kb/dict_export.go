// 本文件是字典库的**导出**（手册「字典导出功能」，含"先预览再导出"）。
//
// # 导出的是一份**值文件**，不是一份报告
//
// 这个词很要紧。导出的产物必须能被本产品自己再导入一次，而且再导入回来的池子要和导出前一致
// （同样的值、同样的重复计数）。所以：
//   - 一行一个值，不做 CSV 引号或表头——那会被 import 当成值的一部分；
//   - 换行可以选 LF / CRLF：Windows 工具（尤其是 .cmd 与部分老工具）读 CRLF 更稳；
//   - 不导出备注/分类。它们是**库里的元数据**，不是词表内容。把它们拼进值文件，再导入时
//     就会变成值的一部分，这是最常见的一种"导出一份、导回来两份"。
//
// # 预览与下载用同一个计算
//
// 预览只拿前若干条，下载拿全部。两处若各算一遍，预览说 187 条、下载出来 185 条这种差异会
// 永远说不清。所以两者都走 ExportValues，只是 MaxValues 不同。
package kb

import (
	"context"
	"fmt"
	"strings"
)

// MaxExportValues 是一次导出的值上限。
//
// 它不是性能边界，是**事故边界**：池子能装几十万条，而把 50 MB 的值文件一次性塞进浏览器
// 没有意义（真要那个量应该用命令行）。到顶时 Truncated=true，页面必须说出来。
const MaxExportValues = 20000

// MaxExportPreviewValues 是预览里列出的条数。
const MaxExportPreviewValues = 200

// ExportOptions 是"导出什么"。
type ExportOptions struct {
	// Categories / Tags 是**多选**筛选：给了多个就是"任一命中"（OR），不是"全部命中"。
	//
	// 为什么是 OR：分类回答"它是什么"，一个值只会有少数几个分类；想导出"所有跟凭据有关的"
	// 时候，人希望勾上「凭据 · 账号」「凭据 · 密码」「凭据 · 默认」拿到三种的并集。AND 在这个
	// 场景下几乎永远是空集。
	Categories []string
	Tags       []string
	Query      string
	Sort       string
	Desc       *bool
	// LineEnding 是 "lf" 或 "crlf"，空 = lf。
	LineEnding string
	// MaxValues 是本次最多取多少个值；0 → MaxExportValues（下载），预览自己传小值。
	IDs       []int64
	MaxValues int
}

// ExportResult 是导出的结果。
//
// Text 是**真正的产物**，也在 JSON 里给出（页面要能直接贴到别处）。为了不让一个大导出把
// 响应的体积翻倍，页面自己决定要不要 Text——但那需要两个字段，也就需要两个真实来源，
// 所以这里只给一份 Text，值数由 MaxValues 控制。
type ExportResult struct {
	Values     []string `json:"values"`
	Count      int      `json:"count"`
	Bytes      int      `json:"bytes"`
	Truncated  bool     `json:"truncated"`
	LineEnding string   `json:"line_ending"`
	Text       string   `json:"text"`
	// Filters 回显这次用的筛选条件：导出最容易出的错不是导错格式，而是"筛错了却以为筛对了"。
	Filters ExportFilters `json:"filters"`
}

// ExportFilters 是回显用的筛选条件。
type ExportFilters struct {
	Categories []string `json:"categories"`
	Tags       []string `json:"tags"`
	Query      string   `json:"query"`
	Sort       string   `json:"sort"`
	Desc       bool     `json:"desc"`
}

// ExportDictionary 按筛选条件收集值并渲染成一份值文件的内容。
//
// 名字里的 Dictionary 是必要的：dict.go 里已经有一个 ExportValues(importPath)，它的职责是
// "把**某一份字典**的值按原始顺序渲染出来"，用来与文件对账（算哈希）。两者都是"导出值"，
// 但一个按来源、一个按筛选，返回的形状也不同——重名会让调用方只能靠参数猜是哪一个。
func (d *DictDB) ExportDictionary(ctx context.Context, rule WeightRule, opt ExportOptions) (*ExportResult, error) {
	lineEnding := strings.ToLower(strings.TrimSpace(opt.LineEnding))
	switch lineEnding {
	case "", "lf":
		lineEnding = "lf"
	case "crlf":
	default:
		return nil, &DictInvalidError{Msg: fmt.Sprintf("换行只支持 lf 或 crlf（给了 %q）", opt.LineEnding)}
	}
	max := opt.MaxValues
	if max <= 0 || max > MaxExportValues {
		max = MaxExportValues
	}

	// 分页取：QueryValues 有 500 的上限，而导出要能拿到全池。用同一个查询逐页取，就自动
	// 继承了排序、筛选、去重与权重计算——比再写一条 SQL 更难写错。
	collected := make([]string, 0, 256)
	seen := make(map[string]bool, 256)
	offset := 0
	truncated := false
	for len(collected) < max {
		want := max - len(collected)
		if want > MaxDictPageSize {
			want = MaxDictPageSize
		}
		page, err := d.QueryValues(ctx, rule, DictFilter{
			IDs:        opt.IDs,
			Query:      opt.Query,
			Categories: opt.Categories,
			Tags:       opt.Tags,
			Sort:       opt.Sort,
			Desc:       opt.Desc,
			Limit:      want,
			Offset:     offset,
		})
		if err != nil {
			return nil, err
		}
		for _, it := range page.Items {
			// 单池的前提是值唯一，所以这里理论上不会撞；留着是因为导出的产物要能被信任，
			// 而一行重复的后果（再导入时重复计数翻倍）比多一次查表贵。
			if seen[it.Value] {
				continue
			}
			seen[it.Value] = true
			collected = append(collected, it.Value)
		}
		if len(page.Items) < want || len(collected) >= page.Total {
			// 取完了：这一页没满，或者已经拿到全部符合条件的值。
			break
		}
		offset += len(page.Items)
	}
	if len(collected) >= max {
		// 到顶了，但可能还有更多：再问一次总数来判断 Truncated。
		page, err := d.QueryValues(ctx, rule, DictFilter{
			IDs:   opt.IDs,
			Query: opt.Query, Categories: opt.Categories, Tags: opt.Tags,
			Sort: opt.Sort, Desc: opt.Desc, Limit: 1,
		})
		if err != nil {
			return nil, err
		}
		truncated = page.Total > len(collected)
	}

	sep := "\n"
	if lineEnding == "crlf" {
		sep = "\r\n"
	}
	text := ""
	if len(collected) > 0 {
		text = strings.Join(collected, sep) + sep
	}

	filters := ExportFilters{
		Categories: nonNilStrings(opt.Categories),
		Tags:       nonNilStrings(opt.Tags),
		Query:      strings.TrimSpace(opt.Query),
		Sort:       opt.Sort,
	}
	return &ExportResult{
		Values:     collected,
		Count:      len(collected),
		Bytes:      len(text),
		Truncated:  truncated,
		LineEnding: lineEnding,
		Text:       text,
		Filters:    filters,
	}, nil
}

// nonNilStrings 把 nil 变成空切片。
//
// 理由只有一条：JSON 里 `[]` 与 `null` 对前端是两种东西，而"没有筛选条件"应该是一种样子。
func nonNilStrings(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}
