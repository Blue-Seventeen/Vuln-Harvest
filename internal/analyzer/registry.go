// Package analyzer 定义"分析器"的契约与注册表，并内置一个敏感信息分析器。
//
// 一个分析器只做一件事：吃一条已经落库的 httpreq.Record，吐零到多条 Result。
// 它不碰数据库、不写文件、不发请求——落库与执行由 internal/pipeline 负责，
// 因此分析器可以被单测直接驱动（见 secret_test.go），也可以被将来的批量任务复用。
//
// 失败语义：Analyze 没有 error 返回值。分析器内部的 panic 由 pipeline 恢复并变成
// 一个显式错误上抛（见 pipeline.safeAnalyze），不进 finding："我跑挂了"不是一条漏洞。
package analyzer

import "github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"

// Result 是一条分析结论。
//
// 字段与 finding 表一一对应：Analyzer → finding.analyzer、Title → finding.title、
// Severity → finding.severity、Confidence → finding.confidence、Detail → finding.detail。
//
// (request_id, analyzer, title) 是 finding 的唯一键（schema_v1.sql 的 ux_finding_dedup），
// 所以 Title **必须是对同一条请求稳定的常量字符串**：同一个分析器反复跑同一条请求，
// 标题不变就更新同一行，标题一变就多出一条。不要把会变的东西拼进 Title——
// 时间戳、命中片段、计数、行号，都会让"再点一次分析"变成"结论翻倍"。
type Result struct {
	Analyzer   string
	Title      string
	Severity   string
	Confidence int
	Detail     string
}

// Analyzer 吃一条请求记录，吐零到多条结论。
//
// Name 是注册名与落库值（finding.analyzer），必须全局唯一、短、稳定；
// 它同时是 HTTP/MCP 入口（Task 7 / Task 10）里用户点选分析器的参数值，改名等于改协议。
//
// Analyze 必须是确定性的：同一份 Record 重复调用必须给出同样的结果与同样的顺序，
// 否则 finding 的幂等与报告的可 diff 性都不成立。实现不得修改传入的 Record。
type Analyzer interface {
	Name() string
	Analyze(rec httpreq.Record) []Result
}

// Registry 是名字到分析器的有序注册表。
//
// 顺序是契约的一部分：All() 按注册顺序返回，pipeline 也按这个顺序执行与落库，
// 报告才能稳定地 diff。因此这里用 map 做查找、用切片记顺序，而不是遍历 map。
type Registry struct {
	items map[string]Analyzer
	order []string
}

// NewRegistry 按参数顺序注册分析器。
//
// 同名注册时后者覆盖前者，order 里只保留一个位置（位置取首次注册处）：
// 这样 All() 不会把同一个名字返回两次。注册名重复本身是调用方的错误，
// 这里不报错也不 panic——M1 只有内置分析器，注册表由调用方显式构造。
func NewRegistry(as ...Analyzer) *Registry {
	r := &Registry{items: make(map[string]Analyzer, len(as))}
	for _, a := range as {
		name := a.Name()
		if _, seen := r.items[name]; !seen {
			r.order = append(r.order, name)
		}
		r.items[name] = a
	}
	return r
}

// All 按注册顺序返回全部分析器。
//
// 每次都返回新切片：调用方（Task 7 的列表、将来的批量执行）改返回值不能污染注册表。
func (r *Registry) All() []Analyzer {
	out := make([]Analyzer, 0, len(r.order))
	for _, name := range r.order {
		out = append(out, r.items[name])
	}
	return out
}

// Get 按名字取分析器。第二个返回值是"是否注册过"，不要用 nil 判断：
// 注册进来的实现是接口值，nil 判断在"typed nil"面前会失灵。
func (r *Registry) Get(name string) (Analyzer, bool) {
	a, ok := r.items[name]
	return a, ok
}
