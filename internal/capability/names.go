// Package capability 是"能力名"的唯一出处：五个 MCP 工具名（spec §9 的清单）。
//
// 为什么单开一个包，而不是让界面直接 import internal/mcp：两个门必须叫同一批名字，但
// internal/mcp 的 parity 用例会 import internal/httpapi（它要逐列比较两个门写出来的行），
// 于是 httpapi → mcp 会形成一个 import cycle。把**名字**（协议词汇，与谁调用谁无关）放进
// 一个不依赖任何东西的小包，两边都只依赖它——这也正好符合"工具描述是接口设计物"那句话：
// 名字是接口的一部分，不该埋在某一侧的实现里。
//
// 顺序是 spec §9 的顺序。规范里还列了 scope.check 与 kb.search：它们**不在**这个清单里，
// 因为 M1 没有实现它们（理由与"什么时候必须补上"写在 spec §9 的差额表里）。一个把七个名字
// 都列出来的常量表，会让界面显示两个调不通的工具。
package capability

// 五个工具名。点点分节是 spec §9 的写法，不是 Go 的命名习惯——它是协议。
const (
	IngestRequest = "ingest.request"
	AnalyzeRun    = "analyze.run"
	QueryAssets   = "query.assets"
	QueryFindings = "query.findings"
	ReportExport  = "report.export"
)

// Tools 按 spec §9 的顺序返回五个工具名。
//
// 返回新切片而不是包级变量：调用方改它不该影响别人看到的清单。
func Tools() []string {
	return []string{IngestRequest, AnalyzeRun, QueryAssets, QueryFindings, ReportExport}
}

// SpecToolCount 是 spec §9 列出的工具总数：上面五个 + scope.check + kb.search。
//
// 单列这个数字，是为了让界面能说"5 / 7 MCP"而不是把 5 个已实现的工具说成全部；它也可以
// 反过来说明设计稿里那个 4/6 是另一件事（外部工具适配器），不是这一层的就绪数。
const SpecToolCount = 7

// MissingTools 返回 spec §9 列了、但 M1 没有实现的工具名（按 spec 顺序）。
//
// 它们不在 Tools() 里：一个把七个名字都返回的实现，会让界面显示两个调不通的工具。
func MissingTools() []string {
	return []string{"scope.check", "kb.search"}
}
