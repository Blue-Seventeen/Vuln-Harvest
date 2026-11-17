package httpreq

import "strings"

// CurlProgram 报告 raw 的第一个 token 是不是 curl 自己，并把那个 token 原文交回。
//
// 这是给**入口路由**用的判据，不是解析：它只取第一个空白分隔的 token、剥掉成组的引号，
// 再交给本包已有的 isCurlProgram（取最后一个路径分隔符之后的文件名，忽略大小写，
// curl 与 curl.exe 都算）。判据放在这里而不是让调用方抄一份，是因为"什么算一条 curl 命令"
// 必须只有一个定义——ParseCurl 剥首个 token 用的就是同一个谓词，抄出去的那一份迟早会漂。
//
// 它**不改变任何解析语义**：返回 true 只表示"值得按 curl 试一次"，成败仍由 ParseCurl 说了算。
// 返回原文是为了让调用方的错误消息能说"这段输入以 X 开头"；调用方不得把整段输入回显出去。
func CurlProgram(raw string) (string, bool) {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return "", false
	}
	tok := strings.Trim(fields[0], `"'`)
	if tok == "" || !isCurlProgram(tok) {
		return "", false
	}
	return tok, true
}
