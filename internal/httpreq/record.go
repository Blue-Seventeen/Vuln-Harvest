// Package httpreq 定义归一化后的 HTTP 事务值类型，以及配套的归一化与去重键函数。
//
// 本包是纯值/字符串整形包：只依赖标准库，不做任何 IO，不打日志，也不感知配置与数据库。
// 它不发起 HTTP 请求：原始报文与 curl 命令的解析只做字符串切分与字段整形（见 parse.go），
// 不发包、不落库；record.go 只回答"这个事务归一化后长什么样、它的去重键是什么"。
package httpreq

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// Record 是归一化后的单个 HTTP 事务，管线的唯一输入类型。
type Record struct {
	Method      string
	Scheme      string
	HostKey     string
	Path        string
	QueryKeys   string
	URLRaw      string
	ReqHeaders  string
	ReqBody     []byte
	RespStatus  int
	RespHeaders string
	RespBody    []byte
}

// HostKey 产出聚合关联键：小写、去尾点、去默认端口。
//
// 本产品所有的聚合（资产视图、finding、报告）都以 HostKey 为关联键，因此规则是承重的：
//   - 域名统一小写并去掉末尾的根点，Example.COM. 与 example.com 视为同一主机；
//   - 显式写出的默认端口归一到无端口：http:80 与 https:443 都被折叠掉
//     （u.Port() 对显式写出的端口返回非空，所以这里能看见它）；
//   - 其他端口保留，例如 example.com:8443 与 example.com 是不同主机；
//   - IPv6 字面量保留方括号：u.Hostname() 返回的 ::1 不带括号，这里把 "[::1]" 装回去。
//     方括号必须保留——若写成无括号的 "::1:8080"，它同时也是一个合法的主机字面量
//     （::1:8080 = 0:0:0:0:0:0:1:8080），于是"主机 ::1 + 端口 8080"与
//     "主机字面量 ::1:8080 + 无端口"这两个完全不同的目标会撞成同一个聚合键，
//     被静默合并进同一份资产视图。
//
// 因此 HostKey 不等同于 URL 的 authority：它做了小写、去尾点与默认端口折叠，
// 但保留了 IPv6 的方括号，不要直接拿它拼回 URL；需要 URL 时用 CanonicalURL。
// 空 scheme 的端口不做折叠（无法判断是否为默认端口）。
func HostKey(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if strings.Contains(host, ":") { // Hostname() 已去掉方括号，这里补回，避免与主机字面量撞键
		host = "[" + host + "]"
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// CanonicalURL 产出忽略 query 顺序的规范 URL，供 DedupKey 使用。
//
// 以下选择都是刻意的，都是为了"同一个请求只有一个写法"或"宁可多拆不可多合并"，
// 不要当成缺陷去"修"。每一条同时写明了它对去重的后果：
//   - 多值参数：同名参数的值排序后用 "," 连接（再整体做 query 转义），
//     所以 ?b=2&b=1 与 ?b=1&b=2 得到同一个规范形。后果是值里本来就带 "," 时
//     与"重复参数"不可区分：?a=1,2 与 ?a=1&a=2 共享同一个键（多合并，已接受）；
//   - 空 query：仍然保留尾部的 "?"，例如 http://x.com/a 规范化后是 "http://x.com/a?"。
//     规范形永远恰好含一个 "?"，query 段的位置是固定的，读的人不必再分支处理"有无 query"；
//   - fragment：不参与规范化，也不出现在结果中——它不随请求发往服务端；
//   - userinfo（u.User）不参与规范化：只差凭据的两个请求共享同一个键（多合并，已接受，
//     M1 不按凭据区分目标）；
//   - 空路径不与 "/" 等同：http://x.com 与 http://x.com/ 是两个不同的键（多拆，安全方向）。
//
// scheme 原样保留，主机部分用 HostKey，因此默认端口同样被折叠；IPv6 的方括号由 HostKey
// 保留，规范形仍是合法 URL（http://[::1]:8080/x 规范化为 "http://[::1]:8080/x?"）。
//
// 解析失败时不做规范化，直接把 u.RawQuery 原样接到 "?" 后面。
// url.ParseQuery 会拒绝含 ";" 分隔符的段和坏百分号转义（如 ?a=1;b=2、?a=%zz），
// 而 url.Query() 正是 v, _ := ParseQuery(u.RawQuery)——那个错误被静默吞掉，坏段直接消失：
// ?a=1;b=2 会得到 "http://h/p?"，与真正无 query 的 http://h/p 字节相同，于是 DedupKey
// 把两个不同目标合并成一个，一个目标连同它的证据被静默丢掉；?b=2&a=1;c=3 更糟，
// 只剩 "?b=2"。所以本函数显式检查 ParseQuery 的错误，失败时保留原文：
// 失败朝"拆分"开放（最多多一条重复记录），绝不朝"合并"开放（会丢目标和证据，且无提示）。
// 空 RawQuery 是解析成功且为空，仍只保留尾部 "?"，与上面的空 query 规则一致。
func CanonicalURL(u *url.URL) string {
	prefix := u.Scheme + "://" + HostKey(u) + u.Path + "?"
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		// 解析失败：原样保留 RawQuery，绝不丢弃、绝不部分保留。
		return prefix + u.RawQuery
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte('&')
		}
		vals := q[k]
		sort.Strings(vals)
		sb.WriteString(url.QueryEscape(k))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(strings.Join(vals, ",")))
	}
	return prefix + sb.String()
}

// QueryKeyList 返回排序后用 "," 连接起来的参数名列表，用于展示与检索。
//
// 它只含参数名、不含参数值，也刻意不参与去重：去重键由 DedupKey(方法, 规范 URL, 请求体) 决定，
// 参数值一旦变化就必须算作不同请求。改动这里不会影响去重语义，反之亦然。
//
// 解析失败时（见 CanonicalURL 的说明：";" 分隔、坏百分号转义等）返回原始 query 文本，
// 而不是 ""：展示/检索的消费者宁可看到一段没被整理过的原文，也不要被谎报"这个请求没有参数"。
// 因此该返回值在这种情况下的形状与正常情况不同（含参数值、未排序），这是失败路径的标记。
func QueryKeyList(u *url.URL) string {
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return u.RawQuery
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// DedupKey 返回同一请求的合并键：方法 + 规范 URL + 请求体哈希。
//
// 方法先转大写，所以 get 与 GET 是同一个键。结果是 32 个十六进制字符（128 位截断）：
// 去重键只需要"低碰撞概率"，不是安全哈希——128 位对 adversarially 构造的输入不保证抗碰撞，
// 不能用于完整性校验或任何安全判定，只用来判断"两条记录是否同一请求"。
//
// 第二个参数必须是 CanonicalURL(u) 的结果，不能是 u.String()。落库方（Task 5）的唯一正确写法：
//
//	key := httpreq.DedupKey(rec.Method, httpreq.CanonicalURL(u), rec.ReqBody)
//
// 传原始 URL 字符串不会报错，但会静默丢掉"query 顺序无关"这条性质——?a=1&b=2 与
// ?b=2&a=1 会被算成两个请求，去重从此失效且没有任何提示。
func DedupKey(method, canonicalURL string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(method)))
	h.Write([]byte("\n"))
	h.Write([]byte(canonicalURL))
	h.Write([]byte("\n"))
	bh := sha256.Sum256(body)
	h.Write([]byte(hex.EncodeToString(bh[:])))
	return hex.EncodeToString(h.Sum(nil))[:32]
}
