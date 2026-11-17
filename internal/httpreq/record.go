// Package httpreq 定义归一化后的 HTTP 事务值类型，以及配套的归一化与去重键函数。
//
// 本包是纯值/字符串整形包：只依赖标准库，不做任何 IO，不打日志，也不感知配置与数据库。
// 它不发起 HTTP 请求：原始报文与 curl 命令的解析只做字符串切分与字段整形（见 parse.go），
// 不发包、不落库；record.go 只回答"这个事务归一化后长什么样、它的去重键是什么"。
//
// 两类字段在这类里是分开的，参见 Raw：证据（RequestLine/ReqHeaders/ReqBody/Resp*）
// 只能是输入缓冲区的一段切片；派生字段（Method/Scheme/HostKey/Path/QueryKeys）是普通字符串，
// 可以随时重算，也允许是"默认值"（见 SchemeCaptured）。
package httpreq

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// defaultScheme 是 origin-form 请求（`GET /p HTTP/1.1`）唯一合理的归属：粘贴文本里根本没有
// scheme 这一项，HTTP/1.1 在明文端口上默认就是 http。**它是默认值，不是证据**，所以凡是用了它
// 的记录都把 SchemeCaptured 置 false，让读的人能分清"抓到的是 http"与"我们补的 http"。
const defaultScheme = "http"

// Record 是归一化后的单个 HTTP 事务，管线的唯一输入类型。
//
// 字段分两类，别混：
//   - URLRaw / RequestLine / ReqHeaders / ReqBody / RespHeaders / RespBody 是**证据**，类型是
//     Raw，只能取自输入字节（见 evidence.go）。url_raw 存的是**抓到的 request-target 原文**
//     （origin-form 就是 `/p?q`，absolute-form 就是 `http://h/p`，curl 就是那条 URL 参数），
//     不是重新拼出来的绝对 URL；
//   - Method / Scheme / SchemeCaptured / HostKey / Path / QueryKeys 是**派生**视图，随时可以
//     从证据重算（URLNormalized 就是这么算的）。它们可以归一、可以补默认值，因为它们不当证据用。
//
// 需要绝对 URL 的消费者（去重、聚合、报告）调 URLNormalized()，不要拿 URLRaw 当绝对 URL 用。
type Record struct {
	Method string

	// Scheme 是这条记录归属的 scheme；SchemeCaptured 说明它是抓到的（absolute-form 的
	// request-target、curl 的 URL）还是补的（origin-form 没有 scheme 可抓：补的是默认的 http，
	// 或者调用方在导入时声明的那个，见 ParseRawWithScheme）。
	// 只有 false 的那一侧接受调用方的声明；absolute-form 的 target 自带 scheme，再声明一个
	// 不同的值是矛盾，解析处直接报错。
	Scheme         string
	SchemeCaptured bool

	HostKey   string
	Path      string
	QueryKeys string

	// URLRaw 是抓到的 request-target 原文（curl 记录里是那条 URL 参数原文）。落库为 url_raw。
	URLRaw Raw
	// RequestLine 是抓到的请求行原文，不含行尾 CR/LF。curl 记录没有请求行，为零值。
	RequestLine Raw

	ReqHeaders  Raw
	ReqBody     Raw
	RespStatus  int
	RespHeaders Raw
	RespBody    Raw
}

// URLNormalized 返回这条记录的规范绝对 URL，用于去重与聚合。它是**算出来的**，不落库：
// 落库的是 url_raw（原文），不是这个。
//
// 规范形由 scheme + HostKey + 抓到的 target 的路径段（逐字节，不解码、不重新转义）+ 规范化后的
// query 组成。路径段保持原样是承重的：解码后再拼回去会让 `/a%2Fb` 与 `/a/b`、`/%61dmin` 与
// `/admin` 撞成同一个键（见 CanonicalTarget）。
func (r Record) URLNormalized() string {
	return CanonicalTarget(r.Scheme, r.HostKey, r.URLRaw.String())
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
//   - 路径取 u.EscapedPath()（**转义形态**），不取 u.Path（解码形态）。解码形态会让
//     `/a%2Fb` 与 `/a/b`、`/%61dmin` 与 `/admin` 得到同一个规范形，于是两个不同的
//     request-target 共享一个去重键，后到的那条只剩 hit_count+1——对一个靠编码路径证明
//     WAF 绕过的工具，这是把证据合并掉的方向，也违背"失败朝拆分开放"；
//   - 多值参数：同名参数的值排序后用 "," 连接（再整体做 query 转义），
//     所以 ?b=2&b=1 与 ?b=1&b=2 得到同一个规范形。后果是值里本来就带 "," 时
//     与"重复参数"不可区分：?a=1,2 与 ?a=1&a=2 共享同一个键（多合并，已接受）；
//   - 空 query：仍然保留尾部的 "?"，例如 http://x.com/a 规范化后是 "http://x.com/a?"。
//     规范形永远恰好含一个 "?"，query 段的位置是固定的，读的人不必再分支处理"有无 query"；
//   - fragment：不参与规范化，也不出现在结果中——url.Parse 已经把它拆走了，而它不会
//     随请求发往服务端；
//   - userinfo（u.User）不参与规范化：只差凭据的两个请求共享同一个键（多合并，已接受，
//     M1 不按凭据区分目标）。**代价要说清**：凭据只存在于 url_raw 里，而合并保留**首次**
//     观测的 url_raw（见 store.upsertRequestSQL），所以两条只差凭据的请求合并之后，后一条
//     的凭据在库里**没有**留下任何痕迹（只有 hit_count 加一）——不是"仍在 url_raw 里，不丢"。
//     要按凭据区分目标，就得把 userinfo 放进去重键（那会让同一目标按密码碎成多条记录）；
//     M1 的选择是把它们并成一条，并按"首见证据"留存；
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
	return canonicalForm(u.Scheme, HostKey(u), u.EscapedPath(), u.RawQuery)
}

// ExpressibleTarget 报告一个 request-target 能否用 Record 表达：origin-form（以 "/" 开头）或
// absolute-form（一个合法的 scheme 后面跟 "://"）。
//
// 另外两种形态被排除：asterisk-form（`*`）与 authority-form（CONNECT 的 `host:port`）。它们没有
// 可派生的路径段，硬塞进 Record 只会造出一台假主机或一段假路径。
//
// 解析器与落库侧共用这一条判据（store.validateEvidence 用它校验 url_raw）：只让解析器产出
// 落库口接受的东西，"能解析但落不了库"的缝隙才不会变成一个只在运行时才暴露的错误。这个缝隙
// 是被 fuzz 抓出来的——输入 `0 A: HTTP/0.0` 曾经能解析出一条 url_raw="A:" 的记录。
func ExpressibleTarget(target string) bool {
	if strings.HasPrefix(target, "/") {
		return true
	}
	_, absolute := splitAbsoluteTarget(target)
	return absolute
}

// CanonicalTarget 产出**抓到的 request-target**（或 curl 的 URL 参数）的规范绝对 URL。
//
// 它是 Record.URLNormalized 的实现，也是落库侧去重键的唯一来源：输入是逐字节的原文，
// 路径段原样进入规范形，**不经过 url.Parse 的 Path 解码**，所以：
//
//	CanonicalTarget("http", "h", "/a%2Fb") != CanonicalTarget("http", "h", "/a/b")
//	CanonicalTarget("http", "h", "/%61dmin") != CanonicalTarget("http", "h", "/admin")
//
// 这两条正是"两个不同的 request-target 共享一个去重键"那类缺陷的回归点，改动这里之前先看
// internal/store 的 TestInsertOrMergeRequestKeepsDistinctEscapedPaths。
//
// absolute-form 的 target（`http://h/p?q`、curl 的 URL 参数）只取它的路径+query 部分：scheme
// 与 authority 由调用方给（Record.Scheme / Record.HostKey），这两者已经过 HostKey 归一。
// 与 CanonicalURL 的唯一语义差别：这里不会丢掉 "#" 之后的字节。request-target 里的 "#" 是
// **会被发出去的字节**（RFC 9112 的 target 里没有 fragment 这一说），url.Parse 会把它当
// fragment 拆走，于是 /p#frag 与 /p 被并成一条。合并是这个方向上唯一不可接受的结果，所以
// 这里不解析，只在 "?" 处切分。
func CanonicalTarget(scheme, hostKey, target string) string {
	rest, absolute := splitAbsoluteTarget(target)
	if !absolute {
		rest = target
	}
	path, rawQuery := splitTargetQuery(rest)
	return canonicalForm(scheme, hostKey, path, rawQuery)
}

// canonicalForm 拼出规范形：scheme://hostKey + 逐字节的转义路径 + "?" + 规范化后的 query。
// escapedPath 必须是**已经转义**的形态（u.EscapedPath() 或 request-target 的原文路径段）。
func canonicalForm(scheme, hostKey, escapedPath, rawQuery string) string {
	prefix := scheme + "://" + hostKey + escapedPath + "?"
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		// 解析失败：原样保留 RawQuery，绝不丢弃、绝不部分保留。
		return prefix + rawQuery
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
func QueryKeyList(u *url.URL) string { return queryKeysFromRaw(u.RawQuery) }

// queryKeysFromRaw 是 QueryKeyList 的字符串版本：解析入口手里只有 query 原文，没有 *url.URL。
func queryKeysFromRaw(rawQuery string) string {
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return rawQuery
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
// 第二个参数必须是 CanonicalTarget(...)（落库侧）或 CanonicalURL(u)（本来就有 *url.URL 的
// 调用方）的结果，不能是 url_raw 原文、也不能是 u.String()。落库方的唯一正确写法：
//
//	key := httpreq.DedupKey(rec.Method, rec.URLNormalized(), rec.ReqBody.Bytes())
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

// splitAbsoluteTarget 判断一个 request-target 是不是 absolute-form（`scheme://authority/rest`）。
//
// 返回 rest 是 authority 之后的部分（可能是空串），absolute 表示它确实是 absolute-form。
// 只做文本切分，不解析、不转义——这个函数服务于"逐字节保存证据"的那一侧。
//
// "://" 前面那一段必须是合法 scheme：只看 "://" 出现的位置会把 `//0://` 这种 target 误判成
// absolute-form（url.Parse 会把它读成 protocol-relative 的 host="0:"、scheme=""，于是记录带着
// 一个空 scheme 走到落库口才被拒）。这个误判是 fuzz 抓出来的。
func splitAbsoluteTarget(t string) (rest string, absolute bool) {
	i := strings.Index(t, "://")
	if i <= 0 || !validScheme(t[:i]) {
		return t, false
	}
	rem := t[i+3:]
	if j := strings.IndexAny(rem, "/?#"); j >= 0 {
		return rem[j:], true
	}
	// `http://h` 这种没有路径也没有 query 的 target：rest 为空，路径段就是空串
	// （与 CanonicalURL 的"空路径不与 / 等同"一致）。
	return "", true
}

// validScheme 按 RFC 3986 判断 scheme：ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )。
func validScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case i > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
		default:
			return false
		}
	}
	return true
}

// splitTargetQuery 在第一个 "?" 处把 target 切成路径段与 query 原文。
// 两段都保持逐字节原样：路径段不做百分号解码，query 交给 canonicalForm 规范化。
func splitTargetQuery(t string) (path, rawQuery string) {
	if i := strings.IndexByte(t, '?'); i >= 0 {
		return t[:i], t[i+1:]
	}
	return t, ""
}

// decodePath 把转义形态的路径解成展示用的形态（Record.Path）。
//
// 失败时保留原文：Path 只用于展示与检索，一个解不开的转义不该让整条记录解析失败，
// 也不该被替换成半截（那会让报告与证据对不上）。去重不经过这个函数。
func decodePath(escapedPath string) string {
	if p, err := url.PathUnescape(escapedPath); err == nil {
		return p
	}
	return escapedPath
}
