// 本文件是 httpapi 的唯一安全边界：回答"谁能让这个服务动起来"。
//
// 服务没有鉴权，所以唯一的边界就是请求来源。它必须对**每一个**响应成立，包括
// net/http.ServeMux 自己合成的那些（补斜杠 301/307、路径清理、405、400、404）——它们
// 根本不进 handler。因此真正承重的是 New 里的 s.Handler = allowed(mux)；handler 顶部的
// allow(...) 是叠加的第二层，留着是因为它便宜，且让每个 handler 单独读也说得通。
//
// 两层都在时，被拦下的请求只会写一次响应：外层先拒，handler 不会被执行。
package httpapi

import (
	"errors"
	"fmt"
	"mime"
	"net"
	"net/http"
	"strings"
)

// guardError 是 guard 的拒绝原因，带上要上报的状态码。
type guardError struct {
	status int
	reason string
}

func (e guardError) Error() string { return e.reason }

// guard 判定这个请求是不是"从本机界面上发的"。
//
//  0. request-target 必须是 origin-form（`/api/...`）。绝对形式（`GET http://host/path HTTP/1.1`）
//     一律拒绝：Go 的 net/http 在 absolute-form 下会用 URI 里的 authority 覆盖 r.Host 并
//     **丢弃 Host 头**，于是第 1 步校验的其实是攻击者自己写的那一段。实测（真实 socket）：
//     `GET http://127.0.0.1:PORT/api/requests` 配 `Host: evil.example` → 200，而同一个请求
//     用 origin-form 发就 403。一个本地浏览器或页面永远发不出 absolute-form，代理与本地进程
//     才会——而这一层在 wave 3 的 HTTP 传输上还要继续承重，所以判据写在边界上，不写在某个
//     handler 里。
//  1. Host 必须是回环名字或地址。只绑回环端口不够：DNS rebinding 能让外部页面把
//     evil.example 解析到 127.0.0.1 后当同源地址去读 /api/findings 里的证据；
//     校验请求自带的 Host 才是这一层的实质，读请求同样要校验。
//  2. POST 必须声明 Content-Type: application/json。跨站表单发不出这个类型而不触发 CORS
//     预检，而本服务从不授予 CORS（绝不写 Access-Control-Allow-*：写了第二道锁就作废）。
//  3. 浏览器明确声明这是跨站请求（Sec-Fetch-Site: cross-site）时一律拒绝。这一层的价值在于
//     它管得住**读**：一个 <img src="http://127.0.0.1:PORT/api/report.md"> 或一次
//     fetch(..., {mode:'no-cors'}) 不需要预检、不需要 CORS 许可就能发出去，而 Host 是回环的、
//     Content-Type 也管不到 GET。Sec-Fetch-Site 由浏览器自己填、页面脚本改不了它（头名字在
//     forbidden header name 名单里），所以"cross-site"是一个页面伪造不出来的陈述。
//     缺席不代表跨站：curl、脚本、以及不支持这个头的旧浏览器都不会发它，而它们本来就不受
//     同源策略约束——这一层拦的是浏览器里的第三方页面，不是本机进程。
func guard(r *http.Request) error {
	if hasSchemePrefix(r.RequestURI) {
		return guardError{http.StatusForbidden,
			"absolute-form request targets are rejected: send an origin-form target such as " +
				`GET /api/requests HTTP/1.1 with a Host header. Go takes r.Host from the URI and drops ` +
				"the Host header for absolute-form, so the host check would validate the caller's own " +
				"target instead of the header; only a proxy or a local process sends this form"}
	}
	if !loopbackHost(r.Host) {
		return guardError{http.StatusForbidden, fmt.Sprintf(
			"host %q is not a loopback host: this API only answers to 127.0.0.1, [::1] and localhost", r.Host)}
	}
	if site := r.Header.Get("Sec-Fetch-Site"); strings.EqualFold(site, "cross-site") {
		return guardError{http.StatusForbidden,
			`cross-site request rejected: this API answers only to pages served from its own origin ` +
				`(Sec-Fetch-Site: cross-site is set by the browser and cannot be forged by a page)`}
	}
	if methodCarriesJSONBody(r.Method) && !isJSONContentType(r.Header.Get("Content-Type")) {
		return guardError{http.StatusUnsupportedMediaType,
			`content-type must be "application/json": form posts are rejected because this API grants no CORS`}
	}
	return nil
}

// methodCarriesJSONBody 是"这个方法的请求体会被当成 JSON 读"的方法集合。
//
// 以前只查 POST，因为那时只有 POST 有 body；PATCH 与 DELETE 现在也有（编辑项目、删除项目
// 的 confirm），漏掉它们等于让这两个入口接受表单/纯文本编码的 body——而 guard 的整条理由
// 是"跨站表单发不出 application/json"。GET/HEAD 不带 body，不在集合里。
func methodCarriesJSONBody(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// hasSchemePrefix 报告一个 request-target 是否以 `scheme://` 开头（absolute-form）。
//
// 它确实先用 `strings.Index(target, "://")` 找一个候选位置——那只是定位，不是判据：
//   - 没找到 `://` → 一定不是 absolute-form（origin-form 的路径里可以有 `://`，但它前面
//     那一段不以合法 scheme 开头）；
//   - 找到了 → 还要按 RFC 3986 的 scheme 语法（ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )）
//     校验冒号**之前**那一段。所以 `/redirect?to=https://x` 这种 origin-form 路径不会被误伤，
//     而 `1http://h/p`、`:://h/p` 也不会被当成 scheme。
func hasSchemePrefix(target string) bool {
	i := strings.Index(target, "://")
	if i <= 0 {
		return false
	}
	scheme := target[:i]
	for j := 0; j < len(scheme); j++ {
		c := scheme[j]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			// 字母在任何位置都合法。
		case j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'):
			// 数字与 + - . 只能出现在第一个字符之后。
		default:
			return false
		}
	}
	return true
}

// allow 是每个 handler 的第一行：策略在 guard 里，这里只负责把拒绝写成响应。
// 不是 guardError 的错误按 500 上报（不该发生，但不能把它伪装成成功）。
func allow(w http.ResponseWriter, r *http.Request) bool {
	err := guard(r)
	if err == nil {
		return true
	}
	var ge guardError
	status := http.StatusInternalServerError
	if errors.As(err, &ge) {
		status = ge.status
	}
	writeErr(w, status, err.Error())
	return false
}

// allowed 把 guard 套在整张路由上（New 里用的是 allowed(mux)）：于是 mux 自己合成的
// 重定向与错误响应也在边界之内。这是承重的那一层——只靠 handler 里的 allow，则"漏写
// allow 的新路由"与"mux 不走 handler 的响应"都会静默绕过校验。
func allowed(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allow(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// loopbackHost 判断 Host 的主机部分是不是回环名字或地址（localhost、127.0.0.0/8、::1）。
// 判不出来（空、乱码、外站名）一律 false。域名不做 DNS 解析——那正是 rebinding 的着力点。
//
// 尾点按 FQDN 写法处理：localhost. 与 localhost 等价（浏览器会把 http://localhost.:8080/
// 原样送来），去掉**一个**尾点不会把外站名变成 localhost，所以这一步不扩大信任面。
func loopbackHost(host string) bool {
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host // 没有端口（裸 localhost、[::1]）时整段就是主机
	}
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	name = strings.TrimSuffix(name, ".")
	if strings.EqualFold(name, "localhost") {
		return true
	}
	ip := net.ParseIP(name) // 空串与乱码都得到 nil
	return ip != nil && ip.IsLoopback()
}

// isJSONContentType 判断 Content-Type 是否为 application/json（允许 charset 等参数）。
// 空串不算：否则"不发类型"就成了绕过口子。
func isJSONContentType(ct string) bool {
	mediaType, _, err := mime.ParseMediaType(ct)
	return err == nil && mediaType == "application/json"
}
