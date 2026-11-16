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
//  1. Host 必须是回环名字或地址。只绑回环端口不够：DNS rebinding 能让外部页面把
//     evil.example 解析到 127.0.0.1 后当同源地址去读 /api/findings 里的证据；
//     校验请求自带的 Host 才是这一层的实质，读请求同样要校验。
//  2. POST 必须声明 Content-Type: application/json。跨站表单发不出这个类型而不触发 CORS
//     预检，而本服务从不授予 CORS（绝不写 Access-Control-Allow-*：写了第二道锁就作废）。
func guard(r *http.Request) error {
	if !loopbackHost(r.Host) {
		return guardError{http.StatusForbidden, fmt.Sprintf(
			"host %q is not a loopback host: this API only answers to 127.0.0.1, [::1] and localhost", r.Host)}
	}
	if r.Method == http.MethodPost && !isJSONContentType(r.Header.Get("Content-Type")) {
		return guardError{http.StatusUnsupportedMediaType,
			`content-type must be "application/json": form posts are rejected because this API grants no CORS`}
	}
	return nil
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
