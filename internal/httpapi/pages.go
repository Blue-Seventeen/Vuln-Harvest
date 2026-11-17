// 本文件是**页面路由**：把 URL 映射到内嵌的 HTML，并把静态资源交给文件服务器。
//
// 十条页面分两层（全局 4 条 / 项目内 6 条），路径与界面上的一级/二级导航一一对应：
//
//	全局：   /projects  /plugins  /models  /kb
//	项目内： /overview  /scope  /recon  /requests  /findings  /report
//
// 为什么页面要由 Go 路由而不是让文件服务器直接托管 static/*.html：URL 是界面的一部分
// （操作者/bookmark/截图里出现的是 /requests，不是 /static/requests.html），而一个"页面地址
// 长得像实现细节"的工具，链接贴给别人之后读起来像在共享源码。文件服务器仍然挂在 /static/
// 上——它现在只服务 app.css 与 app.js 这两个共用资源。
package httpapi

import (
	"html"
	"io"
	"net/http"
	"strings"
)

// pageFiles 是"URL → 内嵌文件"的唯一清单。
//
// 它同时被页面守卫（static_pages_test.go）当输入：新加的页面自动进入 textContent/fetch/共用
// 样式那几条检查，而不是靠人记得去改测试里的文件名列表。上一版正是手抄的三个文件名，于是
// 加第四页的时候守卫静静地少看了一页。
var pageFiles = map[string]string{
	// 首页就是「请求记录」：`vhk serve` 打印的 URL 点开之后落在能干活的那一页上，而不是一个
	// 只为介绍自己的落地页。两条路径指向同一个文件，因此不存在"首页和 /requests 不一致"。
	"/":         "requests.html",
	"/requests": "requests.html",
	"/findings": "findings.html",
	"/recon":    "recon.html",
	"/overview": "overview.html",
	"/scope":    "scope.html",
	"/report":   "report.html",
	"/projects": "projects.html",
	"/plugins":  "plugins.html",
	"/models":   "models.html",
	"/kb":       "kb.html",
	"/why/utf8": "why-utf8.html",
}

// handlePage 写出 pageFiles 里对应的那一页；不在清单里的路径是 404。
//
// 它只读内嵌资源，不查库、不碰请求体——所以它和 /static/ 一样，快照进浏览器缓存是安全的。
// 仍然显式写 Content-Type 与 charset：内嵌文件是 UTF-8 中文，让浏览器猜编码会得到乱码。
func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}
	name, ok := pageFiles[strings.TrimSuffix(r.URL.Path, "/")]
	if r.URL.Path == "/" {
		name, ok = pageFiles["/"], true
	}
	if !ok {
		// 两种读者：/api/* 拿 JSON，页面拿套同一套 HUD 壳的 HTML。
		// 地址栏里敲错一个页面时，用户看到的是一个能点回去的页面，而不是一坨 JSON。
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			writeErr(w, http.StatusNotFound, "no such endpoint: "+r.URL.Path)
			return
		}
		writeNotFoundPage(w, r)
		return
	}
	body, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "embedded page "+name+" unreadable: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// 页面本身不含证据，但它是这份二进制的产物：升级之后必须拿新的，不能拿缓存的旧界面
	// 去对着新 API 说话（那会显示成"页面报错"而不是"版本变了"）。
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(body) // 响应已开始写，失败无处可报，显式丢弃
}

// writeNotFoundPage 写出 static/404.html，状态码 404。
//
// /404 不是 pageFiles 里的一条路由：它不是一个"页面"，而是所有未命中页面的响应。
// 页面里的十个导航项是静态写死的兜底——即使 app.js 没跑起来，用户也能点回工作台。
func writeNotFoundPage(w http.ResponseWriter, r *http.Request) {
	body, err := staticFS.ReadFile("static/404.html")
	if err != nil {
		// 兜底也必须是 HTML：让用户在地址栏里看到 JSON 正是这条要修的东西。
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>没有这一页</title><p>没有这一页：`+html.EscapeString(r.URL.Path)+`</p></html>`)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(body) // 响应已开始写，失败无处可报，显式丢弃
}
