// 本文件是**页面路由**：把 URL 映射到内嵌的 HTML，并把静态资源交给文件服务器。
//
// # 两层页面，URL 里必须能看见自己在哪一层
//
//	全局页（不属于任何项目）： /projects  /plugins  /models  /kb
//	  └ 第二层子页（见 sectionPages）： /kb/{dictionary…tool}  /models/{presets…providers}
//	项目内页（项目是 URL 的一部分）： /p/{projectID}/overview  /scope  /recon  /requests
//	                                 /findings  /report
//	说明页（两层之外，没有导航入口）： /why/utf8
//
// 上一版把两层混在一条 URL 空间里（/overview、/requests 与 /projects、/plugins 平级），于是
// 界面上"当前项目"只能靠一个下拉框与一个 ?project= 查询参数来表达，而 URL 本身什么都不说：
// 同一个 /requests 在"项目 A 的请求"与"项目 B 的请求"之间是同一个地址，书签、截图、贴给别人
// 的链接全都指不到确定的东西。这是用户明确指出的信息架构错误——项目不是一个筛选条件，
// 它是这一层之上的容器，所以它必须出现在路径里（/p/7/requests）。
//
// # 没有旧地址
//
// 旧的扁平页面地址（/requests、/findings、/recon、/overview、/scope、/report）**不再存在**，
// 也不做 302：软件尚未发布，没有部署在用的书签要照顾，而留一条重定向等于给"两套 URL 都算数"
// 开一个口子——"哪一套是真的"迟早有一个页面回答错。它们与其他走错的地址一样落到 HUD 404。
//
// 首页 "/" 仍然 302 到 /projects：那不是旧地址，是这个应用的入口（一个不属于任何项目的
// 第一屏），地址栏里敲主机名就该到项目管理。
//
// /p/{非数字}/... 与 /p/{不存在的项目}/... 都走同一页 HUD 404：与其它走错的地址一样，
// 给一个能点回去的 HTML，而不是 JSON 或白页。
//
// 为什么页面要由 Go 路由而不是让文件服务器直接托管 static/*.html：URL 是界面的一部分
// （操作者/bookmark/截图里出现的是 /p/7/requests，不是 /static/requests.html），而一个"页面
// 地址长得像实现细节"的工具，链接贴给别人之后读起来像在共享源码。文件服务器仍然挂在
// /static/ 上——它现在只服务 app.css 与 app.js 这两个共用资源。
package httpapi

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// globalPages 是**全局页**：它们不属于任何项目，左栏只有这几项。
//
// 工具接入（插件）、平台资源（运行环境与图片素材）、Agent 能力（模型管理）、知识库是
// **跨项目共享**的能力，所以它们只在全局区出现——这一条是设计，不是缺失（见项目内的左栏：
// 那七项里没有它们）。
//
// **插件与资源中心的分界**（2026-11-24 用户拍板）：插件管**外部软件**（把外部工具当插件集合
// 进来，调用并取回结果，像 Goby 那样），资源中心管**平台自己的数据**（文章配图、便携运行
// 环境）。两者的生命周期归属不同：前者的生命周期在外面，后者在我们手里。
//
// **顺序由用户定**（2026-11-24）：项目管理 → 知识中心 → 模型管理 → 插件管理 → 资源中心 →
// 系统设置。这张 map 无序，顺序只由 app.js 的 GLOBAL_PAGES 表达；这里排成同样的次序是为了
// 让人读代码时不必再去别处找一遍。
var globalPages = map[string]string{
	"/projects":  "projects.html",
	"/kb":        "kb.html",
	"/models":    "models.html",
	"/plugins":   "plugins.html",
	"/resources": "resources.html",
	"/settings":  "settings.html",
}

// sectionPages 是**第二层子页**：一个全局页下面的若干页，它们共用一个 HTML 文件。
//
// 知识中心的书架（/kb/dictionary 之类）与模型管理的分区（/models/presets 之类）是同一个
// 形状——"一个全局页，点进去还有几页，共用一份页面文件"。所以只有这一份表：加一个区是加
// 几行，不是再抄一张 map 让同一件事有两个机制各修一遍。
//
// 父地址本身必须在 globalPages 里（TestEverySectionPageHasAGlobalParent 守着）：一个父页
// 不存在的子页是点不进去的死页。
//
// 为什么书架/分区写进路径而不是查询串：它不是页面上一个筛选器的状态，而是"我在哪"这件事。
// 查询串表达的是"同一页的另一种看法"（?run= 批次），而"我在指纹库"与"我在字典库"是两个
// 不同的地方——塞进查询串，贴给别人的链接就退回成"知识中心（可能带着某个筛选）"。
//
// 一个父地址下所有子页共用同一个文件：内容形状完全一致（列表 + 筛选 + 详情），分成多个
// HTML 会让同一份布局有多个副本可漂。
var sectionPages = map[string]string{
	"/kb/dictionary":    "kb.html",
	"/kb/fingerprint":   "kb.html",
	"/kb/vulnerability": "kb.html",
	"/kb/evasion":       "kb.html",
	"/kb/playbook":      "kb.html",
	"/models/presets":   "models.html",
	"/models/mcp":       "models.html",
	"/models/skills":    "models.html",
	"/models/providers": "models.html",
	// 资源中心的三个分区：运行环境（便携解释器/虚拟机/编译器）、附件资源（我们自己的文件本体：
	// POC / EXP / 脚本）、图片素材（报告与文章配图）。它们是同一个形状（一级页 + 若干分区 + 共用
	// 一份页面文件），所以复用上面这张表，不另起机制。
	"/resources/runtimes":    "resources.html",
	"/resources/attachments": "resources.html",
	"/resources/assets":      "resources.html",
}

// projectPages 是**项目内页**：键是 URL 的最后一段，实际地址是 /p/{projectID}/{键}。
//
// 内嵌的文件名与键一致（overview → overview.html），但**不能**用"键 + .html"来拼文件名：
// 那样一个拼错的 URL 会去读一个不存在的内嵌文件，把 404 变成一次 500。
var projectPages = map[string]string{
	"overview": "overview.html",
	// 操作中枢：项目里所有能开启、能推进的动作都从这里进去（与概览分家，
	// 概览只回答"现在是什么样"）。
	"console":  "console.html",
	"scope":    "scope.html",
	"recon":    "recon.html",
	"requests": "requests.html",
	"findings": "findings.html",
	"report":   "report.html",
}

// extraPages 是两层之外的说明页：没有导航入口，链接从正文里点进来。
var extraPages = map[string]string{
	"/why/utf8": "why-utf8.html",
}

// projectLandingPage 是"/p/{id}"这一层自己的落点：进入项目时的默认页。
const projectLandingPage = "overview"

// pageFiles 是"URL → 内嵌文件"的唯一清单，供页面守卫（static_pages_test.go）当输入：
// 新加的页面自动进入 textContent/fetch/共用样式那几条检查，而不是靠人记得去改测试里的文件名
// 列表。上一版正是手抄的三个文件名，于是加第四页的时候守卫静静地少看了一页。
//
// 它由上面四张表拼出来，所以永远不会与真正的路由漂开：守卫读的是这一份，路由走的也是这一份。
// 项目内页在这里的键是 /p/{project}/{页面}——{project} 是一个**占位符**，守卫把它当
// "这一页的地址形状"读，不去解析它。
var pageFiles = buildPageFiles()

func buildPageFiles() map[string]string {
	out := make(map[string]string,
		len(globalPages)+len(sectionPages)+len(projectPages)+len(extraPages))
	for path, name := range globalPages {
		out[path] = name
	}
	for path, name := range sectionPages {
		out[path] = name
	}
	for leaf, name := range projectPages {
		out["/p/{project}/"+leaf] = name
	}
	for path, name := range extraPages {
		out[path] = name
	}
	return out
}

// handlePage 写出这个 URL 对应的那一页；旧的扁平地址 302 到 /projects；其余是 404。
//
// 它只读内嵌资源（项目内页会查一次"这个项目存在吗"，那是一次只读查询），不碰请求体——所以
// 它和 /static/ 一样，快照进浏览器缓存是安全的。仍然显式写 Content-Type 与 charset：内嵌文件
// 是 UTF-8 中文，让浏览器猜编码会得到乱码。
func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	if !allow(w, r) {
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeErr(w, http.StatusMethodNotAllowed, "GET only")
		return
	}

	// "/" 与 "//" 都归一到 "/"；其余路径去掉尾斜杠（/p/1/overview/ 与 /p/1/overview 是同一页）。
	path := strings.TrimSuffix(r.URL.Path, "/")
	if path == "" {
		path = "/"
	}

	// 首页就是**项目管理**（应用的第一屏）：一个不属于任何项目的入口页，从这里选一个项目进去。
	//
	// 302（临时）而不是 301：301 会被浏览器永久缓存，而"首页落到哪"属于应用的布局决定；
	// 将来首页若换人，永久缓存会把用户钉在一个已经过期的答案上。
	if path == "/" {
		http.Redirect(w, r, "/projects", http.StatusFound)
		return
	}

	if name, ok := globalPages[path]; ok {
		s.writePage(w, name)
		return
	}
	// 二级子页：/kb/dictionary、/models/presets 之类。走错的 /kb/<不认识的> 落到 HUD 404，
	// 而不是悄悄退回总览——一个打错的地址不该看起来像"这个库是空的"。
	if name, ok := sectionPages[path]; ok {
		s.writePage(w, name)
		return
	}
	if name, ok := extraPages[path]; ok {
		s.writePage(w, name)
		return
	}
	if strings.HasPrefix(path, "/p/") {
		s.handleProjectPage(w, r, path)
		return
	}

	// 两种读者：/api/* 拿 JSON，页面拿套同一套 HUD 壳的 HTML。
	// 地址栏里敲错一个页面时，用户看到的是一个能点回去的页面，而不是一坨 JSON。
	if path == "/api" || strings.HasPrefix(path, "/api/") {
		writeErr(w, http.StatusNotFound, "no such endpoint: "+path)
		return
	}
	s.writeNotFoundPage(w, r)
}

// handleProjectPage 处理 /p/{projectID}/{页面}：项目必须存在，页面必须在清单里。
//
// 三种走错都落到 HUD 404：id 不是正整数、页面名不认识、项目不存在。**分开说**没有意义——
// 对操作者来说三件事都是"这个地址不在这台工作台上"，而 404 页会把走错的路径原样显示出来
// （见 bootNotFound），所以信息没有丢。
//
// 项目不存在时不能套一个空项目壳：那会让人以为自己进了一个"还没有数据"的项目，而事实是这个
// 项目根本不在库里。所以这里是 404，不是一张空页面。
func (s *Server) handleProjectPage(w http.ResponseWriter, r *http.Request, path string) {
	rest := strings.TrimPrefix(path, "/p/")
	var idPart, leaf string
	if i := strings.Index(rest, "/"); i < 0 {
		idPart = rest
	} else {
		idPart, leaf = rest[:i], rest[i+1:]
	}
	projectID, err := strconv.ParseInt(idPart, 10, 64)
	if err != nil || projectID <= 0 {
		s.writeNotFoundPage(w, r)
		return
	}
	if leaf == "" {
		// /p/{id} 本身是"进入这个项目"的裸地址：把查询串带上，落到那一页的默认页。
		// 项目不存在时仍然是 404（下面那次查询给出答案），而不是先跳到一张必然 404 的页面。
		if !s.requireProject(w, r, projectID) {
			return
		}
		target := "/p/" + strconv.FormatInt(projectID, 10) + "/" + projectLandingPage
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	name, ok := projectPages[leaf]
	if !ok {
		s.writeNotFoundPage(w, r)
		return
	}
	if !s.requireProject(w, r, projectID) {
		return
	}
	s.writePage(w, name)
}

// requireProject 查一次项目是否存在；不存在时直接写出 HUD 404 并返回 false。
//
// 存在的项目返回 true，调用方继续渲染。查库失败是 500 而不是 404：那两件事不一样——
// "这个项目没有"是操作者可以理解的一句话，而"库读不动"是一个需要被看见的故障，把它折成
// 404 会让一次真实的故障看起来像一次手误。
func (s *Server) requireProject(w http.ResponseWriter, r *http.Request, projectID int64) bool {
	exists, err := s.registry.ProjectExists(projectID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return false
	}
	if !exists {
		s.writeNotFoundPage(w, r)
		return false
	}
	return true
}

// pageBytes 取一页的字节。
//
// 默认读内嵌的那一份。`-dev-static` 打开时改为每次从磁盘读：于是改 HTML 只需要刷新
// 浏览器，不必重新编译重启。这是开发模式的**全部**含义，发布路径完全不变。
func (s *Server) pageBytes(name string) ([]byte, error) {
	if s.devStatic != "" {
		body, err := os.ReadFile(filepath.Join(s.devStatic, name))
		if err != nil {
			return nil, fmt.Errorf("dev static %s: %w", filepath.Join(s.devStatic, name), err)
		}
		return body, nil
	}
	body, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		return nil, fmt.Errorf("embedded page %s unreadable: %w", name, err)
	}
	return body, nil
}

// writePage 写出内嵌的那一页。
func (s *Server) writePage(w http.ResponseWriter, name string) {
	body, err := s.pageBytes(name)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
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
// 页面里的导航项是静态写死的兜底——即使 app.js 没跑起来，用户也能点回工作台。
func (s *Server) writeNotFoundPage(w http.ResponseWriter, r *http.Request) {
	body, err := s.pageBytes("404.html")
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
