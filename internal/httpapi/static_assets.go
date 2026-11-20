// 本文件是**共用静态资源**（app.css / app.js）的服务层，只做一件正事：让"改了代码、界面却还是旧的"
// 这种情况不再发生。
//
// # 为什么不能直接用 http.FileServer
//
// 静态资源来自 `//go:embed`，而 `embed.FS` 的文件 ModTime 是**零值**：FileServer 于是不发
// `Last-Modified`，也不发 `ETag`，更没有 `Cache-Control`。浏览器对这种"三无"资源走启发式缓存，
// 会把 app.js 留在磁盘上。
//
// 后果不是理论上的：一次真实事故里，页面 HTML 已经是新的（8 列的值表），浏览器跑的还是上礼拜的
// app.js（7 列），于是"收录"这一列根本不存在——**数据模型改对了，界面上却看不出任何变化**。
// HTML 那边写了 `Cache-Control: no-cache`，恰恰是共用的 JS 没写。
//
// # 做法
//
// 每个文件在启动时算一次 sha256 当前 8 字节十六进制当 ETag。响应带 `Cache-Control: no-cache`
// （可以缓存，但每次必须回来验证）+ `ETag`；浏览器带上 `If-None-Match` 且对得上就回 304，
// 不重发字节。于是"改了就一定看得到"，而没改的时候只多一个空响应的往返——本地应用，代价是零。
package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
)

// staticAssets 是内嵌静态资源的"路径 → 字节 + ETag"表，启动时一次算好。
type staticAssets struct {
	files map[string]staticFile
}

// staticFile 是一个静态文件的字节、它的 ETag 与显式 Content-Type。
type staticFile struct {
	body        []byte
	etag        string
	contentType string
}

// newStaticAssets 读一遍内嵌 FS，算出每个文件的 ETag。
//
// 读失败直接 panic：静态资源是 `//go:embed` 进来的常量集合，读不到说明二进制本身坏了，
// 这种错误留在启动时炸掉，比留到某个请求上返回 500 好查。
func newStaticAssets(fsys fs.FS) *staticAssets {
	out := &staticAssets{files: map[string]staticFile{}}
	entries, err := fs.ReadDir(fsys, "static")
	if err != nil {
		panic("httpapi: embedded static directory is missing: " + err.Error())
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		body, err := fs.ReadFile(fsys, "static/"+name)
		if err != nil {
			panic("httpapi: read embedded static/" + name + ": " + err.Error())
		}
		sum := sha256.Sum256(body)
		out.files["/static/"+name] = staticFile{
			body:        body,
			etag:        `"` + hex.EncodeToString(sum[:8]) + `"`,
			contentType: contentTypeOf(name),
		}
	}
	return out
}

// contentTypeOf 按扩展名给 Content-Type。显式写而不是交给浏览器猜：
// 内嵌文件没有修改时间，连"这个名字像什么"都要自己说清。
func contentTypeOf(name string) string {
	switch {
	case strings.HasSuffix(name, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(name, ".js"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(name, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(name, ".svg"):
		return "image/svg+xml"
	default:
		return "application/octet-stream"
	}
}

// ServeHTTP 服务 /static/<name>。不在这张表里的路径就是 404——**不要**回落到某个默认文件：
// 一个 404 明确说"没有这个资源"；回落到 app.js 会让缺失的样式/脚本看起来"加载成功但没效果"。
//
// 这条路仍然要过 guard（挂在外层 `allowed(mux)` 上），所以跨站页面拿不到它。
func (a *staticAssets) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	f, ok := a.files[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", f.etag)
	w.Header().Set("Content-Type", f.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))

	// If-None-Match 可能是一串 etag（逗号分隔），也可能带 W/ 弱校验前缀。只做"里面有没有我"
	// 这一层判断：够用，且不会把 `W/"x"` 误判成不匹配。
	if match := r.Header.Get("If-None-Match"); match != "" {
		for _, candidate := range strings.Split(match, ",") {
			candidate = strings.TrimPrefix(strings.TrimSpace(candidate), "W/")
			if candidate == f.etag || candidate == "*" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(f.body)
}
