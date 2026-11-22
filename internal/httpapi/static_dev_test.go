package httpapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 开发模式（-dev-static）的全部承诺是：**改了磁盘上的文件，不重启就能看到新内容**。
// 下面四个测试就是这句话的四半，缺任何一半这个功能都不值得存在。
//
// 不用 t.TempDir 复制整份 static：只需要测 app.js 一个文件的行为，但目录里必须
// 有这张表认识的每一个名字，否则 checkDevDir 会报缺失（那是另一个测试的事）。

// devStaticDir 造一个最小可用的开发目录：把内嵌的每个文件都写一份到磁盘。
func devStaticDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	entries, err := staticFS.ReadDir("static")
	if err != nil {
		t.Fatalf("embedded static dir unreadable: %v", err)
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		body, err := staticFS.ReadFile("static/" + e.Name())
		if err != nil {
			t.Fatalf("read embedded %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), body, 0o644); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
	}
	return dir
}

// newDevServer 起一个只挂了静态资源 handler 的最小服务器（开发模式）。
func newDevServer(t *testing.T, dir string) *staticAssets {
	t.Helper()
	a := newStaticAssets(staticFS)
	a.SetDevDir(dir)
	return a
}

// 1. 开发模式下，磁盘变了，响应跟着变——这是整个功能的理由。
func TestDevStaticPicksUpEditsWithoutRestart(t *testing.T) {
	dir := devStaticDir(t)
	a := newDevServer(t, dir)

	before := httptest.NewRecorder()
	a.ServeHTTP(before, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if before.Code != http.StatusOK {
		t.Fatalf("first GET = %d, want 200", before.Code)
	}
	etagBefore := before.Header().Get("ETag")

	// 改文件（追加一行注释，语义上仍然是合法 JS）。
	fp := filepath.Join(dir, "app.js")
	body, err := os.ReadFile(fp)
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	if err := os.WriteFile(fp, append(body, []byte("\n// dev-static edit\n")...), 0o644); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	after := httptest.NewRecorder()
	a.ServeHTTP(after, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if after.Code != http.StatusOK {
		t.Fatalf("second GET = %d, want 200", after.Code)
	}
	if after.Body.String() == before.Body.String() {
		t.Fatal("the response did not change after editing the file: dev mode is not reading the disk")
	}
	if !strings.Contains(after.Body.String(), "dev-static edit") {
		t.Fatal("the edit is not in the response")
	}
	// ETag 必须跟着变，否则浏览器会拿 If-None-Match 换回 304，用户看到的还是旧文件。
	if etagAfter := after.Header().Get("ETag"); etagAfter == etagBefore {
		t.Fatalf("ETag stayed %s after the file changed: a cached browser would never see the edit", etagBefore)
	}
}

// 2. 内嵌模式（默认）**不**读磁盘：这是发布路径必须保持的样子。
func TestEmbeddedModeIgnoresDisk(t *testing.T) {
	dir := devStaticDir(t)
	// 改磁盘但不切开发模式。
	fp := filepath.Join(dir, "app.js")
	if err := os.WriteFile(fp, []byte("// this must never be served\n"), 0o644); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	a := newStaticAssets(staticFS) // 没有 SetDevDir
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/static/app.js", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET = %d, want 200", w.Code)
	}
	if strings.Contains(w.Body.String(), "never be served") {
		t.Fatal("embedded mode served a file from disk: the release path must not depend on the working directory")
	}
}

//  3. 开发模式下缺文件回 404，而不是回一个 200 的空体。
//     200 + 空体是最坏的一种：页面会把它当成"样式文件加载成功、内容为空"，
//     于是症状是"能开、没有样式"，比一个明确的 404 难查得多。
func TestDevStaticMissingFileIs404(t *testing.T) {
	dir := devStaticDir(t)
	if err := os.Remove(filepath.Join(dir, "app.css")); err != nil {
		t.Fatalf("remove app.css: %v", err)
	}
	a := newDevServer(t, dir)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/static/app.css", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("GET missing file = %d, want 404", w.Code)
	}
	// http.NotFound 会写 "404 page not found\n"，那是对的：状态码已经说明一切，
	// 这里只断言"没有把 CSS 内容当成 200 回出去"。
	if strings.Contains(w.Body.String(), "text/css") || w.Header().Get("Content-Type") == "text/css; charset=utf-8" {
		t.Fatalf("a missing file must not be served as CSS: header=%q body=%q",
			w.Header().Get("Content-Type"), w.Body.String())
	}
}

//  4. 开发模式只换内容来源，不换可见资源清单：不在内嵌表里的名字一律 404。
//     否则"磁盘上多放一个文件"就等于"多一个可达端点"，那是目录穿越的另一种写法。
func TestDevStaticDoesNotWidenTheFileList(t *testing.T) {
	dir := devStaticDir(t)
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("do not serve this"), 0o644); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}
	a := newDevServer(t, dir)
	for _, path := range []string{"/static/secret.txt", "/static/../server.go", "/static/../../etc/passwd"} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404 (the list of servable names must stay closed)", path, w.Code)
		}
	}
}

// 5. checkDevDir 报告缺哪个文件，而不是只说"目录不对"。
func TestDevStaticMissingReportsNames(t *testing.T) {
	dir := devStaticDir(t)
	if err := os.Remove(filepath.Join(dir, "app.js")); err != nil {
		t.Fatalf("remove app.js: %v", err)
	}
	a := newDevServer(t, dir)
	missing := a.checkDevDir(dir)
	if len(missing) != 1 || missing[0] != "app.js" {
		t.Fatalf("checkDevDir = %v, want exactly [app.js]", missing)
	}
}
