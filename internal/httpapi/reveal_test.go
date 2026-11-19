package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// fakeOpener 记录"文件管理器被要求打开哪个路径"，从不真的起进程。测试用它保证不会弹窗。
type fakeOpener struct {
	mu    sync.Mutex
	paths []string
	err   error
}

func (f *fakeOpener) OpenInFileManager(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.paths = append(f.paths, path)
	return f.err
}

func (f *fakeOpener) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.paths))
	copy(out, f.paths)
	return out
}

// TestRevealProjectOpensTheDatabaseFileInTheFileManager 是正常路径：
// 项目存在 → 解析出的绝对路径在数据目录内 → opener 收到**这个文件路径**。
func TestRevealProjectOpensTheDatabaseFileInTheFileManager(t *testing.T) {
	srv, _ := newTestServer(t)
	fake := &fakeOpener{}
	srv.SetOpener(fake)

	id, err := srv.registry.DefaultProjectID()
	if err != nil || id == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", id, err)
	}
	wantPath, err := srv.registry.ProjectDBPath(id)
	if err != nil {
		t.Fatalf("ProjectDBPath: %v", err)
	}

	rec := postJSON(t, srv, fmt.Sprintf("/api/projects/%d/reveal", id), map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST reveal -> %d: %s", rec.Code, rec.Body.String())
	}
	var got revealResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode reveal response: %v (%s)", err, rec.Body.String())
	}
	if !got.Opened {
		t.Fatalf("opened = false, want true: %+v", got)
	}
	if !filepath.IsAbs(got.Path) || filepath.Clean(got.Path) != filepath.Clean(wantPath) {
		t.Fatalf("response path = %q, want the project database %q", got.Path, wantPath)
	}
	calls := fake.calls()
	if len(calls) != 1 {
		t.Fatalf("opener was called %d times, want 1: %v", len(calls), calls)
	}
	if filepath.Clean(calls[0]) != filepath.Clean(wantPath) {
		t.Fatalf("opener path = %q, want the project database %q", calls[0], wantPath)
	}
	// 路径必须仍在数据目录之内（reveal 的边界与 DELETE 相同）。
	root := filepath.Clean(srv.registry.DataDir())
	rel, err := filepath.Rel(root, filepath.Dir(calls[0]))
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		t.Fatalf("opener path %q is not under the data directory %s", calls[0], root)
	}
}

// TestRevealProjectReturns404AndNeverCallsTheOpener 钉住"项目不存在"：404、未调用。
func TestRevealProjectReturns404AndNeverCallsTheOpener(t *testing.T) {
	srv, _ := newTestServer(t)
	fake := &fakeOpener{}
	srv.SetOpener(fake)

	rec := postJSON(t, srv, "/api/projects/999/reveal", map[string]any{})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("POST reveal(999) -> %d, want 404: %s", rec.Code, rec.Body.String())
	}
	if calls := fake.calls(); len(calls) != 0 {
		t.Fatalf("opener was called for a missing project: %v", calls)
	}
}

// TestRevealProjectRefusesAnEscapedPathAndNeverCallsTheOpener 钉住"项目路径逃出数据目录"：
// 注册表被改成 ../ 时返回 500 且未调用；这条路径只可能来自注册表，客户端没法传。
func TestRevealProjectRefusesAnEscapedPathAndNeverCallsTheOpener(t *testing.T) {
	srv, _ := newTestServer(t)
	fake := &fakeOpener{}
	srv.SetOpener(fake)

	id, err := srv.registry.DefaultProjectID()
	if err != nil || id == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", id, err)
	}
	if _, err := srv.registry.RegistryDB().Exec(
		`UPDATE project SET db_path='../escape.db' WHERE id=?`, id); err != nil {
		t.Fatalf("tamper db_path: %v", err)
	}
	rec := postJSON(t, srv, fmt.Sprintf("/api/projects/%d/reveal", id), map[string]any{})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("POST reveal(escaped path) -> %d, want 500: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "无法定位项目数据库") {
		t.Fatalf("escaped path error did not explain itself: %s", rec.Body.String())
	}
	if calls := fake.calls(); len(calls) != 0 {
		t.Fatalf("opener was called with an escaped path: %v", calls)
	}
	// 注册表行仍然在（reveal 不是删除，不动任何东西）。
	if _, err := srv.registry.LoadProjectSummary(id, time.Now()); !errors.Is(err, store.ErrProjectDBOutsideDataDir) {
		t.Fatalf("registry row disappeared after reveal refusal: %v", err)
	}
}

// TestRevealProjectIsPostOnly 钉住方法：GET 是预取/爬虫能触发的，必须 405 且未调用。
func TestRevealProjectIsPostOnly(t *testing.T) {
	srv, _ := newTestServer(t)
	fake := &fakeOpener{}
	srv.SetOpener(fake)
	id, err := srv.registry.DefaultProjectID()
	if err != nil || id == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", id, err)
	}

	rec := getPath(t, srv, fmt.Sprintf("/api/projects/%d/reveal", id))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET reveal -> %d, want 405: %s", rec.Code, rec.Body.String())
	}
	if calls := fake.calls(); len(calls) != 0 {
		t.Fatalf("opener was called for a GET: %v", calls)
	}
}

// TestRevealProjectReportsAnUnsupportedOpenerAs501 钉住"平台不支持/opener 失败"：
// 501 + 可直接给用户看的中文说明；不是静默 200。
func TestRevealProjectReportsAnUnsupportedOpenerAs501(t *testing.T) {
	srv, _ := newTestServer(t)
	fake := &fakeOpener{err: fmt.Errorf("%w：测试环境没有窗口", ErrFileManagerUnsupported)}
	srv.SetOpener(fake)
	id, err := srv.registry.DefaultProjectID()
	if err != nil || id == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", id, err)
	}

	rec := postJSON(t, srv, fmt.Sprintf("/api/projects/%d/reveal", id), map[string]any{})
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("POST reveal with unsupported opener -> %d, want 501: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "当前系统不支持") {
		t.Fatalf("501 body does not explain the platform limitation: %s", rec.Body.String())
	}
	if calls := fake.calls(); len(calls) != 1 {
		t.Fatalf("opener was called %d times, want 1 (it must be attempted, not pretends success)", len(calls))
	}
}
