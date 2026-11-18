package httpapi

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住"数据目录可以被整体复制/搬移"在 HTTP 上的那一层：
//  - 副本里的每个 db_path 都指向副本自己的绝对路径，计数与请求照常读；
//  - 旧注册表里的绝对路径落到目录之外时，项目管理页仍是 200，但那一项明确报错、
//    三个计数与 size 是 null（不是伪造的 0）。

func seedHTTPRequest(t *testing.T, db *sql.DB, host string) {
	t.Helper()
	runID, err := store.EnsureRun(db, "session", host+"-seed")
	if err != nil {
		t.Fatalf("EnsureRun: %v", err)
	}
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: "/one",
		URLRaw: httpreq.Slice([]byte("http://"+host+"/one"), 0, len("http://"+host+"/one")),
	}
	if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, store.RawRefInline); err != nil {
		t.Fatalf("InsertOrMergeRequest: %v", err)
	}
}

// TestCopiedDataDirectoryReportsPathsUnderTheCopy 覆盖"整个 data dir 复制到新路径"：
// GET /api/projects 的 db_path 全部指向新目录，request_count 仍正确，项目请求仍查得到。
func TestCopiedDataDirectoryReportsPathsUnderTheCopy(t *testing.T) {
	dir := t.TempDir()
	reg, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	a, err := reg.CreateProject("搬移A", "", "")
	if err != nil {
		reg.Close()
		t.Fatalf("CreateProject: %v", err)
	}
	b, err := reg.CreateProject("搬移B", "", "")
	if err != nil {
		reg.Close()
		t.Fatalf("CreateProject: %v", err)
	}
	dbA, err := reg.OpenProjectDB(a.ID)
	if err != nil {
		reg.Close()
		t.Fatalf("OpenProjectDB(A): %v", err)
	}
	seedHTTPRequest(t, dbA, "copy-a.example")
	dbB, err := reg.OpenProjectDB(b.ID)
	if err != nil {
		reg.Close()
		t.Fatalf("OpenProjectDB(B): %v", err)
	}
	seedHTTPRequest(t, dbB, "copy-b.example")
	if err := reg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	movedDir := filepath.Join(t.TempDir(), "moved")
	if err := os.CopyFS(movedDir, os.DirFS(dir)); err != nil {
		t.Fatalf("copy the data directory: %v", err)
	}
	moved, err := store.OpenRegistry(movedDir)
	if err != nil {
		t.Fatalf("OpenRegistry(copy): %v", err)
	}
	t.Cleanup(func() { moved.Close() })
	srv := New(moved, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

	rec := getPath(t, srv, "/api/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects(copy) -> %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			ID           int64  `json:"id"`
			DBPath       string `json:"db_path"`
			RequestCount int64  `json:"request_count"`
			Error        string `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode projects: %v", err)
	}
	root := filepath.Clean(movedDir)
	byID := map[int64]int64{}
	for _, item := range page.Items {
		if item.Error != "" {
			t.Fatalf("project %d reports %q after a plain directory copy", item.ID, item.Error)
		}
		if !filepath.IsAbs(item.DBPath) {
			t.Fatalf("project %d db_path = %q, want an absolute path", item.ID, item.DBPath)
		}
		rel, err := filepath.Rel(root, item.DBPath)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			t.Fatalf("project %d db_path = %q, want it under the copied data dir %s", item.ID, item.DBPath, root)
		}
		byID[item.ID] = item.RequestCount
	}
	if byID[a.ID] != 1 || byID[b.ID] != 1 {
		t.Fatalf("request_counts in the copy = A:%d B:%d, want 1 each", byID[a.ID], byID[b.ID])
	}
	for id, host := range map[int64]string{a.ID: "copy-a.example", b.ID: "copy-b.example"} {
		rec := getPath(t, srv, "/api/requests?project="+strconv.FormatInt(id, 10))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/requests?project=%d -> %d: %s", id, rec.Code, rec.Body.String())
		}
		var requests struct {
			Items []struct {
				Host string `json:"host"`
			} `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &requests); err != nil {
			t.Fatalf("decode requests: %v", err)
		}
		if len(requests.Items) != 1 || requests.Items[0].Host != host {
			t.Fatalf("project %d requests in the copy = %+v, want one for %s", id, requests.Items, host)
		}
	}
}

// TestProjectsListExplainsAStaleAbsolutePathInsteadOfGuessing 覆盖副本之外的旧绝对路径：
// 注册表保留原值、启动给出警告，GET /api/projects 仍是 200，但那一项带 error 且读数不是 0。
func TestProjectsListExplainsAStaleAbsolutePathInsteadOfGuessing(t *testing.T) {
	dir := t.TempDir()
	reg, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	p, err := reg.CreateProject("旧位置", "", "")
	if err != nil {
		reg.Close()
		t.Fatalf("CreateProject: %v", err)
	}
	outsideDir := t.TempDir()
	outsidePath := filepath.Join(outsideDir, "old.db")
	b, err := os.ReadFile(p.DBPath)
	if err != nil {
		reg.Close()
		t.Fatalf("read the project database: %v", err)
	}
	if err := os.WriteFile(outsidePath, b, 0o600); err != nil {
		reg.Close()
		t.Fatalf("write the outside database: %v", err)
	}
	if _, err := reg.RegistryDB().Exec(`UPDATE project SET db_path=? WHERE id=?`, outsidePath, p.ID); err != nil {
		reg.Close()
		t.Fatalf("make the db_path absolute: %v", err)
	}
	if err := reg.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	t.Cleanup(func() { reopened.Close() })
	if warnings := reopened.Warnings(); len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "outside the current data directory") {
		t.Fatalf("no startup warning for the stale path: %q", reopened.Warnings())
	}
	srv := New(reopened, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

	rec := getPath(t, srv, "/api/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects with a stale path -> %d: %s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
		t.Fatalf("decode projects: %v", err)
	}
	var item map[string]any
	for _, candidate := range page.Items {
		if int64(candidate["id"].(float64)) == p.ID {
			item = candidate
		}
	}
	if item == nil {
		t.Fatalf("project %d missing from GET /api/projects", p.ID)
	}
	if got, _ := item["db_path"].(string); got != outsidePath {
		t.Fatalf("stale project db_path = %q, want the original absolute path %q", got, outsidePath)
	}
	if msg, _ := item["error"].(string); !strings.Contains(msg, "outside the current data directory") {
		t.Fatalf("stale project error = %q, want an explicit explanation", msg)
	}
	for _, key := range []string{"run_count", "request_count", "finding_count", "size_bytes"} {
		if item[key] != nil {
			t.Fatalf("stale project %s = %v, want null (not a fabricated 0)", key, item[key])
		}
	}
	// 一个坏项目不影响其它项目：默认项目仍是正常卡片（0 条也是真的 0）。
	var defaultItem map[string]any
	for _, candidate := range page.Items {
		if int64(candidate["id"].(float64)) == 1 {
			defaultItem = candidate
		}
	}
	if defaultItem == nil || defaultItem["error"] != nil || defaultItem["request_count"] != float64(0) {
		t.Fatalf("the healthy default project was not reported normally: %+v", defaultItem)
	}
}
