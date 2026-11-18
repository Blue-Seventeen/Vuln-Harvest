package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住"一库多项目的迁移"在 HTTP 上的读侧：迁移之后每个项目的 `/api/requests?project=`
// 只返回自己的行，项目 #1 的计数也只是它自己的（虽然 vh.db 里还躺着另外两个项目的旧行）。
//
// 存储层的主用例在 internal/store/registry_test.go；这里补的是"API 真的按项目库打开"这一层。

// openThreeProjectLegacyDBForHTTP 在 dir 里造一个 v2 单库：
// 项目 #1 两条请求、#2 一条请求 + 一条 finding、#3 两条请求。三个项目各一个 run。
func openThreeProjectLegacyDBForHTTP(t *testing.T, dir string) (vhPath string) {
	t.Helper()
	vhPath = filepath.Join(dir, store.LegacyDBFileName)
	db, err := store.Open(vhPath)
	if err != nil {
		t.Fatalf("open the legacy database: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate the legacy database: %v", err)
	}
	ts := "2026-11-17T09:00:00Z"
	for _, p := range []struct {
		id   int64
		name string
	}{{2, "客户B"}, {3, "客户A-2026渗透"}} {
		if _, err := db.Exec(`INSERT INTO project(id, name, status, scope_json, created_at, notes)
			VALUES(?, ?, 'active', '{}', ?, '')`, p.id, p.name, ts); err != nil {
			t.Fatalf("insert project %d: %v", p.id, err)
		}
	}
	insertRun := func(projectID int64, seed string) int64 {
		t.Helper()
		res, err := db.Exec(`INSERT INTO run(project_id, seed_kind, seed_value, started_at)
			VALUES(?, 'session', ?, ?)`, projectID, seed, ts)
		if err != nil {
			t.Fatalf("insert run for project %d: %v", projectID, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatalf("run id: %v", err)
		}
		return id
	}
	insertRequest := func(runID int64, host, path string) int64 {
		t.Helper()
		rec := httpreq.Record{
			Method: "GET", Scheme: "http", HostKey: host, Path: path,
			URLRaw: httpreq.Slice([]byte("http://"+host+path), 0, len("http://"+host+path)),
		}
		id, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, store.RawRefInline)
		if err != nil {
			t.Fatalf("insert request %s%s: %v", host, path, err)
		}
		return id
	}

	run1 := insertRun(1, "seed-1")
	insertRequest(run1, "p1.example", "/one")
	insertRequest(run1, "p1.example", "/two")

	run2 := insertRun(2, "seed-2")
	req2 := insertRequest(run2, "p2.example", "/one")
	if _, err := db.Exec(`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence,
			severity, detail, created_at, updated_at)
		VALUES(?,?, 'secret', '私钥', 'suspected', 60, 'High', 'd', ?, ?)`, run2, req2, ts, ts); err != nil {
		t.Fatalf("insert finding: %v", err)
	}

	run3 := insertRun(3, "seed-3")
	insertRequest(run3, "p3.example", "/one")
	insertRequest(run3, "p3.example", "/two")

	if err := db.Close(); err != nil {
		t.Fatalf("close the legacy database: %v", err)
	}
	return vhPath
}

// TestMigratedProjectsAreReadableOnlyThroughTheirOwnDatabase 是迁移后的读侧隔离判据。
func TestMigratedProjectsAreReadableOnlyThroughTheirOwnDatabase(t *testing.T) {
	dir := t.TempDir()
	openThreeProjectLegacyDBForHTTP(t, dir)

	registry, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	t.Cleanup(func() { registry.Close() })
	srv := New(registry, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))

	// 每个项目只看到自己的请求（host 是每个项目的指纹）。
	for projectID, wantHost := range map[int64]string{
		1: "p1.example",
		2: "p2.example",
		3: "p3.example",
	} {
		rec := getPath(t, srv, fmt.Sprintf("/api/requests?project=%d", projectID))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/requests?project=%d -> %d: %s", projectID, rec.Code, rec.Body.String())
		}
		var page struct {
			Items []struct {
				Host string `json:"host"`
			} `json:"items"`
			Total int `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode project %d requests: %v (%s)", projectID, err, rec.Body.String())
		}
		if page.Total != len(page.Items) || page.Total == 0 {
			t.Fatalf("project %d: total=%d items=%d", projectID, page.Total, len(page.Items))
		}
		for _, item := range page.Items {
			if item.Host != wantHost {
				t.Fatalf("project %d returned a request of %q; it must only hold %q (rows must not leak across project files)",
					projectID, item.Host, wantHost)
			}
		}
	}

	// 项目 #1 有两条请求、#2 有一条 + 一条 finding、#3 有两条——与迁移前各自的数量一致，
	// 不是 vh.db 的总数（5）。
	var listed struct {
		Items []createdProject `json:"items"`
	}
	if rec := getPath(t, srv, "/api/projects"); rec.Code != http.StatusOK {
		t.Fatalf("GET /api/projects -> %d: %s", rec.Code, rec.Body.String())
	} else if err := json.Unmarshal(rec.Body.Bytes(), &listed); err != nil {
		t.Fatalf("decode projects: %v", err)
	}
	byID := map[int64]createdProject{}
	for _, item := range listed.Items {
		byID[item.ID] = item
	}
	wantCounts := map[int64]int64{1: 2, 2: 1, 3: 2}
	for id, want := range wantCounts {
		if got := byID[id].RequestCount; got != want {
			t.Fatalf("project %d request_count = %d, want %d (its own rows, not the legacy total)", id, got, want)
		}
	}
	if got := byID[2].FindingCount; got != 1 {
		t.Fatalf("project 2 finding_count = %d, want 1", got)
	}

	// findings 也按项目隔离：#2 有一条，#1/#3 一条都没有。
	for projectID, want := range map[int64]int{1: 0, 2: 1, 3: 0} {
		rec := getPath(t, srv, fmt.Sprintf("/api/findings?project=%d", projectID))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /api/findings?project=%d -> %d: %s", projectID, rec.Code, rec.Body.String())
		}
		var page struct {
			Total int `json:"total"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode project %d findings: %v", projectID, err)
		}
		if page.Total != want {
			t.Fatalf("project %d findings total = %d, want %d", projectID, page.Total, want)
		}
	}
}
