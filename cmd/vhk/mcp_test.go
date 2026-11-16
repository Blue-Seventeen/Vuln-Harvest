package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住 `vhk mcp` 的**接线**：stdout 上只有帧、诊断走 stderr、库不存在就拒绝启动。
// 协议与工具本身归 internal/mcp（那里的用例不需要进程）。

// seedDataDir 造一个"已经跑过 vhk serve 并导入过东西"的数据目录：
// 迁移过的库、一个 run、一条 example.com 的请求。
func seedDataDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(filepath.Join(dir, "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := store.Migrate(db); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	runID, err := store.EnsureRun(db, "session", "seed")
	if err != nil {
		db.Close()
		t.Fatalf("run: %v", err)
	}
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		URLRaw: "http://example.com/a",
	}
	if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
		db.Close()
		t.Fatalf("insert: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return dir
}

// stubDataDir 把数据目录钉在临时目录里。与 purge 的用例共用同一条钩子，
// 所以这些用例不能并行跑（会争同一个变量）。
func stubDataDir(t *testing.T, dir string) {
	t.Helper()
	prev := dataDirFn
	dataDirFn = func() (string, error) { return dir, nil }
	t.Cleanup(func() { dataDirFn = prev })
}

// TestRunMCPStdoutCarriesOnlyFrames `vhk mcp` 的 stdout 只能是协议帧：
// 三个带 id 的请求 → 三帧，通知 → 零帧；一句诊断落在 stderr。
func TestRunMCPStdoutCarriesOnlyFrames(t *testing.T) {
	stubDataDir(t, seedDataDir(t))
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":"two","method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query.assets","arguments":{}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(in), &stdout, &stderr); code != 0 {
		t.Fatalf("runMCP = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if !strings.HasSuffix(stdout.String(), "\n") {
		t.Fatalf("stdout does not end with a newline: %q", stdout.String())
	}
	lines := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("want 3 responses (the notification has none), got %d:\n%s", len(lines), stdout.String())
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("stdout line %d is not a frame: %q", i, line)
		}
	}
	if !strings.Contains(lines[2], "example.com") {
		t.Fatalf("the query.assets frame does not carry the seeded host: %s", lines[2])
	}
	// 诊断必须落在 stderr——这是"stdout 只有帧"的另一半。
	if !strings.Contains(stderr.String(), "database:") {
		t.Errorf("the startup diagnostics must go to stderr, got %q", stderr.String())
	}
	if strings.Contains(stdout.String(), "database:") {
		t.Errorf("a diagnostic leaked into stdout: %s", stdout.String())
	}
}

// TestRunMCPRefusesAMissingDatabase 库不存在时必须在启动阶段就失败，并且**什么都不创建**。
//
// 让驱动顺手建一个空库是这里最坏的结局：`vhk mcp` 会起在一个有表没数据的库上，对任何
// 查询都答"没有"，而操作者看到的是一个健康的服务。空库对模型来说是最坏的一种错误信息——
// 它看不出自己被骗了。
func TestRunMCPRefusesAMissingDatabase(t *testing.T) {
	dir := t.TempDir()
	stubDataDir(t, dir)
	dbPath := filepath.Join(dir, "vh.db")

	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("runMCP = %d, want 1 for a missing database", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("a startup failure must write nothing to stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "vhk serve") {
		t.Errorf("the refusal must name the remedy (`vhk serve` first), got %q", stderr.String())
	}
	if _, err := os.Stat(dbPath); !os.IsNotExist(err) {
		t.Fatalf("vhk mcp created %s (stat error: %v); a database nobody imported into answers \"nothing\" forever", dbPath, err)
	}
}
