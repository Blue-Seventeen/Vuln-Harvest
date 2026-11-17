package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
		URLRaw: rawText("http://example.com/a"),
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

// TestRunMCPRefusesAnEmptyDatabaseFile 一个 0 字节的 vh.db 必须在**打开之前**被拒绝，
// 而且一个字节都不能变。
//
// 打开一个 0 字节文件会让驱动把它重写成 4096 字节的"空库"（实测）：拒绝一个库的同时又改了
// 它，是最不该做的事。所以先量尺寸，再做任何事。
func TestRunMCPRefusesAnEmptyDatabaseFile(t *testing.T) {
	dir := t.TempDir()
	stubDataDir(t, dir)
	dbPath := filepath.Join(dir, "vh.db")
	if err := os.WriteFile(dbPath, nil, 0o600); err != nil {
		t.Fatalf("create the empty database: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("runMCP = %d, want 1 for an empty database file", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("a startup failure must write nothing to stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "vhk serve") {
		t.Errorf("the refusal must name the remedy (`vhk serve` once), got %q", stderr.String())
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat after the refusal: %v", err)
	}
	if info.Size() != 0 {
		t.Fatalf("vhk mcp rewrote the empty database it refused to serve: %d bytes on disk", info.Size())
	}
}

// TestRunMCPRefusesAForeignDatabase 文件在、表不是我们的（别人的 sqlite 库、手工放的空库）
// 必须在客户端连上之前被拒，而且**一个字节都不能改**。
//
// 判据是文件指纹与"没有留下 -wal/-shm"：如果探测走的是 OpenExisting（DSN 带
// _journal_mode=WAL），这个回滚日志模式的库会被永久改成 WAL，并且在拒绝之前多出两个文件。
// 拒绝一个库的同时又改了它，是最不该做的事。
func TestRunMCPRefusesAForeignDatabase(t *testing.T) {
	dir := t.TempDir()
	stubDataDir(t, dir)
	dbPath := filepath.Join(dir, "vh.db")

	// 造一个"别人的库"，并且让它停在回滚日志模式：用裸 DSN，与我们自己的 DSN 无关。
	foreign, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	var mode string
	if err := foreign.QueryRow(`PRAGMA journal_mode=DELETE`).Scan(&mode); err != nil {
		foreign.Close()
		t.Fatalf("switch to rollback journal: %v", err)
	}
	if _, err := foreign.Exec(`CREATE TABLE theirs(x)`); err != nil {
		foreign.Close()
		t.Fatalf("create a foreign table: %v", err)
	}
	if err := foreign.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	before := fingerprint(t, dbPath)
	if strings.EqualFold(mode, "wal") {
		t.Fatalf("the fixture is not in rollback-journal mode (journal_mode=%q)", mode)
	}

	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("runMCP = %d, want 1 for a database that is not ours", code)
	}
	if stdout.Len() != 0 {
		t.Fatalf("a startup failure must write nothing to stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "vhk serve") {
		t.Errorf("the refusal must name the remedy, got %q", stderr.String())
	}
	if after := fingerprint(t, dbPath); after != before {
		t.Fatalf("vhk mcp rewrote the database it refused: %s -> %s", before, after)
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(dbPath + suffix); !os.IsNotExist(err) {
			t.Fatalf("%s exists after the refusal (stat error: %v)", dbPath+suffix, err)
		}
	}

	// 拒绝归拒绝，不能顺手把我们的 schema 建在这个库上。
	after, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer after.Close()
	var n int
	if err := after.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name='run'`).Scan(&n); err != nil {
		t.Fatalf("count tables: %v", err)
	}
	if n != 0 {
		t.Fatal("vhk mcp migrated a database it refused to serve")
	}
}

// TestRunMCPRefusesAPendingWALDatabaseWithoutTouchingIt 是 C-1 在 mcp 那一侧的对应用例。
//
// `vhk mcp` 的拒绝路径有与 purge 完全相同的缺陷：RequireSchemaAt 用 mode=rw 打开原件，而
// 打开一个带未 checkpoint -wal 的 WAL 库、关闭时 SQLite 会把它折回主库并删掉 -wal/-shm。
// 于是"拒绝一个不是我们的库"与"没有动过它"不能同时为真。
//
// 判定：拒绝（exit 1、stdout 为空、诊断走 stderr），并且主库与 -wal/-shm 的指纹逐项不变。
// 选的是**两条启动闸门都改用副本探测**，而不是只改 purge：同一个缺陷、同一段代码，留着一边
// 等于把"另一条入口会改写别人的库"留在产品里。
func TestRunMCPRefusesAPendingWALDatabaseWithoutTouchingIt(t *testing.T) {
	dir := t.TempDir()
	stubDataDir(t, dir)
	dbPath := makeForeignDB(t, dir, foreignDBShape{name: "wal, pending", pendingWA: true})
	before := snapshot(t, dbPath)

	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(""), &stdout, &stderr); code != 1 {
		t.Fatalf("runMCP = %d, want 1 for a database that is not ours (stderr %q)", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("a startup failure must write nothing to stdout, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "vhk serve") {
		t.Errorf("the refusal must name the remedy, got %q", stderr.String())
	}
	assertUnchanged(t, "mcp refusal", before, snapshot(t, dbPath))
}

// fingerprint 是"这个文件没被改过"的判据：尺寸 + 内容哈希。
func fingerprint(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return fmt.Sprintf("%d bytes sha256=%x", len(b), sha256.Sum256(b))
}
