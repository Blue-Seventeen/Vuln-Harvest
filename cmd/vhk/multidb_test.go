package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// 本文件钉住三个 CLI 子命令在**多库布局**下的接线：
//
//   - serve 的入口是 store.OpenRegistry（它自己有一套单元用例，见 internal/store/registry_test.go）；
//   - purge 只动"一个项目库"：缺省是默认项目的 db_path，-project 可以指定另一个项目，
//     别的项目的文件与注册表都不许动；
//   - mcp 在存在注册表时服务**默认项目**的库，而不是一个叫 vh.db 的固定文件名。
//
// 这里不重复 store 层的迁移语义，只证明 CLI 真的把路径解析对了。

// seedProjectRun 在一个项目库里塞一条请求，让它是一个"有东西可 purge / 可查"的库。
func seedProjectRun(t *testing.T, dbPath, host string) {
	t.Helper()
	db, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open %s: %v", dbPath, err)
	}
	defer db.Close()
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate %s: %v", dbPath, err)
	}
	runID, err := store.EnsureRun(db, "session", "seed")
	if err != nil {
		t.Fatalf("seed run in %s: %v", dbPath, err)
	}
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: host, Path: "/x",
		URLRaw: rawText("http://" + host + "/x"),
	}
	if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, store.RawRefInline); err != nil {
		t.Fatalf("seed request in %s: %v", dbPath, err)
	}
}

// inspectPath 独立核对任意一个数据库文件（不假设它叫 vh.db）。
func inspectPath(t *testing.T, dbPath, dataDir string) store.InspectReport {
	t.Helper()
	rep, err := store.Inspect(dbPath, dataDir, store.AllScope())
	if err != nil {
		t.Fatalf("inspect %s: %v", dbPath, err)
	}
	return rep
}

// TestPurgeWithRegistryTargetsTheDefaultProject 钉住"有注册表时 purge 删的是默认项目的库"。
func TestPurgeWithRegistryTargetsTheDefaultProject(t *testing.T) {
	dir := t.TempDir()
	reg, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defID, err := reg.DefaultProjectID()
	if err != nil || defID == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", defID, err)
	}
	defPath, err := reg.ProjectDBPath(defID)
	if err != nil {
		t.Fatalf("ProjectDBPath(default): %v", err)
	}
	other, err := reg.CreateProject("另一个项目", "", "")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := reg.Close(); err != nil {
		t.Fatalf("close the registry: %v", err)
	}

	seedProjectRun(t, defPath, "default.example")
	seedProjectRun(t, other.DBPath, "other.example")

	withDataDir(t, dir)
	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes")
	if code != 0 {
		t.Fatalf("purge with a registry exit = %d, want 0 (stdout %q, stderr %q)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "database: "+defPath) {
		t.Fatalf("purge did not name the default project's database %s:\n%s", defPath, stdout)
	}
	if got := inspectPath(t, defPath, dir).Rows["request"]; got != 0 {
		t.Fatalf("the default project still holds %d requests after purge --all", got)
	}
	// 另一个项目的文件与行都还在；注册表还在。
	if got := inspectPath(t, other.DBPath, dir).Rows["request"]; got != 1 {
		t.Fatalf("purge touched another project's database: it holds %d requests, want 1", got)
	}
	if _, err := os.Stat(filepath.Join(dir, store.RegistryFileName)); err != nil {
		t.Fatalf("purge removed the project registry: %v", err)
	}
	reg, err = store.OpenRegistryExisting(dir)
	if err != nil {
		t.Fatalf("OpenRegistryExisting after purge: %v", err)
	}
	defer reg.Close()
	if list, err := reg.LoadProjectSummaries(time.Now()); err != nil || len(list) != 2 {
		t.Fatalf("the registry holds %d projects after purging one database (err %v)", len(list), err)
	}
}

// TestPurgeWithRegistryHonoursTheProjectFlag 钉住 -project：删的是那一个项目的库，不是默认的。
func TestPurgeWithRegistryHonoursTheProjectFlag(t *testing.T) {
	dir := t.TempDir()
	reg, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defID, err := reg.DefaultProjectID()
	if err != nil || defID == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", defID, err)
	}
	defPath, err := reg.ProjectDBPath(defID)
	if err != nil {
		t.Fatalf("ProjectDBPath(default): %v", err)
	}
	second, err := reg.CreateProject("第二个", "", "")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := reg.Close(); err != nil {
		t.Fatalf("close the registry: %v", err)
	}
	seedProjectRun(t, defPath, "default.example")
	seedProjectRun(t, second.DBPath, "second.example")

	withDataDir(t, dir)
	code, stdout, stderr := runPurgeCLI(t, "--all", "--yes", "--project", itoa64(second.ID))
	if code != 0 {
		t.Fatalf("purge -project exit = %d (stdout %q, stderr %q)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "database: "+second.DBPath) {
		t.Fatalf("purge -project did not name %s:\n%s", second.DBPath, stdout)
	}
	if got := inspectPath(t, second.DBPath, dir).Rows["request"]; got != 0 {
		t.Fatalf("the selected project still holds %d requests", got)
	}
	if got := inspectPath(t, defPath, dir).Rows["request"]; got != 1 {
		t.Fatalf("purge -project touched the default project: it holds %d requests, want 1", got)
	}
}

// TestMCPWithRegistryServesTheDefaultProject 钉住 `vhk mcp` 在注册表布局下打开的是默认项目的库。
func TestMCPWithRegistryServesTheDefaultProject(t *testing.T) {
	dir := t.TempDir()
	reg, err := store.OpenRegistry(dir)
	if err != nil {
		t.Fatalf("OpenRegistry: %v", err)
	}
	defID, err := reg.DefaultProjectID()
	if err != nil || defID == 0 {
		t.Fatalf("DefaultProjectID = %d, %v", defID, err)
	}
	defPath, err := reg.ProjectDBPath(defID)
	if err != nil {
		t.Fatalf("ProjectDBPath(default): %v", err)
	}
	if err := reg.Close(); err != nil {
		t.Fatalf("close the registry: %v", err)
	}
	seedProjectRun(t, defPath, "registry.example")

	stubDataDir(t, dir)
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query.assets","arguments":{}}}`,
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	if code := runMCP(strings.NewReader(in), &stdout, &stderr); code != 0 {
		t.Fatalf("runMCP with a registry = %d, want 0 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "registry.example") {
		t.Fatalf("the MCP query did not read the default project's database %s:\n%s\n(stderr: %s)",
			defPath, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "database: "+defPath) {
		t.Fatalf("the MCP diagnostics do not name the project database %s:\n%s", defPath, stderr.String())
	}
	if strings.Contains(stdout.String(), "database:") {
		t.Fatalf("a diagnostic leaked into stdout: %s", stdout.String())
	}
}

// itoa64 是 CLI 测试里唯一的十进制格式化（--project 需要它）。
func itoa64(v int64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
