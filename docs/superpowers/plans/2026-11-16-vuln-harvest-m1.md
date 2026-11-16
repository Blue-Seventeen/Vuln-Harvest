# Vuln-Harvest M1 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 交付一个可运行的最小闭环：导入原始 HTTP 包 → 归一化入 SQLite → 跑一个内置分析器 → 在网页上看到请求与发现 → 导出 Markdown 报告 → 能按范围清空且清得可验证。

**Architecture:** 单进程 Go 单二进制。`internal/` 下按职责分层：`httpreq`（归一化）+ `store`（SQLite 唯一写入方）+ `analyzer`（注册表与内置分析器）+ `pipeline`（编排执行）+ `httpapi`（HTTP + 内嵌静态页）+ `report`（Markdown）+ `mcp`（stdio）。所有外部入口（HTTP / MCP / 命令行）调用同一份能力实现。

**Tech Stack:** Go 1.26.2，唯一第三方依赖 `modernc.org/sqlite`（纯 Go，无 cgo），前端为内嵌的多页 HTML + 极少原生 JS，无构建链。

## Global Constraints

以下为项目级硬约束，每个任务隐含适用（数值抄自 spec）：

- 单可执行文件 ≤ 30 MB；冷启动 ≤ 300 ms
- 唯一第三方依赖 `modernc.org/sqlite`；禁止引入 Web 框架、ORM、前端构建链
- SQLite 单文件；**建库时必须设 `PRAGMA auto_vacuum=FULL`**（建表前设置，事后不可改），且**必须排在 `journal_mode=WAL` 之前**——切到 WAL 会先落盘文件头，之后设 auto_vacuum 静默不生效
- 每个数据库连接都必须设 `PRAGMA secure_delete=ON` 与 `PRAGMA foreign_keys=ON`
- 数据目录默认 `exe同级/data`；目录不可写时退回用户主目录并提示
- 前端为多页 HTML，不引入框架、不做单页应用
- M1 的 MCP 仅支持 stdio
- 不扫描 PATH；外部工具路径显式登记（M1 尚无外部适配器，此约束预置）
- 失败必须显式：不允许空 `catch`/忽略 `error`；解析失败要保留原始数据并标记
- 所有表必须带可删除的范围归属（`run_id` 或等价键）
- 提交信息必须 UTF-8 无 BOM（用 `-F 文件` 方式提交）

## 前置动作（一次性，不算任务）

- [ ] **P1: 配置 Go 模块代理**

```powershell
go env -w GOPROXY=https://goproxy.cn,direct
go env -w GOSUMDB=sum.golang.org
```

- [ ] **P2: 建立计划目录**

```powershell
New-Item -ItemType Directory -Force docs/superpowers/plans | Out-Null
```

---

### Task 1: 仓库骨架与 CLI

**Files:**
- Create: `go.mod`
- Create: `cmd/vhk/main.go`
- Create: `internal/config/paths.go`
- Test: `internal/config/paths_test.go`

**Interfaces:**
- Consumes: 无
- Produces: `config.ResolveDataDir(exePath string) (string, error)`

- [ ] **Step 1: 写失败的测试**

```go
package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveDataDirPrefersExeSibling(t *testing.T) {
	dir := t.TempDir()
	got, err := ResolveDataDir(filepath.Join(dir, "vhk.exe"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(got, dir) {
		t.Fatalf("want dir under %s, got %s", dir, got)
	}
	if !strings.HasSuffix(got, "data") {
		t.Fatalf("want suffix data, got %s", got)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/config -run TestResolveDataDirPrefersExeSibling -v`
Expected: FAIL，报 `undefined: ResolveDataDir`（此时 `go.mod` 尚未创建，先执行 Step 3 的 `go mod init`）

- [ ] **Step 3: 写最小实现**

先初始化模块：

```powershell
go mod init github.com/Blue-Seventeen/vuln-harvest
```

`internal/config/paths.go`：

```go
package config

import (
	"os"
	"path/filepath"
)

// ResolveDataDir 返回数据目录：优先可执行文件同级的 data/，
// 该目录不可写时退回用户主目录下的 .vuln-harvest。
// 调用方负责把返回值展示给用户（Global Constraint：退回时必须提示）。
func ResolveDataDir(exePath string) (string, error) {
	candidate := filepath.Join(filepath.Dir(exePath), "data")
	if err := os.MkdirAll(candidate, 0o755); err == nil {
		if probeWritable(candidate) == nil {
			return candidate, nil
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	fallback := filepath.Join(home, ".vuln-harvest")
	if err := os.MkdirAll(fallback, 0o755); err != nil {
		return "", err
	}
	return fallback, nil
}

func probeWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		return err
	}
	return os.Remove(name)
}
```

`cmd/vhk/main.go`：

```go
package main

import (
	"fmt"
	"os"

	"github.com/Blue-Seventeen/vuln-harvest/internal/config"
)

const version = "0.1.0-m1"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println("vhk", version)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve executable path: %v\n", err)
		os.Exit(1)
	}
	dataDir, err := config.ResolveDataDir(exe)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot resolve data dir: %v\n", err)
		os.Exit(1)
	}
	fmt.Println("data dir:", dataDir)
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/config -v`
Expected: PASS

- [ ] **Step 5: 构建并提交**

```powershell
go build -o vhk.exe ./cmd/vhk
./vhk.exe version
git add go.mod go.sum cmd internal
git commit -m "feat(m1): repo skeleton, vhk CLI and portable data dir resolution"
```

---

### Task 2: 存储层建库与 schema v1

**Files:**
- Create: `internal/store/db.go`
- Create: `internal/store/schema_v1.sql`
- Test: `internal/store/db_test.go`

**Interfaces:**
- Consumes: 数据目录路径（`string`）
- Produces: `store.Open(dbPath string) (*sql.DB, error)`；`store.Migrate(db *sql.DB) error`

- [ ] **Step 1: 写失败的测试**

```go
package store

import (
	"path/filepath"
	"testing"
)

func openTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestNewDBUsesFullAutoVacuum(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA auto_vacuum").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want auto_vacuum=FULL(1), got %d", v)
	}
}

func TestSecureDeleteIsOn(t *testing.T) {
	db := openTestDB(t)
	var v int
	if err := db.QueryRow("PRAGMA secure_delete").Scan(&v); err != nil {
		t.Fatalf("pragma: %v", err)
	}
	if v != 1 {
		t.Fatalf("want secure_delete=1, got %d", v)
	}
}
```

（测试文件需 `import "database/sql"`。）

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/store -v`
Expected: FAIL，报 `undefined: Open`

- [ ] **Step 3: 写最小实现**

```powershell
go get modernc.org/sqlite@latest
```

`internal/store/db.go`：

```go
package store

import (
	"database/sql"
	_ "embed"
	"fmt"

	_ "modernc.org/sqlite"
)

//go:embed schema_v1.sql
var schemaV1 string

// Open 打开数据库并设置连接级 PRAGMA。
// 注意：auto_vacuum 只能在建表前设定，因此这里对**新库**先设再建表。
func Open(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %s: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	for _, p := range []string{
		// auto_vacuum 必须排在 journal_mode 之前：切到 WAL 会先把文件头落盘，
		// 之后再设 auto_vacuum 只留在本连接内、写不进文件头，新库会静默保持 NONE(0)。
		// 实测：journal_mode=WAL 在前时，PRAGMA auto_vacuum 读回 0。
		"PRAGMA auto_vacuum=FULL",
		"PRAGMA journal_mode=WAL",
		"PRAGMA secure_delete=ON",
		"PRAGMA foreign_keys=ON",
		"PRAGMA busy_timeout=5000",
	} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("pragma %q: %w", p, err)
		}
	}
	return db, nil
}

// Migrate 建表并记录 schema 版本。
func Migrate(db *sql.DB) error {
	if _, err := db.Exec(schemaV1); err != nil {
		return fmt.Errorf("apply schema v1: %w", err)
	}
	_, err := db.Exec(`INSERT OR IGNORE INTO meta(key, value) VALUES('schema_version', '1')`)
	return err
}
```

`internal/store/schema_v1.sql`：

```sql
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS run (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    seed_kind  TEXT NOT NULL,
    seed_value TEXT NOT NULL,
    scope_json TEXT NOT NULL DEFAULT '{}',
    started_at TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS request (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id       INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    source       TEXT NOT NULL,
    method       TEXT NOT NULL,
    scheme       TEXT NOT NULL DEFAULT '',
    host_key     TEXT NOT NULL,
    path         TEXT NOT NULL,
    query_keys   TEXT NOT NULL DEFAULT '',
    url_raw      TEXT NOT NULL,
    req_headers  TEXT NOT NULL DEFAULT '',
    req_body     BLOB,
    resp_status  INTEGER NOT NULL DEFAULT 0,
    resp_headers TEXT NOT NULL DEFAULT '',
    resp_body    BLOB,
    dedup_key    TEXT NOT NULL,
    hit_count    INTEGER NOT NULL DEFAULT 1,
    first_seen   TEXT NOT NULL,
    last_seen    TEXT NOT NULL,
    raw_ref      TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_request_dedup ON request(run_id, dedup_key);
CREATE INDEX IF NOT EXISTS ix_request_host ON request(host_key);

CREATE TABLE IF NOT EXISTS finding (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     INTEGER NOT NULL REFERENCES run(id) ON DELETE CASCADE,
    request_id INTEGER NOT NULL REFERENCES request(id) ON DELETE CASCADE,
    analyzer   TEXT NOT NULL,
    title      TEXT NOT NULL,
    verdict    TEXT NOT NULL DEFAULT 'suspected',
    confidence INTEGER NOT NULL DEFAULT 0,
    severity   TEXT NOT NULL DEFAULT 'Info',
    detail     TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_finding_request ON finding(request_id);

CREATE TABLE IF NOT EXISTS finding_event (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id  INTEGER NOT NULL REFERENCES finding(id) ON DELETE CASCADE,
    actor       TEXT NOT NULL,
    from_verdict TEXT NOT NULL,
    to_verdict  TEXT NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    at          TEXT NOT NULL
);
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/store -v`
Expected: PASS（两个测试均通过）

- [ ] **Step 5: 提交**

```powershell
git add go.mod go.sum internal/store
git commit -m "feat(m1): sqlite store with auto_vacuum=FULL and secure_delete and schema v1"
```

---

### Task 3: 请求记录模型（归一化与去重键）

**Files:**
- Create: `internal/httpreq/record.go`
- Test: `internal/httpreq/record_test.go`

**Interfaces:**
- Consumes: 无
- Produces:
  - `type Record struct { Method, Scheme, HostKey, Path, QueryKeys, URLRaw, ReqHeaders, RespHeaders string; ReqBody, RespBody []byte; RespStatus int }`
  - `httpreq.HostKey(u *url.URL) string`
  - `httpreq.CanonicalURL(u *url.URL) string`
  - `httpreq.DedupKey(method, canonicalURL string, body []byte) string`

- [ ] **Step 1: 写失败的测试**

```go
package httpreq

import (
	"net/url"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %s: %v", s, err)
	}
	return u
}

func TestHostKeyStripsDefaultPortAndLowercases(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://Example.COM./a", "example.com"},
		{"http://example.com:80/a", "example.com"},
		{"https://example.com:443/a", "example.com"},
		{"https://example.com:8443/a", "example.com:8443"},
	}
	for _, c := range cases {
		if got := HostKey(mustURL(t, c.in)); got != c.want {
			t.Errorf("HostKey(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestCanonicalURLSortsQueryKeys(t *testing.T) {
	a := CanonicalURL(mustURL(t, "http://x.com/a?b=2&a=1"))
	b := CanonicalURL(mustURL(t, "http://x.com/a?a=1&b=2"))
	if a != b {
		t.Fatalf("query order must not matter: %s vs %s", a, b)
	}
}

func TestDedupKeyIgnoresBodyBytesOrderingNotContent(t *testing.T) {
	u := CanonicalURL(mustURL(t, "http://x.com/a"))
	if DedupKey("GET", u, []byte("1")) == DedupKey("GET", u, []byte("2")) {
		t.Fatal("different body must produce different dedup key")
	}
	if DedupKey("GET", u, nil) != DedupKey("GET", u, nil) {
		t.Fatal("dedup key must be deterministic")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/httpreq -v`
Expected: FAIL，报 `undefined: HostKey`

- [ ] **Step 3: 写最小实现**

`internal/httpreq/record.go`：

```go
package httpreq

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

// Record 是归一化后的单个 HTTP 事务，管线的唯一输入类型。
type Record struct {
	Method      string
	Scheme      string
	HostKey     string
	Path        string
	QueryKeys   string
	URLRaw      string
	ReqHeaders  string
	ReqBody     []byte
	RespStatus  int
	RespHeaders string
	RespBody    []byte
}

// HostKey 产出聚合关联键：小写、去尾点、去默认端口；IPv6 保留方括号。
// IPv6 必须带方括号，否则「主机 ::1 + 端口 8080」与「主机 ::1:8080 无端口」
// 会撞成同一个键——而 ::1:8080 本身是合法的 IPv6 字面量。
func HostKey(u *url.URL) string {
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if strings.Contains(host, ":") { // IPv6 字面量：url.Hostname() 已剥掉方括号，这里补回
		host = "[" + host + "]"
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		return host + ":" + port
	}
	return host
}

// CanonicalURL 产出忽略 query 顺序的规范 URL。
func CanonicalURL(u *url.URL) string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	for i, k := range keys {
		if i > 0 {
			sb.WriteByte('&')
		}
		vals := q[k]
		sort.Strings(vals)
		sb.WriteString(url.QueryEscape(k))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(strings.Join(vals, ",")))
	}
	return u.Scheme + "://" + HostKey(u) + u.Path + "?" + sb.String()
}

// QueryKeyList 返回排序后的参数名列表，用于展示与检索（不参与去重）。
func QueryKeyList(u *url.URL) string {
	keys := make([]string, 0, len(u.Query()))
	for k := range u.Query() {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// DedupKey 同上请求合并键：方法 + 规范 URL + 请求体哈希。
func DedupKey(method, canonicalURL string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(strings.ToUpper(method)))
	h.Write([]byte("\n"))
	h.Write([]byte(canonicalURL))
	h.Write([]byte("\n"))
	bh := sha256.Sum256(body)
	h.Write([]byte(hex.EncodeToString(bh[:])))
	return hex.EncodeToString(h.Sum(nil))[:32]
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/httpreq -v`
Expected: PASS（三个测试均通过）

- [ ] **Step 5: 提交**

```powershell
git add internal/httpreq
git commit -m "feat(m1): request record model with host key normalization and dedup key"
```

---

### Task 4: 原始 HTTP 包与 curl 解析

**Files:**
- Create: `internal/httpreq/parse.go`
- Test: `internal/httpreq/parse_test.go`

**Interfaces:**
- Consumes: `httpreq.Record`、`httpreq.HostKey`、`httpreq.CanonicalURL`、`httpreq.QueryKeyList`
- Produces: `httpreq.ParseRaw(text string) (Record, error)`；`httpreq.ParseCurl(cmd string) (Record, error)`

- [ ] **Step 1: 写失败的测试**

```go
package httpreq

import "testing"

const rawSample = "POST /login?b=2&a=1 HTTP/1.1\r\n" +
	"Host: Example.com\r\n" +
	"Content-Type: application/x-www-form-urlencoded\r\n" +
	"\r\n" +
	"user=admin&pass=123456"

func TestParseRawBuildsRecord(t *testing.T) {
	r, err := ParseRaw(rawSample)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "POST" {
		t.Errorf("method = %s", r.Method)
	}
	if r.HostKey != "example.com" {
		t.Errorf("hostkey = %s", r.HostKey)
	}
	if r.Path != "/login" {
		t.Errorf("path = %s", r.Path)
	}
	if r.QueryKeys != "a,b" {
		t.Errorf("querykeys = %s", r.QueryKeys)
	}
	if string(r.ReqBody) != "user=admin&pass=123456" {
		t.Errorf("body = %q", string(r.ReqBody))
	}
}

func TestParseRawRejectsGarbage(t *testing.T) {
	if _, err := ParseRaw("not a http request"); err == nil {
		t.Fatal("want error for garbage input")
	}
}

func TestParseCurl(t *testing.T) {
	r, err := ParseCurl(`curl -X POST 'https://example.com/api?x=1' -H 'Content-Type: application/json' -d '{"a":1}'`)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if r.Method != "POST" || r.HostKey != "example.com" || r.Path != "/api" {
		t.Fatalf("unexpected record: %+v", r)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/httpreq -run Parse -v`
Expected: FAIL，报 `undefined: ParseRaw`

- [ ] **Step 3: 写最小实现**

`internal/httpreq/parse.go`：

```go
package httpreq

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ParseRaw 解析一段原始 HTTP 请求文本（Burp/Yakit 复制出来的形态）。
func ParseRaw(text string) (Record, error) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(text)))
	if err != nil {
		return Record{}, fmt.Errorf("read raw request: %w", err)
	}
	defer req.Body.Close()

	scheme := "http"
	if req.TLS != nil {
		scheme = "https"
	}
	rawURL := scheme + "://" + req.Host + req.URL.RequestURI()
	u, err := url.Parse(rawURL)
	if err != nil {
		return Record{}, fmt.Errorf("parse url %q: %w", rawURL, err)
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, 8<<20))
	if err != nil {
		return Record{}, fmt.Errorf("read body: %w", err)
	}
	return Record{
		Method:     req.Method,
		Scheme:     scheme,
		HostKey:    HostKey(u),
		Path:       u.Path,
		QueryKeys:  QueryKeyList(u),
		URLRaw:     u.String(),
		ReqHeaders: headerBlock(req.Header),
		ReqBody:    body,
	}, nil
}

// ParseCurl 解析常见形态的 curl 命令（-X/-H/-d/URL 的一部分子集）。
func ParseCurl(cmd string) (Record, error) {
	fields, err := splitCurlFields(cmd)
	if err != nil {
		return Record{}, err
	}
	method := "GET"
	headers := http.Header{}
	var body []byte
	var rawURL string
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "-X", "--request":
			if i+1 >= len(fields) {
				return Record{}, errors.New("curl: -X without value")
			}
			i++
			method = strings.ToUpper(fields[i])
		case "-H", "--header":
			if i+1 >= len(fields) {
				return Record{}, errors.New("curl: -H without value")
			}
			i++
			k, v, ok := strings.Cut(fields[i], ":")
			if !ok {
				return Record{}, fmt.Errorf("curl: bad header %q", fields[i])
			}
			headers.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		case "-d", "--data", "--data-raw", "--data-binary":
			if i+1 >= len(fields) {
				return Record{}, errors.New("curl: -d without value")
			}
			i++
			body = []byte(fields[i])
			if method == "GET" {
				method = "POST"
			}
		default:
			if strings.HasPrefix(fields[i], "http://") || strings.HasPrefix(fields[i], "https://") {
				rawURL = fields[i]
			}
		}
	}
	if rawURL == "" {
		return Record{}, errors.New("curl: no url found")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return Record{}, fmt.Errorf("parse url %q: %w", rawURL, err)
	}
	return Record{
		Method:     method,
		Scheme:     u.Scheme,
		HostKey:    HostKey(u),
		Path:       u.Path,
		QueryKeys:  QueryKeyList(u),
		URLRaw:     u.String(),
		ReqHeaders: headerBlock(headers),
		ReqBody:    body,
	}, nil
}

func headerBlock(h http.Header) string {
	var sb strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			sb.WriteString(k)
			sb.WriteString(": ")
			sb.WriteString(v)
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

// splitCurlFields 做最小化的 shell 分词，支持单双引号。
func splitCurlFields(cmd string) ([]string, error) {
	var out []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	flushed := false
	flush := func() {
		if flushed || cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
			flushed = false
		}
	}
	for _, r := range cmd {
		switch {
		case r == '\'' && !inDouble:
			inSingle = !inSingle
			flushed = true
		case r == '"' && !inSingle:
			inDouble = !inDouble
			flushed = true
		case (r == ' ' || r == '\t') && !inSingle && !inDouble:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("curl: unbalanced quotes")
	}
	flush()
	if len(out) > 0 && out[0] == "curl" {
		out = out[1:]
	}
	return out, nil
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/httpreq -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/httpreq/parse.go internal/httpreq/parse_test.go
git commit -m "feat(m1): parse raw http request and curl command into record"
```

---

### Task 5: 入库与去重合并

**Files:**
- Create: `internal/store/request.go`
- Test: `internal/store/request_test.go`

**Interfaces:**
- Consumes: `httpreq.Record`、`store.Open`、`store.Migrate`
- Produces:
  - `store.EnsureRun(db *sql.DB, seedKind, seedValue string) (int64, error)`
  - `store.InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (id int64, merged bool, err error)`

- [ ] **Step 1: 写失败的测试**

```go
package store

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

func TestInsertOrMergeRequestMergesDuplicates(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := httpreq.Record{Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a", URLRaw: "http://example.com/a"}
	firstID, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/1.txt")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	secondID, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/2.txt")
	if err != nil {
		t.Fatalf("insert2: %v", err)
	}
	if !merged {
		t.Fatal("second insert must merge")
	}
	if firstID != secondID {
		t.Fatalf("ids differ: %d vs %d", firstID, secondID)
	}
	var hits int
	if err := db.QueryRow(`SELECT hit_count FROM request WHERE id=?`, firstID).Scan(&hits); err != nil {
		t.Fatalf("query: %v", err)
	}
	if hits != 2 {
		t.Fatalf("hit_count = %d, want 2", hits)
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/store -run TestInsertOrMergeRequest -v`
Expected: FAIL，报 `undefined: EnsureRun`

- [ ] **Step 3: 写最小实现**

`internal/store/request.go`：

```go
package store

import (
	"database/sql"
	"fmt"
	"net/url"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

func now() string { return time.Now().UTC().Format(time.RFC3339) }

// EnsureRun 创建一个采集批次并返回其 ID。
func EnsureRun(db *sql.DB, seedKind, seedValue string) (int64, error) {
	res, err := db.Exec(
		`INSERT INTO run(seed_kind, seed_value, started_at) VALUES(?,?,?)`,
		seedKind, seedValue, now(),
	)
	if err != nil {
		return 0, fmt.Errorf("insert run: %w", err)
	}
	return res.LastInsertId()
}

// InsertOrMergeRequest 按 dedup_key 合并同一请求；合并时累加命中次数并刷新 last_seen。
// dedup 必须用 CanonicalURL 从 URLRaw 重算：只用 Scheme/HostKey/Path 拼会丢掉 query，
// 于是 ?a=1 与 ?b=2 会被合并成同一条记录——这正是 T3 那轮规范化要防的静默合并。
func InsertOrMergeRequest(db *sql.DB, runID int64, source string, rec httpreq.Record, rawRef string) (int64, bool, error) {
	u, err := url.Parse(rec.URLRaw)
	if err != nil {
		return 0, false, fmt.Errorf("parse url_raw %q: %w", rec.URLRaw, err)
	}
	dedup := httpreq.DedupKey(rec.Method, httpreq.CanonicalURL(u), rec.ReqBody)
	var existing int64
	err := db.QueryRow(`SELECT id FROM request WHERE run_id=? AND dedup_key=?`, runID, dedup).Scan(&existing)
	switch {
	case err == nil:
		if _, err := db.Exec(
			`UPDATE request SET hit_count = hit_count + 1, last_seen=?, raw_ref=? WHERE id=?`,
			now(), rawRef, existing,
		); err != nil {
			return 0, false, fmt.Errorf("update merged request: %w", err)
		}
		return existing, true, nil
	case err != sql.ErrNoRows:
		return 0, false, fmt.Errorf("query dedup: %w", err)
	}
	res, err := db.Exec(
		`INSERT INTO request(run_id, source, method, scheme, host_key, path, query_keys, url_raw,
		        req_headers, req_body, resp_status, resp_headers, resp_body,
		        dedup_key, hit_count, first_seen, last_seen, raw_ref)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)`,
		runID, source, rec.Method, rec.Scheme, rec.HostKey, rec.Path, rec.QueryKeys, rec.URLRaw,
		rec.ReqHeaders, rec.ReqBody, rec.RespStatus, rec.RespHeaders, rec.RespBody,
		dedup, now(), now(), rawRef,
	)
	if err != nil {
		return 0, false, fmt.Errorf("insert request: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, false, fmt.Errorf("last insert id: %w", err)
	}
	return id, false, nil
}

// 注意：不存在"从字段拼 canonical URL"的捷径——query 必须参与去重，
// 因此一律走 url.Parse(rec.URLRaw) + httpreq.CanonicalURL。
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/store -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/store/request.go internal/store/request_test.go
git commit -m "feat(m1): insert or merge request by dedup key with hit counting"
```

---

### Task 6: 分析器注册表、内置敏感信息分析器与执行管道

**Files:**
- Create: `internal/analyzer/registry.go`
- Create: `internal/analyzer/secret.go`
- Create: `internal/pipeline/run.go`
- Test: `internal/analyzer/secret_test.go`

**Interfaces:**
- Consumes: `httpreq.Record`、`store.*`
- Produces:
  - `type Result struct { Analyzer, Title, Severity, Detail string; Confidence int }`
  - `type Analyzer interface { Name() string; Analyze(rec httpreq.Record) []Result }`
  - `analyzer.NewRegistry(as ...Analyzer) *Registry`；`(*Registry).All() []Analyzer`；`(*Registry).Get(name string) (Analyzer, bool)`
  - `analyzer.NewSecretAnalyzer() Analyzer`
  - `pipeline.RunOne(db *sql.DB, reg *analyzer.Registry, requestID int64, analyzerName string) ([]Result, error)`

- [ ] **Step 1: 写失败的测试**

```go
package analyzer

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

func TestSecretAnalyzerDetectsPrivateKey(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		RespBody: []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"),
	}
	got := a.Analyze(rec)
	if len(got) == 0 {
		t.Fatal("want at least one result")
	}
	if got[0].Analyzer != "secret" || got[0].Severity != "High" {
		t.Fatalf("unexpected result: %+v", got[0])
	}
}

func TestSecretAnalyzerIgnoresCleanResponse(t *testing.T) {
	a := NewSecretAnalyzer()
	if got := a.Analyze(httpreq.Record{RespBody: []byte("<html>hello</html>")}); len(got) != 0 {
		t.Fatalf("want no result, got %+v", got)
	}
}

func TestRegistryGetUnknownReturnsFalse(t *testing.T) {
	reg := NewRegistry(NewSecretAnalyzer())
	if _, ok := reg.Get("nope"); ok {
		t.Fatal("want false for unknown analyzer")
	}
	if _, ok := reg.Get("secret"); !ok {
		t.Fatal("want true for known analyzer")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/analyzer -v`
Expected: FAIL，报 `undefined: NewSecretAnalyzer`

- [ ] **Step 3: 写最小实现**

`internal/analyzer/registry.go`：

```go
package analyzer

import "github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"

// Result 是一条分析结论。
type Result struct {
	Analyzer   string
	Title      string
	Severity   string
	Confidence int
	Detail     string
}

// Analyzer 吃一条请求记录，吐零到多条结论。
type Analyzer interface {
	Name() string
	Analyze(rec httpreq.Record) []Result
}

type Registry struct {
	items map[string]Analyzer
	order []string
}

func NewRegistry(as ...Analyzer) *Registry {
	r := &Registry{items: make(map[string]Analyzer, len(as))}
	for _, a := range as {
		r.items[a.Name()] = a
		r.order = append(r.order, a.Name())
	}
	return r
}

func (r *Registry) All() []Analyzer {
	out := make([]Analyzer, 0, len(r.order))
	for _, n := range r.order {
		out = append(out, r.items[n])
	}
	return out
}

func (r *Registry) Get(name string) (Analyzer, bool) {
	a, ok := r.items[name]
	return a, ok
}
```

`internal/analyzer/secret.go`：

```go
package analyzer

import (
	"regexp"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

type secretAnalyzer struct {
	patterns []*regexp.Regexp
}

func NewSecretAnalyzer() Analyzer {
	return &secretAnalyzer{patterns: []*regexp.Regexp{
		regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)aws_access_key_id\s*[:=]\s*[A-Z0-9]{16,}`),
		regexp.MustCompile(`(?i)password\s*[:=]\s*["']?[^\s"']{6,}`),
	}}
}

func (s *secretAnalyzer) Name() string { return "secret" }

func (s *secretAnalyzer) Analyze(rec httpreq.Record) []Result {
	var out []Result
	for _, p := range s.patterns {
		if p.MatchString(string(rec.RespBody)) || p.MatchString(rec.ReqHeaders) {
			out = append(out, Result{
				Analyzer:   "secret",
				Title:      "响应或请求头中出现疑似凭据",
				Severity:   "High",
				Confidence: 60,
				Detail:     "命中规则：" + p.String(),
			})
			break
		}
	}
	return out
}
```

`internal/pipeline/run.go`：

```go
package pipeline

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// RunOne 对单条请求跑一个分析器，并把结论写入 finding。
func RunOne(db *sql.DB, reg *analyzer.Registry, requestID int64, analyzerName string) ([]analyzer.Result, error) {
	a, ok := reg.Get(analyzerName)
	if !ok {
		return nil, fmt.Errorf("unknown analyzer %q", analyzerName)
	}
	rec, runID, err := loadRecord(db, requestID)
	if err != nil {
		return nil, err
	}
	results := safeAnalyze(a, rec)
	for _, r := range results {
		ts := time.Now().UTC().Format(time.RFC3339)
		if _, err := db.Exec(
			`INSERT INTO finding(run_id, request_id, analyzer, title, verdict, confidence, severity, detail, created_at, updated_at)
			 VALUES(?,?,?,?,?,?,?,?,?,?)`,
			runID, requestID, r.Analyzer, r.Title, "suspected", r.Confidence, r.Severity, r.Detail, ts, ts,
		); err != nil {
			return nil, fmt.Errorf("insert finding: %w", err)
		}
	}
	return results, nil
}

// safeAnalyze 隔离单个分析器的 panic，避免拖垮进程。
func safeAnalyze(a analyzer.Analyzer, rec httpreq.Record) (out []analyzer.Result) {
	defer func() {
		if r := recover(); r != nil {
			out = []analyzer.Result{{
				Analyzer:   a.Name(),
				Title:      "分析器内部错误",
				Severity:   "Info",
				Confidence: 0,
				Detail:     fmt.Sprintf("panic: %v", r),
			}}
		}
	}()
	return a.Analyze(rec)
}

func loadRecord(db *sql.DB, id int64) (httpreq.Record, int64, error) {
	var (
		rec   httpreq.Record
		runID int64
	)
	err := db.QueryRow(
		`SELECT run_id, method, scheme, host_key, path, query_keys, url_raw,
		        req_headers, req_body, resp_status, resp_headers, resp_body
		 FROM request WHERE id=?`, id,
	).Scan(&runID, &rec.Method, &rec.Scheme, &rec.HostKey, &rec.Path, &rec.QueryKeys, &rec.URLRaw,
		&rec.ReqHeaders, &rec.ReqBody, &rec.RespStatus, &rec.RespHeaders, &rec.RespBody)
	if err != nil {
		return httpreq.Record{}, 0, fmt.Errorf("load request %d: %w", id, err)
	}
	return rec, runID, nil
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/analyzer ./internal/pipeline -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/analyzer internal/pipeline
git commit -m "feat(m1): analyzer registry, secret analyzer and panic-isolated pipeline"
```

---

### Task 7: HTTP API 与内嵌多页前端

**Files:**
- Create: `internal/httpapi/server.go`
- Create: `internal/httpapi/static/index.html`
- Create: `internal/httpapi/static/requests.html`
- Create: `internal/httpapi/static/findings.html`
- Test: `internal/httpapi/server_test.go`

**Interfaces:**
- Consumes: `*sql.DB`、`*analyzer.Registry`、`store.*`、`pipeline.RunOne`
- Produces: `httpapi.New(db *sql.DB, reg *analyzer.Registry) *http.Server`；路由见下

- [ ] **Step 1: 写失败的测试**

```go
package httpapi

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

func newTestDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestImportEndpointCreatesRequest(t *testing.T) {
	db := newTestDB(t)
	srv := New(db, analyzer.NewRegistry(analyzer.NewSecretAnalyzer()))
	body := `{"raw":"GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n"}`
	req := httptest.NewRequest(http.MethodPost, "/api/import", strings.NewReader(body))
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"request_id"`) {
		t.Fatalf("unexpected body: %s", rec.Body.String())
	}
}

func TestIndexPageIsServed(t *testing.T) {
	db := newTestDB(t)
	srv := New(db, analyzer.NewRegistry())
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "<html") {
		t.Fatal("want html page")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/httpapi -v`
Expected: FAIL，报 `undefined: New`

- [ ] **Step 3: 写最小实现**

`internal/httpapi/server.go`：

```go
package httpapi

import (
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

//go:embed static/*.html
var staticFS embed.FS

type Server struct {
	db     *sql.DB
	reg    *analyzer.Registry
	Handler http.Handler
}

func New(db *sql.DB, reg *analyzer.Registry) *Server {
	s := &Server{db: db, reg: reg}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/import", s.handleImport)
	mux.HandleFunc("/api/analyze", s.handleAnalyze)
	mux.HandleFunc("/api/requests", s.handleRequests)
	mux.HandleFunc("/api/findings", s.handleFindings)
	mux.Handle("/", http.FileServer(http.FS(staticFS)))
	s.Handler = mux
	return s
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in struct {
		Raw     string `json:"raw"`
		Source  string `json:"source"`
		SeedVal string `json:"seed_value"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	rec, err := httpreq.ParseRaw(in.Raw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "parse raw: "+err.Error())
		return
	}
	source := in.Source
	if source == "" {
		source = "import"
	}
	runID, err := store.EnsureRun(s.db, "url", in.SeedVal)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	id, merged, err := store.InsertOrMergeRequest(s.db, runID, source, rec, "inline")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"request_id": id, "run_id": runID, "merged": merged})
}

func (s *Server) handleAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "POST only")
		return
	}
	var in struct {
		RequestID int64  `json:"request_id"`
		Analyzer  string `json:"analyzer"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	results, err := pipeline.RunOne(s.db, s.reg, in.RequestID, in.Analyzer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]any{"count": len(results), "results": results})
}

func (s *Server) handleRequests(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(
		`SELECT id, method, host_key, path, resp_status, hit_count, last_seen
		 FROM request ORDER BY id DESC LIMIT 200`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, status, hits int64
		var method, host, path, last string
		if err := rows.Scan(&id, &method, &host, &path, &status, &hits, &last); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, map[string]any{
			"id": id, "method": method, "host": host, "path": path,
			"status": status, "hits": hits, "last_seen": last,
		})
	}
	writeJSON(w, map[string]any{"items": out})
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query(
		`SELECT f.id, f.request_id, f.analyzer, f.title, f.severity, f.verdict, f.confidence
		 FROM finding f ORDER BY f.id DESC LIMIT 200`)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, reqID, conf int64
		var an, title, sev, verdict string
		if err := rows.Scan(&id, &reqID, &an, &title, &sev, &verdict, &conf); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		out = append(out, map[string]any{
			"id": id, "request_id": reqID, "analyzer": an, "title": title,
			"severity": sev, "verdict": verdict, "confidence": conf,
		})
	}
	writeJSON(w, map[string]any{"items": out})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		fmt.Fprintf(w, `{"error":"encode failed"}`)
	}
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
```

静态页（`static/index.html`，其余两页同构，只换标题与 fetch 路径）：

```html
<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Vuln-Harvest</title>
<style>body{font:14px system-ui;margin:24px}a{color:#06c}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ddd;padding:6px;text-align:left}</style>
</head>
<body>
<h1>Vuln-Harvest</h1>
<nav><a href="/">首页</a> · <a href="/static/requests.html">请求</a> · <a href="/static/findings.html">发现</a></nav>
<h2>导入原始 HTTP 包</h2>
<textarea id="raw" rows="12" style="width:100%;font-family:ui-monospace"></textarea>
<button id="go">导入</button><pre id="out"></pre>
<script>
document.getElementById('go').onclick = async () => {
  const raw = document.getElementById('raw').value;
  const res = await fetch('/api/import', {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({raw})});
  document.getElementById('out').textContent = await res.text();
};
</script>
</body></html>
```

`static/requests.html` 与 `static/findings.html` 用 `fetch('/api/requests')` / `fetch('/api/findings')` 渲染表格，结构与上面同构。

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/httpapi -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/httpapi
git commit -m "feat(m1): http api with embedded multi-page html ui"
```

---

### Task 8: Markdown 报告导出

**Files:**
- Create: `internal/report/markdown.go`
- Test: `internal/report/markdown_test.go`

**Interfaces:**
- Consumes: `*sql.DB`
- Produces: `report.ExportMarkdown(db *sql.DB, runID int64) (string, error)`

- [ ] **Step 1: 写失败的测试**

```go
package report

import (
	"database/sql"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

func newTestDBWithFixture(t *testing.T) *sql.DB {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	runID, err := store.EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := httpreq.Record{Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a", URLRaw: "http://example.com/a"}
	if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	return db
}

func TestExportMarkdownContainsSections(t *testing.T) {
	db := newTestDBWithFixture(t)
	md, err := ExportMarkdown(db, 1)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	for _, want := range []string{"# 渗透测试报告", "## 资产概览", "## 发现清单", "example.com"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestExportMarkdownNeverClaimsCleanupDone(t *testing.T) {
	db := newTestDBWithFixture(t)
	md, err := ExportMarkdown(db, 1)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if strings.Contains(md, "应该已") {
		t.Fatal("forbidden vague wording in report")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/report -v`
Expected: FAIL，报 `undefined: ExportMarkdown`

- [ ] **Step 3: 写最小实现**

`internal/report/markdown.go`：

```go
package report

import (
	"database/sql"
	"fmt"
	"strings"
)

// ExportMarkdown 生成 run 维度的 Markdown 报告。
func ExportMarkdown(db *sql.DB, runID int64) (string, error) {
	var sb strings.Builder
	sb.WriteString("# 渗透测试报告\n\n")
	sb.WriteString("## 资产概览\n\n")
	sb.WriteString("| 主机 | 请求数 |\n|---|---|\n")
	rows, err := db.Query(
		`SELECT host_key, COUNT(*) FROM request WHERE run_id=? GROUP BY host_key ORDER BY host_key`, runID)
	if err != nil {
		return "", fmt.Errorf("query hosts: %w", err)
	}
	for rows.Next() {
		var host string
		var n int
		if err := rows.Scan(&host, &n); err != nil {
			rows.Close()
			return "", fmt.Errorf("scan host: %w", err)
		}
		fmt.Fprintf(&sb, "| %s | %d |\n", host, n)
	}
	rows.Close()

	sb.WriteString("\n## 发现清单\n\n")
	sb.WriteString("| 严重度 | 标题 | 结论 | 分析器 |\n|---|---|---|---|\n")
	frows, err := db.Query(
		`SELECT severity, title, verdict, analyzer FROM finding WHERE run_id=? ORDER BY id`, runID)
	if err != nil {
		return "", fmt.Errorf("query findings: %w", err)
	}
	defer frows.Close()
	any := false
	for frows.Next() {
		var sev, title, verdict, an string
		if err := frows.Scan(&sev, &title, &verdict, &an); err != nil {
			return "", fmt.Errorf("scan finding: %w", err)
		}
		any = true
		fmt.Fprintf(&sb, "| %s | %s | %s | %s |\n", sev, title, verdict, an)
	}
	if !any {
		sb.WriteString("| - | 无 | - | - |\n")
	}
	return sb.String(), nil
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/report -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/report
git commit -m "feat(m1): markdown report export by run"
```

---

### Task 9: 清空模块（按范围 + 全清 + 可验证输出）

**Files:**
- Create: `internal/store/purge.go`
- Test: `internal/store/purge_test.go`

**Interfaces:**
- Consumes: `*sql.DB`、数据目录路径
- Produces:
  - `type PurgeReport struct { DeletedRows map[string]int64; FreedBytes int64; RemainingRows int64; LeftoverFiles int }`
  - `store.PurgeRun(db *sql.DB, runID int64) (PurgeReport, error)`
  - `store.PurgeAll(db *sql.DB, rawDir string) (PurgeReport, error)`

- [ ] **Step 1: 写失败的测试**

```go
package store

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

func sampleRec(path string) httpreq.Record {
	return httpreq.Record{Method: "GET", Scheme: "http", HostKey: "example.com", Path: path, URLRaw: "http://example.com" + path}
}

func TestPurgeRunRemovesOnlyThatRun(t *testing.T) {
	db := openTestDB(t)
	r1, _ := EnsureRun(db, "url", "a")
	r2, _ := EnsureRun(db, "url", "b")
	if _, _, err := InsertOrMergeRequest(db, r1, "import", sampleRec("/a"), "x"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := InsertOrMergeRequest(db, r2, "import", sampleRec("/b"), "y"); err != nil {
		t.Fatal(err)
	}
	rep, err := PurgeRun(db, r1)
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if rep.DeletedRows["request"] != 1 {
		t.Fatalf("deleted rows = %v", rep.DeletedRows)
	}
	var left int
	if err := db.QueryRow(`SELECT COUNT(*) FROM request WHERE run_id=?`, r2).Scan(&left); err != nil {
		t.Fatal(err)
	}
	if left != 1 {
		t.Fatalf("other run must survive, got %d", left)
	}
}

func TestPurgeAllEmptiesEverything(t *testing.T) {
	db := openTestDB(t)
	r1, _ := EnsureRun(db, "url", "a")
	if _, _, err := InsertOrMergeRequest(db, r1, "import", sampleRec("/a"), "x"); err != nil {
		t.Fatal(err)
	}
	rep, err := PurgeAll(db, t.TempDir())
	if err != nil {
		t.Fatalf("purge all: %v", err)
	}
	if rep.RemainingRows != 0 {
		t.Fatalf("remaining = %d", rep.RemainingRows)
	}
}
```

（测试辅助 `sampleRec(path string) httpreq.Record` 定义在 `purge_test.go` 内。）

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/store -run Purge -v`
Expected: FAIL，报 `undefined: PurgeRun`

- [ ] **Step 3: 写最小实现**

`internal/store/purge.go`：

```go
package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
)

// PurgeReport 是清空动作的核对结果。
// 要求：不得使用"应该已清除"这类措辞，只用数字说话。
type PurgeReport struct {
	DeletedRows   map[string]int64
	FreedBytes    int64
	RemainingRows int64
	LeftoverFiles int
}

// PurgeRun 删除单个 run 及其级联数据。
func PurgeRun(db *sql.DB, runID int64) (PurgeReport, error) {
	rep := PurgeReport{DeletedRows: map[string]int64{}}
	for _, t := range []string{"finding", "request", "run"} {
		var q string
		switch t {
		case "finding":
			q = `DELETE FROM finding WHERE run_id=?`
		case "request":
			q = `DELETE FROM request WHERE run_id=?`
		case "run":
			q = `DELETE FROM run WHERE id=?`
		}
		res, err := db.Exec(q, runID)
		if err != nil {
			return rep, fmt.Errorf("purge %s: %w", t, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return rep, fmt.Errorf("rows affected %s: %w", t, err)
		}
		rep.DeletedRows[t] = n
	}
	if err := compact(db); err != nil {
		return rep, err
	}
	rows, bytes, err := measure(db)
	if err != nil {
		return rep, err
	}
	rep.RemainingRows, rep.FreedBytes = rows, bytes
	return rep, nil
}

// PurgeAll 清空全部数据并删除原始留档目录。
func PurgeAll(db *sql.DB, rawDir string) (PurgeReport, error) {
	rep := PurgeReport{DeletedRows: map[string]int64{}}
	_, beforeBytes, err := measure(db)
	if err != nil {
		return rep, err
	}
	for _, t := range []string{"finding_event", "finding", "request", "run"} {
		res, err := db.Exec(`DELETE FROM ` + t)
		if err != nil {
			return rep, fmt.Errorf("purge %s: %w", t, err)
		}
		n, _ := res.RowsAffected()
		rep.DeletedRows[t] = n
	}
	if rawDir != "" {
		left, err := removeDirContents(rawDir)
		if err != nil {
			return rep, err
		}
		rep.LeftoverFiles = left
	}
	if err := compact(db); err != nil {
		return rep, err
	}
	rows, afterBytes, err := measure(db)
	if err != nil {
		return rep, err
	}
	rep.RemainingRows = rows
	if delta := beforeBytes - afterBytes; delta > 0 {
		rep.FreedBytes = delta
	}
	return rep, nil
}

// compact 做 WAL 截断与 VACUUM，配合 secure_delete 让已删内容被覆写。
func compact(db *sql.DB) error {
	if _, err := db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return fmt.Errorf("wal checkpoint: %w", err)
	}
	if _, err := db.Exec(`VACUUM`); err != nil {
		return fmt.Errorf("vacuum: %w", err)
	}
	return nil
}

func measure(db *sql.DB) (rows int64, bytes int64, err error) {
	for _, t := range []string{"request", "finding"} {
		var n int64
		if err := db.QueryRow(`SELECT COUNT(*) FROM ` + t).Scan(&n); err != nil {
			return 0, 0, fmt.Errorf("count %s: %w", t, err)
		}
		rows += n
	}
	var pageCount, pageSize int64
	if err := db.QueryRow(`PRAGMA page_count`).Scan(&pageCount); err != nil {
		return 0, 0, err
	}
	if err := db.QueryRow(`PRAGMA page_size`).Scan(&pageSize); err != nil {
		return 0, 0, err
	}
	return rows, pageCount * pageSize, nil
}

func removeDirContents(dir string) (leftover int, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("read raw dir: %w", err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return 0, fmt.Errorf("remove %s: %w", e.Name(), err)
		}
	}
	remain, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	return len(remain), nil
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/store -v`
Expected: PASS

- [ ] **Step 5: 提交**

```powershell
git add internal/store/purge.go internal/store/purge_test.go
git commit -m "feat(m1): verifiable purge by run and full wipe with vacuum and checkpoint"
```

---

### Task 10: MCP stdio 服务（三个工具完整实现）

**Files:**
- Create: `internal/mcp/server.go`
- Create: `internal/mcp/protocol.go`
- Test: `internal/mcp/server_test.go`

**Interfaces:**
- Consumes: `*sql.DB`、`*analyzer.Registry`
- Produces: `mcp.Serve(r io.Reader, w io.Writer, deps Deps) error`；`type Deps struct { DB *sql.DB; Reg *analyzer.Registry }`；`tools/call` 支持 `query_requests` / `query_findings` / `analyze_run` 三个工具的真实实现

- [ ] **Step 1: 写失败的测试**

```go
package mcp

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

func TestServeHandlesInitializeAndToolsList(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n")
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in+"\n"), &out, Deps{}); err != nil {
		t.Fatalf("serve: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 responses, got %d: %s", len(lines), out.String())
	}
	var resp struct {
		Result struct {
			Tools []struct{ Name string } `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Result.Tools) != 3 {
		t.Fatalf("want 3 tools, got %d", len(resp.Result.Tools))
	}
}

func TestServeRejectsUnknownMethod(t *testing.T) {
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"nope"}` + "\n")
	if err := Serve(in, &out, Deps{}); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(out.String(), `"error"`) {
		t.Fatalf("want error response, got %s", out.String())
	}
}

func newDeps(t *testing.T) Deps {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "vh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	if err := store.Migrate(db); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	runID, err := store.EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := httpreq.Record{
		Method: "GET", Scheme: "http", HostKey: "example.com", Path: "/a",
		URLRaw:   "http://example.com/a",
		RespBody: []byte("-----BEGIN RSA PRIVATE KEY-----"),
	}
	if _, _, err := store.InsertOrMergeRequest(db, runID, "import", rec, "inline"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	return Deps{DB: db, Reg: analyzer.NewRegistry(analyzer.NewSecretAnalyzer())}
}

func TestToolsCallQueryRequestsReturnsStoredHost(t *testing.T) {
	deps := newDeps(t)
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_requests","arguments":{"limit":10}}}` + "\n")
	if err := Serve(in, &out, deps); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(out.String(), "example.com") {
		t.Fatalf("want stored host in result, got %s", out.String())
	}
}

func TestToolsCallAnalyzeRunProducesFinding(t *testing.T) {
	deps := newDeps(t)
	var out bytes.Buffer
	in := strings.NewReader(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"analyze_run","arguments":{"request_id":1,"analyzer":"secret"}}}` + "\n")
	if err := Serve(in, &out, deps); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if strings.Contains(out.String(), `"error"`) {
		t.Fatalf("unexpected error response: %s", out.String())
	}
	var n int
	if err := deps.DB.QueryRow(`SELECT COUNT(*) FROM finding`).Scan(&n); err != nil {
		t.Fatalf("count findings: %v", err)
	}
	if n == 0 {
		t.Fatal("want at least one finding after analyze_run")
	}
}
```

- [ ] **Step 2: 运行测试确认失败**

Run: `go test ./internal/mcp -v`
Expected: FAIL，报 `undefined: Serve`

- [ ] **Step 3: 写最小实现**

`internal/mcp/protocol.go`：

```go
package mcp

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}
```

（需 `import "encoding/json"`。）

`internal/mcp/server.go`：

```go
package mcp

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"

	"github.com/Blue-Seventeen/vuln-harvest/internal/analyzer"
	"github.com/Blue-Seventeen/vuln-harvest/internal/pipeline"
)

type Deps struct {
	DB  *sql.DB
	Reg *analyzer.Registry
}

var toolList = []map[string]any{
	{"name": "query_requests", "description": "列出最近的请求记录", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "analyze_run", "description": "对一条请求执行指定分析器", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"request_id": map[string]any{"type": "integer"}, "analyzer": map[string]any{"type": "string"}}, "required": []string{"request_id", "analyzer"}}},
	{"name": "query_findings", "description": "列出最近的发现", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
}

// Serve 在给定流上跑 MCP stdio 主循环（M1 只支持 stdio）。
func Serve(r io.Reader, w io.Writer, deps Deps) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			if err := enc.Encode(errResp(nil, -32700, "parse error")); err != nil {
				return err
			}
			continue
		}
		resp, err := handle(req, deps)
		if err != nil {
			return err
		}
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return sc.Err()
}

func handle(req request, deps Deps) (any, error) {
	switch req.Method {
	case "initialize":
		return okResp(req.ID, map[string]any{
			"protocolVersion": "2024-11-05",
			"serverInfo":      map[string]any{"name": "vuln-harvest", "version": "0.1.0-m1"},
			"capabilities":    map[string]any{"tools": map[string]any{}},
		}), nil
	case "tools/list":
		return okResp(req.ID, map[string]any{"tools": toolList}), nil
	case "tools/call":
		return toolsCall(req, deps)
	default:
		return errResp(req.ID, -32601, fmt.Sprintf("unknown method %q", req.Method)), nil
	}
}

func toolsCall(req request, deps Deps) (any, error) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return errResp(req.ID, -32602, "bad params"), nil
	}
	if deps.DB == nil {
		return errResp(req.ID, -32603, "server has no store"), nil
	}
	switch p.Name {
	case "query_requests":
		rows, err := queryRequests(deps.DB, limitFrom(p.Arguments))
		if err != nil {
			return errResp(req.ID, -32603, err.Error()), nil
		}
		return okResp(req.ID, textResult(rows)), nil
	case "query_findings":
		rows, err := queryFindings(deps.DB, limitFrom(p.Arguments))
		if err != nil {
			return errResp(req.ID, -32603, err.Error()), nil
		}
		return okResp(req.ID, textResult(rows)), nil
	case "analyze_run":
		var a struct {
			RequestID int64  `json:"request_id"`
			Analyzer  string `json:"analyzer"`
		}
		if err := json.Unmarshal(p.Arguments, &a); err != nil {
			return errResp(req.ID, -32602, "bad arguments"), nil
		}
		if deps.Reg == nil {
			return errResp(req.ID, -32603, "server has no analyzer registry"), nil
		}
		results, err := pipeline.RunOne(deps.DB, deps.Reg, a.RequestID, a.Analyzer)
		if err != nil {
			return errResp(req.ID, -32603, err.Error()), nil
		}
		return okResp(req.ID, textResult(results)), nil
	default:
		return errResp(req.ID, -32602, "unknown tool "+p.Name), nil
	}
}

func limitFrom(args json.RawMessage) int {
	const def, max = 50, 500
	if len(args) == 0 {
		return def
	}
	var a struct {
		Limit int `json:"limit"`
	}
	if err := json.Unmarshal(args, &a); err != nil || a.Limit <= 0 {
		return def
	}
	if a.Limit > max {
		return max
	}
	return a.Limit
}

func queryRequests(db *sql.DB, limit int) ([]map[string]any, error) {
	rows, err := db.Query(
		`SELECT id, method, host_key, path, resp_status, hit_count FROM request ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query requests: %w", err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, status, hits int64
		var method, host, path string
		if err := rows.Scan(&id, &method, &host, &path, &status, &hits); err != nil {
			return nil, fmt.Errorf("scan request: %w", err)
		}
		out = append(out, map[string]any{
			"id": id, "method": method, "host_key": host, "path": path, "status": status, "hits": hits,
		})
	}
	return out, rows.Err()
}

func queryFindings(db *sql.DB, limit int) ([]map[string]any, error) {
	rows, err := db.Query(
		`SELECT id, request_id, analyzer, title, severity, verdict FROM finding ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query findings: %w", err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, reqID int64
		var an, title, sev, verdict string
		if err := rows.Scan(&id, &reqID, &an, &title, &sev, &verdict); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		out = append(out, map[string]any{
			"id": id, "request_id": reqID, "analyzer": an, "title": title, "severity": sev, "verdict": verdict,
		})
	}
	return out, rows.Err()
}

func textResult(v any) map[string]any {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		b = []byte(`{"error":"encode failed"}`)
	}
	return map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}}
}

func okResp(id any, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func errResp(id any, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}}
}
```

- [ ] **Step 4: 运行测试确认通过**

Run: `go test ./internal/mcp -v`
Expected: PASS

- [ ] **Step 5: 全量测试与提交**

```powershell
go build -o vhk.exe ./cmd/vhk
go test ./... -count=1
git add internal/mcp
git commit -m "feat(m1): mcp stdio server with query_requests query_findings and analyze_run tools"
```

---

## 计划自审

**1. spec 覆盖**

| spec 章节 | 对应任务 |
|---|---|
| §1 三输入一条管线 | T3/T4/T5 建立请求记录与入库；插件与主动输入留 M2 |
| §2 请求为中心 | T3/T5 |
| §3 四层结构 | T2 数据层、T6 能力层+执行层、T7 入口层 |
| §4 D2/D3/D10 | T1 单二进制、T2 SQLite、T7 多页 HTML |
| §5 v0.1 范围 5/6 两项 | T7 界面、T8 报告 |
| §6 失败路径 | T4 解析报错、T6 panic 隔离、T9 数字核对 |
| §8 三个必定点（含第 4 条） | T3（host_key/dedup）、T2（run_id 归属）、版本匹配器留 M2 |
| §9 MCP 暴露面 | T10 实现 3 个，其余 4 个留 M2 |
| §13 C1–C10 | C1→T2 schema、C2→T5、C3→M2、C4→T2 表+T7 展示、C5→T8、C6→T10、C7→T7、C8→T1、C9/C10→M2 |
| §14 清空 | T9 |

**缺口（有意留到 M2）**：知识库文件形态与索引（C3）、外部工具适配器（C10）、版本区间匹配器、资产/参数视图、报告的证据章节。

**2. 占位符扫描**：无占位符。T10 的三个 MCP 工具均为真实实现（查询走 SQL、执行走 `pipeline.RunOne`），并有断言到数据库的测试覆盖；原计划的 "not implemented" 桩已按评审意见删除。

**3. 类型一致性核对**：`httpreq.Record` 字段在各任务中一致；`store.InsertOrMergeRequest` 签名 T5 定义、T9 测试使用一致；`analyzer.Result` T6 定义、T8 报告取用一致；`PurgeReport` T9 定义与测试一致。

## 后续里程碑（各自单独出计划）

- **M2**：知识库（YAML 为准 + SQLite 索引）、外部工具声明式适配器（Runner/Ingestor）、版本区间匹配器、资产与参数视图、主动请求生成
- **M3**：MCP 剩余四工具、报告证据章节、浏览器插件与流量入口、上游跟踪清单
