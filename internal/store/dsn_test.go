package store

import (
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pathShapes 是评审点名的五种 Windows 路径形态里可以在临时目录里真的建出来的那四种；
// 两种 UNC 形态在 TestOpenExistingHandlesUNCPaths 里现拼。
func pathShapes(t *testing.T) []struct {
	name string
	path string
} {
	t.Helper()
	base := t.TempDir()
	mk := func(dir string) string {
		full := filepath.Join(base, dir)
		if err := os.MkdirAll(full, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", full, err)
		}
		return filepath.Join(full, "vh.db")
	}
	return []struct {
		name string
		path string
	}{
		{"plain", filepath.Join(base, "vh.db")},
		{"space", mk("work dir")},
		{"hash", mk("build #3")},
		{"percent", mk("100%done")},
	}
}

// TestFileURIIsAuthorityFree 直接钉住 DSN 的形状：authority 段必须为空。
//
// `file://server/share/vh.db` 会让 SQLite 把 "server" 当 authority 并报
// `invalid uri authority: server`——而那个路径在 Windows 上表示 `\\server\share\vh.db`。
// 于是 `vhk mcp` 拒绝一个存在且健康的网络共享库，`vhk serve`/`vhk purge` 却接受同一个文件
// （它们的 DSN 不带 `file:` 前缀，不按 URI 解析）。形状对了，authority 就不可能冒出来。
func TestFileURIIsAuthorityFree(t *testing.T) {
	cases := []struct{ name, path string }{
		{"drive", `C:\work\vh.db`},
		{"space", `C:\work dir\vh.db`},
		{"hash", `C:\build #3\vh.db`},
		{"percent", `C:\100%done\vh.db`},
		{"unc", `\\server\share\vh.db`},
		{"unc localhost", `\\localhost\share\vh.db`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dsn, err := fileURI(c.path, "mode=rw")
			if err != nil {
				t.Fatalf("fileURI(%q): %v", c.path, err)
			}
			u, err := url.Parse(dsn)
			if err != nil {
				t.Fatalf("the DSN %q is not parseable as a URI: %v", dsn, err)
			}
			if u.Host != "" {
				t.Fatalf("DSN %q has authority %q; SQLite will reject it as an invalid uri authority", dsn, u.Host)
			}
			if !strings.HasPrefix(u.Path, "/") {
				t.Fatalf("DSN %q has a relative path %q", dsn, u.Path)
			}
			// 百分号转义必须可逆：转出来的路径要能还原成同一个文件（去掉 URI 那个前导斜杠）。
			got := strings.TrimPrefix(filepath.FromSlash(u.Path), `\`)
			if !strings.EqualFold(got, strings.TrimPrefix(c.path, `\`)) {
				t.Fatalf("DSN %q decodes to %q, want %q", dsn, got, c.path)
			}
		})
	}
}

// TestOpenExistingResolvesTheIntendedFile 是"这条连接到底开着哪个文件"的判据：
// 每个路径形态都用 Open 建库（裸路径 DSN，不按 URI 解析），再用 OpenExisting 打开，
// 然后读 PRAGMA database_list 看它落到了哪个文件；同一目录下不存在的文件仍然必须被拒绝。
func TestOpenExistingResolvesTheIntendedFile(t *testing.T) {
	for _, c := range pathShapes(t) {
		c := c
		t.Run(c.name, func(t *testing.T) {
			created, err := Open(c.path)
			if err != nil {
				t.Fatalf("create %q: %v", c.path, err)
			}
			if err := Migrate(created); err != nil {
				created.Close()
				t.Fatalf("migrate: %v", err)
			}
			if err := created.Close(); err != nil {
				t.Fatalf("close: %v", err)
			}

			db, err := OpenExisting(c.path)
			if err != nil {
				t.Fatalf("OpenExisting(%q): %v", c.path, err)
			}
			t.Cleanup(func() { db.Close() })

			var seq int
			var name, resolved string
			if err := db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &resolved); err != nil {
				t.Fatalf("PRAGMA database_list: %v", err)
			}
			if !samePath(resolved, c.path) {
				t.Fatalf("OpenExisting opened %q, want %q", resolved, c.path)
			}
			assertSchema(t, db)

			// 同目录下一个不存在的路径：拒绝，且不创建。
			missing := filepath.Join(filepath.Dir(c.path), "nope.db")
			if db2, err := OpenExisting(missing); err == nil {
				db2.Close()
				t.Fatalf("OpenExisting created a missing database at %q", missing)
			}
			if _, err := os.Stat(missing); !os.IsNotExist(err) {
				t.Fatalf("OpenExisting created %q (stat error: %v)", missing, err)
			}
		})
	}
}

// TestOpenResolvesAPathWithAQuestionMark 钉住 B6：Open 的 DSN 也要走 fileURI。
//
// 以前 Open 拼的是 `路径 + "?" + PRAGMA 串`。SQLite 只在名字以 `file:` 开头时才按 URI 解析，
// 但裸路径里的 `?` 仍然是查询串的起点，于是路径里带 `?` 的目录会把目标截断成**另一个文件**：
// 实测 `…\acme?2026\vh.db` 被打开并迁移进了 `…\acme`。Open 的调用链是 `vhk serve`（建库/
// 迁移）与 `vhk purge`（不可逆删除），静默换掉目标文件是这里最贵的缺陷。
//
// 两半判据，因为 `?` 在 Windows 上不是合法的目录名字符，没法真的建出那个目录：
//   - 编码层：fileURI 必须把路径里的 `?` 转义掉，整条 DSN 里只有一个 `?`（即 query 的起点；
//     路径里那个已经是 %3F）；
//   - 行为层：对一个带 `?` 的路径调 Open，绝**不**许在截断之后的位置留下任何文件。
//     修复前它会成功地建出 `…\acme`（一个数据库文件），修复后它只会报一个找不到目录的错误。
func TestOpenResolvesAPathWithAQuestionMark(t *testing.T) {
	base := t.TempDir()
	dbPath := filepath.Join(base, "acme?2026", "vh.db")

	dsn, err := fileURI(dbPath, pragmaParams)
	if err != nil {
		t.Fatalf("fileURI(%q): %v", dbPath, err)
	}
	if strings.Count(dsn, "?") != 1 {
		t.Fatalf("DSN %q has more than one '?': the path's own '?' was not escaped", dsn)
	}
	if !strings.Contains(dsn, "acme%3F2026") {
		t.Fatalf("DSN %q does not percent-escape the '?' in the path", dsn)
	}
	if !strings.HasSuffix(dsn, "?"+pragmaParams) {
		t.Fatalf("DSN %q does not end with the query %q", dsn, pragmaParams)
	}

	if db, err := Open(dbPath); err == nil {
		db.Close()
		t.Fatalf("Open(%q) succeeded even though the directory does not exist", dbPath)
	}
	// 截断之后的那个文件（`…\acme`）一个字节都不该出现。
	if _, err := os.Stat(filepath.Join(base, "acme")); !os.IsNotExist(err) {
		t.Fatalf("Open created the truncated path %q (stat error: %v)", filepath.Join(base, "acme"), err)
	}

	// 正向对照：同一个库放进一个真实存在的目录（带空格与 `#`）时，Open 打开的确实是它。
	realDir := filepath.Join(base, "build #3")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("mkdir %q: %v", realDir, err)
	}
	realPath := filepath.Join(realDir, "vh.db")
	db, err := Open(realPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", realPath, err)
	}
	if err := Migrate(db); err != nil {
		db.Close()
		t.Fatalf("migrate: %v", err)
	}
	var seq int
	var name, resolved string
	if err := db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &resolved); err != nil {
		db.Close()
		t.Fatalf("PRAGMA database_list: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if !samePath(resolved, realPath) {
		t.Fatalf("Open(%q) opened %q", realPath, resolved)
	}
}

// TestFileURIRejectsRelativePaths 钉住 wave-1 留下的另一件事：fileURI 以前把相对路径当盘根
// （`"vh.db"` → `file:///vh.db`）。从 CLI 今天走不到，但"静默换了目标文件"是这条工具链里
// 最不该有的行为——所以它现在显式报错，并且一个文件都不创建。
func TestFileURIRejectsRelativePaths(t *testing.T) {
	for _, relative := range []string{"vh.db", `data\vh.db`, ".", ""} {
		if _, err := fileURI(relative, "mode=rw"); err == nil {
			t.Errorf("fileURI(%q) accepted a non-absolute path", relative)
		} else if !strings.Contains(err.Error(), "absolute") {
			t.Errorf("fileURI(%q): the error must say the path has to be absolute, got %v", relative, err)
		}
	}
	// 两条打开路径都在碰磁盘之前就拒绝，而且不留文件。
	const probe = "vh-relative-probe.db"
	for name, open := range map[string]func(string) (*sql.DB, error){
		"Open":         Open,
		"OpenExisting": OpenExisting,
	} {
		if db, err := open(probe); err == nil {
			db.Close()
			t.Fatalf("%s(%q) opened a relative path", name, probe)
		}
		if _, err := os.Stat(probe); !os.IsNotExist(err) {
			t.Fatalf("%s(%q) created a file (stat error: %v)", name, probe, err)
		}
	}
}

// TestOpenExistingHandlesUNCPaths 覆盖 Finding 5 的原始症状：网络共享路径。
//
// 判据分两层：
//  1. 一个**不存在**的共享路径必须被拒绝，而且错误不许是 `invalid uri authority`——
//     那说明 DSN 把服务器名当成了 authority（旧写法就是那样）；
//  2. 一个**存在**的 UNC 路径（`\\localhost\<drive>$\...`）必须能打开、能读出我们自己的
//     schema，并且 database_list 指向同一个文件。
//
// 拿不到管理共享时第 2 层跳过（并打印原因），第 1 层照跑——它是这次修复的真正回归点。
func TestOpenExistingHandlesUNCPaths(t *testing.T) {
	for _, unc := range []string{
		`\\server\share\vh.db`,
		`\\localhost\share\vh.db`,
	} {
		unc := unc
		t.Run(unc, func(t *testing.T) {
			db, err := OpenExisting(unc)
			if err == nil {
				db.Close()
				t.Fatalf("OpenExisting(%q) opened a database on a share that does not exist", unc)
			}
			if strings.Contains(err.Error(), "invalid uri authority") {
				t.Fatalf("OpenExisting(%q) failed with an authority error, which is the bug: %v", unc, err)
			}
		})
	}

	// 存在的那一条：把临时目录映射成它自己的 UNC 形态。
	local := filepath.Join(t.TempDir(), "vh.db")
	unc, ok := uncForm(local)
	if !ok {
		t.Skipf("cannot derive a UNC form for %q", local)
	}
	created, err := Open(unc)
	if err != nil {
		t.Skipf("the machine has no admin share for %q (%v); the authority check above still ran", unc, err)
	}
	if err := Migrate(created); err != nil {
		created.Close()
		t.Skipf("cannot migrate through the UNC path %q: %v", unc, err)
	}
	if err := created.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	db, err := OpenExisting(unc)
	if err != nil {
		t.Fatalf("OpenExisting(%q) on an existing network-share database: %v", unc, err)
	}
	t.Cleanup(func() { db.Close() })

	var seq int
	var name, resolved string
	if err := db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &resolved); err != nil {
		t.Fatalf("PRAGMA database_list: %v", err)
	}
	if !samePath(resolved, unc) {
		t.Fatalf("OpenExisting opened %q, want the UNC path %q", resolved, unc)
	}
	assertSchema(t, db)

	missing, ok := uncForm(filepath.Join(filepath.Dir(local), "nope.db"))
	if !ok {
		t.Fatalf("cannot derive a UNC form for the missing file")
	}
	if db2, err := OpenExisting(missing); err == nil {
		db2.Close()
		t.Fatalf("OpenExisting created a missing database at %q", missing)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(local), "nope.db")); !os.IsNotExist(err) {
		t.Fatalf("OpenExisting created the missing file (stat error: %v)", err)
	}
}

// uncForm 把 `C:\dir\vh.db` 变成 `\\localhost\C$\dir\vh.db`。
func uncForm(path string) (string, bool) {
	vol := filepath.VolumeName(path) // "C:"
	if len(vol) != 2 || vol[1] != ':' {
		return "", false
	}
	rest := path[2:] // 以 `\` 开头
	if !strings.HasPrefix(rest, `\`) {
		return "", false
	}
	return `\\localhost\` + vol[:1] + "$" + rest, true
}

// samePath 比较两个 Windows 路径是否指向同一个文件：分隔符与大小写都不算差异，
// 相对路径先转绝对（PRAGMA database_list 返回的是驱动看到的那份写法）。
func samePath(a, b string) bool {
	norm := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		return strings.ToLower(filepath.Clean(p))
	}
	return norm(a) == norm(b)
}
