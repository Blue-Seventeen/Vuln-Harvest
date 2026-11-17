package store

import (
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
			dsn := fileURI(c.path, "mode=rw")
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
