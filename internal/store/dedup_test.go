package store

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// TestInsertOrMergeRequestKeepsDistinctEscapedPaths 是 Finding 2 的落库侧回归测试。
//
// 评审实测的三对碰撞：/a%2Fb ≡ /a/b、/%61dmin ≡ /admin、/a%2f b ≡ /a%2Fb。原来的去重键用
// 解码后的 u.Path，于是三对各自撞成同一个键，后到的那条只剩 hit_count+1——对一个靠编码路径
// 证明 WAF 绕过的工具，这是把证据合并掉的方向，也违背"失败朝拆分开放，绝不朝合并开放"。
//
// 现在的键吃的是 CanonicalTarget（抓到的 target 的转义形态逐字节进入规范形），三对各自成行。
// 最后一组是正例：真正相同的 repeat 必须仍然合并，否则去重就废了。
func TestInsertOrMergeRequestKeepsDistinctEscapedPaths(t *testing.T) {
	cases := []struct {
		name    string
		a, b    func(t *testing.T) httpreq.Record
		wantRaw [2]string
	}{
		{
			name:    "encoded slash vs real slash",
			a:       func(t *testing.T) httpreq.Record { return rawRequest(t, "/a%2Fb") },
			b:       func(t *testing.T) httpreq.Record { return rawRequest(t, "/a/b") },
			wantRaw: [2]string{"/a%2Fb", "/a/b"},
		},
		{
			name:    "encoded letter vs plain letter",
			a:       func(t *testing.T) httpreq.Record { return rawRequest(t, "/%61dmin") },
			b:       func(t *testing.T) httpreq.Record { return rawRequest(t, "/admin") },
			wantRaw: [2]string{"/%61dmin", "/admin"},
		},
		{
			// request-target 里不可能有空格，这一对来自 curl 的 URL 参数（引号包起来的那种）。
			name:    "encoded space vs encoded slash case",
			a:       func(t *testing.T) httpreq.Record { return curlRequest(t, "http://example.com/a%2f b") },
			b:       func(t *testing.T) httpreq.Record { return curlRequest(t, "http://example.com/a%2Fb") },
			wantRaw: [2]string{"http://example.com/a%2f b", "http://example.com/a%2Fb"},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db := openTestDB(t)
			runID, err := EnsureRun(db, "url", "http://example.com")
			if err != nil {
				t.Fatalf("run: %v", err)
			}
			recA, recB := c.a(t), c.b(t)
			idA, merged, err := InsertOrMergeRequest(db, runID, "import", recA, "raw/a")
			if err != nil {
				t.Fatalf("insert a: %v", err)
			}
			if merged {
				t.Fatal("first insert must not merge")
			}
			idB, merged, err := InsertOrMergeRequest(db, runID, "import", recB, "raw/b")
			if err != nil {
				t.Fatalf("insert b: %v", err)
			}
			if merged {
				t.Fatalf("%q and %q merged into one record (id %d): the dedup key lost the escaped path",
					c.wantRaw[0], c.wantRaw[1], idB)
			}
			if idA == idB {
				t.Fatalf("both targets got id %d; a different request-target must be a different request", idA)
			}
			if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 2 {
				t.Fatalf("rows for run = %d, want 2 (one per distinct request-target)", n)
			}
			// 两行各自的 url_raw 必须是各自抓到的原文：合并/替换都会在这里露馅。
			if got := readSmallText(t, db, "SELECT url_raw FROM request WHERE id=?", idA); got != c.wantRaw[0] {
				t.Errorf("url_raw(a) = %q, want %q", got, c.wantRaw[0])
			}
			if got := readSmallText(t, db, "SELECT url_raw FROM request WHERE id=?", idB); got != c.wantRaw[1] {
				t.Errorf("url_raw(b) = %q, want %q", got, c.wantRaw[1])
			}
		})
	}
}

// TestInsertOrMergeRequestStillMergesAnIdenticalRepeat 是 Finding 2 的正例：把去重键收紧到
// 不做任何解码之后，真正相同的请求仍然必须合并成一行，否则去重形同废掉。
func TestInsertOrMergeRequestStillMergesAnIdenticalRepeat(t *testing.T) {
	db := openTestDB(t)
	runID, err := EnsureRun(db, "url", "http://example.com")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	rec := rawRequest(t, "/a%2Fb?b=2&a=1")
	id, merged, err := InsertOrMergeRequest(db, runID, "import", rec, "raw/1")
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if merged {
		t.Fatal("first insert must not merge")
	}
	// 同一个 target 再观测一次：参数顺序不同，但那是同一个请求（query 顺序无关）。
	again := rawRequest(t, "/a%2Fb?a=1&b=2")
	id2, merged, err := InsertOrMergeRequest(db, runID, "import", again, "raw/2")
	if err != nil {
		t.Fatalf("insert repeat: %v", err)
	}
	if !merged || id2 != id {
		t.Fatalf("an identical repeat did not merge into id %d (got id %d, merged=%v)", id, id2, merged)
	}
	if n := readCount(t, db, "SELECT COUNT(*) FROM request WHERE run_id=?", runID); n != 1 {
		t.Fatalf("rows for run = %d, want 1", n)
	}
	if hits := readCount(t, db, "SELECT hit_count FROM request WHERE id=?", id); hits != 2 {
		t.Fatalf("hit_count = %d, want 2", hits)
	}
}

// rawRequest 用真实的解析入口造一条 origin-form 的抓包记录（Host 固定为 example.com）。
func rawRequest(t *testing.T, target string) httpreq.Record {
	t.Helper()
	rec, err := httpreq.ParseRaw("GET " + target + " HTTP/1.1\r\nHost: example.com\r\n\r\n")
	if err != nil {
		t.Fatalf("parse %q: %v", target, err)
	}
	return rec
}

// curlRequest 用真实的解析入口造一条 curl 记录（target 是 URL 参数原文）。
func curlRequest(t *testing.T, rawURL string) httpreq.Record {
	t.Helper()
	rec, err := httpreq.ParseCurl(`curl '` + rawURL + `'`)
	if err != nil {
		t.Fatalf("parse curl %q: %v", rawURL, err)
	}
	return rec
}
