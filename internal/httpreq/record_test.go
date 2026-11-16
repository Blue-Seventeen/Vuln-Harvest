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
		// IPv6：方括号必须保留。u.Hostname() 会去掉方括号，HostKey 负责装回去——
		// 否则 "[::1]:8080" 会渲染成 "::1:8080"，与主机字面量 ::1:8080 撞键。
		{"http://[::1]:8080/x", "[::1]:8080"},
		{"http://[::1]/x", "[::1]"},
		{"https://[::1]:443/x", "[::1]"},
		{"http://[2001:DB8::1]:80/x", "[2001:db8::1]"},
	}
	for _, c := range cases {
		if got := HostKey(mustURL(t, c.in)); got != c.want {
			t.Errorf("HostKey(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestHostKeyIPv6BracketsPreventCollision 是撞键回归测试。两个不同目标：
//   - http://[::1]:8080/x —— 主机 ::1，端口 8080
//   - http://[::1:8080]/x —— 主机字面量 ::1:8080，无端口
//
// 若 HostKey 再次去掉方括号，两者都会变成 "::1:8080"，聚合键撞在一起，
// 两个无关目标会被静默合并成同一个资产。本测试就是为了让那种改动先红。
func TestHostKeyIPv6BracketsPreventCollision(t *testing.T) {
	withPort := HostKey(mustURL(t, "http://[::1]:8080/x"))
	literal := HostKey(mustURL(t, "http://[::1:8080]/x"))
	if withPort != "[::1]:8080" {
		t.Errorf("HostKey([::1]:8080) = %q, want %q", withPort, "[::1]:8080")
	}
	if literal != "[::1:8080]" {
		t.Errorf("HostKey([::1:8080]) = %q, want %q", literal, "[::1:8080]")
	}
	if withPort == literal {
		t.Fatalf("distinct targets must not share a host key: %q", withPort)
	}
}

func TestCanonicalURLSortsQueryKeys(t *testing.T) {
	a := CanonicalURL(mustURL(t, "http://x.com/a?b=2&a=1"))
	b := CanonicalURL(mustURL(t, "http://x.com/a?a=1&b=2"))
	if a != b {
		t.Fatalf("query order must not matter: %s vs %s", a, b)
	}
}

// TestCanonicalURLDeliberateForms 钉住三个刻意的规范形选择：多值参数排序后用 "," 连接、
// 空 query 保留尾部 "?"、fragment 不参与。它们只服务于"确定性"，不是缺陷。
func TestCanonicalURLDeliberateForms(t *testing.T) {
	cases := []struct{ in, want string }{
		{"http://x.com/a?b=2&b=1&a=3", "http://x.com/a?a=3&b=1%2C2"},
		{"http://x.com/a", "http://x.com/a?"},
		{"http://x.com/a?b=1#frag", "http://x.com/a?b=1"},
		{"http://x.com:80/a", "http://x.com/a?"},
	}
	for _, c := range cases {
		if got := CanonicalURL(mustURL(t, c.in)); got != c.want {
			t.Errorf("CanonicalURL(%s) = %s, want %s", c.in, got, c.want)
		}
	}
}

// TestQueryKeyListNamesOnly 保证 QueryKeyList 只输出排序后的参数名、不含值。
func TestQueryKeyListNamesOnly(t *testing.T) {
	if got := QueryKeyList(mustURL(t, "http://x.com/a?b=2&a=1&a=3")); got != "a,b" {
		t.Errorf("QueryKeyList = %q, want %q", got, "a,b")
	}
	if got := QueryKeyList(mustURL(t, "http://x.com/a")); got != "" {
		t.Errorf("QueryKeyList(no query) = %q, want empty", got)
	}
}

// TestDedupKeyMethodCaseAndCanonicalURL 钉住两条外部契约：
// 方法大小写不敏感（get 与 GET 同一个键）；规范化后 URL 相同则去重键相同——
// 即 query 顺序不同的两个同一请求，在 Task 5 落库时会合并成一条。
func TestDedupKeyMethodCaseAndCanonicalURL(t *testing.T) {
	a := CanonicalURL(mustURL(t, "http://x.com/a?b=2&a=1"))
	b := CanonicalURL(mustURL(t, "http://x.com/a?a=1&b=2"))
	if DedupKey("get", a, nil) != DedupKey("GET", a, nil) {
		t.Error("method case must not matter for dedup key")
	}
	if DedupKey("GET", a, nil) != DedupKey("GET", b, nil) {
		t.Errorf("query order must not matter for dedup key: %s vs %s", a, b)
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
