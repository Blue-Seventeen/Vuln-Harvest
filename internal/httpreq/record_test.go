package httpreq

import (
	"net/url"
	"strings"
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
		// 默认端口只在自己 scheme 下折叠：443 在 http 下、80 在 https 下都是普通端口。
		{"http://x.com:443/a", "x.com:443"},
		{"https://x.com:80/a", "x.com:80"},
		// 空 scheme 无法判断是否默认端口，一律不折叠。
		{"//x.com:80/a", "x.com:80"},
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

// TestCanonicalURLKeepsUnparseableQuery 钉住解析失败时的语义：query 文本原样保留，不能丢。
//
// url.ParseQuery 会拒绝含 ";" 分隔符的段和坏百分号转义，并返回错误（旧实现走 u.Query()，
// 那个错误被静默吞掉、该段被丢弃）：于是 http://h/p?a=1;b=2 会规范化成 "http://h/p?"，
// 与真正无 query 的 http://h/p 字节相同，去重时把两个不同目标合并成一个，
// 一个目标连同它的证据被静默丢掉。反过来多拆一条只是多一条记录。
// 所以这条规则是"失败朝拆分开放，绝不朝合并开放"。
func TestCanonicalURLKeepsUnparseableQuery(t *testing.T) {
	cases := []struct{ in, want string }{
		// 分号分隔（合法但已过时的写法）：整段保留，不做规范化。
		{"http://h/p?a=1;b=2", "http://h/p?a=1;b=2"},
		// 部分可解析：丢掉 a=1;c=3 只剩 b=2 才是旧行为的病，这里要求原样全留。
		{"http://h/p?b=2&a=1;c=3", "http://h/p?b=2&a=1;c=3"},
		// 坏百分号转义。
		{"http://h/p?a=%zz", "http://h/p?a=%zz"},
		// 空 query 仍然只是尾部 "?"。
		{"http://h/p", "http://h/p?"},
	}
	for _, c := range cases {
		if got := CanonicalURL(mustURL(t, c.in)); got != c.want {
			t.Errorf("CanonicalURL(%s) = %q, want %q", c.in, got, c.want)
		}
	}

	// 关键后果：无法解析的 query 不得与"无 query"共享去重键，否则一个目标消失。
	broken := CanonicalURL(mustURL(t, "http://h/p?a=1;b=2"))
	plain := CanonicalURL(mustURL(t, "http://h/p"))
	if broken == plain {
		t.Fatalf("unparseable query collapsed onto empty query: %q", broken)
	}
	if DedupKey("GET", broken, nil) == DedupKey("GET", plain, nil) {
		t.Fatal("unparseable query must not dedup onto the no-query request")
	}
}

// TestQueryKeyListKeepsUnparseableQuery 保证解析失败时 QueryKeyList 返回原始 query 文本，
// 而不是 ""——展示/检索的消费者宁可看到一段看不懂的原文，也不要被谎报"没有参数"。
func TestQueryKeyListKeepsUnparseableQuery(t *testing.T) {
	if got := QueryKeyList(mustURL(t, "http://h/p?a=1;b=2")); got != "a=1;b=2" {
		t.Errorf("QueryKeyList(unparseable) = %q, want %q", got, "a=1;b=2")
	}
	if got := QueryKeyList(mustURL(t, "http://h/p?a=%zz")); got != "a=%zz" {
		t.Errorf("QueryKeyList(bad escape) = %q, want %q", got, "a=%zz")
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

// TestDedupKeyPinsItsInputs 逐个钉住去重键的输入与形状。此前只测了"该相同的时候相同"，
// 没测"该不同的时候不同"：删掉 DedupKey 里写 canonicalURL 的那一行，所有 GET 会坍缩成一条，
// 而旧测试全绿。截断到 32 位十六进制同样需要钉住（128 位，落库列宽依赖它）。
func TestDedupKeyPinsItsInputs(t *testing.T) {
	a := CanonicalURL(mustURL(t, "http://x.com/a?b=2&a=1"))
	b := CanonicalURL(mustURL(t, "http://x.com/b"))
	body := []byte("x")

	if DedupKey("GET", a, body) == DedupKey("POST", a, body) {
		t.Error("different methods must produce different dedup keys")
	}
	if DedupKey("GET", a, body) == DedupKey("GET", b, body) {
		t.Errorf("different canonical URLs must produce different dedup keys: %s vs %s", a, b)
	}

	key := DedupKey("GET", a, body)
	if len(key) != 32 {
		t.Errorf("dedup key length = %d, want 32 (128-bit truncation)", len(key))
	}
	if strings.Trim(key, "0123456789abcdef") != "" {
		t.Errorf("dedup key must be lowercase hex only, got %q", key)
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

// TestCanonicalURLKeepsTheEscapedPath 是 Finding 2 在 CanonicalURL 一侧的回归测试。
//
// 用解码形态（u.Path）拼规范形会让下面每一对不同的 request-target 共享一个键，于是后到的那条
// 只剩 hit_count+1——对一个靠编码路径证明 WAF 绕过的工具，这是把证据合并掉的方向。
func TestCanonicalURLKeepsTheEscapedPath(t *testing.T) {
	cases := []struct{ a, b string }{
		{"http://h/a%2Fb", "http://h/a/b"},
		{"http://h/%61dmin", "http://h/admin"},
		{"http://h/a%2Fb", "http://h/a%2fb"}, // 百分号转义的大小写不同 = 同一个 target，但都不是 a/b
	}
	for _, c := range cases {
		if got, want := CanonicalURL(mustURL(t, c.a)), CanonicalURL(mustURL(t, c.b)); got == want {
			t.Errorf("CanonicalURL(%s) == CanonicalURL(%s) == %q; distinct request-targets must not collapse", c.a, c.b, got)
		}
	}
	if got := CanonicalURL(mustURL(t, "http://h/a%2Fb")); got != "http://h/a%2Fb?" {
		t.Errorf("CanonicalURL kept %q, want the escaped path as captured", got)
	}
}

// TestCanonicalTargetKeepsEscapedPath 是 Finding 2 的真正兑现处：落库侧的去重键走
// CanonicalTarget(scheme, hostKey, 抓到的 target)，路径段**逐字节**进入规范形。
//
// 三对都是评审实测出来的碰撞：/a%2Fb ≡ /a/b、/%61dmin ≡ /admin、/a%2f b ≡ /a%2Fb。
// 第三对里的空格是 curl 的 URL 参数（`curl 'http://h/a%2f b'`），request-target 里不可能有空格。
// 最后一组是正例：真正相同的 repeat 必须仍然合并，否则去重就废了。
func TestCanonicalTargetKeepsEscapedPath(t *testing.T) {
	distinct := [][2]string{
		{"/a%2Fb", "/a/b"},
		{"/%61dmin", "/admin"},
		{"/a%2f b", "/a%2Fb"},
	}
	for _, pair := range distinct {
		a := CanonicalTarget("http", "h", pair[0])
		b := CanonicalTarget("http", "h", pair[1])
		if a == b {
			t.Errorf("targets %q and %q share the canonical form %q", pair[0], pair[1], a)
		}
		if DedupKey("GET", a, nil) == DedupKey("GET", b, nil) {
			t.Errorf("targets %q and %q share a dedup key", pair[0], pair[1])
		}
	}

	// 正例：同一个 target 写两遍必须是同一个键（换个 scheme 就不同）。
	same := CanonicalTarget("http", "h", "/a?b=2&a=1")
	if same != "http://h/a?a=1&b=2" {
		t.Errorf("canonical target = %q, want the canonical query form with a trailing ?", same)
	}
	if DedupKey("GET", same, nil) != DedupKey("get", CanonicalTarget("http", "h", "/a?b=2&a=1"), nil) {
		t.Error("an identical repeat must still merge (method case and query order aside)")
	}
}

// TestCanonicalTargetHandlesBothForms 钉住 absolute-form 的切分：scheme 与 authority 由调用方给
// （已经过 HostKey 归一），target 只贡献路径段与 query。
func TestCanonicalTargetHandlesBothForms(t *testing.T) {
	cases := []struct{ target, want string }{
		{"http://h/p?b=2&a=1", "http://h/p?a=1&b=2"},
		{"http://h", "http://h?"}, // absolute-form 但没有路径：路径段是空串，不与 "/" 等同
		{"/p", "http://h/p?"},
		{"#frag", "http://h#frag?"},     // request-target 里的 # 会被发出去，不能当 fragment 拆掉
		{"/p#frag", "http://h/p#frag?"}, // 同上：拆掉它就会与 /p 合并
	}
	for _, c := range cases {
		if got := CanonicalTarget("http", "h", c.target); got != c.want {
			t.Errorf("CanonicalTarget(%q) = %q, want %q", c.target, got, c.want)
		}
	}
	if CanonicalTarget("https", "example.com:8443", "https://example.com:8443/a") != "https://example.com:8443/a?" {
		t.Error("the authority of an absolute-form target must be the caller's, not the target's")
	}
}

// TestRecordURLNormalizedUsesTheDerivedFields 钉住 Record.URLNormalized 的拼法：它是派生的，
// 不落库，但去重键只认它。
func TestRecordURLNormalizedUsesTheDerivedFields(t *testing.T) {
	r := Record{
		Method: "GET", Scheme: "https", HostKey: "example.com",
		URLRaw: Slice([]byte("https://example.com:443/a?b=2&a=1"), 0, len("https://example.com:443/a?b=2&a=1")),
	}
	if got := r.URLNormalized(); got != "https://example.com/a?a=1&b=2" {
		t.Errorf("URLNormalized = %q, want the scheme+host_key with the captured escaped path", got)
	}
}
