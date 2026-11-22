package collect

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// recordingSink 收集 Capture，并把入库与网络层解耦——collect 包不知道数据库，
// 测试也不需要数据库。
type recordingSink struct {
	mu   sync.Mutex
	caps []Capture
	err  error
}

func (r *recordingSink) Capture(_ context.Context, c Capture) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.caps = append(r.caps, c)
	return r.err
}

func (r *recordingSink) snapshot() []Capture {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Capture, len(r.caps))
	copy(out, r.caps)
	return out
}

// TestCAIsReusedNotRegenerated：第二次打开必须拿到同一张证书。
//
// 这条守的是"用户装过一次之后不用再装"。如果每次启动都重生成，界面上"已安装"会永远显示
// 未安装，而浏览器里会躺着几张同名证书。
func TestCAIsReusedNotRegenerated(t *testing.T) {
	dir := t.TempDir()
	ca1, created1, err := OpenCA(dir)
	if err != nil {
		t.Fatalf("first OpenCA: %v", err)
	}
	if !created1 {
		t.Fatal("第一次 OpenCA 应当生成新证书，created 却是 false")
	}
	ca2, created2, err := OpenCA(dir)
	if err != nil {
		t.Fatalf("second OpenCA: %v", err)
	}
	if created2 {
		t.Fatal("第二次 OpenCA 复用了已有证书，created 却是 true")
	}
	if ca1.FingerprintSHA1() != ca2.FingerprintSHA1() {
		t.Fatalf("两次打开得到不同指纹：%s vs %s", ca1.FingerprintSHA1(), ca2.FingerprintSHA1())
	}
	if ca1.CertPEM() == nil || len(ca1.CertPEM()) == 0 {
		t.Fatal("证书 PEM 是空的")
	}
}

// TestOpenCAExistingDoesNotCreate：读接口不能凭空造出一张能签任意域名的私钥。
//
// 实测踩过：状态接口调了 OpenCA，页面第一次刷新就出现了 ca.key，而用户从没点过"开启"。
func TestOpenCAExistingDoesNotCreate(t *testing.T) {
	dir := t.TempDir()
	ca, ok, err := OpenCAExisting(dir)
	if err != nil {
		t.Fatalf("OpenCAExisting: %v", err)
	}
	if ok || ca != nil {
		t.Fatalf("空目录下不该有证书，得到 ok=%v ca=%v", ok, ca)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("OpenCAExisting 在磁盘上留下了 %d 个文件（它必须只读）", len(entries))
	}
}

// TestStartRefusesNonLoopbackWithoutLAN：没有显式开 LAN 时，非回环地址必须被拒绝。
//
// 这个端口没有鉴权：静默绑到所有网卡 = 谁都能读用户抓到的全部流量。
func TestStartRefusesNonLoopbackWithoutLAN(t *testing.T) {
	ca, _, err := OpenCA(t.TempDir())
	if err != nil {
		t.Fatalf("OpenCA: %v", err)
	}
	for _, addr := range []string{"0.0.0.0:0", ":0", "192.0.2.10:0"} {
		_, err := Start(context.Background(), Config{Addr: addr}, ca, &recordingSink{})
		if err == nil {
			t.Fatalf("%q 被静默接受了；没有 lan=true 时它必须被拒绝", addr)
		}
		if !strings.Contains(err.Error(), "lan=true") {
			t.Fatalf("%q 的错误没说清怎么才能暴露：%v", addr, err)
		}
	}
}

// TestStartStopStartReleasesThePort：停止后端口必须真的空出来。
//
// 代理与客户端之间是 keep-alive。只关监听而不关连接时，Stop 会一直等到 idleTimeout，
// 页面上"停止"按钮看起来像卡死（这条是写测试时才发现并修掉的）。
func TestStartStopStartReleasesThePort(t *testing.T) {
	ca, _, err := OpenCA(t.TempDir())
	if err != nil {
		t.Fatalf("OpenCA: %v", err)
	}
	var last string
	for i := 0; i < 3; i++ {
		p, err := Start(context.Background(), Config{Addr: "127.0.0.1:0"}, ca, &recordingSink{})
		if err != nil {
			t.Fatalf("start #%d: %v", i, err)
		}
		last = p.Addr()
		done := make(chan error, 1)
		go func() { done <- p.Stop() }()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("stop #%d: %v", i, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("stop #%d 超过 5 秒没返回：活着的连接没有被断开", i)
		}
	}
	ln, err := net.Listen("tcp", last)
	if err != nil {
		t.Fatalf("停止后端口 %s 仍被占用：%v", last, err)
	}
	_ = ln.Close()
}

// TestProxyCapturesPlaintextAndHTTPS 是端到端的一条：两种 scheme 都要抓到，
// 请求行必须是 origin-form，响应体要逐字节一致。
//
// 它同时守着两个实测过的 bug：absolute-form 直接发源站会 400；https 的上游必须自己起 TLS，
// 否则明文打到 443 也是 400。
func TestProxyCapturesPlaintextAndHTTPS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "plain")
		_, _ = io.WriteString(w, "hello-plain")
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-tls")
	}))
	defer secure.Close()

	ca, _, err := OpenCA(t.TempDir())
	if err != nil {
		t.Fatalf("OpenCA: %v", err)
	}
	sink := &recordingSink{}
	p, err := Start(context.Background(), Config{Addr: "127.0.0.1:0"}, ca, sink)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		done := make(chan struct{})
		go func() { _ = p.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Stop 没在 5 秒内返回")
		}
	}()

	proxyURL, err := url.Parse("http://" + p.Addr())
	if err != nil {
		t.Fatalf("parse proxy url: %v", err)
	}
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	defer client.CloseIdleConnections()

	check := func(name, target, wantBody string) {
		resp, err := client.Get(target)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: read body: %v", name, err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("%s: 状态码 %d，期望 200", name, resp.StatusCode)
		}
		if string(body) != wantBody {
			t.Fatalf("%s: 响应体 %q，期望 %q", name, string(body), wantBody)
		}
	}
	check("plain", plain.URL+"/p", "hello-plain")
	check("tls", secure.URL+"/s", "hello-tls")

	caps := sink.snapshot()
	if len(caps) != 2 {
		t.Fatalf("抓到 %d 条，期望 2 条", len(caps))
	}
	if caps[0].Scheme != "http" {
		t.Fatalf("第一条 scheme = %q，期望 http", caps[0].Scheme)
	}
	if caps[1].Scheme != "https" {
		t.Fatalf("第二条 scheme = %q，期望 https（http 与 https 不能混成一条）", caps[1].Scheme)
	}
	// 请求行必须是 origin-form：absolute-form 发给源站会被回 400（实测）。
	if !strings.HasPrefix(string(caps[1].RequestRaw), "GET /s HTTP/1.1\r\n") {
		t.Fatalf("https 的请求行不是 origin-form：%q", firstLineOf(caps[1].RequestRaw))
	}
	if !strings.HasPrefix(string(caps[0].RequestRaw), "GET /p HTTP/1.1\r\n") {
		t.Fatalf("明文请求行不是 origin-form：%q", firstLineOf(caps[0].RequestRaw))
	}
	if caps[1].Status != 200 {
		t.Fatalf("https 记录的状态是 %d，期望 200", caps[1].Status)
	}
	if string(caps[1].RespBody) != "hello-tls" {
		t.Fatalf("https 响应体是 %q，期望 hello-tls", string(caps[1].RespBody))
	}
}

func firstLineOf(raw []byte) string {
	s := string(raw)
	if i := strings.Index(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// TestDetectCertNeverCallsARandomFingerprintInstalled：随机指纹不可能被报成"已安装"。
//
// 三态里只允许 missing 或 unknown：unknown 意味着这台机器上注册表读不动，那是另一种失败，
// 不能在这里假装通过（假装通过就等于"读失败被当成没装"）。
func TestDetectCertNeverCallsARandomFingerprintInstalled(t *testing.T) {
	st := DetectCert("0123456789ABCDEF0123456789ABCDEF01234567")
	if st.InstalledUser || st.InstalledMachine {
		t.Fatalf("随机指纹被报成已安装：%+v", st)
	}
	if st.State != "missing" && st.State != "unknown" {
		t.Fatalf("状态 = %q，只允许 missing 或 unknown", st.State)
	}
	if st.State == "unknown" && st.Why == "" {
		t.Fatal("unknown 必须说明为什么（读不动哪里）")
	}
}

// TestLeafIsCachedPerHost：同一主机名复用同一张站点证书。
//
// 一次渗透会经过几千个域名；每来一条请求就生成一对 RSA 密钥会把代理拖成秒级延迟。
func TestLeafIsCachedPerHost(t *testing.T) {
	ca, _, err := OpenCA(t.TempDir())
	if err != nil {
		t.Fatalf("OpenCA: %v", err)
	}
	a, err := ca.Leaf("example.com")
	if err != nil {
		t.Fatalf("leaf 1: %v", err)
	}
	b, err := ca.Leaf("example.com")
	if err != nil {
		t.Fatalf("leaf 2: %v", err)
	}
	if a != b {
		t.Fatal("同一主机名拿到了两张不同的证书（缓存没生效）")
	}
	c, err := ca.Leaf("other.example")
	if err != nil {
		t.Fatalf("leaf 3: %v", err)
	}
	if c == a {
		t.Fatal("不同主机名拿到了同一张证书")
	}
	if _, err := ca.Leaf(""); err == nil {
		t.Fatal("空主机名必须报错，不许签一张给谁的证书")
	}
}
