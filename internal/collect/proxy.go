// 本文件是被动收集的**网络面**：一个只读的 HTTP 代理，把经过它的请求变成请求记录。
//
// # 它为什么是一个代理，而不是"接收端点"
//
// 用户在 Yakit/BP 里能配的只有"上游/下游代理"。一个 HTTP 接收端点需要他们在工具里装插件、
// 写脚本；一个代理只需要填一个地址。2026-11-21 的实测也确认了这条链路的语义（见
// docs/superpowers/specs/2026-11-22-passive-collect.md §0.1）。
//
// # 四种进来形态，一条出口
//
// 实测到的形态（同一批日志里都出现过）：
//
//	CONNECT host:443   → 隧道里是 TLS      → 必须 MITM 才看得到明文
//	CONNECT host:80    → 隧道里是明文 HTTP → 不 TLS，直接读请求
//	GET http://…       → 明文 absolute-form（标准代理语义）
//	0x16 03 01 …       → 不带 CONNECT 直接 TLS（有的工具这么干）
//
// 四条路都汇到 handleRequest：读一个请求 → 转发给真实目标 → 读响应 → 原样回给客户端 →
// 交给 Sink 入库。**入库是最后一步**：它失败不影响客户端拿到响应（用户在意的是他的工具
// 能不能用，我们的记录是第二位的）。
//
// # 目标证书不校验
//
// 渗透目标的自签、过期、域名不匹配是常态。校验它 = 一大半请求直接失败，而这个功能的目的是
// "看见流量"，不是"给目标做合规检查"。这一条写在概览页的卡片上，不让用户以为我们在做校验。
package collect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultAddr 是默认监听地址。选 8090：8080/8081/18080 在这个项目里已经被占过或容易撞。
	DefaultAddr = "127.0.0.1:8090"

	// dialTimeout 给"目标不可达"一个上界。渗透目标里大量是不通的 IP，卡住会把整个代理拖死。
	dialTimeout = 10 * time.Second
	// idleTimeout 是一条连接多久没动静就丢。
	idleTimeout = 2 * time.Minute
	// maxCaptureBody 是单条响应体入库的上限（与 httpreq 的 8 MiB 体部上限一致）。
	// 超过它**不静默截断**：记一条错误，让用户知道这条记录不完整。
	maxCaptureBody = 8 << 20
	// maxHeaderBytes 防止一个恶意/坏掉的对端用超长头把我们撑爆。
	maxHeaderBytes = 1 << 20
)

// Capture 是一条抓到的请求/响应，是 collect 交给上层的**唯一**形状。
//
// RequestRaw 是重组后的原始请求报文（请求行 + 头 + 体）；上层把它交给 pipeline.Ingest，
// 与"用户手工粘贴一个包"走完全同一条解析与落库路径（spec 不变式 I1）。
type Capture struct {
	Scheme      string
	Host        string // 目标 host:port（含默认端口）
	SNI         string // TLS 时的 SNI；明文为空
	RequestRaw  []byte
	Status      int
	RespHeaders []byte
	RespBody    []byte
	Truncated   bool
	CapturedAt  time.Time
}

// Sink 是入库口。由上层实现（调 pipeline.Ingest），这样 collect 不认识数据库。
type Sink interface {
	Capture(ctx context.Context, c Capture) error
}

// Gate 决定"这条请求允不允许发出去"。nil = 全放行。
//
// 它是目标范围的**第一个**执行点：请求还没出门就被挡住。第二个执行点在 pipeline.Ingest
// （粘贴导入与 MCP 也会撞上），两处共用 internal/scope 那一份策略。
//
// 为什么必须在发出去之前：进了 Ingest 再拦，请求已经打到目标上了——"屏蔽"就成了事后记录，
// 而用户要的是"打不出去"。
type Gate interface {
	// Check 返回 nil 表示允许。返回的错误会原样出现在给客户端的 403 里，
	// 所以要写成一句人能读的话（"不在白名单内：..."）。
	Check(host string) error
}

// Stats 是给界面看的计数。全部原子操作：代理是多 goroutine 的，且这些数只增不减。
type Stats struct {
	Seen      atomic.Int64
	Stored    atomic.Int64
	Failed    atomic.Int64
	Truncated atomic.Int64
	// Blocked 是被目标范围挡下来的请求数。它与 Failed 分开：拦截是**按策略正常工作**，
	// 不是故障；把两者混在一起会让"出错了"这个数字在开了范围之后一直涨。
	Blocked   atomic.Int64
	lastMu    sync.Mutex
	lastError string
	lastAt    time.Time
}

// Snapshot 是 Stats 的可序列化快照。
type Snapshot struct {
	Seen      int64  `json:"seen"`
	Stored    int64  `json:"stored"`
	Failed    int64  `json:"failed"`
	Truncated int64  `json:"truncated"`
	Blocked   int64  `json:"blocked"`
	LastError string `json:"last_error"`
	LastAt    string `json:"last_at"`
}

func (s *Stats) snapshot() Snapshot {
	s.lastMu.Lock()
	defer s.lastMu.Unlock()
	out := Snapshot{
		Seen:      s.Seen.Load(),
		Stored:    s.Stored.Load(),
		Failed:    s.Failed.Load(),
		Truncated: s.Truncated.Load(),
		Blocked:   s.Blocked.Load(),
		LastError: s.lastError,
	}
	if !s.lastAt.IsZero() {
		out.LastAt = s.lastAt.Format(time.RFC3339)
	}
	return out
}

func (s *Stats) noteError(err error) {
	if err == nil {
		return
	}
	s.Failed.Add(1)
	s.lastMu.Lock()
	s.lastError = err.Error()
	s.lastAt = time.Now()
	s.lastMu.Unlock()
}

// Config 是一次启动的参数。
type Config struct {
	Addr      string // 空 → DefaultAddr
	ProjectID int64
	LAN       bool // true 时绑 0.0.0.0（有风险，界面必须警告）
	// Gate 是目标范围的执行点；nil = 不拦（没配置范围的项目）。
	Gate Gate
}

// Proxy 是一个正在跑的被动代理。同一时刻只允许有一个（spec P4）。
type Proxy struct {
	cfg    Config
	ca     *CA
	sink   Sink
	ln     net.Listener
	cancel context.CancelFunc
	done   chan struct{}
	wg     sync.WaitGroup

	stats     Stats
	startedAt time.Time
	addr      string

	// conns 是当前活着的连接。Stop 必须把它们关掉：代理与客户端之间通常是 keep-alive，
	// 只关监听会让 Stop 一直等到 idleTimeout（2 分钟），页面上"停止"按钮因此像卡死。
	connMu sync.Mutex
	conns  map[net.Conn]struct{}
}

// Start 启动代理。它只在两种情况下返回错误：地址不可用、CA 不可用。
func Start(parent context.Context, cfg Config, ca *CA, sink Sink) (*Proxy, error) {
	if ca == nil {
		return nil, errors.New("collect: no CA: cannot read HTTPS without one")
	}
	if sink == nil {
		return nil, errors.New("collect: no sink: captured traffic would have nowhere to go")
	}
	addr := strings.TrimSpace(cfg.Addr)
	if addr == "" {
		addr = DefaultAddr
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("collect: %q is not a host:port address: %w", addr, err)
	}
	// 只绑回环：这个端口没有鉴权，能连上的人就能看见用户抓的所有流量。
	//
	// 这一条是**拒绝**而不是"悄悄改回 127.0.0.1"：调用方明确写了 0.0.0.0，说明他想要暴露，
	// 那就要显式打开 lan（界面上是一个带红字警告的开关）。静默改地址会让他以为"开了却没通"。
	if !cfg.LAN && !isLoopbackHost(addr) {
		return nil, fmt.Errorf("collect: %q is not a loopback address and lan=false: this port has no "+
			"authentication, so anyone who can reach it can read every captured request. Set lan=true if "+
			"you really mean to expose it", addr)
	}
	listenAddr := addr
	if cfg.LAN {
		host, port, _ := net.SplitHostPort(addr)
		// lan=true 且地址仍是回环（或空 host）时，绑所有网卡；写了具体 IP 就照那个 IP 绑。
		if host == "" || isLoopbackHost(addr) {
			listenAddr = "0.0.0.0:" + port
		}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("collect: listen %s: %w", listenAddr, err)
	}
	ctx, cancel := context.WithCancel(parent)
	p := &Proxy{
		cfg:       cfg,
		ca:        ca,
		sink:      sink,
		ln:        ln,
		cancel:    cancel,
		done:      make(chan struct{}),
		startedAt: time.Now(),
		addr:      ln.Addr().String(),
		conns:     map[net.Conn]struct{}{},
	}
	p.wg.Add(1)
	go p.acceptLoop(ctx)
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	return p, nil
}

// Stop 关掉监听、断开所有活着的连接，并等 goroutine 退干净。
//
// 断连接是必须的：客户端与代理之间是 keep-alive，只关监听的话 Stop 会一直等到 idleTimeout。
// 等 goroutine 退干净是为了"返回之后端口真的空了"（spec 不变式 I-C4）。
func (p *Proxy) Stop() error {
	p.cancel()
	_ = p.ln.Close()
	p.connMu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.connMu.Unlock()
	p.wg.Wait()
	select {
	case <-p.done:
	default:
		close(p.done)
	}
	return nil
}

func (p *Proxy) track(conn net.Conn) {
	p.connMu.Lock()
	p.conns[conn] = struct{}{}
	p.connMu.Unlock()
}

func (p *Proxy) untrack(conn net.Conn) {
	p.connMu.Lock()
	delete(p.conns, conn)
	p.connMu.Unlock()
}

// Addr 是实际监听地址（端口 0 时是内核分配的那个）。
func (p *Proxy) Addr() string { return p.addr }

// StartedAt 让界面能说"跑了多久"。
func (p *Proxy) StartedAt() time.Time { return p.startedAt }

// Snapshot 是计数快照。
func (p *Proxy) Snapshot() Snapshot { return p.stats.snapshot() }

// ProjectID 是这条代理绑定的项目。
func (p *Proxy) ProjectID() int64 { return p.cfg.ProjectID }

func (p *Proxy) acceptLoop(ctx context.Context) {
	defer p.wg.Done()
	for {
		conn, err := p.ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				// 监听器坏了（不是我们关的）：记下来再退出，不空转。
				p.stats.noteError(fmt.Errorf("accept: %w", err))
				return
			}
		}
		p.wg.Add(1)
		p.track(conn)
		go func(c net.Conn) {
			defer p.wg.Done()
			defer p.untrack(c)
			defer c.Close()
			defer func() {
				// 一个 panic 不能带走整个代理：渗透流量里出现任何畸形报文都不奇怪。
				if r := recover(); r != nil {
					p.stats.noteError(fmt.Errorf("panic while handling a connection: %v", r))
				}
			}()
			p.handleConn(ctx, c)
		}(conn)
	}
}

// handleConn 判断这条连接属于四种形态里的哪一种。
func (p *Proxy) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(idleTimeout))
	br := bufio.NewReaderSize(conn, 32<<10)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	switch {
	case first[0] == 0x16:
		// 不带 CONNECT 直接 TLS。SNI 就是我们要签的名字。
		p.serveMITM(ctx, conn, br, "", "https")
	case first[0] >= 'A' && first[0] <= 'Z':
		line, err := peekLine(br)
		if err != nil {
			return
		}
		if !strings.HasPrefix(strings.ToUpper(line), "CONNECT ") {
			// 明文 absolute-form：首行已经被 peekLine 消费，塞回去再走统一处理。
			rest := io.MultiReader(strings.NewReader(line+"\r\n"), br)
			p.servePlainLoop(ctx, conn, bufio.NewReaderSize(rest, 32<<10), "http", "")
			return
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			p.stats.noteError(fmt.Errorf("CONNECT without a target: %q", truncate(line, 60)))
			return
		}
		target := fields[1]
		if err := drainHeaders(br, 200); err != nil {
			p.stats.noteError(fmt.Errorf("CONNECT %s: headers unreadable: %w", target, err))
			return
		}
		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			return
		}
		host, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			host = target
		}
		next, err := br.Peek(1)
		if err != nil {
			return
		}
		if next[0] == 0x16 {
			p.serveMITM(ctx, conn, br, host, "https")
			return
		}
		// CONNECT 到 80 端口时隧道里是明文（实测形态）。scheme 按目标端口推断。
		scheme := "http"
		if strings.HasSuffix(target, ":443") {
			scheme = "https"
		}
		p.servePlainLoop(ctx, conn, br, scheme, host)
	default:
		p.stats.noteError(fmt.Errorf("unsupported first byte 0x%02x", first[0]))
	}
}

// serveMITM 接管 TLS：用 CA 现签一张证书，然后按明文 HTTP 处理。
func (p *Proxy) serveMITM(ctx context.Context, conn net.Conn, br *bufio.Reader, connectHost, scheme string) {
	cfg := &tls.Config{
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := hello.ServerName
			if host == "" {
				host = connectHost
			}
			if host == "" {
				return nil, errors.New("collect: client offered neither SNI nor a CONNECT target")
			}
			return p.ca.Leaf(host)
		},
		// 只声明 http/1.1：客户端的 ALPN 里通常同时有 h2 与 http/1.1（实测），
		// 协商出 h2 之后帧层不是我们这一层能解的东西。
		NextProtos: []string{"http/1.1"},
		// 目标侧不校验（见文件头）。客户端侧的证书由我们签发，也不需要再校验。
		MinVersion: tls.VersionTLS10,
	}
	tlsConn := tls.Server(&bufferedConn{Conn: conn, r: br}, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		p.stats.noteError(fmt.Errorf("TLS handshake with the client failed (host %q): %w", connectHost, err))
		return
	}
	sni := tlsConn.ConnectionState().ServerName
	if sni == "" {
		sni = connectHost
	}
	p.servePlainLoop(ctx, tlsConn, bufio.NewReaderSize(tlsConn, 32<<10), scheme, sni)
}

// servePlainLoop 在一条已就绪的连接上循环处理请求（keep-alive 由响应头决定）。
func (p *Proxy) servePlainLoop(ctx context.Context, conn net.Conn, br *bufio.Reader, scheme, host string) {
	for {
		_ = conn.SetDeadline(time.Now().Add(idleTimeout))
		if !p.handleRequest(ctx, conn, br, scheme, host) {
			return
		}
		select {
		case <-ctx.Done():
			return
		default:
		}
	}
}

// handleRequest 读一个请求、转发、把响应原样回给客户端，最后交给 Sink。
//
// 返回值表示这条连接还能不能继续用（响应说要关就不用了）。
func (p *Proxy) handleRequest(ctx context.Context, client io.Writer, br *bufio.Reader, scheme, tunnelHost string) bool {
	req, err := http.ReadRequest(br)
	if err != nil {
		if !errors.Is(err, io.EOF) {
			p.stats.noteError(fmt.Errorf("read request: %w", err))
		}
		return false
	}
	return p.doRequest(ctx, client, req, scheme, tunnelHost)
}

func (p *Proxy) doRequest(ctx context.Context, client io.Writer, req *http.Request, scheme, tunnelHost string) bool {
	p.stats.Seen.Add(1)

	target, err := targetAddr(req, scheme, tunnelHost)
	if err != nil {
		p.stats.noteError(err)
		return false
	}
	// 代理专用的跳码头不能带给源站：它们描述的是"客户端到代理"这一段。
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")
	// 请求行必须降成 origin-form（`GET /path`）再转发与入库。
	//
	// 客户端发给**代理**时是 absolute-form（`GET http://host/path`），而源站只接受
	// origin-form；原样转发时 example.com 直接回了 400（实测）。清空 RequestURI 让
	// Request.Write 用 URL.RequestURI() 重写请求行，Host 仍由 Host 头承载。
	// 入库的 raw 也因此是"客户端真正发给目标的样子"，而不是"发给代理的样子"。
	req.RequestURI = ""
	rawReq, err := httputil.DumpRequest(req, true)
	if err != nil {
		p.stats.noteError(fmt.Errorf("dump request: %w", err))
		return false
	}

	// 目标范围：不在范围内就**不发出去**。这一步必须在 dial 之前——发出去之后再拦，
	// "屏蔽"就只是事后记录。
	if p.cfg.Gate != nil {
		if gateErr := p.cfg.Gate.Check(target); gateErr != nil {
			p.stats.Blocked.Add(1)
			writeProxyError(client, http.StatusForbidden, "blocked by target scope: "+gateErr.Error())
			return false
		}
	}

	upstreamRaw, err := net.DialTimeout("tcp", target, dialTimeout)
	if err != nil {
		p.stats.noteError(fmt.Errorf("%s %s: dial %s: %w", req.Method, req.URL.Path, target, err))
		writeProxyError(client, http.StatusBadGateway, "target unreachable: "+err.Error())
		return false
	}
	// scheme=https 时我们必须自己在**上游这一段**再起一次 TLS：客户端已经跟我们握手了，
	// 接下来这一段是我们到源站的连接。用明文 TCP 打 443 时 example.com 回了 400（实测）。
	var upstream net.Conn = upstreamRaw
	if scheme == "https" {
		hostOnly, _, splitErr := net.SplitHostPort(target)
		if splitErr != nil {
			hostOnly = target
		}
		tlsUp := tls.Client(upstreamRaw, &tls.Config{
			// 目标证书不校验：渗透目标的自签、过期、域名不匹配是常态（见文件头）。
			InsecureSkipVerify: true,
			ServerName:         hostOnly,
			// 只给 http/1.1：源站若协商出 h2，这一段的帧我们解不了。
			NextProtos: []string{"http/1.1"},
		})
		if err := tlsUp.HandshakeContext(ctx); err != nil {
			p.stats.noteError(fmt.Errorf("%s %s: TLS to %s failed: %w", req.Method, req.URL.Path, target, err))
			writeProxyError(client, http.StatusBadGateway, "TLS to the target failed: "+err.Error())
			_ = upstreamRaw.Close()
			return false
		}
		upstream = tlsUp
	}
	defer upstream.Close()
	_ = upstream.SetDeadline(time.Now().Add(idleTimeout))

	if _, err := upstream.Write(rawReq); err != nil {
		p.stats.noteError(fmt.Errorf("write to %s: %w", target, err))
		writeProxyError(client, http.StatusBadGateway, "failed to forward the request")
		return false
	}

	resp, err := http.ReadResponse(bufio.NewReaderSize(upstream, 32<<10), req)
	if err != nil {
		p.stats.noteError(fmt.Errorf("read response from %s: %w", target, err))
		writeProxyError(client, http.StatusBadGateway, "no response from target")
		return false
	}
	defer resp.Body.Close()

	body, truncated, err := readBody(resp.Body)
	if err != nil {
		p.stats.noteError(fmt.Errorf("read body from %s: %w", target, err))
	}
	if truncated {
		p.stats.Truncated.Add(1)
		p.stats.noteError(fmt.Errorf("response body from %s exceeded %d bytes; the stored record is incomplete", target, maxCaptureBody))
	}
	// 把响应原样回给客户端。重放之前必须把 body 装回去。
	resp.Body = io.NopCloser(bytes.NewReader(body))
	rawResp, err := httputil.DumpResponse(resp, true)
	if err != nil {
		p.stats.noteError(fmt.Errorf("dump response: %w", err))
		return false
	}
	if _, err := client.Write(rawResp); err != nil {
		p.stats.noteError(fmt.Errorf("write response to the client: %w", err))
		return false
	}

	// 入库放最后：客户端的体验优先，记录是第二位的。失败只记账，不影响这次转发。
	cap := Capture{
		Scheme:      scheme,
		Host:        target,
		SNI:         tunnelHost,
		RequestRaw:  rawReq,
		Status:      resp.StatusCode,
		RespHeaders: headersBlock(resp),
		RespBody:    body,
		Truncated:   truncated,
		CapturedAt:  time.Now(),
	}
	if err := p.sink.Capture(ctx, cap); err != nil {
		p.stats.noteError(fmt.Errorf("store %s %s: %w", req.Method, req.URL.Path, err))
	} else {
		p.stats.Stored.Add(1)
	}
	return !resp.Close
}

// readBody 读完整响应体，超过上限就停下并报告 truncated。
func readBody(r io.Reader) ([]byte, bool, error) {
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(r, maxCaptureBody+1))
	if err != nil {
		return buf.Bytes(), false, err
	}
	if n > maxCaptureBody {
		return buf.Bytes()[:maxCaptureBody], true, nil
	}
	return buf.Bytes(), false, nil
}

// headersBlock 把响应头重排成文本块（不含状态行：状态码单独存）。
func headersBlock(resp *http.Response) []byte {
	var buf bytes.Buffer
	_ = resp.Header.Write(&buf)
	return buf.Bytes()
}

// targetAddr 解析"这条请求要发给谁"。
func targetAddr(req *http.Request, scheme, tunnelHost string) (string, error) {
	host := ""
	if req.URL != nil && req.URL.Host != "" {
		host = req.URL.Host
	} else if req.Host != "" {
		host = req.Host
	} else {
		host = tunnelHost
	}
	if host == "" {
		return "", fmt.Errorf("collect: %s %q has no host to forward to", req.Method, req.URL.String())
	}
	return withDefaultPort(host, scheme), nil
}

func withDefaultPort(host, scheme string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	port := "80"
	if scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), port)
}

// writeProxyError 只在我们自己没拿到源站响应时用：给客户端一个可读的 502，
// 而不是让连接默默断掉（那样用户只会看到"工具没反应"）。
func writeProxyError(w io.Writer, status int, msg string) {
	body := "vhk proxy: " + msg + "\n"
	resp := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_, _ = io.WriteString(w, resp)
}

// peekLine 返回第一行（不含 CR/LF）并消费它。
func peekLine(br *bufio.Reader) (string, error) {
	for n := 1; n <= maxHeaderBytes; n++ {
		b, err := br.Peek(n)
		if err != nil {
			return "", err
		}
		if b[n-1] == '\n' {
			line := strings.TrimRight(string(b), "\r\n")
			_, _ = br.Discard(n)
			return line, nil
		}
	}
	return "", fmt.Errorf("the first line is longer than %d bytes", maxHeaderBytes)
}

// drainHeaders 消费到头行为止。
func drainHeaders(br *bufio.Reader, maxLines int) error {
	for i := 0; i < maxLines; i++ {
		line, err := peekLine(br)
		if err != nil {
			return err
		}
		if line == "" {
			return nil
		}
	}
	return fmt.Errorf("more than %d header lines", maxLines)
}

// bufferedConn 让 tls.Server 从 bufio 里读（CONNECT 之后的字节可能已经在缓冲区里）。
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// isLoopbackHost 判断 host:port 里的 host 是不是"只有本机能连"。
//
// 空 host（":8090"）**不是**回环：net.Listen 会把它绑到所有网卡上，那正是这条检查要拦的情况。
func isLoopbackHost(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// truncate 只用于错误消息里的一段文本。
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
