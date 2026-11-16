package httpreq

import (
	"bufio"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// maxBodyBytes 是请求体上限（8 MiB）。超限是显式错误，不截断：存半截证据比不存更容易误判。
const maxBodyBytes = 8 << 20

// ParseRaw 解析一段粘贴过来的原始 HTTP 请求文本（Burp/Yakit 复制出来的形态）。
//
// 体部逐字节取自**原始输入**，不用 http.ReadRequest 交出来的体部：ReadRequest 只认
// Content-Length/Transfer-Encoding，粘贴流量常常两者都没有，它便把体部当空丢掉，而本包服务的是证据
// 库，"我们实际发出去的字节"就是证据。边界的定位与体部的取法见 splitRaw：先找 "\r\n\r\n"，再退到
// "\n\n"，之后的字节原样存下。头部可以被归一（CRLF->LF）后交给 ReadRequest——那只是一次性视图；
// 体部绝不取自归一后的副本，被悄悄重新编码过的证据比缺失更糟，因为它看起来是对的。刻意保留的后果：
// chunked 体部的 chunk 框架与 CRLF 原样保留、不解码；multipart 体部里的 CRLF 原样保留（那是语法的
// 一部分）；Content-Length 小于实际体部也不截断；整段没有空行时体部为空；超过 8 MiB 显式报错，不截断。
//
// 文本里没有 scheme，这里固定取 "http"，不猜。后果：HTTPS 请求若 Host 头写成 "example.com:443"，
// 它的主机键就是 "example.com:443"，而扫描到的同一台 HTTPS 资产是 "example.com"（HostKey 只折叠
// 各自 scheme 下的默认端口），聚合时会分成两台主机。不要为此加第二个入口或改签名——粘贴文本里没有
// 这条信息，方案归属导入端点（T7）：由它接收可选 scheme 并覆盖 Record.Scheme。
//
// 头部块（ReqHeaders）逐行取自**原始头部文本**：请求行之后、空行之前的那几行，按书写顺序照抄，保留原始
// 名字大小写（不做 MIME 规范化）、冒号后的原始空格与重复行，只去掉行尾 CR，行与行之间及末尾统一用
// "\n"。不伪造任何没写过的行：粘贴里没有 Host 就没有（HTTP/1.0 风格或 absolute-form 时很常见），
// URL 与 HostKey 仍来自 request-target/authority。头部必须取自原文而不是由 http.Header 反渲染：net/http
// 会把它"认领"的头从 map 里搬走（Host 进 req.Host，Transfer-Encoding 进 req.TransferEncoding），
// 反渲染出来的头部会静默丢掉 Transfer-Encoding——结果是一条带 chunk 框架体部、却没有 chunked 声明的
// 记录，自相矛盾、既不能复现也不是证据。ReadRequest 只负责请求行与校验。
func ParseRaw(text string) (Record, error) {
	if strings.TrimSpace(text) == "" {
		return Record{}, errors.New("raw request: empty input")
	}
	rawHead, body := splitRaw(text)
	if len(body) > maxBodyBytes {
		return Record{}, fmt.Errorf("raw request: body is %d bytes, over the %d-byte limit", len(body), maxBodyBytes)
	}
	head := strings.ReplaceAll(rawHead, "\r\n", "\n") // 只有头部视图被归一，体部不碰
	if !strings.HasSuffix(head, "\n\n") {
		head = strings.TrimRight(head, "\n") + "\n\n"
	}
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head)))
	if err != nil {
		return Record{}, fmt.Errorf("raw request: %w", err)
	}
	if req.Host == "" {
		return Record{}, errors.New("raw request: no Host")
	}
	if req.URL.Path == "*" {
		// OPTIONS * 的 request-target 无法用 Record 表达：拼成 URL 会造出一个主机键为 "h*" 的假目标。
		return Record{}, errors.New(`raw request: request-target "*" is not supported`)
	}
	// ReadRequest 的体部按设计不用（见函数注释），所以不必关闭它。
	return newRecord("raw request", req.Method, "http://"+req.Host+req.URL.RequestURI(), rawHeaderBlock(rawHead), []byte(body))
}

// rawHeaderBlock 从原始头部文本切出记录里的头部块：跳过请求行与结尾的空行，其余按书写顺序照抄——原始
// 大小写、冒号后的原始空格、重复行都保留，只去掉行尾 CR；行与行之间及末尾用 "\n" 连接，与 ParseCurl 的
// headerBlock 同形，两路记录可以互相 diff。
//
// 边界空行由 splitRaw 一起交回（头部以 "\n\n" 或 "\r\n\r\n" 结尾），所以这里先砍掉尾部空行再砍请求行。
func rawHeaderBlock(rawHead string) string {
	lines := strings.Split(strings.ReplaceAll(rawHead, "\r\n", "\n"), "\n")
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) <= 1 {
		return ""
	}
	var sb strings.Builder
	for _, line := range lines[1:] { // 第 0 行是请求行
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	return sb.String()
}

// splitRaw 在**原始未修改**的文本上切出头部与体部：边界先找 "\r\n\r\n"，再退到 "\n\n"；两者都命中时
// 取位置更早的那个——否则"LF 头 + CRLF 体部"这种从终端里拼出来的粘贴会把体部里更靠后的 "\r\n\r\n"
// 误当成边界。找不到边界时整段都是头部、体部为空：粘贴常丢掉末尾那个空行，而头部本身是完整的，
// 不该因此报 EOF。
//
// 头部随后会被归一成 LF 交给 http.ReadRequest，那只是一次性解析视图；体部必须逐字节取自原文，
// 因为它是证据。
func splitRaw(text string) (head, body string) {
	crlf := strings.Index(text, "\r\n\r\n")
	lf := strings.Index(text, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return text[:crlf+4], text[crlf+4:]
	case lf >= 0:
		return text[:lf+2], text[lf+2:]
	}
	return text, ""
}

// ParseCurl 解析一条 curl 命令，支持 -X/--request、-H/--header、
// -d/--data/--data-raw/--data-binary 与一个 http(s) URL。scheme 取自 URL；给了 -X 就用 -X，只有没给
// -X 时 -d 才把方法定为 POST；重复的 -d 按 curl 语义用 "&" 拼接；体部同样受 8 MiB 上限约束。
//
// 静默忽略的开关（不改变发出去的请求）：-s/--silent、-k/--insecure、-v/--verbose、--compressed、
// -L/--location、-i/--include。
//
// 其余一律报错，绝不静默丢弃：会改变请求但这里不支持的开关（-A、-e、-b、-u、--data-urlencode、-F、
// -T，以及 -d 族参数以 "@" 开头表示从文件取体部）报错并给出 -H 等价写法——丢掉一个 -A 的 User-Agent
// 或一个 -b 的 Cookie，产出的记录就不是用户想发的那个请求；其他任何未知开关也报错，因为分词后无法
// 判断一个未知开关是否带值，而"带值"的未知开关往往就是在改请求。
//
// 分词是最小化的 shell 分词（单双引号成组），不做转义、变量展开、重定向、管道与续行。首个 token 是
// curl 自己时（curl、curl.exe，可带完整路径）会被剥掉。
func ParseCurl(cmd string) (Record, error) {
	fields, err := splitCurlFields(cmd)
	if err != nil {
		return Record{}, err
	}
	var (
		headers   = http.Header{}
		body      []byte
		method    string
		rawURL    string
		methodSet bool
		dataSet   bool
	)
	for i := 0; i < len(fields); i++ {
		f := fields[i]
		// 先分类：忽略、URL、不支持的开关各有明确的处置，剩下的才需要取值。
		if curlNoopFlags[f] {
			continue
		}
		if strings.HasPrefix(f, "http://") || strings.HasPrefix(f, "https://") {
			if rawURL != "" {
				// 一条 curl 两条 URL 就是两个请求；静默只留后一个等于替用户丢掉一个目标。
				return Record{}, fmt.Errorf("curl: url given twice (%q then %q); one record is one request", rawURL, f)
			}
			rawURL = f
			continue
		}
		if advice, ok := curlUnsupportedFlags[f]; ok {
			return Record{}, fmt.Errorf("curl: unsupported flag %q: %s", f, advice)
		}
		if !strings.HasPrefix(f, "-") {
			return Record{}, fmt.Errorf("curl: unexpected argument %q (only an http(s) URL is accepted here)", f)
		}
		if !curlValuedFlags[f] {
			return Record{}, fmt.Errorf("curl: unsupported flag %q; only -X, -H and -d are supported", f)
		}
		if i+1 >= len(fields) {
			return Record{}, fmt.Errorf("curl: %s needs a value", f)
		}
		i++
		v := fields[i]
		switch f {
		case "-X", "--request":
			if methodSet {
				// 重复 -X 静默覆盖会让第一个方法消失；两个方法就是两个请求。
				return Record{}, fmt.Errorf("curl: %s given twice (%q then %q); one record is one request", f, method, strings.ToUpper(v))
			}
			method, methodSet = strings.ToUpper(v), true
		case "-H", "--header":
			name, value, ok := strings.Cut(v, ":")
			if !ok {
				return Record{}, fmt.Errorf("curl: header %q is not in \"Name: value\" form", v)
			}
			headers.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		case "-d", "--data", "--data-raw", "--data-binary":
			if strings.HasPrefix(v, "@") {
				return Record{}, fmt.Errorf("curl: %s %s reads the body from a file; inline the body instead", f, v)
			}
			if dataSet {
				body = append(body, '&')
			}
			body = append(body, v...)
			dataSet = true
			if len(body) > maxBodyBytes {
				return Record{}, fmt.Errorf("curl: body is %d bytes, over the %d-byte limit", len(body), maxBodyBytes)
			}
		}
	}
	if !methodSet {
		method = http.MethodGet
		if dataSet {
			method = http.MethodPost
		}
	}
	if rawURL == "" {
		return Record{}, errors.New("curl: no url found")
	}
	return newRecord("curl", method, rawURL, headerBlock(headers), body)
}

// newRecord 解析 rawURL 并组装记录，两个解析入口共用；origin 是错误前缀（"raw request" / "curl"）。
// 头部文本由各入口自己产出：ParseRaw 从原始文本切片（证据），ParseCurl 从 -H 排序渲染（没有原文可抄）。
func newRecord(origin, method, rawURL, reqHeaders string, body []byte) (Record, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return Record{}, fmt.Errorf("%s: parse url %q: %w", origin, rawURL, err)
	}
	if u.Host == "" {
		return Record{}, fmt.Errorf("%s: url %q has no host", origin, rawURL)
	}
	return Record{
		Method:     method,
		Scheme:     u.Scheme,
		HostKey:    HostKey(u),
		Path:       u.Path,
		QueryKeys:  QueryKeyList(u),
		URLRaw:     u.String(),
		ReqHeaders: reqHeaders,
		ReqBody:    body,
	}, nil
}

// curlNoopFlags 是不改变请求的开关，静默忽略。
var curlNoopFlags = map[string]bool{
	"-s": true, "--silent": true, "-k": true, "--insecure": true, "-v": true, "--verbose": true,
	"--compressed": true, "-L": true, "--location": true, "-i": true, "--include": true,
}

// curlValuedFlags 是这里支持的、需要取值的开关。
var curlValuedFlags = map[string]bool{
	"-X": true, "--request": true, "-H": true, "--header": true,
	"-d": true, "--data": true, "--data-raw": true, "--data-binary": true,
}

// curlUnsupportedFlags 是会改变请求、但这里不支持的开关；值是给用户的替代写法。
var curlUnsupportedFlags = map[string]string{
	"-A": "use -H 'User-Agent: ...'", "--user-agent": "use -H 'User-Agent: ...'",
	"-e": "use -H 'Referer: ...'", "--referer": "use -H 'Referer: ...'",
	"-b": "use -H 'Cookie: ...'", "--cookie": "use -H 'Cookie: ...'",
	"-u": "use -H 'Authorization: Basic <base64 of user:pass>'", "--user": "use -H 'Authorization: Basic <base64 of user:pass>'",
	"--data-urlencode": "percent-encode the value yourself and pass it with -d",
	"-F":               "multipart bodies are not supported; send them with -H and -d",
	"--form":           "multipart bodies are not supported; send them with -H and -d",
	"-T":               "file uploads are not supported; inline the body with -d",
	"--upload-file":    "file uploads are not supported; inline the body with -d",
}

// headerBlock 把 curl 的 -H 集合渲染成 "Name: value\n" 行：名字排序、同名内保持值顺序。curl 路径没有
// 原文可抄（头部只是 -H 参数），排序给出确定性；ParseRaw 不走这里，那条路径的头部逐行取自原始文本。
func headerBlock(h http.Header) string {
	names := make([]string, 0, len(h))
	for name := range h {
		names = append(names, name)
	}
	sort.Strings(names)
	var sb strings.Builder
	for _, name := range names {
		for _, v := range h[name] {
			sb.WriteString(name + ": " + v + "\n")
		}
	}
	return sb.String()
}

// splitCurlFields 做最小化的 shell 分词，支持单双引号成组。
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
		case (r == ' ' || r == '\t' || r == '\n') && !inSingle && !inDouble:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("curl: unbalanced quotes")
	}
	flush()
	if len(out) > 0 && isCurlProgram(out[0]) {
		out = out[1:]
	}
	return out, nil
}

// isCurlProgram 判断首个 token 是不是 curl 自己：取最后一个路径分隔符之后的文件名、忽略大小写，接受
// curl 与 curl.exe。Windows 上粘出来的最常见形态就是 "curl.exe …" 或 "C:\…\curl.exe …"。
func isCurlProgram(tok string) bool {
	if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
		tok = tok[i+1:]
	}
	switch strings.ToLower(tok) {
	case "curl", "curl.exe":
		return true
	default:
		return false
	}
}
