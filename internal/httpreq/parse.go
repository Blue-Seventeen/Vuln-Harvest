package httpreq

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// maxBodyBytes 是请求体上限（8 MiB）。超限是显式错误，不截断：存半截证据比不存更容易误判。
const maxBodyBytes = 8 << 20

// ParseRaw 解析一段粘贴过来的原始 HTTP 请求文本（Burp/Yakit 复制出来的形态）。
//
// # 什么取自原文，什么可以归一
//
// 证据字段全部是**原始输入字节的切片**（[]byte(text) 的区间），一个字节都不重排、不重新转义：
//   - RequestLine：抓到的请求行原文，不含行尾 CR/LF。以前这一行根本没存，是"证据里缺了
//     半句话"——没有它就无法回答"这条记录的方法与 target 是不是原文写的那样"；
//   - URLRaw（落库为 url_raw）：请求行里第二段，**逐字节**。origin-form 就是 `/p?q`，
//     absolute-form 就是 `http://h/p?q`。以前这里存的是 `"http://" + Host + RequestURI()`
//     的重建值：scheme 被常量覆盖（`GET https://example.com:443/p` 变成 http://…，于是
//     host_key 记成 "example.com:443"，同一台 HTTPS 资产被拆成两台），凭据整段消失
//     （`GET http://u:p@example.com/p`），`#`/`"` 被转义成 `%23`/`%22`（存下来的字节与抓到的
//     字节不同）。重建值再"看起来对"也不是证据；
//   - ReqHeaders：请求行之后、空行之前的那几行，逐字节（含原始名字大小写、冒号后的原始空格、
//     重复行、chunked 声明、以及 CRLF 本身）。以前 CRLF 被归一成 LF，那同样是一次重编码；
//   - ReqBody：第一个空行之后的字面字节。
//
// 只有**派生**字段才归一：Method 取 ReadRequest 的解析结果；Scheme/HostKey/Path/QueryKeys 从
// target 与 Host 头推出来（见 newRecord）。派生字段可以补默认值，证据不行。
//
// # 为什么不读 ReadRequest 的体部
//
// ReadRequest 只认 Content-Length/Transfer-Encoding，粘贴流量常常两者都没有，它便把体部当空
// 丢掉，而本包服务的是证据库，"我们实际发出去的字节"就是证据。边界的定位与体部的取法见
// boundary：先找 "\r\n\r\n"，再退到 "\n\n"，之后的字节原样存下。刻意保留的后果：chunked 体部
// 的 chunk 框架与 CRLF 原样保留、不解码；multipart 体部里的 CRLF 原样保留（那是语法的一部分）；
// Content-Length 小于实际体部也不截断；整段没有空行时体部为空；超过 8 MiB 显式报错，不截断。
// 头部会被归一成 LF 后交给 ReadRequest——那只是一次性解析视图，绝不回存。
//
// # origin-form 没有 scheme
//
// `GET /p HTTP/1.1` 的 target 里没有 scheme，也没有端口语义可查。这里补 defaultScheme（http）并
// 把 SchemeCaptured 置 false：默认值是允许的，冒充"抓到的"不允许。后果仍在：若 Host 头写成
// "example.com:443"，它的主机键就是 "example.com:443"，而抓到的同一台 HTTPS 资产是
// "example.com"（HostKey 只折叠各自 scheme 下的默认端口），聚合时会分成两台主机。不要为此加
// 第二个入口或改签名——粘贴文本里没有这条信息，方案归属调用方：ParseRawWithScheme 收一个可选的
// scheme，**在派生字段那一步**（newRecord）用它代替默认值。事后覆盖 Record.Scheme 是错的：
// HostKey 的端口折叠依赖 scheme，事后改 Scheme 会把 "example.com:443" 留成 http 下的键
// （443 那时不是默认端口），一条 HTTPS 资产会与自己的另一个观测分成两台主机。
func ParseRaw(text string) (Record, error) { return ParseRawWithScheme(text, "") }

// ParseRawWithScheme 与 ParseRaw 相同，外加一个可选的 scheme（"http" / "https"，大小写不限）。
//
// scheme 只对 **origin-form** 的 target 生效（`GET /p HTTP/1.1`：报文里没有 scheme 可抓），
// 并且只用在派生字段这一步：Scheme 取它，HostKey 的默认端口折叠随之按新 scheme 计算。
// absolute-form 的 target（`GET https://h/p HTTP/1.1`）自己就带着 scheme，再声明一个不同的值
// 是**证据矛盾**，显式报错而不是覆盖。
//
// 声明过 scheme 的记录仍然 SchemeCaptured=false：那个值来自调用方的声明，不是抓包里的字节。
// 库里的 scheme_captured 列回答的正是"这个 scheme 是抓到的还是补的"，声明与默认值同属"补的"
// 一侧，区别只在于补的是哪一个值（默认 http，还是调用方说的那个）——M1 不为此加一列。
func ParseRawWithScheme(text, scheme string) (Record, error) {
	declared, err := declaredScheme(scheme)
	if err != nil {
		return Record{}, err
	}
	if strings.TrimSpace(text) == "" {
		return Record{}, errors.New("raw request: empty input")
	}
	// 整个输入只转一次字节切片：下面所有证据都是 in 上的区间，共享同一份缓冲区。
	in := []byte(text)
	bodyStart, lineTerm := boundary(in)
	if len(in)-bodyStart > maxBodyBytes {
		return Record{}, fmt.Errorf("raw request: body is %d bytes, over the %d-byte limit",
			len(in)-bodyStart, maxBodyBytes)
	}
	rawHead := in[:bodyStart]

	// ReadRequest 的输入是头部的 LF 归一**副本**（一次性解析视图），它只负责请求行与校验。
	head := strings.ReplaceAll(string(rawHead), "\r\n", "\n")
	if !strings.HasSuffix(head, "\n\n") {
		head = strings.TrimRight(head, "\n") + "\n\n"
	}
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(head)))
	if err != nil {
		return Record{}, fmt.Errorf("raw request: %w", err)
	}

	lineStop, hdrStart := splitRequestLine(rawHead)
	requestLine := Slice(in, 0, lineStop)
	target, err := targetToken(in, 0, lineStop)
	if err != nil {
		return Record{}, fmt.Errorf("raw request: %w", err)
	}
	if target.String() == "*" {
		// OPTIONS * 的 request-target 无法用 Record 表达：拼成 URL 会造出一个主机键为 "h*" 的假目标。
		return Record{}, errors.New(`raw request: request-target "*" is not supported`)
	}
	if !ExpressibleTarget(target.String()) {
		// authority-form（CONNECT 的 `host:port`）以及任何既不以 "/" 开头、也不含 "://" 的
		// target 都无法用 Record 表达：没有 scheme，也没有可派生的路径段。以前这种记录会被
		// 硬塞成一条 path="A:" 的记录，然后在落库口才被拒（"neither origin-form nor
		// absolute URL"）——错误出现在离原因很远的层。这个缝隙是 fuzz 抓出来的，现在在解析处
		// 显式失败，判据与落库侧共用 ExpressibleTarget。
		return Record{}, fmt.Errorf("raw request: request-target %q is neither origin-form nor absolute-form; "+
			"only those two forms are supported", target.String())
	}

	// 头部块 = 请求行之后、空行之前，逐字节。结尾空行的那一个行终止符要留下前面那行自己的，
	// 所以只回退一个行终止符的长度（"\r\n" 2 字节，"\n" 1 字节；没有空行时 lineTerm==0）。
	hdrEnd := bodyStart - lineTerm
	if hdrEnd < hdrStart {
		hdrEnd = hdrStart
	}

	return newRecord(
		"raw request",
		req.Method,
		target,
		requestLine,
		Slice(in, hdrStart, hdrEnd),
		Slice(in, bodyStart, len(in)),
		req.Host,
		declared,
	)
}

// ErrDeclaredScheme 标记"声明的 scheme 用不了"这一类解析失败：声明了 http/https 之外的 scheme，
// 或者声明与 request-target 里已经抓到的 scheme 矛盾。
//
// 它单独存在，是因为调用方（pipeline 的解析回退）必须能把它与"这段输入也许是一条 curl 命令"
// 分开：一条矛盾的声明不会因为退回 curl 解析器就变成合法的，把它折成"读不懂这段输入"等于把
// 一句准确的错误换成一句误导的。
var ErrDeclaredScheme = errors.New("declared scheme")

// declaredScheme 归一调用方声明的 scheme：空串表示"没有声明"，其余只接受 http / https。
//
// 只收这两个是因为本产品的所有派生（HostKey 的默认端口折叠、规范 URL、资产聚合）都按 HTTP
// 语义工作：声明一个 ftp:// 或 ws:// 进来，得到的是一条能落库、但聚合语义没定义过的记录。
// 拒绝比"接受一个我们不会正确处理的 scheme"好。
func declaredScheme(scheme string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(scheme))
	switch s {
	case "":
		return "", nil
	case "http", "https":
		return s, nil
	default:
		return "", fmt.Errorf("%w: scheme %q is not supported: only http and https are", ErrDeclaredScheme, scheme)
	}
}

// splitRequestLine 在原始头部字节里定位请求行的结束与头部的开始。
//
// lineStop 是请求行的上界（不含行尾 CR），hdrStart 是下一行（第一个头部行）的起点。
// 整段没有换行时（`GET http://h/p HTTP/1.1` 这种只有一行的粘贴）两者都是输入末尾。
func splitRequestLine(rawHead []byte) (lineStop, hdrStart int) {
	nl := bytes.IndexByte(rawHead, '\n')
	switch {
	case nl < 0:
		return len(rawHead), len(rawHead)
	case nl > 0 && rawHead[nl-1] == '\r':
		return nl - 1, nl + 1
	default:
		return nl, nl + 1
	}
}

// targetToken 取请求行里的第二段（request-target），逐字节，不重新转义。
//
// 请求行的形状是 `method SP request-target SP HTTP-version`，所以两个空格之间就是它。
// 取不到两段时显式报错：走到这里说明 ReadRequest 收下了一行我们无法逐字节切分的请求行，
// 与其猜一段出来当证据，不如让这次导入失败。
func targetToken(in []byte, lineStart, lineStop int) (Raw, error) {
	first := bytes.IndexByte(in[lineStart:lineStop], ' ')
	if first <= 0 {
		return Raw{}, fmt.Errorf("cannot find the request-target in %q", string(in[lineStart:lineStop]))
	}
	rest := lineStart + first + 1
	second := bytes.IndexByte(in[rest:lineStop], ' ')
	if second <= 0 {
		return Raw{}, fmt.Errorf("cannot find the request-target in %q", string(in[lineStart:lineStop]))
	}
	return Slice(in, rest, rest+second), nil
}

// boundary 在**原始未修改**的字节上切出头部与体部的边界：先找 "\r\n\r\n"，再退到 "\n\n"；
// 两者都命中时取位置更早的那个——否则"LF 头 + CRLF 体部"这种从终端里拼出来的粘贴会把体部里
// 更靠后的 "\r\n\r\n" 误当成边界。找不到边界时整段都是头部、体部为空：粘贴常丢掉末尾那个空行，
// 而头部本身是完整的，不该因此报 EOF。
//
// 返回值 bodyStart 是第一个体部字节的下标，lineTerm 是一个行终止符的长度（"\r\n" 2、" \n" 1，
// 未找到边界时 0），调用方用它把"空行"从头部块里减出去。
func boundary(in []byte) (bodyStart, lineTerm int) {
	crlf := bytes.Index(in, []byte("\r\n\r\n"))
	lf := bytes.Index(in, []byte("\n\n"))
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return crlf + 4, 2
	case lf >= 0:
		return lf + 2, 1
	}
	return len(in), 0
}

// ParseCurl 解析一条 curl 命令，支持 -X/--request、-H/--header、
// -d/--data/--data-raw/--data-binary 与一个 http(s) URL。scheme 取自 URL；给了 -X 就用 -X，只有没给
// -X 时 -d 才把方法定为 POST；重复的 -d 按 curl 语义用 "&" 拼接；体部同样受 8 MiB 上限约束。
//
// 证据侧与 ParseRaw 一样逐字节：URLRaw 就是那条 URL 参数原文（不存 u.String()），每个 -H 的
// 参数值原样成为头部块里的一行（**按书写顺序**，不排序、不按名字分组）。一条命令没有报文，
// 所以这三段只能各自装进缓冲区再切片——但每一行的字节都来自命令文本，没有一个是把
// http.Header 反渲染出来的。以前这里按名字排序渲染：排序是对解析结构的重排，同名值会被聚到
// 一起，与用户写下的顺序（也就是 curl 实际发出的顺序）不一致。
//
// 静默忽略的开关（不改变发出去的请求）：-s/--silent、-k/--insecure、-v/--verbose、--compressed、
// -L/--location、-i/--include。
//
// 其余一律报错，绝不静默丢弃：会改变请求但这里不支持的开关（-A、-e、-b、-u、--data-urlencode、-F、
// -T，以及 -d 族参数以 "@" 开头表示从文件取体部）报错并给出 -H 等价写法——丢掉一个 -A 的
// User-Agent 或一个 -b 的 Cookie，产出的记录就不是用户想发的那个请求；其他任何未知开关也报错，
// 因为分词后无法判断一个未知开关是否带值，而"带值"的未知开关往往就是在改请求。
//
// 分词是最小化的 shell 分词（单双引号成组），不做转义、变量展开、重定向、管道与续行。首个 token 是
// curl 自己时（curl、curl.exe，可带完整路径）会被剥掉。
func ParseCurl(cmd string) (Record, error) {
	fields, err := splitCurlFields(cmd)
	if err != nil {
		return Record{}, err
	}
	var (
		headerLines []string
		dataParts   []string
		bodyLen     int
		method      string
		rawURL      string
		methodSet   bool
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
			return Record{}, fmt.Errorf("curl: %q needs a value", f)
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
			if _, _, ok := strings.Cut(v, ":"); !ok {
				return Record{}, fmt.Errorf("curl: header %q is not in \"Name: value\" form", v)
			}
			headerLines = append(headerLines, v) // 原样，不 TrimSpace：那会把用户写的空格改掉
		case "-d", "--data", "--data-raw", "--data-binary":
			if strings.HasPrefix(v, "@") {
				return Record{}, fmt.Errorf("curl: %q %q reads the body from a file; inline the body instead", f, v)
			}
			if len(dataParts) > 0 {
				bodyLen++ // 拼接用的 "&"
			}
			bodyLen += len(v)
			if bodyLen > maxBodyBytes {
				return Record{}, fmt.Errorf("curl: body is %d bytes, over the %d-byte limit", bodyLen, maxBodyBytes)
			}
			dataParts = append(dataParts, v)
		}
	}
	if !methodSet {
		method = http.MethodGet
		if len(dataParts) > 0 {
			method = http.MethodPost
		}
	}
	if rawURL == "" {
		return Record{}, errors.New("curl: no url found")
	}
	return newRecord(
		"curl",
		method,
		Slice([]byte(rawURL), 0, len(rawURL)),
		Raw{}, // 一条命令没有请求行
		headerBlock(headerLines),
		bodyBlock(dataParts),
		"", // authority 来自 URL，不来自 Host 头
		"", // 一条 curl 的 URL 自带 scheme，没有可声明的空白
	)
}

// headerBlock 把 -H 参数值按书写顺序装进一个缓冲区，每行一个，末尾带 "\n"。
//
// **帧格式是合成的，不是证据**：一条 curl 命令里没有"头部块"这个东西，只有一个个 -H 参数。
// 于是本函数补的两样东西都只是框架，命令里并没有这些字节：
//   - 行与行之间的分隔符 "\n"；
//   - 末尾那个 "\n"（输入里根本没有它）。
//
// 证据是每个 -H 的**值本身**（原样，含冒号后的空格，不 TrimSpace）；框架是这里加的。
//
// 补末尾换行的理由是"每一行都是一个完整的头部行"：HTTP 的头部行自带行终止符，一个最后一行
// 不带终止符的块读起来像被截断了。**不是**因为"两条路径产出的东西同形"——它们不同形：
// ParseRaw 的头部块结尾是**输入自己的**行终止符（CRLF 抓包就以 "\r\n" 收尾，LF 抓包以 "\n"），
// 而这里合成的是 "\n"。把两条路径的字节当成可以逐字节比较的东西是错的；能比较的是"块里的
// 每一行"（见 TestParseCurlEvidenceObeysTheStatedFraming 对这条规则的断言）。
//
// 没有 -H 时返回零值 Raw（"没有头部证据"），而不是空切片的 Raw：前者在库里是 ”（列默认值），
// 与"写了个空头部块"没有区别，但零值能表达"这条记录本来就没写头部"。
func headerBlock(lines []string) Raw {
	if len(lines) == 0 {
		return Raw{}
	}
	buf := []byte(strings.Join(lines, "\n") + "\n")
	return Slice(buf, 0, len(buf))
}

// bodyBlock 把 -d 的参数值按 curl 语义用 "&" 拼起来。没有 -d 时返回零值 Raw（"没有体部"），
// 落库为 NULL，与"体部是空的"（零长 BLOB）区分。
func bodyBlock(parts []string) Raw {
	if len(parts) == 0 {
		return Raw{}
	}
	buf := []byte(strings.Join(parts, "&"))
	return Slice(buf, 0, len(buf))
}

// newRecord 是两条解析路径共用的组装器：证据字段原样收下，派生字段在这里一次算出。
//
// 派生规则（都不碰证据）：
//   - absolute-form 的 target（`http://h/p`、curl 的 URL）：scheme 与 authority 取自它，
//     SchemeCaptured=true。net/url 只用来取这两个值，路径段仍取原文（见 CanonicalTarget）；
//   - 其余（origin-form `/p`）：authority 取 Host 头，scheme 取 declared（调用方声明的那个），
//     没有声明就取 defaultScheme；两种情况都 SchemeCaptured=false；没有 Host 头就报错，
//     不伪造一行；
//   - Path 是路径段的**解码**形态，只用于展示与检索；去重走转义形态（URLNormalized）。
func newRecord(origin, method string, target, requestLine, reqHeaders, body Raw, hostHeader, declared string) (Record, error) {
	targetText := target.String()
	rest, absolute := splitAbsoluteTarget(targetText)
	rec := Record{
		Method:      method,
		URLRaw:      target,
		RequestLine: requestLine,
		ReqHeaders:  reqHeaders,
		ReqBody:     body,
	}
	if absolute {
		u, err := url.Parse(targetText)
		if err != nil {
			return Record{}, fmt.Errorf("%s: parse request-target %q: %w", origin, targetText, err)
		}
		if u.Host == "" || u.Scheme == "" {
			return Record{}, fmt.Errorf("%s: request-target %q is not a usable absolute URL (scheme=%q host=%q)",
				origin, targetText, u.Scheme, u.Host)
		}
		// 抓到的 scheme 与调用方声明的 scheme 不一致是矛盾，不是"以谁为准"的问题。
		// 大小写不敏感地比较：u.Scheme 已是小写（url.Parse 的规则），declared 也归一过。
		if declared != "" && !strings.EqualFold(declared, u.Scheme) {
			return Record{}, fmt.Errorf("%w: %s: the request-target already carries the scheme %q, so a "+
				"scheme argument cannot say %q: the capture and the declaration disagree",
				ErrDeclaredScheme, origin, u.Scheme, declared)
		}
		rec.Scheme, rec.SchemeCaptured, rec.HostKey = u.Scheme, true, HostKey(u)
	} else {
		if hostHeader == "" {
			return Record{}, fmt.Errorf("%s: %q is origin-form but no Host header was captured", origin, targetText)
		}
		scheme := defaultScheme
		if declared != "" {
			scheme = declared
		}
		u := &url.URL{Scheme: scheme, Host: hostHeader}
		rec.Scheme, rec.SchemeCaptured, rec.HostKey = scheme, false, HostKey(u)
		rest = targetText
	}
	// 空主机键不是一个可用的聚合键：HostKey 会把 `Host: .` 这类只有根点的值归一成空串，
	// 于是所有这类记录在资产视图里塌成同一个"空主机"，落库口也会拒绝它（scheme/host_key
	// 必须有派生值）。这一条同样是 fuzz 抓出来的（输入 `0 / HTTP/0.0` + `Host:.`）。
	if rec.HostKey == "" {
		authority := hostHeader
		if absolute {
			authority = targetText
		}
		return Record{}, fmt.Errorf("%s: cannot derive a host key from %q", origin, authority)
	}
	escapedPath, rawQuery := splitTargetQuery(rest)
	rec.Path = decodePath(escapedPath)
	rec.QueryKeys = queryKeysFromRaw(rawQuery)
	return rec, nil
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
