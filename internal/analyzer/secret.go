package analyzer

import (
	"regexp"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// secretAnalyzer 是内置的敏感信息分析器（注册名 "secret"）。
//
// # 扫描面：只扫响应体与请求头，刻意不扫请求体
//
// 扫描面是**故意**这么窄的，不是遗漏：
//   - 响应体：服务端把自己的密钥/配置回吐给客户端，是最典型、最值钱的泄漏面；
//   - 请求头：Authorization、Cookie、X-Api-Key、以及调试头里的口令，都会原样留在证据里。
//
// 不扫**请求体**：几乎所有登录/改密/注册表单都写着 password=，扫请求体会让绝大多数请求
// 都报一条 High，真实信号被淹没，报告也就没人看了。
// 代价是已知的假阴性：**只出现在请求体里的凭据**（例如用户提交的测试口令、被导出到请求体
// 里的配置、以及后续任务里攻击者用请求体投递的凭据）一条都不会报。这类证据仍然完整留在
// request.req_body 里，将来要补这一面，请作为一个独立的分析器（另一个注册名）去做，
// 而不是把这一个的扫描面放大——两者的噪音特征完全不同。
//
// 也不扫**响应头**：Set-Cookie、Location、ETag 大量天然带"看起来像凭据"的值，
// 单独做才有意义。所以本分析器只声明它对两个面负责。
//
// # 结论形状
//
// 每条规则最多产出一条结论，标题是**固定常量**（见 rules 里的 title 注释）：
// (request_id, analyzer, title) 是 finding 的唯一键，标题随命中内容变化会让每次重跑都新增一行。
// Detail 只写"命中了哪条规则、在哪个面上"，**绝不回抄命中的原文**——finding 会被写进报告
// 与导出的库，把私钥或口令抄进 Detail 就是二次泄漏。
//
// # 规则与置信度
//
// 三条规则都是形态匹配（正则），没有任何上下文校验，所以 Confidence 统一是 60，
// 全部标记 High 严重度由人工/后续 AI 复核（verdict 从 suspected 起）。M1 没有可用于
// 区分证据强度的信号，凭空给不同数字只是把猜测写得更像事实。
type secretAnalyzer struct {
	rules []secretRule
}

// secretAnalyzerName 是落库值 finding.analyzer，也是注册名与入口参数值。
const secretAnalyzerName = "secret"

// secretRule 是一条凭据识别规则。
type secretRule struct {
	name  string // 规则名，进 Detail（人能看懂的短名，不放正则原文）
	title string // 结论标题；同一条规则必须永远是同一个字符串，见 Result 的注释
	re    *regexp.Regexp
}

// NewSecretAnalyzer 返回内置的敏感信息分析器。
//
// 返回接口类型而不是具体类型：它只承诺契约，调用方（pipeline、Task 7）不需要知道实现。
func NewSecretAnalyzer() Analyzer {
	return &secretAnalyzer{rules: []secretRule{
		{
			name:  "私钥块",
			title: "响应或请求头中出现私钥块",
			// 只有 PEM 头，不含正文：私钥体（base64）在缺失头部时无法与噪声区分，硬扫会满屏误报。
			re: regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		},
		{
			name:  "AWS Access Key",
			title: "响应或请求头中出现 AWS Access Key",
			// (?i) 也作用于字符类，所以 [A-Z0-9] 实际连小写一起吃，这一条因此比字面宽松：
			// 它只求"看起来像 key 的赋值"，不保证是合法的 AWS key。宁可多报一条让人复核，
			// 也不要因为大小写严格化漏掉真 key——finding 的 verdict 本来就是 suspected。
			re: regexp.MustCompile(`(?i)\baws_access_key_id\b\s*[:=]\s*["']?[A-Z0-9]{16,}`),
		},
		{
			name:  "明文口令",
			title: "响应或请求头中出现明文口令",
			// 名字后面必须跟 : 或 = 再跟至少 6 个非空白字符：把"password"这个词本身
			// （提示文案、字段标签、帮助文档）排除掉，只留"确实在赋值"的形态。
			re: regexp.MustCompile(`(?i)\bpassword\b\s*[:=]\s*["']?[^\s"']{6,}`),
		},
	}}
}

func (*secretAnalyzer) Name() string { return secretAnalyzerName }

// Analyze 在响应体与请求头上逐条规则匹配，按规则注册顺序返回结论（见类型注释的扫描面说明）。
//
// 同一条规则两个面都命中时只报一条，Detail 写先命中的那个面（响应体优先）：
// 对"这条请求泄漏了凭据"这个判断来说，两处都有并不会让它更严重，只会让报告更长。
func (s *secretAnalyzer) Analyze(rec httpreq.Record) []Result {
	// 证据字段是 httpreq.Raw：这里要的是字节本身（逐字节取自抓到的报文），不是某个解析视图。
	body := rec.RespBody.String()
	var out []Result
	for _, rule := range s.rules {
		var where string
		switch {
		case rule.re.MatchString(body):
			where = "响应体"
		case rule.re.MatchString(rec.ReqHeaders.String()):
			where = "请求头"
		default:
			continue // 这一条规则没命中，看下一条；命中不打断循环，每条规则各自成一条结论
		}
		out = append(out, Result{
			Analyzer:   secretAnalyzerName,
			Title:      rule.title,
			Severity:   "High",
			Confidence: 60,
			Detail:     "命中规则：" + rule.name + "；位置：" + where,
		})
	}
	return out
}
