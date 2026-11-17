package analyzer

import (
	"regexp"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// secretAnalyzer 是内置的敏感信息分析器（注册名 "secret"）。
//
// # 扫描面：四处都扫（响应体、响应头、请求体、请求头）
//
// 上一版只扫响应体与请求头，理由是"扫请求体会让每一条登录请求都报一条 High"。那个判断是错的，
// 而且错在最贵的方向：
//   - **登录口令、client_secret、refresh_token 几乎只出现在请求体里**。只扫响应体等于对
//     "我方主动提交了什么凭据"这件事完全失明，而那份证据恰恰是库里最完整的一份——请求体是
//     逐字节保留下来的；
//   - 响应头同样是最典型的外泄面之一：Set-Cookie 的会话令牌、Location 里带 token 的回跳、
//     `X-Debug-*` 头部里的调试口令。把它排除在外的唯一理由是"误报多"，而误报多的处置是
//     **让人复核**（verdict 从 suspected 起、Confidence 只有 60），不是"不看"。
//
// 噪音因此由三件事分担，而不是由"少扫一个面"分担：结论全部是 suspected、置信度统一 60、
// Detail 只写规则名与位置（不回抄命中原文）。一个"宁可少报也不多看"的分析器在取证工具里是
// 更坏的错误：没报的东西不会有人去复核。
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
			title: "响应或请求中出现私钥块",
			// 只有 PEM 头，不含正文：私钥体（base64）在缺失头部时无法与噪声区分，硬扫会满屏误报。
			re: regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
		},
		{
			name:  "AWS Access Key",
			title: "响应或请求中出现 AWS Access Key",
			// (?i) 也作用于字符类，所以 [A-Z0-9] 实际连小写一起吃，这一条因此比字面宽松：
			// 它只求"看起来像 key 的赋值"，不保证是合法的 AWS key。宁可多报一条让人复核，
			// 也不要因为大小写严格化漏掉真 key——finding 的 verdict 本来就是 suspected。
			// 键名后面那个 `["']?` 是补上的：JSON 里写的是 `"aws_access_key_id": "AKIA…"`，
			// 键名被引号包着，而上一版的正则要求冒号紧跟键名——于是**JSON 形态一条都匹配不到**，
			// 只有 `aws_access_key_id=AKIA…` 这种 ini/env 写法会命中。扫请求体之后这个缺口最贵：
			// 配置文件与接口请求体里几乎全是 JSON。
			re: regexp.MustCompile(`(?i)\baws_access_key_id\b["']?\s*[:=]\s*["']?[A-Z0-9]{16,}`),
		},
		{
			name:  "明文口令",
			title: "响应或请求中出现明文口令",
			// 名字后面必须跟 : 或 = 再跟至少 6 个非空白字符：把"password"这个词本身
			// （提示文案、字段标签、帮助文档）排除掉，只留"确实在赋值"的形态。
			// 这一条正是"请求体也要扫"的主要动机：`user=alice&password=...` 与 JSON 里的
			// `"password":"..."` 都长这个形状——后者要求键名后面允许一个收尾引号，见
			// aws_access_key_id 那条规则上的说明（同一个缺口，同一个补法）。
			re: regexp.MustCompile(`(?i)\bpassword\b["']?\s*[:=]\s*["']?[^\s"']{6,}`),
		},
	}}
}

func (*secretAnalyzer) Name() string { return secretAnalyzerName }

// surfaces 是扫描顺序，也是"同一条规则多处命中时报哪一处"的优先级。
//
// 响应侧在前：服务端把自己的凭据回吐给客户端，比"我们把口令发给对方"更值得先看一眼。
// 顺序固定，Detail 才会稳定，finding 才能按 (request_id, analyzer, title) 幂等。
func secretSurfaces(rec httpreq.Record) []struct {
	name string
	text string
} {
	// 证据字段是 httpreq.Raw：这里要的是字节本身（逐字节取自抓到的报文），不是某个解析视图。
	return []struct {
		name string
		text string
	}{
		{"响应体", rec.RespBody.String()},
		{"响应头", rec.RespHeaders.String()},
		{"请求体", rec.ReqBody.String()},
		{"请求头", rec.ReqHeaders.String()},
	}
}

// Analyze 在四处证据面上逐条规则匹配，按规则注册顺序返回结论。
//
// 同一条规则多处命中时只报一条，Detail 写先命中的那个面（响应体 → 响应头 → 请求体 → 请求头）：
// 对"这条请求泄漏了凭据"这个判断来说，多处都有并不会让它更严重，只会让报告更长。
func (s *secretAnalyzer) Analyze(rec httpreq.Record) []Result {
	surfaces := secretSurfaces(rec)
	var out []Result
	for _, rule := range s.rules {
		where := ""
		for _, surface := range surfaces {
			if rule.re.MatchString(surface.text) {
				where = surface.name
				break
			}
		}
		if where == "" {
			continue // 这一条规则没命中；命中不打断循环，每条规则各自成一条结论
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
