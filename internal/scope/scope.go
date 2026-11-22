// 本包是**目标范围**：一条请求允不允许发出去、允不允许入库。
//
// # 一条规则一行，不是一坨 JSON
//
// 范围是"我这次被允许碰哪些东西"的清单，它会被逐条阅读、逐条增删、逐条给出理由。
// 参考项目（VulnHarvest v0.0.1）把这种清单存成 `company_scope`/`task_scope` 的
// (kind, domain, net, value, raw, reason) 一行一条，理由写在同一行上——这不是风格，
// 是"事后能解释为什么当年允许了它"的唯一办法。所以这里也用这个形状。
//
// # 端口不参与匹配
//
// `app.acme.example:8080` 与 `:443` 是同一台资产的两个端口。让端口参与匹配，意味着一换端口
// 就要加一条规则，而漏加的那一条会在半夜把目标扫了。
//
// # 三种 kind，各有各的语义
//
//	host    精确主机名或 IP 字面量（`app.acme.example` / `1.2.3.4` / `::1`）
//	suffix  域名后缀。`.acme.example` 含根域与全部子域；`*.acme.example` 只含子域
//	cidr    IP 段，v4 与 v6 同一个类型（`10.0.0.0/24` / `2001:db8::/32`）
//
// 两种后缀写法**语义不同**，所以都保留：`.acme.example` 回答"这个域及其下"，而 `*.acme.example`
// 回答"它下面那些"。渗透里两种意图都会出现（要不要打主站域名是两回事），合并成一种就会有一半
// 的写法被静默曲解。
//
// # 黑名单永远赢
//
// 即使白名单为空（= 放行一切），黑名单里的照样拦。否则"先允许全部、再点名禁止"这个最常见的
// 写法就不成立——而那正是内置规则（`.gov` / `.edu` 这类）要用到的东西。
package scope

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// CurrentVersion 是 scope_json 的形状版本。目前只有 1。
const CurrentVersion = 1

// Kind 是一条规则的种类。
type Kind string

const (
	KindHost   Kind = "host"
	KindSuffix Kind = "suffix"
	KindCIDR   Kind = "cidr"
)

// Kinds 是全部合法种类，顺序即界面上下拉框的顺序（粗到细：单个主机 → 域名后缀 → IP 段）。
var Kinds = []Kind{KindHost, KindSuffix, KindCIDR}

// Rule 是一条范围规则。
//
// Raw 保留用户写下的原文：当归一化改变了它（`*.ACME.example` → `*.acme.example`、
// `[::1]:8080` → `::1`），界面上要能同时显示"你写的"和"实际生效的"。只留下后者会让一次
// 拼写事故看起来像一次正常的规则。
type Rule struct {
	Kind   Kind   `json:"kind"`
	Value  string `json:"value"`
	Raw    string `json:"raw,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// Policy 是一个项目的目标范围。
type Policy struct {
	Version int    `json:"version"`
	Allow   []Rule `json:"allow"`
	Deny    []Rule `json:"deny"`
	// AllowAllWhenEmpty 决定"白名单为空"时放行还是拒绝。
	//
	// 默认 true（用户要的默认值：没配置 = 全放行）。false 表示"只有白名单里的才允许"，
	// 此时空白名单 = 全部拒绝。这个开关是一个真实的需求差异：演练/内部巡检时希望显式列出
	// 目标，而临时看一眼某个站时不希望被自己的空配置挡住。
	AllowAllWhenEmpty bool `json:"allow_all_when_empty"`
	// Objective 是这个项目要达成的目标（挖到漏洞 / 0day / 拿到权限…）。它属于"项目的前提"，
	// 与白名单同一屏，所以存在同一个对象里。
	Objective string `json:"objective,omitempty"`
}

// Decision 是一次匹配的结论。
type Decision struct {
	Allowed bool
	// Rule 是命中的那条规则；nil 表示"没有命中任何规则"（结论由默认值给出）。
	Rule *Rule
	// Why 是给人看的一句话：页面与 403 响应都会原样显示它。
	Why string
}

// Default 是"还没配置过"的策略：没有任何规则，空白名单按放行处理。
func Default() Policy {
	return Policy{Version: CurrentVersion, Allow: []Rule{}, Deny: []Rule{}, AllowAllWhenEmpty: true}
}

// Parse 把 scope_json 的原文解析成策略。
//
// 它是**宽容**的，因为 scope_json 这一列在历史上存过别的东西（`{"authorized_until":...}`），
// 而那些值现在必须被当成"没有配置范围"而不是解析失败——一个历史字段不该让整个项目打不开。
// 被忽略的键会作为 warnings 返回，交给界面显示。
func Parse(raw []byte) (Policy, []string, error) {
	var warnings []string
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return Default(), warnings, nil
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return Default(), warnings, fmt.Errorf("scope: scope_json 不是合法 JSON：%w", err)
	}
	// 认得出的键之外的都要说出来。历史上有 authorized_until；将来还会有别人手工加的键。
	known := map[string]bool{
		"version": true, "allow": true, "deny": true,
		"allow_all_when_empty": true, "objective": true,
	}
	for k := range doc {
		if !known[k] {
			warnings = append(warnings, "忽略了一个不认识的键："+k)
		}
	}

	out := Default()
	if v, ok := doc["version"]; ok {
		var n int
		if err := json.Unmarshal(v, &n); err == nil && n > 0 {
			out.Version = n
		}
	}
	if v, ok := doc["objective"]; ok {
		_ = json.Unmarshal(v, &out.Objective) // 类型不对就当没写，不因为一个备注让范围不可用
	}
	if v, ok := doc["allow_all_when_empty"]; ok {
		var b bool
		if err := json.Unmarshal(v, &b); err == nil {
			out.AllowAllWhenEmpty = b
		} else {
			warnings = append(warnings, "allow_all_when_empty 不是布尔值，按默认 true 处理")
		}
	}

	var err error
	if out.Allow, warnings, err = parseRules(doc["allow"], "allow", warnings); err != nil {
		return Default(), warnings, err
	}
	if out.Deny, warnings, err = parseRules(doc["deny"], "deny", warnings); err != nil {
		return Default(), warnings, err
	}
	return out, warnings, nil
}

func parseRules(raw json.RawMessage, field string, warnings []string) ([]Rule, []string, error) {
	out := []Rule{}
	if len(raw) == 0 {
		return out, warnings, nil
	}
	var items []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return out, warnings, fmt.Errorf("scope: %s 不是数组：%w", field, err)
	}
	for i, item := range items {
		var r Rule
		_ = json.Unmarshal(item["kind"], &r.Kind)
		_ = json.Unmarshal(item["value"], &r.Value)
		_ = json.Unmarshal(item["raw"], &r.Raw)
		_ = json.Unmarshal(item["reason"], &r.Reason)
		value, err := Normalize(r.Kind, r.Value)
		if err != nil {
			// 坏规则**不让整份策略失败**：其余规则照常生效，这条被明确地报出来。
			// 一份"因为第 3 行写法不对就全部不生效"的配置，会让用户以为范围根本没生效。
			warnings = append(warnings, fmt.Sprintf("%s 第 %d 条规则被忽略：%v", field, i+1, err))
			continue
		}
		if r.Raw == "" {
			r.Raw = r.Value
		}
		r.Value = value
		out = append(out, r)
	}
	return out, warnings, nil
}

// Normalize 把一条规则的值归一化，并校验它的种类与写法。
func Normalize(kind Kind, value string) (string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return "", fmt.Errorf("值不能为空")
	}
	switch kind {
	case KindHost:
		h := HostOnly(v)
		if h == "" {
			return "", fmt.Errorf("主机名不能为空")
		}
		// IP 字面量按 IP 的规范形式存（::1 与 0:0:0:0:0:0:0:1 是同一个地址）。
		if addr, err := netip.ParseAddr(h); err == nil {
			return addr.String(), nil
		}
		// 先小写再校验：域名大小写不敏感，而 validHostname 只认小写字母。
		h = strings.ToLower(h)
		if !validHostname(h) {
			return "", fmt.Errorf("%q 不像一个主机名：不要带路径、通配符或空格（子域请用后缀规则）", value)
		}
		return h, nil
	case KindSuffix:
		return normalizeSuffix(v)
	case KindCIDR:
		if p, err := netip.ParsePrefix(v); err == nil {
			return p.Masked().String(), nil
		}
		if addr, err := netip.ParseAddr(v); err == nil {
			return "", fmt.Errorf("%q 是单个地址：用 host 规则，或者写成 %s", value, singlePrefix(addr))
		}
		return "", fmt.Errorf("%q 不是 IP 段（例：10.0.0.0/24 或 2001:db8::/32）", value)
	default:
		return "", fmt.Errorf("未知的种类 %q（只支持 host / suffix / cidr）", kind)
	}
}

func singlePrefix(addr netip.Addr) string {
	if addr.Is4() {
		return addr.String() + "/32"
	}
	return addr.String() + "/128"
}

func normalizeSuffix(v string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(v))
	// 用户可能写成 URL 或带路径；只取主机部分，但**不静默**——不能解析就报错。
	if strings.Contains(s, "/") {
		if u, err := parseHostFromURL(s); err == nil {
			s = u
		} else {
			return "", fmt.Errorf("%q 里带了路径，后缀规则只能写域名（例：.acme.example）", v)
		}
	}
	wildcard := false
	if strings.HasPrefix(s, "*.") {
		wildcard = true
		s = s[1:] // 留下 ".acme.example"
	}
	if !strings.HasPrefix(s, ".") {
		s = "." + s
	}
	s = strings.TrimSuffix(s, ".")
	rest := strings.TrimPrefix(s, ".")
	if rest == "" || !validHostname(rest) {
		return "", fmt.Errorf("%q 不像一个域名后缀（例：.acme.example 或 *.acme.example）", v)
	}
	if wildcard {
		return "*" + s, nil
	}
	return s, nil
}

func parseHostFromURL(s string) (string, error) {
	// 只处理 "scheme://host..." 与 "host/path" 两种；够用且不引 net/url 的歧义。
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	h := HostOnly(s)
	if h == "" || !validHostname(h) {
		return "", fmt.Errorf("cannot read a host from %q", s)
	}
	return strings.ToLower(h), nil
}

// validHostname 是"看起来像一个主机名"的宽松判断：字母数字、连字符、点；
// 每段非空、不超过 63 字符、不以连字符开头或结尾。**不做** DNS 查询。
func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
			if !ok {
				return false
			}
		}
	}
	return true
}

// HostOnly 去掉端口、方括号与结尾的点，返回裸主机。
//
// 端口只在**真的像端口**时才去掉：`net.SplitHostPort` 不校验端口是不是数字，于是
// `HostOnly("http://x/y")` 会切出 `host="http", port="//x/y"`——把一段 URL 变成一个叫
// "http" 的主机名（实测：一条把 URL 粘进 host 框的规则会被静默存成 `http`）。所以这里
// 自己判断端口形态；不像端口的输入原样返回，交给 Normalize 去拒绝。
func HostOnly(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if hostOnly, port, err := net.SplitHostPort(h); err == nil && isNumericPort(port) {
		h = hostOnly
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(h, ".")
	return h
}

func isNumericPort(p string) bool {
	if p == "" {
		return false
	}
	for _, r := range p {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// Match 判断一条请求的主机是否在范围内。
//
// 判定顺序是刻意的：黑名单 → 空白名单的开关 → 白名单。顺序一换，"先允许全部再点名禁止"
// 这种写法就会静默失效。
func Match(p Policy, host string) Decision {
	// 统一小写：域名大小写不敏感，而 IPv6 字面量小写之后仍然可以被 netip 解析。
	// 少了这一步，`HasSuffix` 那几处会在大写主机名上给出"不匹配"（Windows 上的某些工具
	// 会把 Host 头原样保留大小写）。
	h := strings.ToLower(HostOnly(host))
	if h == "" {
		// 没有主机名的请求（极少见，通常是畸形报文）不按范围判：它不是"越界"，
		// 是"读不懂"。上层会用别的错误拒绝它。
		return Decision{Allowed: true, Why: "没有主机名，范围不适用"}
	}
	if r := matchList(p.Deny, h); r != nil {
		return Decision{Allowed: false, Rule: r, Why: "命中黑名单：" + describe(r)}
	}
	if len(p.Allow) == 0 {
		if p.AllowAllWhenEmpty {
			return Decision{Allowed: true, Why: "白名单为空，按当前设置放行"}
		}
		return Decision{Allowed: false, Why: "白名单为空，且设置为「只允许白名单内的目标」"}
	}
	if r := matchList(p.Allow, h); r != nil {
		return Decision{Allowed: true, Rule: r, Why: "命中白名单：" + describe(r)}
	}
	return Decision{Allowed: false, Why: "不在白名单内"}
}

func matchList(rules []Rule, host string) *Rule {
	for i := range rules {
		if rules[i].Matches(host) {
			return &rules[i]
		}
	}
	return nil
}

// Matches 报告这一条规则是否覆盖 host（已是裸主机、小写）。
func (r Rule) Matches(host string) bool {
	switch r.Kind {
	case KindHost:
		if addr, err := netip.ParseAddr(host); err == nil {
			if want, err2 := netip.ParseAddr(r.Value); err2 == nil {
				return addr.Unmap() == want.Unmap()
			}
			return false
		}
		return strings.EqualFold(r.Value, host)
	case KindSuffix:
		wildcard := strings.HasPrefix(r.Value, "*")
		suffix := strings.TrimPrefix(r.Value, "*") // ".acme.example"
		root := strings.TrimPrefix(suffix, ".")
		if strings.EqualFold(host, root) {
			// `.acme.example` 含根域；`*.acme.example` 不含。
			return !wildcard
		}
		return strings.HasSuffix(strings.ToLower(host), suffix)
	case KindCIDR:
		prefix, err := netip.ParsePrefix(r.Value)
		if err != nil {
			return false
		}
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		return prefix.Contains(addr.Unmap())
	}
	return false
}

func describe(r *Rule) string {
	if r.Raw != "" && r.Raw != r.Value {
		return r.Value + "（你写的是 " + r.Raw + "）"
	}
	return r.Value
}

// Validate 报告策略本身的问题（界面保存前调用）。
//
// 与 Parse 的分工：Parse 是"读一份已经存在的配置，坏一条丢一条"；Validate 是"这份配置能不
// 能存"，任何一条坏规则都拒绝保存——保存是用户的动作，他应该在按下按钮时就知道哪一条不行。
func Validate(p Policy) error {
	for i, r := range p.Allow {
		if _, err := Normalize(r.Kind, r.Value); err != nil {
			return fmt.Errorf("白名单第 %d 条：%w", i+1, err)
		}
	}
	for i, r := range p.Deny {
		if _, err := Normalize(r.Kind, r.Value); err != nil {
			return fmt.Errorf("黑名单第 %d 条：%w", i+1, err)
		}
	}
	return nil
}

// NormalizePolicy 返回一份"所有规则都归一化过、顺序按白名单→黑名单原样保留"的策略。
func NormalizePolicy(p Policy) (Policy, error) {
	out := Policy{
		Version:           CurrentVersion,
		Allow:             []Rule{},
		Deny:              []Rule{},
		AllowAllWhenEmpty: p.AllowAllWhenEmpty,
		Objective:         strings.TrimSpace(p.Objective),
	}
	for _, r := range p.Allow {
		v, err := Normalize(r.Kind, r.Value)
		if err != nil {
			return Policy{}, fmt.Errorf("白名单：%w", err)
		}
		if r.Raw == "" {
			r.Raw = r.Value
		}
		r.Value = v
		out.Allow = append(out.Allow, r)
	}
	for _, r := range p.Deny {
		v, err := Normalize(r.Kind, r.Value)
		if err != nil {
			return Policy{}, fmt.Errorf("黑名单：%w", err)
		}
		if r.Raw == "" {
			r.Raw = r.Value
		}
		r.Value = v
		out.Deny = append(out.Deny, r)
	}
	return out, nil
}

// Encode 把策略编成 scope_json 的落盘形式。
func (p Policy) Encode() (string, error) {
	norm, err := NormalizePolicy(p)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
