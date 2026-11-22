package scope

import (
	"strings"
	"testing"
)

// TestLegacyScopeJSONReadsAsNoRange：历史上 scope_json 存过 `{"authorized_until":...}`。
//
// 那种值必须被当成"没有配置范围"，而不是解析失败——一个早就废弃的字段不该让项目打不开。
// 同时它必须被**说出来**（warning），否则用户会以为那个日期还在生效。
func TestLegacyScopeJSONReadsAsNoRange(t *testing.T) {
	p, warnings, err := Parse([]byte(`{"authorized_until":"2027-03-31"}`))
	if err != nil {
		t.Fatalf("旧格式读不动：%v", err)
	}
	if len(p.Allow) != 0 || len(p.Deny) != 0 {
		t.Fatalf("旧格式不该产生规则：%+v", p)
	}
	if !p.AllowAllWhenEmpty {
		t.Fatal("旧格式应当落到默认（空白名单 = 放行）")
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "authorized_until") {
		t.Fatalf("旧字段被静默忽略了（没有 warning）：%v", warnings)
	}
}

func TestEmptyScopeJSONIsDefault(t *testing.T) {
	for _, raw := range []string{"", "{}", "  ", "null"} {
		p, _, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%q 解析失败：%v", raw, err)
		}
		if len(p.Allow) != 0 || len(p.Deny) != 0 || !p.AllowAllWhenEmpty {
			t.Fatalf("%q 没有落到默认策略：%+v", raw, p)
		}
	}
}

func TestNormalizeHost(t *testing.T) {
	cases := map[string]string{
		"App.ACME.example":      "app.acme.example",
		"app.acme.example:8080": "app.acme.example",
		"[::1]:8443":            "::1",
		"::1":                   "::1",
		"0:0:0:0:0:0:0:1":       "::1",
		"app.acme.example.":     "app.acme.example",
	}
	for in, want := range cases {
		got, err := Normalize(KindHost, in)
		if err != nil {
			t.Fatalf("Normalize(host, %q): %v", in, err)
		}
		if got != want {
			t.Errorf("Normalize(host, %q) = %q, want %q", in, got, want)
		}
	}
	for _, bad := range []string{"", "  ", "http://x/y", "a b", "*"} {
		if _, err := Normalize(KindHost, bad); err == nil {
			t.Errorf("Normalize(host, %q) 应当失败", bad)
		}
	}
}

func TestNormalizeSuffixKeepsWildcardMeaning(t *testing.T) {
	cases := map[string]string{
		".acme.example":            ".acme.example",
		"acme.example":             ".acme.example",
		"*.acme.example":           "*.acme.example",
		".ACME.example":            ".acme.example",
		"https://a.acme.example/x": ".a.acme.example",
	}
	for in, want := range cases {
		got, err := Normalize(KindSuffix, in)
		if err != nil {
			t.Fatalf("Normalize(suffix, %q): %v", in, err)
		}
		if got != want {
			t.Errorf("Normalize(suffix, %q) = %q, want %q", in, got, want)
		}
	}
}

// TestCIDRAcceptsBothIPFamilies 钉住 IPv6：这是用户在需求里点名的。
func TestCIDRAcceptsBothIPFamilies(t *testing.T) {
	cases := map[string]string{
		"10.0.0.0/24":    "10.0.0.0/24",
		"10.0.0.5/24":    "10.0.0.0/24", // 主机位被掩掉，段不变
		"2001:db8::/32":  "2001:db8::/32",
		"2001:DB8::1/32": "2001:db8::/32",
	}
	for in, want := range cases {
		got, err := Normalize(KindCIDR, in)
		if err != nil {
			t.Fatalf("Normalize(cidr, %q): %v", in, err)
		}
		if got != want {
			t.Errorf("Normalize(cidr, %q) = %q, want %q", in, got, want)
		}
	}
	// 单个地址要给出可执行的提示，而不是一句"格式不对"。
	if _, err := Normalize(KindCIDR, "10.0.0.5"); err == nil || !strings.Contains(err.Error(), "/32") {
		t.Fatalf("单个 IPv4 地址的报错没有指向 /32：%v", err)
	}
	if _, err := Normalize(KindCIDR, "2001:db8::1"); err == nil || !strings.Contains(err.Error(), "/128") {
		t.Fatalf("单个 IPv6 地址的报错没有指向 /128：%v", err)
	}
}

// TestDenyWinsEvenWhenTheAllowListIsEmpty 是这一套语义里最容易写错的一条。
func TestDenyWinsEvenWhenTheAllowListIsEmpty(t *testing.T) {
	p := Default()
	p.Deny = []Rule{{Kind: KindSuffix, Value: ".gov"}}
	if d := Match(p, "www.example.gov"); d.Allowed {
		t.Fatalf("黑名单没有生效：%+v", d)
	}
	if d := Match(p, "example.com"); !d.Allowed {
		t.Fatalf("空白名单 + 默认开关应当放行：%+v", d)
	}
}

func TestEmptyAllowListFollowsTheSwitch(t *testing.T) {
	p := Default()
	if d := Match(p, "anything.example"); !d.Allowed {
		t.Fatalf("开关为 true 时空白名单应放行：%+v", d)
	}
	p.AllowAllWhenEmpty = false
	if d := Match(p, "anything.example"); d.Allowed {
		t.Fatalf("开关为 false 时空白名单应拒绝：%+v", d)
	}
	// 即使开关为 false，白名单里有一条就按那一套走。
	p.Allow = []Rule{{Kind: KindHost, Value: "app.acme.example"}}
	if d := Match(p, "app.acme.example"); !d.Allowed {
		t.Fatalf("命中白名单却被拒：%+v", d)
	}
	if d := Match(p, "other.acme.example"); d.Allowed {
		t.Fatalf("不在白名单内却被放行：%+v", d)
	}
}

func TestSuffixRulesDistinguishRootFromChildren(t *testing.T) {
	withRoot := Policy{Allow: []Rule{{Kind: KindSuffix, Value: ".acme.example"}}}
	if d := Match(withRoot, "acme.example"); !d.Allowed {
		t.Fatalf("`.acme.example` 应当包含根域：%+v", d)
	}
	if d := Match(withRoot, "app.acme.example"); !d.Allowed {
		t.Fatalf("`.acme.example` 应当包含子域：%+v", d)
	}
	if d := Match(withRoot, "notacme.example"); d.Allowed {
		t.Fatalf("`.acme.example` 不该匹配 `notacme.example`：%+v", d)
	}

	childrenOnly := Policy{Allow: []Rule{{Kind: KindSuffix, Value: "*.acme.example"}}}
	if d := Match(childrenOnly, "acme.example"); d.Allowed {
		t.Fatalf("`*.acme.example` 不该包含根域：%+v", d)
	}
	if d := Match(childrenOnly, "app.acme.example"); !d.Allowed {
		t.Fatalf("`*.acme.example` 应当包含子域：%+v", d)
	}
}

func TestCIDRRulesMatchBothFamilies(t *testing.T) {
	p := Policy{Allow: []Rule{
		{Kind: KindCIDR, Value: "10.0.0.0/24"},
		{Kind: KindCIDR, Value: "2001:db8::/32"},
	}}
	for _, host := range []string{"10.0.0.7", "10.0.0.7:8080", "2001:db8::1", "[2001:db8::5]:443"} {
		if d := Match(p, host); !d.Allowed {
			t.Errorf("%q 应当命中 CIDR 白名单：%+v", host, d)
		}
	}
	for _, host := range []string{"10.0.1.7", "2001:db9::1", "example.com"} {
		if d := Match(p, host); d.Allowed {
			t.Errorf("%q 不该命中 CIDR 白名单：%+v", host, d)
		}
	}
}

// TestBrokenRuleIsSkippedNotFatal：一条写错的规则不能让整份范围失效。
//
// 反过来（整份失效）会让用户以为"范围根本没生效"，而他其实只写错了一行。
func TestBrokenRuleIsSkippedNotFatal(t *testing.T) {
	raw := `{"allow":[{"kind":"host","value":"good.example"},{"kind":"cidr","value":"不是网段"}],
	          "deny":[],"allow_all_when_empty":false}`
	p, warnings, err := Parse([]byte(raw))
	if err != nil {
		t.Fatalf("一条坏规则让整份策略解析失败：%v", err)
	}
	if len(p.Allow) != 1 || p.Allow[0].Value != "good.example" {
		t.Fatalf("好规则没有被保留：%+v", p.Allow)
	}
	if len(warnings) == 0 {
		t.Fatal("坏规则被静默丢弃了（没有 warning）")
	}
	if d := Match(p, "good.example"); !d.Allowed {
		t.Fatalf("好规则没有生效：%+v", d)
	}
}

func TestValidateRejectsBadRulesBeforeSaving(t *testing.T) {
	p := Default()
	p.Allow = []Rule{{Kind: KindCIDR, Value: "nope"}}
	if err := Validate(p); err == nil {
		t.Fatal("Validate 放过了一条坏规则")
	}
	p.Allow = []Rule{{Kind: KindHost, Value: "ok.example"}}
	if err := Validate(p); err != nil {
		t.Fatalf("Validate 拒绝了合法规则：%v", err)
	}
}

func TestEncodeRoundTrips(t *testing.T) {
	p := Policy{
		Allow: []Rule{
			{Kind: KindHost, Value: "App.ACME.example"},
			{Kind: KindSuffix, Value: "*.acme.example"},
			{Kind: KindCIDR, Value: "2001:db8::/32"},
		},
		Deny:              []Rule{{Kind: KindSuffix, Value: ".gov"}},
		AllowAllWhenEmpty: false,
		Objective:         "拿到 API 越权证据",
	}
	encoded, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	back, warnings, err := Parse([]byte(encoded))
	if err != nil {
		t.Fatalf("再读回来失败：%v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("自己编出来的 JSON 竟然有 warning：%v", warnings)
	}
	if len(back.Allow) != 3 || len(back.Deny) != 1 {
		t.Fatalf("规则数不一致：%+v", back)
	}
	if back.Allow[0].Value != "app.acme.example" {
		t.Fatalf("host 没有归一化：%q", back.Allow[0].Value)
	}
	if back.Allow[0].Raw != "App.ACME.example" {
		t.Fatalf("原文丢了：%q", back.Allow[0].Raw)
	}
	if back.AllowAllWhenEmpty || back.Objective != "拿到 API 越权证据" {
		t.Fatalf("开关或目标丢了：%+v", back)
	}
}
