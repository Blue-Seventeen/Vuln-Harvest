package analyzer

import (
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// rawText 把夹具里的字面字节包成证据：夹具本身就是"抓到的字节"（见 httpreq/evidence.go）。
func rawText(s string) httpreq.Raw { return httpreq.Slice([]byte(s), 0, len(s)) }

// TestSecretAnalyzerDetectsPrivateKey 是计划里的第一条测试：响应体里有私钥块就必须报，
// 并且 Analyzer 名与 Severity 是契约的一部分（Task 7 的列表、Task 8 的报告都按它们展示）。
// 追加的断言是"结论里不许出现密钥原文"：Detail 会把 finding 写进报告与被导出的库，
// 把 MIIE... 这类私钥体抄进 Detail 等于二次泄漏。
func TestSecretAnalyzerDetectsPrivateKey(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		RespBody: rawText("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n"),
	}
	got := a.Analyze(rec)
	if len(got) == 0 {
		t.Fatal("want at least one result")
	}
	if got[0].Analyzer != "secret" || got[0].Severity != "High" {
		t.Fatalf("unexpected result: %+v", got[0])
	}
	if strings.Contains(got[0].Detail, "MIIE") {
		t.Fatalf("Detail = %q repeats the key material; a finding must not copy the secret into the report", got[0].Detail)
	}
	if !strings.Contains(got[0].Detail, "响应体") {
		t.Fatalf("Detail = %q must name the surface that matched (响应体)", got[0].Detail)
	}
}

// TestSecretAnalyzerIgnoresCleanResponse 是计划里的第二条测试：干净的响应不能报。
func TestSecretAnalyzerIgnoresCleanResponse(t *testing.T) {
	a := NewSecretAnalyzer()
	if got := a.Analyze(httpreq.Record{RespBody: rawText("<html>hello</html>")}); len(got) != 0 {
		t.Fatalf("want no result, got %+v", got)
	}
}

// TestSecretAnalyzerScansRequestHeaders 钉住扫描面的第二半：请求头在扫描范围内
// （Authorization / Cookie / X-Debug-Password 这类头部是最常见的凭据外泄面）。
func TestSecretAnalyzerScansRequestHeaders(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		ReqHeaders: rawText("Host: example.com\nX-Debug-Password: hunter2hunter2\n"),
		RespBody:   rawText("<html>hello</html>"),
	}
	got := a.Analyze(rec)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 result for a credential in the request headers, got %d: %+v", len(got), got)
	}
	if got[0].Severity != "High" {
		t.Fatalf("severity = %q, want High", got[0].Severity)
	}
	if !strings.Contains(got[0].Detail, "请求头") {
		t.Fatalf("Detail = %q must say the match was in the request headers", got[0].Detail)
	}
	if strings.Contains(got[0].Detail, "hunter2") {
		t.Fatalf("Detail = %q repeats the credential value", got[0].Detail)
	}
}

// TestSecretAnalyzerScansRequestBody 钉住本轮修掉的第一个缺陷：**请求体在扫描范围内**。
//
// 上一版这里的用例叫 TestSecretAnalyzerIgnoresRequestBody，把"不扫请求体"当成刻意取舍固定了
// 下来。那个取舍丢掉的正是登录口令、client_secret、refresh_token——它们几乎只出现在请求体里，
// 而请求体是库里保留得最完整的一份证据。所以这条用例跟着反过来了：一条表单登录必须报出来，
// 并且要说清是在请求体里命中的。
func TestSecretAnalyzerScansRequestBody(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		ReqHeaders: rawText("Host: example.com\nContent-Type: application/x-www-form-urlencoded\n"),
		ReqBody:    rawText("user=alice&password=hunter2hunter2"),
		RespBody:   rawText("<html>login failed</html>"),
	}
	got := a.Analyze(rec)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 result for a credential in the request body, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Detail, "请求体") {
		t.Fatalf("Detail = %q must say the match was in the request body", got[0].Detail)
	}
	if strings.Contains(got[0].Detail, "hunter2") {
		t.Fatalf("Detail = %q repeats the credential value", got[0].Detail)
	}
	// 结论的形状不变：仍然是 suspected 起、Confidence 60、High —— 请求体命中不因此更"确定"。
	if got[0].Severity != "High" || got[0].Confidence != 60 {
		t.Fatalf("result = %+v, want High/60 like every other shape match", got[0])
	}
}

// TestSecretAnalyzerScansResponseHeaders 钉住第二个补齐的扫描面：响应头。
//
// Set-Cookie 的会话令牌、Location 里带 token 的回跳、X-Debug-* 里的调试口令都在这里。
func TestSecretAnalyzerScansResponseHeaders(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		RespStatus:  200,
		RespHeaders: rawText("Set-Cookie: session=abc; HttpOnly\nX-Debug-Password: hunter2hunter2\n"),
		RespBody:    rawText("<html>ok</html>"),
	}
	got := a.Analyze(rec)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 result for a credential in the response headers, got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Detail, "响应头") {
		t.Fatalf("Detail = %q must say the match was in the response headers", got[0].Detail)
	}
}

// TestSecretAnalyzerReportsOneResultPerRuleAcrossSurfaces 钉住"同一条规则多处命中只报一条"：
// 一条请求的响应体和请求体里都有 password=，只该有一条「明文口令」结论。
//
// 它守的是结论数量的稳定性：不去重的话，同一条请求会因为"命中了几个面"而产出几条一模一样的
// finding（唯一键是 request_id + analyzer + title，第二条会被 upsert 吃掉，但 Detail 会指向
// 另一个面——报告里就会出现一条说不清是哪里命中的结论）。
func TestSecretAnalyzerReportsOneResultPerRuleAcrossSurfaces(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		RespBody: rawText(`{"password":"hunter2hunter2"}`),
		ReqBody:  rawText("password=hunter2hunter2"),
	}
	got := a.Analyze(rec)
	if len(got) != 1 {
		t.Fatalf("want 1 result (one rule, two surfaces), got %d: %+v", len(got), got)
	}
	if !strings.Contains(got[0].Detail, "响应体") {
		t.Fatalf("Detail = %q must name the first surface in scan order (响应体)", got[0].Detail)
	}
}

// TestSecretAnalyzerReportsEachRuleInFixedOrder 钉住确定性：同一条记录同时命中多条规则时，
// 每条规则一条结论，顺序固定为规则注册顺序（私钥 → AWS → 明文口令）。
// 顺序与标题都稳定，finding 才能按 (request_id, analyzer, title) 幂等，报告才能干净地 diff。
func TestSecretAnalyzerReportsEachRuleInFixedOrder(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		RespBody: rawText("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl...\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"),
	}
	got := a.Analyze(rec)
	if len(got) != 2 {
		t.Fatalf("want 2 results (private key + AWS access key), got %d: %+v", len(got), got)
	}
	if got[0].Title == got[1].Title {
		t.Fatalf("two different rules produced the same title %q; titles are part of the finding dedup key", got[0].Title)
	}
	if !strings.Contains(got[0].Detail, "私钥") || !strings.Contains(got[1].Detail, "AWS") {
		t.Fatalf("results are not in registration order: %+v", got)
	}
	// 再跑一次必须逐字节相同：结论不稳定就没有幂等可言。
	again := a.Analyze(rec)
	if len(again) != len(got) {
		t.Fatalf("second run produced %d results, first produced %d", len(again), len(got))
	}
	for i := range got {
		if got[i] != again[i] {
			t.Fatalf("result %d is not stable across runs: %+v vs %+v", i, got[i], again[i])
		}
	}
}
