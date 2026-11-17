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

// TestSecretAnalyzerIgnoresRequestBody 钉住刻意收窄的扫描面：请求体不扫。
// 几乎所有登录表单都带 password=，扫请求体会让绝大多数请求都报一条，真正的信号被淹没。
// 代价是"只出现在请求体里的凭据"会被漏掉——这是已知的假阴性，本测试把这条取舍固定下来，
// 万一将来有人"顺手"把 ReqBody 加进扫描面，这条断言会先变红并提醒他改报告。
func TestSecretAnalyzerIgnoresRequestBody(t *testing.T) {
	a := NewSecretAnalyzer()
	rec := httpreq.Record{
		ReqHeaders: rawText("Host: example.com\nContent-Type: application/x-www-form-urlencoded\n"),
		ReqBody:    rawText("user=alice&password=hunter2hunter2"),
		RespBody:   rawText("<html>login failed</html>"),
	}
	if got := a.Analyze(rec); len(got) != 0 {
		t.Fatalf("request body must not be scanned, got %+v", got)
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
