package analyzer

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// namedAnalyzer 是注册表测试用的假分析器：只回答名字，不产生结论。
type namedAnalyzer struct{ name string }

func (n namedAnalyzer) Name() string                  { return n.name }
func (namedAnalyzer) Analyze(httpreq.Record) []Result { return nil }

// TestRegistryGetUnknownReturnsFalse 是计划里的第三条测试。
func TestRegistryGetUnknownReturnsFalse(t *testing.T) {
	reg := NewRegistry(NewSecretAnalyzer())
	if _, ok := reg.Get("nope"); ok {
		t.Fatal("want false for unknown analyzer")
	}
	if _, ok := reg.Get("secret"); !ok {
		t.Fatal("want true for known analyzer")
	}
}

// TestRegistryAllKeepsRegistrationOrder 钉住顺序契约：All() 按注册顺序返回。
// 顺序决定了同一请求的结论落库顺序，也决定了 Task 7 列出的分析器顺序；
// map 遍历顺序是随机的，所以这条必须真的被断言住，不然报告会天天变。
func TestRegistryAllKeepsRegistrationOrder(t *testing.T) {
	reg := NewRegistry(namedAnalyzer{"zebra"}, namedAnalyzer{"alpha"}, namedAnalyzer{"secret"})
	all := reg.All()
	if len(all) != 3 {
		t.Fatalf("All() returned %d analyzers, want 3", len(all))
	}
	want := []string{"zebra", "alpha", "secret"}
	for i, w := range want {
		if got := all[i].Name(); got != w {
			t.Fatalf("All()[%d].Name() = %q, want %q (registration order must be preserved, not map order)", i, got, w)
		}
	}
}

// TestRegistryGetReturnsRegisteredAnalyzer 钉住 Get 返回的确实是注册进去的那个实例。
func TestRegistryGetReturnsRegisteredAnalyzer(t *testing.T) {
	want := namedAnalyzer{"secret"}
	reg := NewRegistry(namedAnalyzer{"other"}, want)
	got, ok := reg.Get("secret")
	if !ok {
		t.Fatal("Get(secret) = not found")
	}
	if got != Analyzer(want) {
		t.Fatalf("Get returned %#v, want the registered instance %#v", got, want)
	}
}

// TestRegistryAllIsNotAliased 钉住 All() 每次返回新的切片：调用方改返回值不能污染注册表。
func TestRegistryAllIsNotAliased(t *testing.T) {
	reg := NewRegistry(namedAnalyzer{"a"}, namedAnalyzer{"b"})
	first := reg.All()
	first[0] = namedAnalyzer{"mutated"}
	if got := reg.All()[0].Name(); got != "a" {
		t.Fatalf("All()[0] = %q after the caller mutated a returned slice; All() must return a copy", got)
	}
}

// TestNewRegistryEmpty 钉住空注册表：不 panic、长度为 0。
func TestNewRegistryEmpty(t *testing.T) {
	reg := NewRegistry()
	if n := len(reg.All()); n != 0 {
		t.Fatalf("empty registry All() has %d analyzers", n)
	}
	if _, ok := reg.Get("anything"); ok {
		t.Fatal("empty registry claims to have an analyzer")
	}
}
