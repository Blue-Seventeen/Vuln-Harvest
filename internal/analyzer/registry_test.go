package analyzer

import (
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/httpreq"
)

// namedAnalyzer 是注册表测试用的假分析器：只回答名字，不产生结论。
type namedAnalyzer struct{ name string }

func (n namedAnalyzer) Name() string                  { return n.name }
func (namedAnalyzer) Analyze(httpreq.Record) []Result { return nil }

// labeledAnalyzer 名字与 id 分开，用来区分"同名但不同实例"，验证后注册者真的赢了。
type labeledAnalyzer struct {
	name string
	id   int
}

func (a labeledAnalyzer) Name() string                  { return a.name }
func (labeledAnalyzer) Analyze(httpreq.Record) []Result { return nil }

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

// TestRegistryDuplicateNameLaterWinsFirstPosition 钉住 NewRegistry 的同名分支：
// 后注册者覆盖前者（Get 拿到的是第二个），但 order 里只记一次、且位置留在首次注册处
// （All() 不会出现两个同名项，也不会把它挪到末尾）。这条文档写在 NewRegistry 的注释里，
// 没有测试就是一句无人验证的承诺。
func TestRegistryDuplicateNameLaterWinsFirstPosition(t *testing.T) {
	first := labeledAnalyzer{name: "dup", id: 1}
	second := labeledAnalyzer{name: "dup", id: 2}
	reg := NewRegistry(labeledAnalyzer{"before", 0}, first, labeledAnalyzer{"after", 3}, second)

	all := reg.All()
	if len(all) != 3 {
		t.Fatalf("All() has %d entries, want 3 (before, dup, after): a duplicate name must occupy one slot", len(all))
	}
	for i, want := range []string{"before", "dup", "after"} {
		if got := all[i].Name(); got != want {
			t.Fatalf("All()[%d] = %q, want %q (a duplicate name keeps its first position)", i, got, want)
		}
	}

	got, ok := reg.Get("dup")
	if !ok {
		t.Fatal("Get(dup) = not found")
	}
	la, ok := got.(labeledAnalyzer)
	if !ok {
		t.Fatalf("Get(dup) returned %#v, want the registered labeledAnalyzer", got)
	}
	if la.id != 2 {
		t.Fatalf("Get(dup).id = %d, want 2: the later registration must win", la.id)
	}
}
