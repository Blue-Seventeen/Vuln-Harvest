package httpapi

import "testing"

// TestSplitQueryList 钉住多值查询参数的解析。表头漏斗的多选全靠它。
//
// 这条函数有两个"静默失效"的分支，都是最难发现的那类失败（筛选没生效、页面不报错）：
//   - 只认逗号或只认重复参数 → 另一种写法被**整个忽略**，看起来像"筛选坏了"；
//   - 空项没丢掉 → IN 列表里多一个 ""，永远匹配不到；条件恒假，于是"筛了等于没筛"。
func TestSplitQueryList(t *testing.T) {
	cases := []struct {
		name string
		q    map[string][]string
		key  string
		want []string
	}{
		{"缺席", map[string][]string{}, "categories", nil},
		{"空值", map[string][]string{"categories": {""}}, "categories", nil},
		{"只有逗号", map[string][]string{"categories": {",,,"}}, "categories", nil},
		{"单个", map[string][]string{"categories": {"接口路径"}}, "categories", []string{"接口路径"}},
		{"逗号分隔", map[string][]string{"categories": {"a,b,c"}}, "categories", []string{"a", "b", "c"}},
		{"重复参数", map[string][]string{"categories": {"a", "b"}}, "categories", []string{"a", "b"}},
		{"两种混用", map[string][]string{"categories": {"a,b", "c"}}, "categories", []string{"a", "b", "c"}},
		// 中文分类名带「 · 」：Split 只切逗号，不能碰别的字符。
		{"中文带点", map[string][]string{"categories": {"凭据 · 密码,凭据 · 账号"}}, "categories",
			[]string{"凭据 · 密码", "凭据 · 账号"}},
		{"去空白", map[string][]string{"categories": {" a , b "}}, "categories", []string{"a", "b"}},
		{"去重", map[string][]string{"categories": {"a,a,b,a"}}, "categories", []string{"a", "b"}},
		{"空项丢掉", map[string][]string{"categories": {"a,,b,"}}, "categories", []string{"a", "b"}},
		{"别的键不串", map[string][]string{"tags": {"x"}}, "categories", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := splitQueryList(c.q, c.key)
			if len(got) != len(c.want) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Fatalf("got %v, want %v", got, c.want)
				}
			}
		})
	}
}

// TestSplitQueryListDoesNotShareBackingArray 确认返回值不指向查询参数本身的底层数组。
// 指向的话，调用方往筛选列表里 append 会把 request 的 URL 参数改掉——这种别名 bug
// 只在下一次解析同一个 map 时才显形。
func TestSplitQueryListDoesNotShareBackingArray(t *testing.T) {
	q := map[string][]string{"categories": {"a,b"}}
	got := splitQueryList(q, "categories")
	got[0] = "MUTATED"
	if q["categories"][0] != "a,b" {
		t.Fatalf("返回值与查询参数共用底层数组：%v", q["categories"])
	}
}