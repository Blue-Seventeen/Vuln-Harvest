package httpapi

import "testing"

// 这一组测的是"详情页把一个字段显示成人能读的一行"这件事。它看起来琐碎，但 view 层最容易
// 出错的地方就是：复合值直接兜底成整段 JSON，人看到的是一串花括号，字段等于没显示——
// 而测试如果只断言"非空"，这种退化永远不会被发现。
func TestKbValueText(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{name: "string", in: "WebLogic", want: "WebLogic"},
		{name: "empty string", in: "", want: ""},
		{name: "nil", in: nil, want: ""},
		{name: "bool true", in: true, want: "是"},
		{name: "bool false", in: false, want: "否"},
		{name: "int-ish float", in: float64(12), want: "12"},
		{name: "float", in: 0.5, want: "0.5"},
		{name: "string array", in: []any{"CVE-2018-2894", "CWE-434"}, want: "CVE-2018-2894、CWE-434"},
		{
			name: "object with title",
			in:   map[string]any{"title": "回读验证", "method": "上传后回读"},
			want: "回读验证",
		},
		{
			name: "object with expr and product",
			in:   map[string]any{"expr": "=12.2.1.3", "product_id": "oracle-weblogic"},
			want: "=12.2.1.3（产品=oracle-weblogic）",
		},
		{
			name: "array of objects",
			in: []any{
				map[string]any{"from": "scope", "to": "recon"},
				map[string]any{"from": "recon", "to": "verify", "when": "发现可疑入口"},
			},
			want: "scope（to=recon）、recon（to=verify，when=发现可疑入口）",
		},
		{
			name: "object without any known key falls back to json",
			in:   map[string]any{"weird_key": "x"},
			want: `{"weird_key":"x"}`,
		},
		{name: "empty object falls back to json", in: map[string]any{}, want: "{}"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := kbValueText(tc.in); got != tc.want {
				t.Fatalf("kbValueText(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// 复合值里不该出现整段 JSON 花括号：那正是这次要修掉的显示退化。
func TestKbValueTextNeverDumpsJSONForKnownShapes(t *testing.T) {
	shapes := []any{
		map[string]any{"expr": ">=10.3", "product_id": "oracle-weblogic"},
		[]any{map[string]any{"kind": "request_replay"}},
		map[string]any{"title": "上传请求"},
	}
	for _, in := range shapes {
		got := kbValueText(in)
		if got == "" {
			t.Fatalf("kbValueText(%v) 返回空串", in)
		}
		if len(got) > 0 && got[0] == '{' {
			t.Errorf("kbValueText(%v) 回退成了原始 JSON：%q", in, got)
		}
	}
}
