// 本文件守的是**权重公式本身**：SQL 与 Go 两份实现必须给出同一个数，且边界上不出事。
//
// 为什么必须有这条：权重同时由两处算——排序与分页走 SQL（要 ORDER BY），详情页、统计、
// 门禁重算走 Go。两边不一致的症状是"同一行在两个地方两个分数"，而用户只会看到其中一个。
package kb

import (
	"math"
	"os"
	"path/filepath"
	"testing"
)

// TestWeightSQLMatchesGo 逐点比对 SQL 表达式与 Go 实现。
//
// 这里最要防的是**SQLite 的整数除法**：hint_count 是 INTEGER 列，如果公式里漏了 `10.0`
// 或 `+ 20.0`，SQLite 会做整数除法，hint=1 得 0 而不是 0.476。整条曲线被截成几十个整数
// 台阶，而它不报错、不崩、不给 Inf，只是静默换了个函数——code review 也容易滑过去。
//
// 本项目的真实数据 hint 全落在 1–5（截断最狠的地段），所以这条测试用 hint=1..5 起步。
func TestWeightSQLMatchesGo(t *testing.T) {
	db := newTestDict(t)
	rule := DefaultWeightRule()

	// 用子查询喂输入，不依赖表里有什么：表达式只认两个列名。
	q := `SELECT ` + WeightSQL + ` FROM (SELECT ? AS hint_count, ? AS success_count)`

	hints := []int{0, 1, 2, 3, 4, 5, 10, 20, 21, 100, 1000}
	successes := []int{0, 1, 2, 3, 5, 10, 20, 21, 100}

	for _, h := range hints {
		for _, s := range successes {
			var got float64
			args := append(WeightArgs(rule), h, s)
			if err := db.db.QueryRow(q, args...).Scan(&got); err != nil {
				t.Fatalf("hint=%d success=%d: %v", h, s, err)
			}
			want := rule.Weight(h, s)
			if math.Abs(got-want) > 1e-12 {
				t.Fatalf("hint=%d success=%d: SQL 给 %v，Go 给 %v —— 两份实现必须逐位一致",
					h, s, got, want)
			}
		}
	}

	// 单独把整数除法钉死：漏了浮点形态时这条会精确地报 0 vs 0.476。
	var one float64
	if err := db.db.QueryRow(q, append(WeightArgs(rule), 1, 0)...).Scan(&one); err != nil {
		t.Fatal(err)
	}
	if one < 0.47 || one > 0.48 {
		t.Fatalf("hint=1 的 SQL 权重 = %v，want ≈0.476；若是 0，说明公式走了整数除法", one)
	}
}

// TestWeightNeverReachesOneHundred 在真实的极端输入上确认"恒 < 100"这条不变量。
//
// 页面的权重刻度条、统计页的分桶合计、以及"分数越高越靠前"的排序全都默认这个前提。
// 一旦某项贴住预算、和恰好等于 100.0，分桶就会出现一条落不进任何桶的值，合计对不上。
func TestWeightNeverReachesOneHundred(t *testing.T) {
	db := newTestDict(t)
	rule := DefaultWeightRule()
	q := `SELECT ` + WeightSQL + ` FROM (SELECT ? AS hint_count, ? AS success_count)`

	for _, n := range []int{1, 1000, 1000000, 1 << 40} {
		var got float64
		if err := db.db.QueryRow(q, append(WeightArgs(rule), n, n)...).Scan(&got); err != nil {
			t.Skipf("输入 %d 超出该平台 int 范围: %v", n, err)
		}
		if got >= 100 || got < 0 {
			t.Errorf("hint=success=%d 时 SQL 权重 = %v，必须落在 [0,100)", n, got)
		}
	}
}

// TestConfigDropsLegacyWeightFields 守的是"换公式时旧 kb.json 不能把字典库搞挂"。
//
// 2026-11-22 公式从"系数×次数 + 硬上限"换成渐近式，旧配置里的四个键不再读取。系统尚未
// 发布，所以不留双线：一份旧 kb.json 里的那四个键被 json 静默忽略，两个新键取默认值，
// 行为与"没配过"一致——**不是报错，也不是拿旧系数继续算**。
func TestConfigDropsLegacyWeightFields(t *testing.T) {
	dir := t.TempDir()
	legacy := `{
		"files_schema": 1,
		"dictionary_weight": {
			"rule_version": 1,
			"hit_per": 0.5, "hit_cap": 10,
			"success_per": 3, "success_cap": 60
		}
	}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("旧配置不该让加载失败: %v", err)
	}
	if cfg.DictionaryWeight == nil {
		t.Fatal("dictionary_weight 键还在，指针不该是 nil")
	}
	r := cfg.DictionaryWeight.WithDefaults()
	if r.RuleVersion != 2 {
		t.Errorf("rule_version = %d, want 2（旧配置里的 1 表示旧公式，不该沿用）", r.RuleVersion)
	}
	if r.HintHalf != 20 || r.SuccessHalf != 20 {
		t.Errorf("半程常数 = %v/%v, want 20/20；旧系数必须被忽略而不是被当成半程常数",
			r.HintHalf, r.SuccessHalf)
	}

	// 反向：一个配了半程常数的 kb.json 要能生效（否则测试只在验证默认值）。
	custom := `{"dictionary_weight": {"rule_version": 2, "hint_half": 5, "success_half": 10}}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	r2 := cfg2.DictionaryWeight.WithDefaults()
	if r2.HintHalf != 5 || r2.SuccessHalf != 10 {
		t.Errorf("配了 hint_half=5 success_half=10，读回来是 %v/%v", r2.HintHalf, r2.SuccessHalf)
	}
	// 半程变小 = 更快拿满预算：hint=5 时应当正好是预算的一半。
	if w := r2.Weight(5, 0); math.Abs(w-5) > 1e-12 {
		t.Errorf("hint_half=5 时 hint=5 的权重 = %v, want 5", w)
	}
}
