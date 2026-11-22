// 本文件守的是**权重公式本身**：SQL 与 Go 两份实现必须给出同一个数，且边界上不出事。
//
// 为什么必须有这条：权重同时由两处算——排序与分页走 SQL（要 ORDER BY），详情页、统计、
// 门禁重算走 Go。两边不一致的症状是"同一行在两个地方两个分数"，而用户只会看到其中一个。
package kb

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// kbtestNow 是所有权重测试的**冻结参考时刻**。
//
// 时间衰减让权重依赖"现在几点"，而 SQL 侧与 Go 侧各自取 time.Now() 会差几微秒——衰减系数
// 就跟着差一点，1e-12 的等价容差再也过不去。所以测试必须把时刻钉死，生产查询则把同一个
// 时刻绑成参数（见 WeightArgsAt）。
var kbtestNow = time.Date(2026, 11, 22, 12, 0, 0, 0, time.UTC)

// weightProbeSQL 用子查询喂输入，不依赖表里有什么：表达式只认三个列名。
const weightProbeSQL = `SELECT ` + WeightSQL +
	` FROM (SELECT ? AS hint_count, ? AS success_count, ? AS last_hit_at)`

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

	hints := []int{0, 1, 2, 3, 4, 5, 10, 20, 21, 100, 1000}
	successes := []int{0, 1, 2, 3, 5, 10, 20, 21, 100}
	// 覆盖：无命中、刚命中、半衰期整点、36.5 天（跨闰年无关的零头）、一年、十年。
	ages := []int{-1, 0, 1, 37, 90, 180, 365, 3650}

	for _, age := range ages {
		lastHit := ""
		label := "未命中"
		if age >= 0 {
			lastHit = kbtestNow.AddDate(0, 0, -age).Format(time.RFC3339)
			label = "命中于 " + lastHit
		}
		for _, h := range hints {
			for _, s := range successes {
				var got float64
				args := append(WeightArgsAt(rule, kbtestNow), h, s, lastHit)
				if err := db.db.QueryRow(weightProbeSQL, args...).Scan(&got); err != nil {
					t.Fatalf("hint=%d success=%d %s: %v", h, s, label, err)
				}
				want := rule.Weight(h, s, lastHit, kbtestNow)
				if math.Abs(got-want) > 1e-12 {
					t.Fatalf("hint=%d success=%d %s: SQL 给 %v，Go 给 %v —— 两份实现必须逐位一致",
						h, s, label, got, want)
				}
			}
		}
	}

	// 单独把整数除法钉死：漏了浮点形态时这条会精确地报 0 vs 0.476。
	var one float64
	if err := db.db.QueryRow(weightProbeSQL, append(WeightArgsAt(rule, kbtestNow), 1, 0, "")...).
		Scan(&one); err != nil {
		t.Fatal(err)
	}
	if one < 0.47 || one > 0.48 {
		t.Fatalf("hint=1 的 SQL 权重 = %v，want ≈0.476；若是 0，说明公式走了整数除法", one)
	}
}

// TestDecayHalvesAtHalfLife 钉住半衰期的定义：过了 N 天，命中项**正好**减半。
//
// 这个数不是随便挑的——它是 kb.json 里 decay_half_life_days 的语义。如果实现里把天数或
// 半衰期放错了位置（比如写成 0.5^(half/age) 或忘了每天 86400 秒），这里会立刻炸。
func TestDecayHalvesAtHalfLife(t *testing.T) {
	day := 24 * time.Hour

	full := DefaultWeightRule().Decay(kbtestNow.Format(time.RFC3339), kbtestNow)
	if math.Abs(full-1) > 1e-12 {
		t.Fatalf("刚命中的衰减系数 = %v, want 1", full)
	}

	for _, hl := range []float64{180, 30, 365} {
		r := WeightRule{DecayHalfLifeDays: hl}.WithDefaults()
		at := r.Decay(kbtestNow.Add(-time.Duration(hl)*day).Format(time.RFC3339), kbtestNow)
		if math.Abs(at-0.5) > 1e-9 {
			t.Fatalf("半衰期 %v 天，过了 %v 天后 decay = %v, want 0.5", hl, hl, at)
		}
	}
}

// TestDecayMonotonicInAge 守"越久越不值钱"，并确认它真的会让权重下降而不是原地不动。
func TestDecayMonotonicInAge(t *testing.T) {
	rule := DefaultWeightRule()
	prev := math.Inf(1)
	for age := 0; age <= 720; age += 30 {
		lastHit := kbtestNow.AddDate(0, 0, -age).Format(time.RFC3339)
		w := rule.Weight(1, 3, lastHit, kbtestNow)
		if !(w < prev) && age > 0 {
			t.Fatalf("第 %d 天的权重 %v 没有低于第 %d 天的 %v：衰减没有生效", age, w, age-30, prev)
		}
		prev = w
	}
	// 端点：十年前的命中几乎不剩分数，但**不为零**——经历过就是经历过。
	old := rule.Weight(1, 3, kbtestNow.AddDate(-10, 0, 0).Format(time.RFC3339), kbtestNow)
	if old <= 0.4 {
		t.Fatalf("十年前的命中权重 = %v，应当仍略高于只有收录项的 0.476×1/2... 实际说明衰减过猛", old)
	}
}

// TestDecayNeutralWhenNeverHit 钉住"未命中时衰减是中性的"。
//
// 这个值必须是 1.0 而不是 0：命中项此时本来就是 0，乘什么都没区别；但如果给它 0，任何
// 依赖 decay 做展示的地方都会把一个"从没打中过"的值画成"衰减到零"，那是两回事。
func TestDecayNeutralWhenNeverHit(t *testing.T) {
	rule := DefaultWeightRule()
	if got := rule.Decay("", kbtestNow); got != 1 {
		t.Fatalf("未命中的 decay = %v, want 1（中性元）", got)
	}
	// 脏数据同样按未命中处理：一个解析不出来的时间戳不该让值凭空掉分。
	if got := rule.Decay("不是时间", kbtestNow); got != 1 {
		t.Fatalf("脏时间戳的 decay = %v, want 1", got)
	}
}

// TestDecayClampsFuture 守时钟回拨：未来的时间戳不能带来**额外**加分。
func TestDecayClampsFuture(t *testing.T) {
	rule := DefaultWeightRule()
	future := kbtestNow.AddDate(1, 0, 0).Format(time.RFC3339)
	if got := rule.Decay(future, kbtestNow); got != 1 {
		t.Fatalf("未来时间戳的 decay = %v, want 1（只能扣分，不能加分）", got)
	}
	if age, ok := DecayAgeDays(future, kbtestNow); !ok || age != 0 {
		t.Fatalf("未来时间戳的天数 = %v/%v, want 0/true", age, ok)
	}
}

// TestWeightNeverReachesOneHundred 在真实的极端输入上确认"恒 < 100"这条不变量。
//
// 页面的权重刻度条、统计页的分桶合计、以及"分数越高越靠前"的排序全都默认这个前提。
// 一旦某项贴住预算、和恰好等于 100.0，分桶就会出现一条落不进任何桶的值，合计对不上。
//
// 加衰减之后多一个风险点：最外层 MIN 是否仍然包住了整个表达式。如果 MIN 只包了前面两项、
// 衰减乘在外面，饱和路径就变了。
func TestWeightNeverReachesOneHundred(t *testing.T) {
	db := newTestDict(t)
	rule := DefaultWeightRule()
	fresh := kbtestNow.Format(time.RFC3339)

	for _, n := range []int{1, 1000, 1000000, 1 << 40} {
		var got float64
		if err := db.db.QueryRow(weightProbeSQL, append(WeightArgsAt(rule, kbtestNow), n, n, fresh)...).
			Scan(&got); err != nil {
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
// 发布，所以不留双线：一份旧 kb.json 里的那四个键被 json 静默忽略，新键取默认值，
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
	if r.RuleVersion != 3 {
		t.Errorf("rule_version = %d, want 3（旧配置里的 1 表示旧公式，不该沿用）", r.RuleVersion)
	}
	if r.HintHalf != 20 || r.SuccessHalf != 20 {
		t.Errorf("半程常数 = %v/%v, want 20/20；旧系数必须被忽略而不是被当成半程常数",
			r.HintHalf, r.SuccessHalf)
	}
	if r.DecayHalfLifeDays != 180 {
		t.Errorf("半衰期 = %v, want 180（旧配置里没有这个键，应取默认）", r.DecayHalfLifeDays)
	}

	// 反向：一个配了半程常数的 kb.json 要能生效（否则测试只在验证默认值）。
	custom := `{"dictionary_weight": {"rule_version": 2, "hint_half": 5, "success_half": 10,
		"decay_half_life_days": 30}}`
	if err := os.WriteFile(filepath.Join(dir, ConfigFileName), []byte(custom), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg2, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	r2 := cfg2.DictionaryWeight.WithDefaults()
	if r2.HintHalf != 5 || r2.SuccessHalf != 10 || r2.DecayHalfLifeDays != 30 {
		t.Errorf("配了 5/10/30，读回来是 %v/%v/%v",
			r2.HintHalf, r2.SuccessHalf, r2.DecayHalfLifeDays)
	}
	// 半程变小 = 更快拿满预算：hint=5 时应当正好是预算的一半。
	if w := r2.Weight(5, 0, "", kbtestNow); math.Abs(w-5) > 1e-12 {
		t.Errorf("hint_half=5 时 hint=5 的权重 = %v, want 5", w)
	}
	// 半衰期必须被用上：30 天前的命中，衰减正好一半。
	lastHit := kbtestNow.AddDate(0, 0, -30).Format(time.RFC3339)
	if d := r2.Decay(lastHit, kbtestNow); math.Abs(d-0.5) > 1e-9 {
		t.Errorf("decay_half_life_days=30 时 30 天前的 decay = %v, want 0.5", d)
	}
}

// TestDecayHalfLifeZeroFallsBack 守一个能让公式变成 Inf/NaN 的配置值。
//
// decay_half_life_days = 0 在 JSON 里完全合法，但会让指数除零。WithDefaults 必须把它当
// "没配"处理，而不是让它进到 math.Pow 里。
func TestDecayHalfLifeZeroFallsBack(t *testing.T) {
	for _, bad := range []float64{0, -1} {
		r := WeightRule{DecayHalfLifeDays: bad}.WithDefaults()
		if r.DecayHalfLifeDays != 180 {
			t.Fatalf("DecayHalfLifeDays=%v 时取到 %v, want 180", bad, r.DecayHalfLifeDays)
		}
		got := r.Weight(1, 3, kbtestNow.AddDate(0, 0, -90).Format(time.RFC3339), kbtestNow)
		if math.IsInf(got, 0) || math.IsNaN(got) || got < 0 || got >= 100 {
			t.Fatalf("半衰期=%v 时权重 = %v，必须落在 [0,100)", bad, got)
		}
	}
}

// TestWeightSurvivesCorruptTimestamp 守一行脏数据不能把整列权重变成 NULL。
//
// 这不是假想的输入：last_hit_at 是 TEXT 列，任何直接写库的脚本、手工修数据、或将来某个
// 写入点格式不一致，都会留下解析不出来的值。少了 SQL 里的 COALESCE 兜底，strftime 返回
// NULL，整个表达式跟着变 NULL——而列表页、详情页、统计页都是把权重 Scan 进 float64 的，
// 一行 NULL 会让**整页**报错，不是一个值显示异常。
//
// 这条是故障注入找出来的：把 COALESCE 去掉，当时的测试全绿。
func TestWeightSurvivesCorruptTimestamp(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	rule := DefaultWeightRule()
	id := insertValue(t, db, "admin")

	if _, err := db.db.ExecContext(ctx,
		`UPDATE dict_value SET success_count = 3, last_hit_at = ? WHERE id = ?`,
		"不是时间", id); err != nil {
		t.Fatal(err)
	}

	v, err := db.GetValue(ctx, rule, id)
	if err != nil {
		t.Fatalf("脏时间戳让 GetValue 报错: %v", err)
	}
	if v == nil {
		t.Fatal("GetValue 返回 nil")
	}
	// 语义：解析不出来按"未命中"算，所以衰减系数 1，分数等于无衰减的值。
	want := rule.Weight(0, 3, "", kbtestNow)
	if math.Abs(v.Weight-want) > 1e-9 {
		t.Fatalf("脏时间戳下的权重 = %v, want %v（应当按未命中处理）", v.Weight, want)
	}
	if w := rule.Weight(0, 3, "不是时间", kbtestNow); math.Abs(w-want) > 1e-12 {
		t.Fatalf("Go 侧对脏时间戳给 %v, want %v", w, want)
	}

	// 统计页那条"整表算权重"的查询也必须活着：它是 SELECT WeightSQL FROM dict_value。
	var anyNull int
	if err := db.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM (SELECT `+WeightSQL+` AS w FROM dict_value) WHERE w IS NULL`,
		WeightArgsAt(rule, kbtestNow)...).Scan(&anyNull); err != nil {
		t.Fatalf("统计页的整表权重查询挂了: %v", err)
	}
	if anyNull != 0 {
		t.Fatalf("有 %d 行权重算成了 NULL——一行脏数据会让整页 Scan 失败", anyNull)
	}
}
