// 本文件回答一个具体的工程问题：字典库大到 20 万值时，"每次按 hint_count + success_count
// 算权重"到底贵不贵，值不值得把 calculated_weight 存成列。
//
// 为什么要测而不是讲道理：两种做法的**差别只在排序这一层**。
//   - 派生：ORDER BY <表达式> → 全池扫一遍 + 排序；
//   - 存列：ORDER BY calculated_weight → 有索引时走索引，不用排序。
//
// 每行那点加法（一次 SUM、两次 min、一次 clamp）在两万行和二十万行都测不出差别，所以
// "每次算很麻烦"这个担心能不能成立，取决于**排序**而不是**算术**。这一点必须用数字说话。
//
// 跑法（默认 -short 会跳过，因为它要建 20 万行）：
//
//	go test ./internal/kb -run '^$' -bench BenchmarkDictWeight -benchtime 5x
package kb

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

// benchScale 是基准测试里的值条数。20 万是 spec §3.6 给单文件定的行数上限，取它当"最坏情况"。
const benchScale = 200_000

// buildBenchmarkPool 造一个 benchScale 条值的池，每条挂 1–2 个来源（模拟"被不同字典收录"）。
//
// 直接写 SQL 而不用 ImportValues：导入那条路径的职责是差量与幂等，不是造数据；用它跑 20 万行
// 会把被测对象和被构造对象混在一起。
func buildBenchmarkPool(b testing.TB) *DictDB {
	b.Helper()
	db, err := OpenDictDB(filepath.Join(b.TempDir(), "kb.db"))
	if err != nil {
		b.Fatalf("OpenDictDB: %v", err)
	}
	b.Cleanup(func() { db.Close() })

	tx, err := db.db.Begin()
	if err != nil {
		b.Fatal(err)
	}
	// v6 起 dict_value 没有 author_weight；v4 起来源列是 import_path（不是 entry_id）。
	// 夹具必须跟**当前**形状一致，否则量的是一个已经不存在的查询。
	insValue, err := tx.Prepare(`INSERT INTO dict_value (value, success_count, hint_count) VALUES (?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	defer insValue.Close()
	insSource, err := tx.Prepare(`INSERT INTO dict_value_source (value_id, import_path, sort_index, occurrences) VALUES (?, ?, ?, ?)`)
	if err != nil {
		b.Fatal(err)
	}
	defer insSource.Close()

	for i := 0; i < benchScale; i++ {
		// 值本身带一点随机性，好让"按值排序"不是已经有序的（有序表排序是最便宜的假象）。
		value := fmt.Sprintf("/path/%08d/%x", (i*7919)%benchScale, i)
		// hint_count = 这条值会被几条来源收录（与下面插的来源行数一致）。
		hint := 1
		if i%2 == 0 {
			hint = 2
		}
		res, err := insValue.Exec(value, i%7, hint)
		if err != nil {
			b.Fatalf("insert value %d: %v", i, err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			b.Fatal(err)
		}
		if _, err := insSource.Exec(id, "dictionaries/a/values.txt", i, 1); err != nil {
			b.Fatalf("insert source a %d: %v", i, err)
		}
		if i%2 == 0 { // 一半的值还被第二份"字典"收录
			if _, err := insSource.Exec(id, "dictionaries/b/values.txt", i, 1); err != nil {
				b.Fatalf("insert source b %d: %v", i, err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		b.Fatal(err)
	}
	return db
}

// TestDictWeightAtScaleNumbers 打出两种做法的真实耗时（不是断言，是给人看的数字）。
//
// 用 Test 而不是 Benchmark 是为了让 `go test -run ... -v` 直接输出毫秒数，不必学 benchmark
// 的输出格式；它不参与 CI（CI 走 -short，这里自己跳过）。
func TestDictWeightAtScaleNumbers(t *testing.T) {
	if testing.Short() {
		t.Skip("建 20 万行要几秒；-short 跳过")
	}
	db := buildBenchmarkPool(t)
	ctx := context.Background()
	rule := DefaultWeightRule()

	// ① 派生：现在线上的形状（dict_value_view + 表达式排序）。
	const times = 3
	derived := make([]int64, 0, times)
	for i := 0; i < times; i++ {
		start := nowMillis()
		page, err := db.QueryValues(ctx, rule, DictFilter{Sort: "weight", Limit: 50})
		if err != nil {
			t.Fatalf("QueryValues: %v", err)
		}
		derived = append(derived, nowMillis()-start)
		if len(page.Items) != 50 {
			t.Fatalf("一页 %d 行，want 50", len(page.Items))
		}
	}

	// ② 存列 + 索引：把 weight 物化成一个真实的列，并在它上面建索引。
	if _, err := db.db.Exec(`ALTER TABLE dict_value ADD COLUMN calculated_weight REAL NOT NULL DEFAULT 0`); err != nil {
		t.Fatalf("add column: %v", err)
	}
	start := nowMillis()
	if _, err := db.db.Exec(`
		UPDATE dict_value SET calculated_weight = MIN(100.0, MAX(0.0,
			MIN((SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id) * ?1, ?2)
			+ MIN(success_count * ?3, ?4)))`, rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap); err != nil {
		t.Fatalf("materialize: %v", err)
	}
	materializeMs := nowMillis() - start
	if _, err := db.db.Exec(`CREATE INDEX bench_weight ON dict_value(calculated_weight DESC)`); err != nil {
		t.Fatalf("create index: %v", err)
	}

	stored := make([]int64, 0, times)
	for i := 0; i < times; i++ {
		start := nowMillis()
		rows, err := db.db.QueryContext(ctx, `
			SELECT id, value, success_count, comment, calculated_weight
			FROM dict_value ORDER BY calculated_weight DESC, value ASC LIMIT 50`)
		if err != nil {
			t.Fatalf("stored query: %v", err)
		}
		n := 0
		for rows.Next() {
			var id int64
			var v string
			var sc int
			var c string
			var w float64
			if err := rows.Scan(&id, &v, &sc, &c, &w); err != nil {
				rows.Close()
				t.Fatalf("scan: %v", err)
			}
			n++
		}
		rows.Close()
		stored = append(stored, nowMillis()-start)
		if n != 50 {
			t.Fatalf("stored 一页 %d 行，want 50", n)
		}
	}

	t.Logf("池大小：%d 条值", benchScale)
	t.Logf("派生（每次按 hint+success 算）：%v ms", derived)
	t.Logf("存列 + 索引（ORDER BY 走索引）：%v ms", stored)
	t.Logf("把 weight 物化一次（20 万行 UPDATE）要 %d ms —— 每次导入/命中变更都得重做这一遍", materializeMs)
}

// nowMillis 是毫秒时间戳。测试里只用来量"这段时间花了多久"，不参与任何断言。
func nowMillis() int64 { return time.Now().UnixMilli() }

// TestDictWeightWhereTheTimeGoes 把 3 秒拆开：是"算术"贵，还是"聚合 + 相关子查询 + 排序"贵。
//
// 这一步是必须的。第一版测出派生要 3 秒之后，很容易得出"所以要把 weight 存成列"的结论，
// 但 3 秒未必花在算术上：dict_value_view 每次都要对全部来源行做一次 GROUP BY，而
// source_count 那个相关子查询会对**每一行**求值一次（包括根本不会出现在结果里的行）。
// 拆开之后才知道该改哪一层。
func TestDictWeightWhereTheTimeGoes(t *testing.T) {
	if testing.Short() {
		t.Skip("建 20 万行要几秒；-short 跳过")
	}
	db := buildBenchmarkPool(t)
	ctx := context.Background()
	rule := DefaultWeightRule()
	const times = 3

	timeit := func(label string, q string, args ...any) {
		var got []int64
		for i := 0; i < times; i++ {
			start := nowMillis()
			rows, err := db.db.QueryContext(ctx, q, args...)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			n := 0
			for rows.Next() {
				var id int64
				var v string
				var w float64
				if err := rows.Scan(&id, &v, &w); err != nil {
					rows.Close()
					t.Fatalf("%s scan: %v", label, err)
				}
				n++
			}
			rows.Close()
			if n != 50 {
				t.Fatalf("%s: %d 行，want 50", label, n)
			}
			got = append(got, nowMillis()-start)
		}
		t.Logf("%-46s %v ms", label, got)
	}

	// ① 只按 value 排（不碰 hint/success、不聚合）：纯排序的底价。
	timeit("① ORDER BY value（无聚合、无算术）", `
		SELECT id, value, 0 FROM dict_value ORDER BY value ASC LIMIT 50`)

	// ② 按 success_count 直接排（真列，无聚合）：算术换成列之后的大致形状。
	timeit("② ORDER BY success_count（真列，无聚合）", `
		SELECT id, value, success_count * 1.0 FROM dict_value ORDER BY success_count DESC, value ASC LIMIT 50`)

	// ③ 走视图（GROUP BY 全部来源）+ 表达式排序。
	//
	// 这个视图在 v3 就被删掉了（hint_count 改成了物化列）。这里临时重建一个同名 TEMP VIEW，
	// 只为把"当年为什么物化"这个对比留住——量的是一个**已经不存在的实现**，别把它读成现状。
	if _, err := db.db.Exec(`
		CREATE TEMP VIEW dict_value_view AS
		SELECT v.id, v.value, v.success_count,
		       COALESCE((SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = v.id), 0) AS hint_count
		FROM dict_value v`); err != nil {
		t.Fatal(err)
	}
	timeit("③ 视图 + 表达式（v2 的做法，已废弃）", `
		SELECT id, value,
		       MIN(100.0, MAX(0.0, MIN(hint_count * ?1, ?2) + MIN(success_count * ?3, ?4)))
		FROM dict_value_view ORDER BY 3 DESC, value ASC LIMIT 50`,
		rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap)

	// ④ 把 hint_count 物化成值表上的真列，再按表达式排：算术还在，聚合没了。
	if _, err := db.db.Exec(`ALTER TABLE dict_value ADD COLUMN hint_count_cached INTEGER NOT NULL DEFAULT 0`); err != nil {
		t.Fatal(err)
	}
	start := nowMillis()
	if _, err := db.db.Exec(`UPDATE dict_value SET hint_count_cached = (
		SELECT COALESCE(SUM(occurrences),0) FROM dict_value_source s WHERE s.value_id = dict_value.id)`); err != nil {
		t.Fatal(err)
	}
	t.Logf("%-46s %d ms", "（把 hint_count 物化一次）", nowMillis()-start)
	timeit("④ 物化 hint_count + 表达式排序（现状）", `
		SELECT id, value,
		       MIN(100.0, MAX(0.0, MIN(hint_count_cached * ?1, ?2) + MIN(success_count * ?3, ?4)))
		FROM dict_value ORDER BY 3 DESC, value ASC LIMIT 50`,
		rule.HitPer, rule.HitCap, rule.SuccessPer, rule.SuccessCap)
}

// TestDictQueryValuesAtScale 量**修完查询层浪费之后**的真实手感：一页值要多久。
//
// 第一版量出 3089 ms 时，那个数里的大部分不是"派生权重算得贵"，而是查询层自己加的两处浪费
// （对全池再算一遍 COUNT、每行一个来源数相关子查询）。这条测试盯着"页面打开一次"这个整体，
// 因为用户感受到的是它，不是某一条 SQL。
func TestDictQueryValuesAtScale(t *testing.T) {
	if testing.Short() {
		t.Skip("建 20 万行要几秒；-short 跳过")
	}
	db := buildBenchmarkPool(t)
	ctx := context.Background()
	rule := DefaultWeightRule()
	const times = 5

	run := func(label string, f DictFilter) {
		var got []int64
		for i := 0; i < times; i++ {
			start := nowMillis()
			page, err := db.QueryValues(ctx, rule, f)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			got = append(got, nowMillis()-start)
			if len(page.Items) == 0 || len(page.Items) > 50 {
				t.Fatalf("%s: %d 行，want 1..50", label, len(page.Items))
			}
		}
		t.Logf("%-40s %v ms", label, got)
	}

	run("按权重排（全池，无筛选）", DictFilter{Sort: "weight", Limit: 50})
	run("按权重排 + 限定一份值文件", DictFilter{ImportPath: "dictionaries/a/values.txt", Sort: "weight", Limit: 50})
	run("按值排（全池）", DictFilter{Sort: "value", Limit: 50})
	run("搜关键词 '9999'", DictFilter{Query: "9999", Sort: "weight", Limit: 50})
}

// TestDictPageCostBreakdown 把"打开一页值"拆成它的四条 SQL，逐条计时。
//
// 前两次都猜错了瓶颈（先怪派生算术，再怪视图），所以这次不猜：一条一条量。
func TestDictPageCostBreakdown(t *testing.T) {
	if testing.Short() {
		t.Skip("建 20 万行要几秒；-short 跳过")
	}
	db := buildBenchmarkPool(t)
	ctx := context.Background()
	const times = 3

	timeMs := func(label, q string) {
		var got []int64
		for i := 0; i < times; i++ {
			start := nowMillis()
			rows, err := db.db.QueryContext(ctx, q)
			if err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			for rows.Next() {
			}
			rows.Close()
			got = append(got, nowMillis()-start)
		}
		t.Logf("%-52s %v ms", label, got)
	}

	timeMs("① COUNT(*) FROM dict_value", `SELECT COUNT(*) FROM dict_value`)
	timeMs("② 孤儿值 NOT EXISTS", `
		SELECT COUNT(*) FROM dict_value v
		WHERE NOT EXISTS (SELECT 1 FROM dict_value_source s WHERE s.value_id = v.id)`)
	timeMs("③ 主查询：按值排 50 行（含权重表达式）", `
		SELECT id, value, MIN(100.0, MAX(0.0, MIN(hint_count*0.5,10) + MIN(success_count*3,60))) AS w
		FROM dict_value ORDER BY value ASC, id ASC LIMIT 50`)
	timeMs("④ 主查询：按权重排 50 行", `
		SELECT id, value, MIN(100.0, MAX(0.0, MIN(hint_count*0.5,10) + MIN(success_count*3,60))) AS w
		FROM dict_value ORDER BY w DESC, value ASC, id ASC LIMIT 50`)
	timeMs("⑤ 主查询：不做任何排序，只取 50 行", `
		SELECT id, value FROM dict_value LIMIT 50`)
}
