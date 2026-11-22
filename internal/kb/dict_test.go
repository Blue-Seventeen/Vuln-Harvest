// 本文件是字典层的测试：归一化、入库幂等、权重、查询。
//
// 归一化的用例**故意用真实字节**而不是"看起来像 GBK 的字符串"：编码 bug 全部发生在字节层，
// 用 string 构造的测试永远碰不到它们。
package kb

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestNormalizeUTF8Plain(t *testing.T) {
	raw := []byte("/admin\n/login\n")
	n, err := NormalizeDictionary(raw)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if n.Encoding != EncodingUTF8 || n.LineTerminator != TerminatorLF {
		t.Fatalf("encoding/terminator = %s/%s", n.Encoding, n.LineTerminator)
	}
	if len(n.Values) != 2 || n.Values[0] != "/admin" || n.Values[1] != "/login" {
		t.Fatalf("values = %v", n.Values)
	}
	if n.BOMRemoved || n.DecodedFromNonUTF8 {
		t.Errorf("不该报告 BOM 或非 UTF-8")
	}
	// 归一后内容的哈希必须是确定的：同样的值列表 → 同样的哈希。
	n2, _ := NormalizeDictionary([]byte("/admin\r\n/login"))
	if n2.ValuesSHA256 != n.ValuesSHA256 {
		t.Errorf("CRLF 与 LF 应当得到同一个 values_sha256：%s vs %s", n.ValuesSHA256, n2.ValuesSHA256)
	}
	if n2.LineTerminator != TerminatorCRLF {
		t.Errorf("terminator = %s, want crlf", n2.LineTerminator)
	}
}

func TestNormalizeUTF8BOM(t *testing.T) {
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte("admin\n")...)
	n, err := NormalizeDictionary(raw)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if !n.BOMRemoved {
		t.Error("没有报告 BOM")
	}
	if len(n.Values) != 1 || n.Values[0] != "admin" {
		t.Fatalf("BOM 没被去掉：%q", n.Values)
	}
}

func TestNormalizeGBK(t *testing.T) {
	// "中文" 的 GBK 字节是 D6 D0 CE C4（不是 UTF-8）。
	raw := []byte{0xD6, 0xD0, 0xCE, 0xC4, '\n'}
	n, err := NormalizeDictionary(raw)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if n.Encoding != EncodingGB18030 {
		t.Errorf("encoding = %s, want gb18030（GBK 是它的子集）", n.Encoding)
	}
	if len(n.Values) != 1 || n.Values[0] != "中文" {
		t.Fatalf("values = %q", n.Values)
	}
}

func TestNormalizeUTF16WithBOM(t *testing.T) {
	text := "admin\n123456\n"
	units := utf16.Encode([]rune(text))
	le := []byte{0xFF, 0xFE}
	be := []byte{0xFE, 0xFF}
	for _, b := range units {
		le = append(le, byte(b), byte(b>>8))
		be = append(be, byte(b>>8), byte(b))
	}
	for name, raw := range map[string][]byte{"le": le, "be": be} {
		n, err := NormalizeDictionary(raw)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(n.Values) != 2 || n.Values[0] != "admin" || n.Values[1] != "123456" {
			t.Fatalf("%s: values = %q", name, n.Values)
		}
		if !strings.HasPrefix(n.Encoding, "utf-16") {
			t.Errorf("%s: encoding = %s", name, n.Encoding)
		}
	}
}

// UTF-16 不带 BOM 的纯 ASCII 是**合法 UTF-8**（每个字符后跟一个 NUL）。直接按 UTF-8 读会得到
// 一堆带 NUL 的值，没有一个错误——所以这条必须单独测。
func TestNormalizeUTF16WithoutBOM(t *testing.T) {
	text := "admin\n123456\n"
	units := utf16.Encode([]rune(text))
	le := make([]byte, 0, len(units)*2)
	for _, b := range units {
		le = append(le, byte(b), byte(b>>8))
	}
	n, err := NormalizeDictionary(le)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if n.Encoding != EncodingUTF16LE {
		t.Fatalf("encoding = %s, want utf-16le（无 BOM 的 ASCII UTF-16 会被合法 UTF-8 骗过去）", n.Encoding)
	}
	for _, v := range n.Values {
		if strings.ContainsRune(v, 0) {
			t.Fatalf("值里带了 NUL：%q", v)
		}
	}
	if len(n.Values) != 2 || n.Values[0] != "admin" {
		t.Fatalf("values = %q", n.Values)
	}
}

func TestNormalizeRejectsUndecodable(t *testing.T) {
	cases := map[string][]byte{
		"bare 0xFF 0xFF":     {0xFF, 0xFF, '\n'},
		"truncated gb18030":  {0x81, 0x30, 0x81, '\n'},
		"utf8 BOM then junk": {0xEF, 0xBB, 0xBF, 0xFF, 0xFE, '\n'},
		"odd-length utf16":   {0xFF, 0xFE, 0x41},
		"unpaired surrogate": {0xFF, 0xFE, 0x00, 0xD8, 0x0A, 0x00},
	}
	for name, raw := range cases {
		if _, err := NormalizeDictionary(raw); !errors.Is(err, ErrUndecodable) {
			t.Errorf("%s: error = %v, want ErrUndecodable", name, err)
		}
	}
}

func TestNormalizeCountsBlankAndDuplicate(t *testing.T) {
	raw := []byte("admin\n\nadmin\n123456\n\n")
	n, err := NormalizeDictionary(raw)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if len(n.Values) != 2 {
		t.Fatalf("values = %q, want 去重后的两条", n.Values)
	}
	if n.BlankLines != 2 {
		t.Errorf("blank = %d, want 2", n.BlankLines)
	}
	if n.DuplicateLines != 1 {
		t.Errorf("duplicate = %d, want 1", n.DuplicateLines)
	}
}

func TestNormalizeRejectsOnlyBlank(t *testing.T) {
	// 只收"完全空的行"。`"   \n\n"` 不在这里：三个空格是一个值（见
	// TestNormalizeKeepsWhitespaceValues），把它也算成空会让一份"全是空格"的字典静默变成空字典。
	for _, raw := range [][]byte{{}, []byte("\n\n\n"), []byte("\r\n\r\n")} {
		if _, err := NormalizeDictionary(raw); !errors.Is(err, ErrNoValues) {
			t.Errorf("%q: error = %v, want ErrNoValues", raw, err)
		}
	}
}

// 只有空白的行不是空行：一个空格是一个值。这条很容易被"trim 一下更干净"的念头改坏。
func TestNormalizeKeepsWhitespaceValues(t *testing.T) {
	n, err := NormalizeDictionary([]byte("  \n\t\n admin \n"))
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	want := []string{"  ", "\t", " admin "}
	if len(n.Values) != len(want) {
		t.Fatalf("values = %q, want %q", n.Values, want)
	}
	for i := range want {
		if n.Values[i] != want[i] {
			t.Fatalf("values[%d] = %q, want %q（值本身不许归一化）", i, n.Values[i], want[i])
		}
	}
	if n.BlankLines != 0 {
		t.Errorf("blank = %d, want 0（只有完全空的行才算空行）", n.BlankLines)
	}
}

func TestNormalizeRejectsOversizeValue(t *testing.T) {
	big := strings.Repeat("a", MaxValueBytes+1)
	if _, err := NormalizeDictionary([]byte(big + "\n")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("error = %v, want ErrTooLarge", err)
	}
}

func TestDetectLineTerminator(t *testing.T) {
	cases := map[string]string{
		"a\nb\n":     TerminatorLF,
		"a\r\nb\r\n": TerminatorCRLF,
		"a\rb\r":     TerminatorCR,
		"a\nb\r\n":   TerminatorMixed,
		"abc":        TerminatorNone,
	}
	for in, want := range cases {
		if got := detectLineTerminator(in); got != want {
			t.Errorf("detectLineTerminator(%q) = %s, want %s", in, got, want)
		}
	}
}

// Big5 的「中文」会被 GB18030 解成「いゅ」——没有错误、没有 U+FFFD。这里钉住"我们能看出来"。
func TestSuspiciousKanaRatioCatchesBig5(t *testing.T) {
	big5 := []byte{0xA4, 0xA4, 0xA4, 0xE5}
	n, err := NormalizeDictionary(big5)
	if err != nil {
		t.Fatalf("NormalizeDictionary: %v", err)
	}
	if ratio := SuspiciousKanaRatio(canonicalValues(n.Values)); ratio < 0.9 {
		t.Fatalf("kana ratio = %.2f, want ≥0.9（这份字节是 Big5，解出来应当几乎全是假名）", ratio)
	}
	if kanaWarning(n) == "" {
		t.Error("预览层没有给警告：Big5 被当成 GB18030 是最典型的静默错误")
	}
	// 正常中文不该有警告。
	zh, _ := NormalizeDictionary([]byte("后台路径\n登录页\n"))
	if kanaWarning(zh) != "" {
		t.Error("正常中文字典不该触发假名警告")
	}
}

// ------------------------------------------------------------------ 入库

func newTestDict(t *testing.T) *DictDB {
	t.Helper()
	db, err := OpenDictDB(filepath.Join(t.TempDir(), "kb.db"))
	if err != nil {
		t.Fatalf("OpenDictDB: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestImportValuesIsIdempotent(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()

	first, err := db.ImportValues(ctx, "dictionaries/admin/values.txt", []string{"admin", "123456"}, map[string]int{"admin": 3, "123456": 1})
	if err != nil {
		t.Fatalf("first import: %v", err)
	}
	if first.Inserted != 2 || first.Removed != 0 || first.NoOp {
		t.Fatalf("first = %+v", first)
	}

	// 第二次同样的输入：NoOp，不新增不删除。
	second, err := db.ImportValues(ctx, "dictionaries/admin/values.txt", []string{"admin", "123456"}, map[string]int{"admin": 3, "123456": 1})
	if err != nil {
		t.Fatalf("second import: %v", err)
	}
	if !second.NoOp || second.Inserted != 0 || second.Removed != 0 {
		t.Fatalf("second = %+v, want NoOp", second)
	}

	// hint_count 是"**被几个值文件收录**"，不是"在这个文件里出现几次"。
	// admin 在这里写了 3 遍、123456 写了 1 遍 —— 两个值都只被这**一份**文件收录，所以都是 1。
	// 2026-11-21 起刻意如此：一份啰嗦的词表把同一个值抄十遍，不该让它的权重凭空变高。
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/admin/values.txt", Sort: "index"})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	if len(page.Items) != 2 || page.Items[0].Value != "admin" || page.Items[0].HintCount != 1 {
		t.Fatalf("items = %+v", page.Items)
	}
}

// TestHintCountIsFileCountNotRepetition 钉住 2026-11-21 的语义变更（spec §17.5 N）：
// `hint_count` = **被几个值文件收录**，同一份文件里把同一个值写多遍只算一次。
//
// 为什么这条必须单独存在：旧的实现是 SUM(occurrences)，于是"一份啰嗦的词表把 admin 抄十遍"
// 会让它的权重凭空多 +5 分（10 × 0.5，上限 10）。用户的判断很直接：在同一个文件里重复写
// 一个值没有任何意义。这条测试就是那句话的可执行形式。
func TestHintCountIsFileCountNotRepetition(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()

	// 一个文件里 admin 写 10 遍（occurrences=10），另一个文件写 1 遍。
	if _, err := db.ImportValues(ctx, "dictionaries/noisy/values.txt",
		[]string{"admin"}, map[string]int{"admin": 10}); err != nil {
		t.Fatal(err)
	}
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if got := page.Items[0].HintCount; got != 1 {
		t.Fatalf("一个文件里写 10 遍 → hint_count = %d, want 1（数文件，不数行）", got)
	}

	if _, err := db.ImportValues(ctx, "dictionaries/quiet/values.txt",
		[]string{"admin"}, map[string]int{"admin": 1}); err != nil {
		t.Fatal(err)
	}
	page, err = db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if got := page.Items[0].HintCount; got != 2 {
		t.Fatalf("两份文件收录 → hint_count = %d, want 2（10 + 1 行的旧算法会给 11）", got)
	}

	// 权重只按"被 2 份文件收录"算（10·2/(2+20) = 0.909），不按 11 行算。
	// 按行数算会让 11 行在旧公式里直接封顶到 10 分——那是"写入重复"被当成"价值高"。
	if w, want := page.Items[0].Weight, 10.0*2/22; math.Abs(w-want) > 1e-9 {
		t.Fatalf("权重 = %v, want %v（10·2/(2+20)）；按行数算会封顶到 10", w, want)
	}
	assertHintCountsConsistent(t, db)
}

func TestImportValuesKeepsCountersAndRemovesStale(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/d/values.txt", []string{"a", "b", "c"}, nil); err != nil {
		t.Fatal(err)
	}
	// 攒一个实战命中（运行态），然后重新导入一份不含 b 的文件。
	if _, err := db.db.Exec(`UPDATE dict_value SET success_count = 7 WHERE value = 'a'`); err != nil {
		t.Fatal(err)
	}
	out, err := db.ImportValues(ctx, "dictionaries/d/values.txt", []string{"a", "c", "d"}, nil)
	if err != nil {
		t.Fatalf("re-import: %v", err)
	}
	if out.Inserted != 1 || out.Removed != 1 || out.Kept != 2 {
		t.Fatalf("outcome = %+v, want +1 -1 keep2", out)
	}
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/d/values.txt", Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 3 {
		t.Fatalf("total = %d, want 3", page.Total)
	}
	for _, it := range page.Items {
		if it.Value == "b" {
			t.Fatal("被删掉的值还在：重新导入没有清掉旧行")
		}
		if it.Value == "a" && it.SuccessCount != 7 {
			t.Fatalf("a = %+v：重新导入把攒下来的实战命中清零了", it)
		}
	}
}

// TestSinglePoolKeepsValuesWhenADictionaryDropsThem 钉住单池的两个语义（spec §3.2.1）。
//
// ① 重导一份字典、文件里少了某个值 → **只删这份字典的来源行**，值留在池里（它可能还被别的
//
//	字典收录，也可能是作者手写的）。上一版按 entry 隔离，删文件里的值等于删值本身；单池之后
//	那样做会误删别人字典里的知识。
//
// ② 一个值没有任何来源了 → 是"孤儿"，`PurgeOrphanValues` 才真的删它，级联把关联带走。
func TestSinglePoolKeepsValuesWhenADictionaryDropsThem(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/pair/values.txt", []string{"admin", "123456"}, nil); err != nil {
		t.Fatal(err)
	}
	var a, b int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = 'admin'`).Scan(&a); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = '123456'`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	if _, err := db.db.Exec(`INSERT INTO dict_association (value_id, associated_id, hint_count) VALUES (?, ?, 5)`, a, b); err != nil {
		t.Fatal(err)
	}

	// 文件里删掉 123456：这份字典的来源没了，值还在池里。
	if _, err := db.ImportValues(ctx, "dictionaries/pair/values.txt", []string{"admin"}, nil); err != nil {
		t.Fatal(err)
	}
	var values int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM dict_value`).Scan(&values); err != nil {
		t.Fatal(err)
	}
	if values != 2 {
		t.Fatalf("池里还剩 %d 个值，want 2（重导字典不许删值）", values)
	}
	if n, err := db.ValueCount(ctx, "dictionaries/pair/values.txt"); err != nil || n != 1 {
		t.Fatalf("这份字典的来源 = %d, want 1", n)
	}
	if n, err := db.OrphanValueCount(ctx); err != nil || n != 1 {
		t.Fatalf("孤儿值 = %d, want 1（123456 没有任何来源了）", n)
	}

	// 清理孤儿 → 值被删，关联靠 ON DELETE CASCADE 一起消失。
	// 这一步同时是"foreign_keys 真的开着吗"的检查：关着的时候 CASCADE 只是句注释。
	removed, err := db.PurgeOrphanValues(ctx)
	if err != nil {
		t.Fatalf("PurgeOrphanValues: %v", err)
	}
	if removed != 1 {
		t.Fatalf("清理了 %d 个孤儿值，want 1", removed)
	}
	var assoc int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM dict_association`).Scan(&assoc); err != nil {
		t.Fatal(err)
	}
	if assoc != 0 {
		t.Fatalf("关联还剩 %d 条：foreign_keys 没开，CASCADE 是装饰", assoc)
	}
}

// TestWeightRule 钉住权重公式（2026-11-22 从"系数×次数 + 硬上限"换成渐近式）。
//
// 旧版这条测试是一张魔数表（{0,100,0}→10、{0,0,100}→60），它只能证明"代码等于它自己"。
// 换成渐近式之后，真正要守的是四条**性质**而不是几张数字：恒在 [0,100)、两项各自拿不满
// 预算、严格单调（否则排序里出现假名次）、以及"1 次命中 ≈ 15 份收录"这个产品意图。
func TestWeightRule(t *testing.T) {
	rule := DefaultWeightRule()

	// 半程常数 20：20 次拿到该项预算的一半。
	cases := []struct {
		hint, success int
		want          float64
	}{
		{0, 0, 0},
		{20, 0, 5},  // 收录半程 → 预算 10 的一半
		{0, 20, 45}, // 命中半程 → 预算 90 的一半
		{1, 0, 10.0 / 21},
		{0, 1, 90.0 / 21},
		{2, 0, 10.0 * 2 / 22},
		{3000, 0, 10.0 * 3000 / 3020},
		{0, 600, 90.0 * 600 / 620},
		{2, 6, 10.0*2/22 + 90.0*6/26},
	}
	for _, c := range cases {
		if got := rule.Weight(c.hint, c.success, "", kbtestNow); math.Abs(got-c.want) > 1e-12 {
			t.Errorf("weight(hint=%d, success=%d) = %v, want %v", c.hint, c.success, got, c.want)
		}
	}

	// 硬要求一：收录那一项**永远拿不满 10 分**。旧公式用硬上限，hint≥20 的值全部精确等于
	// 10.000——那是"按权重排序等于没排"的来源。渐近式永远碰不到 10，所以永远不会并列。
	for _, h := range []int{20, 100, 1000, 100000, 1000000000} {
		if w := rule.Weight(h, 0, "", kbtestNow); w >= 10 {
			t.Errorf("hint=%d 单独贡献了 %v 分，必须 < 10", h, w)
		}
	}
	// 硬要求二：命中那项拿不满 90，总分永远 < 100（页面刻度条与分桶合计都依赖它）。
	for _, sc := range []int{20, 100, 1000, 100000, 1000000000} {
		if w := rule.Weight(0, sc, "", kbtestNow); w >= 90 {
			t.Errorf("success=%d 单独贡献了 %v 分，必须 < 90", sc, w)
		}
	}
	if w := rule.Weight(1000000000, 1000000000, "", kbtestNow); w >= 100 || w < 0 {
		t.Errorf("极限输入下权重 = %v，必须落在 [0,100)", w)
	}

	// 严格单调：加一次必然涨一点。涨不动就意味着排序里出现无法解释的先后。
	for _, h := range []int{0, 19, 20, 999, 100000} {
		if prev, next := rule.Weight(h, 0, "", kbtestNow), rule.Weight(h+1, 0, "", kbtestNow); !(next > prev) {
			t.Errorf("hint %d→%d 没有严格变大：%v → %v", h, h+1, prev, next)
		}
		if prev, next := rule.Weight(0, h, "", kbtestNow), rule.Weight(0, h+1, "", kbtestNow); !(next > prev) {
			t.Errorf("success %d→%d 没有严格变大：%v → %v", h, h+1, prev, next)
		}
	}

	// 产品意图：字典高度同源，"被多少份文件收录"衡量的是复制传播，不是有效性。
	// 所以 1 次实战命中就该值 15 份收录，3 次命中该压过任何收录数。
	if got, want := rule.Weight(0, 1, "", kbtestNow), rule.Weight(15, 0, "", kbtestNow); math.Abs(got-want) > 1e-9 {
		t.Errorf("1 次命中 = %v 分，15 份收录 = %v 分，两者应当相等", got, want)
	}
	if over := rule.Weight(200, 0, "", kbtestNow); over >= rule.Weight(1, 3, "", kbtestNow) {
		t.Errorf("被 200 份收录（%v 分）压过了 1 份收录 + 3 次命中（%v 分）：收录不该赢",
			over, rule.Weight(1, 3, "", kbtestNow))
	}

	// 负数按 0（SQL 侧列上有 CHECK，这里防的是调用方传错）。
	if w := rule.Weight(-5, -5, "", kbtestNow); w != 0 {
		t.Errorf("负数输入权重 = %v，want 0", w)
	}
	// 半程常数被配成 0 或负数时回落到默认，绝不能算出 Inf/NaN（那会让整列排序失效）。
	broken := WeightRule{HintHalf: -1, SuccessHalf: 0}.WithDefaults()
	if w := broken.Weight(10, 10, "", kbtestNow); math.IsInf(w, 0) || math.IsNaN(w) || w < 0 || w >= 100 {
		t.Errorf("坏配置下权重 = %v", w)
	}
}

func TestQueryValuesSortsAndPaginates(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	values := []string{"a", "b", "c", "d", "e"}
	if _, err := db.ImportValues(ctx, "dictionaries/s/values.txt", values, nil); err != nil {
		t.Fatal(err)
	}
	// 给 c 攒命中，让它按权重排到第一。
	if _, err := db.db.Exec(`UPDATE dict_value SET success_count = 10 WHERE value = 'c'`); err != nil {
		t.Fatal(err)
	}

	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/s/values.txt", Sort: "weight", Desc: boolPtr(true), Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].Value != "c" {
		t.Fatalf("第一页 = %+v，期望 c 在最前", page.Items)
	}
	if page.Total != 5 {
		t.Fatalf("total = %d, want 5（筛选后的总数）", page.Total)
	}
	if page.AllValues != 5 {
		t.Fatalf("all_values = %d, want 5", page.AllValues)
	}

	// 第二页不能重复第一页的内容（分页稳定性）。
	page2, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/s/values.txt", Sort: "weight", Desc: boolPtr(true), Limit: 2, Offset: 2})
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{page.Items[0].Value: true, page.Items[1].Value: true}
	for _, it := range page2.Items {
		if seen[it.Value] {
			t.Fatalf("第二页出现了第一页的值 %q：分页不稳定", it.Value)
		}
	}
}

func TestQueryValuesSearchEscapesLikeWildcards(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/q/values.txt", []string{"admin", "a%min", "zzz"}, nil); err != nil {
		t.Fatal(err)
	}
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/q/values.txt", Query: "%", Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 1 || page.Items[0].Value != "a%min" {
		t.Fatalf("搜索 %% 命中 %d 条 = %+v，want 只命中字面包含 %% 的那一条", page.Total, page.Items)
	}
}

// TestQueryValuesBySourceOrder 钉住"原始顺序"是来源的属性（单池 D13）。
//
// 单池之下池里没有"全局第几行"这种东西：同一个值在 A 字典是第 1 行、在 B 字典是第 40 行。
// 所以按行号排只在"给定一份字典"时成立；没给字典时退化成按值排，而不是排成随机顺序。
func TestQueryValuesBySourceOrder(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	// 同一批值，两份字典里的顺序相反。
	if _, err := db.ImportValues(ctx, "dictionaries/a/values.txt", []string{"zzz", "mmm", "aaa"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/b/values.txt", []string{"aaa", "mmm", "zzz"}, nil); err != nil {
		t.Fatal(err)
	}
	// 池里只有 3 个值：单池把它们合并了。
	var pool int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM dict_value`).Scan(&pool); err != nil {
		t.Fatal(err)
	}
	if pool != 3 {
		t.Fatalf("池里有 %d 个值，want 3（两份字典的值完全相同，应当只有 3 行）", pool)
	}
	assertHintCountsConsistent(t, db)

	order := func(entry string) []string {
		page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: entry, Sort: "index"})
		if err != nil {
			t.Fatalf("QueryValues(%s): %v", entry, err)
		}
		var out []string
		for _, it := range page.Items {
			out = append(out, it.Value)
		}
		return out
	}
	if got := order("dictionaries/a/values.txt"); len(got) != 3 || got[0] != "zzz" || got[2] != "aaa" {
		t.Fatalf("A 字典的原始顺序 = %v, want [zzz mmm aaa]", got)
	}
	if got := order("dictionaries/b/values.txt"); len(got) != 3 || got[0] != "aaa" || got[2] != "zzz" {
		t.Fatalf("B 字典的原始顺序 = %v, want [aaa mmm zzz]", got)
	}
	// 不给字典：没有"原始顺序"，退化成按值排。
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "index"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Sort != "value" {
		t.Fatalf("无字典时 sort = %q, want 退化成 value", page.Sort)
	}
}

// TestSinglePoolHintCountSpansDictionaries 钉住 hint_count 在单池下的语义（原文 §43）。
//
// 「该值在字典中的重复命中次数」在单池里= 它被**所有**字典收录的总次数。这正是原文想要的：
// admin 被 dirsearch、top100、弱口令三份字典都收进去 → 权重上升、先试。
// 上一版按 entry 隔离，hint_count 只能表示"同一文件内重复"，这个语义就没了。
func TestSinglePoolHintCountSpansDictionaries(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	// a 字典：admin 出现 1 次；b 字典：admin 出现 1 次；c 字典：admin 出现 2 次（文件内重复）。
	if _, err := db.ImportValues(ctx, "dictionaries/a/values.txt", []string{"admin"}, map[string]int{"admin": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/b/values.txt", []string{"admin"}, map[string]int{"admin": 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/c/values.txt", []string{"admin"}, map[string]int{"admin": 2}); err != nil {
		t.Fatal(err)
	}
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("池里有 %d 个值，want 1（三份字典都收 admin，池里只有一行）", len(page.Items))
	}
	v := page.Items[0]
	// 三份文件都收它，其中 c 里写了两遍——**只算 3**（文件数），不是 4（行数之和）。
	if v.HintCount != 3 {
		t.Fatalf("hint_count = %d, want 3（被三份文件收录；同一文件里写两遍不算两次）", v.HintCount)
	}
	assertHintCountsConsistent(t, db)
	// 删掉一份字典的来源，hint_count 应当跟着降下来（派生量，不是存下来的数）。
	if _, err := db.DeleteImportSources(ctx, "dictionaries/c/values.txt"); err != nil {
		t.Fatal(err)
	}
	page, err = db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if got := page.Items[0].HintCount; got != 2 {
		t.Fatalf("删掉 c 之后 hint_count = %d, want 2（物化列必须跟着来源走）", got)
	}
	assertHintCountsConsistent(t, db)
}

func TestImportPipelinePreviewThenApply(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "dictionaries", "admin"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw := []byte("admin\nadmin\n123456\n")
	if err := os.WriteFile(filepath.Join(root, "dictionaries", "admin", "values.txt"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	db := newTestDict(t)
	ctx := context.Background()

	preview, err := PreviewImport(root, "dictionaries/admin/values.txt", nil, db)
	if err != nil {
		t.Fatalf("PreviewImport: %v", err)
	}
	if preview.Problem != "" {
		t.Fatalf("problem = %q", preview.Problem)
	}
	if preview.Values != 2 || preview.DuplicateLines != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	// 预览**不写盘**。
	if n, err := db.ValueCount(ctx, "dictionaries/admin/values.txt"); err != nil || n != 0 {
		t.Fatalf("预览动库了：count=%d err=%v", n, err)
	}

	res, err := ApplyImport(ctx, db, "dictionaries/admin/values.txt", raw, preview.ValuesSHA256, nil, nil)
	if err != nil {
		t.Fatalf("ApplyImport: %v", err)
	}
	if res.Outcome.Inserted != 2 {
		t.Fatalf("outcome = %+v", res.Outcome)
	}

	// 对账：库里的值与**文件当前内容**一致 → InSync。
	st, err := InspectImport(ctx, db, "dictionaries/admin/values.txt", raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if !st.InSync || st.DBValues != 2 || st.FileValues != 2 {
		t.Fatalf("state = %+v", st)
	}

	// 文件变了（库里还是旧的）→ 不 InSync，且两边条数不同。
	changed := []byte("admin\n123456\n999999\n")
	st2, err := InspectImport(ctx, db, "dictionaries/admin/values.txt", changed, "")
	if err != nil {
		t.Fatal(err)
	}
	if st2.InSync {
		t.Fatalf("state = %+v，文件已经变了却报告一致", st2)
	}
	if st2.FileValues != 3 || st2.DBValues != 2 {
		t.Fatalf("state = %+v", st2)
	}

	// 还没导入过 → NeverImported。
	st3, err := InspectImport(ctx, db, "dictionaries/other/values.txt", nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if !st3.NeverImported || st3.Note == "" {
		t.Fatalf("state = %+v, want NeverImported + 一句原因", st3)
	}
}

func TestApplyImportRejectsChangedFile(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	_, err := ApplyImport(ctx, db, "dictionaries/admin/values.txt", []byte("admin\n"), "deadbeef", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "changed between preview and import") {
		t.Fatalf("error = %v, want 拒绝（预览与写盘之间文件变了）", err)
	}
}

func TestResolveKBRootPathRejectsEscape(t *testing.T) {
	root := t.TempDir()
	bad := []string{
		"../outside.txt",
		"dictionaries/../../outside.txt",
		"C:/Windows/win.ini",
	}
	// 根路径的形状随平台而变：Windows 上 `/etc/passwd` 是一个**相对**路径（落在根里面，
	// 不构成越界），类 Unix 上它是绝对的。断言平台的真实行为，而不是我希望的行为。
	if runtime.GOOS != "windows" {
		bad = append(bad, "/etc/passwd")
	}
	for _, rel := range bad {
		if _, err := ResolveKBRootPath(root, rel); !errors.Is(err, ErrPathEscape) {
			t.Errorf("ResolveKBRootPath(%q) error = %v, want ErrPathEscape", rel, err)
		}
	}
	if _, err := ResolveKBRootPath(root, "dictionaries/admin/values.txt"); err != nil {
		t.Errorf("合法路径被拒：%v", err)
	}
}

// TestImportPathsWithSources 钉住"哪些导入路径真的在库里留下了来源"。
//
// 它是 v4 的溯源对账：页面上"这个值来自哪几个文件"取自这张表。与 dict_import 记录分开
// 读，是为了能发现"有来源但没有批次记录"（写一半中断、或手工改过库）——那种状态下
// 溯源断了但值还在，页面必须能显式说出来。
func TestImportPathsWithSources(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/a/values.txt", []string{"x"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ImportValues(ctx, "dictionaries/b/values.txt", []string{"y"}, nil); err != nil {
		t.Fatal(err)
	}
	// ImportValues 不写批次记录（只有 ImportBatch 写）→ 两条来源都没有记录。
	paths, err := db.ImportPaths(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 2 || paths[0] != "dictionaries/a/values.txt" || paths[1] != "dictionaries/b/values.txt" {
		t.Fatalf("带来源的路径 = %v", paths)
	}
	imports, err := db.Imports(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(imports) != 0 {
		t.Fatalf("ImportValues 不该写批次记录，却写了 %d 条", len(imports))
	}
}

// boolPtr 让测试能表达 desc 的三态（nil / true / false）。
func boolPtr(b bool) *bool { return &b }

// TestQueryValuesDefaultDirection 钉住"没给方向时按排序键的默认方向"。
//
// 这条是回归测试：早先的实现在"客户端显式传了 sort"时把方向退化成 ASC，于是页面默认
// 把最没用的值排在最前——看起来像排序坏了，实际是方向默认值丢了。
// TestAssociationsAppearOnceInBothDirections 钉住"配一条关系，两边各看到一次"。
//
// 回归测试：早先 AddAssociation 正反各插一行，AssociationsOf 于是把同一对关系返回两次，
// 页面上 "admin : 123456" 出现两遍（一条 →、一条 ←），看起来像配重了。
func TestAssociationsAppearOnceInBothDirections(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/pair/values.txt", []string{"admin", "123456"}, nil); err != nil {
		t.Fatal(err)
	}
	var a, b int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = 'admin'`).Scan(&a); err != nil {
		t.Fatal(err)
	}
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = '123456'`).Scan(&b); err != nil {
		t.Fatal(err)
	}
	if err := db.AddAssociation(ctx, a, b, "经典组合"); err != nil {
		t.Fatalf("AddAssociation: %v", err)
	}
	for _, tc := range []struct {
		id        int64
		wantOther int64
	}{{a, b}, {b, a}} {
		got, err := db.AssociationsOf(ctx, tc.id)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("值 %d 看到 %d 条关联，want 1（同一条关系不该出现两次）", tc.id, len(got))
		}
	}
	// 自关联必须被拒：一个值和它自己配对没有任何语义，而且会让页面上的箭头指回自己。
	if err := db.AddAssociation(ctx, a, a, ""); err == nil {
		t.Fatal("自关联没有被拒绝")
	}
	// 解一条之后两边都干净。
	if err := db.RemoveAssociation(ctx, a, b); err != nil {
		t.Fatal(err)
	}
	got, err := db.AssociationsOf(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("解除之后值 %d 还有 %d 条关联", b, len(got))
	}
}

// TestUpdateValueValidatesInput 钉住边界：名字太长、值不存在。
//
// 原本这里还有一条"作者权重越界"，v6 删掉 author_weight 之后它没有对象了——注释留在这里，
// 是因为"少了一条断言"和"这条断言不该存在了"看起来一样，需要一句话区分。
func TestUpdateValueValidatesInput(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/v/values.txt", []string{"a"}, nil); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := db.db.QueryRow(`SELECT id FROM dict_value WHERE value = 'a'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	tooLong := strings.Repeat("长", MaxVocabNameRunes+1)
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: id, Categories: &[]string{tooLong}}); err == nil {
		t.Error("超长分类名没有被拒绝")
	}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: 999999}); err == nil {
		t.Error("不存在的值没有被拒绝")
	}
	// 正常路径：分类与标签都落库，并且**整组替换**（第二次给一个，前一个要消失）。
	// 分类是封闭词表（spec §17.5 R）：这里只能用那 8 个名字里的。
	two := []string{"接口路径", "攻击载荷"}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: id, Categories: &two}); err != nil {
		t.Fatal(err)
	}
	one := []string{"接口路径"}
	if err := db.UpdateValue(ctx, ValueEdit{ValueID: id, Categories: &one}); err != nil {
		t.Fatal(err)
	}
	v, err := db.GetValue(ctx, WeightRule{}, id)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Categories) != 1 || v.Categories[0] != "接口路径" {
		t.Fatalf("分类 = %v，want 只剩「接口路径」（整组替换，不是累加）", v.Categories)
	}
}

func TestQueryValuesDefaultDirection(t *testing.T) {
	db := newTestDict(t)
	ctx := context.Background()
	if _, err := db.ImportValues(ctx, "dictionaries/dir/values.txt", []string{"low", "high"}, nil); err != nil {
		t.Fatal(err)
	}
	// 制造分数差：**不用作者分**（v6 已删），用"命中"这个真实计数。
	if _, err := db.db.Exec(`UPDATE dict_value SET success_count = 5 WHERE value = 'high'`); err != nil {
		t.Fatal(err)
	}
	// 显式给 sort、不给方向 → 权重类倒序，high 在前。
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/dir/values.txt", Sort: "weight"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Items[0].Value != "high" || !page.Desc {
		t.Fatalf("缺省方向 = desc:%v 首行 %q，want desc:true 首行 high", page.Desc, page.Items[0].Value)
	}
	// 显式给 desc=false → 正序，low 在前。这条证明"给了方向就听调用方的"。
	page, err = db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/dir/values.txt", Sort: "weight", Desc: boolPtr(false)})
	if err != nil {
		t.Fatal(err)
	}
	if page.Items[0].Value != "low" || page.Desc {
		t.Fatalf("显式正序 = desc:%v 首行 %q，want desc:false 首行 low", page.Desc, page.Items[0].Value)
	}
	// 值（字典序）的默认方向是正序：把 a→z 反过来没有任何意义。
	page, err = db.QueryValues(ctx, WeightRule{}, DictFilter{ImportPath: "dictionaries/dir/values.txt", Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Desc || page.Items[0].Value != "high" {
		t.Fatalf("按值排序缺省方向 = desc:%v 首行 %q，want desc:false 首行 high", page.Desc, page.Items[0].Value)
	}
}

// assertHintCountsConsistent 检查"物化列与来源永远一致"这条不变量。
//
// 等式是 `hint_count == 来源行数`（**不是** occurrences 之和）：同一份文件里写多遍只算一次。
//
// hint_count 从 v2 的视图改成 v3 的物化列，代价就是这条不变量不再由数据库保证，而要靠
// 每个改 dict_value_source 的地方都调 refreshHintCounts。这是最容易悄悄坏掉的东西：
// 列错了不会报错，只会让排序微微不对，没人看得出来。所以每个改来源的用例末尾都调它一次。
func assertHintCountsConsistent(t *testing.T, db *DictDB) {
	t.Helper()
	rows, err := db.db.Query(`
		SELECT v.id, v.value, v.hint_count,
		       (SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = v.id) AS want
		FROM dict_value v`)
	if err != nil {
		t.Fatalf("check hint_count: %v", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var value string
		var got, want int
		if err := rows.Scan(&id, &value, &got, &want); err != nil {
			t.Fatalf("scan hint_count: %v", err)
		}
		if got != want {
			t.Fatalf("值 %q（id %d）的 hint_count = %d，但它被 %d 个值文件收录 —— 物化列与来源不一致",
				value, id, got, want)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("check hint_count: %v", err)
	}
}
