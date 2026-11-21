// 本文件是字典库的**生成**（手册「字典生成功能」：社工 / 穷举 / 身份证）。
//
// # 生成与导入的分界
//
// 生成只负责"算出值"，不碰数据库、不碰磁盘。算出来的东西要进池，必须走导入那条路
// （写一份值文件 → 导入 → 有来源、有重复计数）。这样"这批值是生成的"就是可追溯的：
// 来源列会显示生成时用的文件，而不是变成一串没有来历的孤儿值。
//
// # 三条不许越过的界
//
//  1. **不许无上限**。组合数是乘法长得，`长度 1–8 的字母数字` 是 2.8e14，写一个循环就能把
//     进程钉死。所以每个生成器都先算**总可能数**，超了上限就截断并如实报告 Truncated。
//     只报"生成了 20000 条"而不说"还有 2.8e14 条没生成"，是在骗人。
//  2. **不许静默去重**。生成器内部撞车（社工规则里 `pass` 加 `pass` 与别人重复）时保留第一次
//     出现，并报 Dropped 条数。静默去重会让人以为"我的规则生效了"，而实际少了值。
//  3. **不许悄悄改值**。与导入不同，这里**不做**前导斜杠归一化——生成器产出的就是要入库的
//     原样值；路径规则属于导入（spec §17.5 Q），两处都做会让"谁改的"说不清。
package kb

import (
	"fmt"
	"strings"
	"time"
)

// MaxGeneratedValues 是一次生成的上限。
//
// 与导出的 20000 同源：到顶要报告，不让一个手滑的数字把内存与页面一起拖死。
const MaxGeneratedValues = 20000

// GenerateKind 是三种生成方式。
const (
	GenerateBrute  = "brute"  // 穷举
	GenerateIDCard = "idcard" // 身份证
	GenerateSocial = "social" // 社工
)

// BruteSpec 是穷举的参数。
type BruteSpec struct {
	// Charset 是字符集预设名或自定义字符。预设见 bruteforceCharsets。
	Charset string `json:"charset"`
	// MinLen / MaxLen 是长度范围（含两端）。0 → 1 / 1。
	MinLen int    `json:"min_len"`
	MaxLen int    `json:"max_len"`
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

// IDCardSpec 是身份证的参数。
//
// 生成的是 18 位二代身份证号：6 位行政区划 + 8 位出生日期 + 3 位顺序码 + 1 位校验码。
// 校验码按 GB 11643 的 ISO 7064:1983 MOD 11-2 算，所以产出的号**校验位是对的**——否则
// 拿去做弱口令/信息核验时会被任何校验挡掉，字典白做。
type IDCardSpec struct {
	Regions []string `json:"regions"` // 6 位行政区划，可多个
	// BirthFrom / BirthTo 是出生日期范围，格式 YYYYMMDD（含两端）。
	BirthFrom string `json:"birth_from"`
	BirthTo   string `json:"birth_to"`
	// SeqFrom / SeqTo 是顺序码范围（含两端）。三位的数值范围 0–999。
	SeqFrom int `json:"seq_from"`
	SeqTo   int `json:"seq_to"`
}

// SocialSpec 是社工字典的参数（手册「规则合集」）。
type SocialSpec struct {
	// Bases 是基础词：姓名全拼、生日、公司名、宠物名……由作者给。
	Bases []string `json:"bases"`
	// Rules 是叠加的规则名，见 socialRules。按给它的顺序叠加。
	Rules []string `json:"rules"`
}

// GenerateRequest 是一次生成请求。Kind 决定看哪个字段。
type GenerateRequest struct {
	Kind   string      `json:"kind"`
	Brute  *BruteSpec  `json:"brute"`
	IDCard *IDCardSpec `json:"idcard"`
	Social *SocialSpec `json:"social"`
	// Limit 是本次上限；0 → MaxGeneratedValues。超过 MaxGeneratedValues 的按它算。
	Limit int `json:"limit"`
}

// GenerateResult 是生成的结果。
type GenerateResult struct {
	Values []string `json:"values"`
	Count  int      `json:"count"`
	// Total 是这个参数下**一共有多少种可能**。它可能远大于 Count——那正是 Truncated 的含义。
	Total int64 `json:"total"`
	// Truncated = Total > Count：还有没生成出来的。
	Truncated bool `json:"truncated"`
	// Dropped 是生成过程中撞车被丢掉的数量。>0 时页面要说出来，否则"规则生效了但值变少了"
	// 会变成一个查不出的谜。
	Dropped int `json:"dropped"`
	// Note 是给人看的一句话（例如"字符集 36 × 长度 1–3 = 47988 种，只生成了前 20000"）。
	Note string `json:"note"`
	// Plan 是给**将要写入的值文件**准备的文件名建议（不含目录）。
	Filename string `json:"filename"`
}

// bruteforceCharsets 是穷举的字符集预设。
//
// 名字用英文短名而不是中文：它会成为 URL 参数与值文件名的一部分，中文文件名在某些
// mail/压缩工具链里会被转码成乱码——而字典文件恰恰是要传来传去的。
var bruteforceCharsets = map[string]string{
	"lower":        "abcdefghijklmnopqrstuvwxyz",
	"upper":        "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
	"digits":       "0123456789",
	"lower_digits": "abcdefghijklmnopqrstuvwxyz0123456789",
	"alnum":        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
	"symbols":      "!@#$%^&*()-_=+[]{};:,.<>/?",
}

// socialRules 是社工字典的规则合集：每条规则把基础词变成若干个变体。
//
// 这里的取值是**保守**的。每条规则的变体数会乘起来：4 条规则 × 每条平均 6 个变体 = 1296 倍，
// 3 个基础词就是近 4000 条——再多就没人会去用这份字典了。所以宁可少而准。
var socialRules = map[string]func(string) []string{
	"capitalize": func(w string) []string {
		if w == "" {
			return nil
		}
		r := []rune(w)
		return []string{strings.ToUpper(string(r[0])) + string(r[1:])}
	},
	"upper": func(w string) []string { return []string{strings.ToUpper(w)} },
	"digit": func(w string) []string {
		return []string{w + "1", w + "123", w + "1234", w + "123456", w + "0", w + "00"}
	},
	"year": func(w string) []string {
		return []string{w + "2024", w + "2025", w + "2026", w + "1990", w + "1998"}
	},
	"symbol": func(w string) []string {
		return []string{w + "!", w + "@", w + "#", w + ".", w + "_"}
	},
}

// SocialRuleNames 是所有可用的社工规则名，**顺序固定**（界面按这个顺序排）。
var SocialRuleNames = []string{"capitalize", "upper", "digit", "year", "symbol"}

// BruteCharsetNames 是所有字符集预设名，顺序固定。
var BruteCharsetNames = []string{"lower", "digits", "lower_digits", "alnum", "upper", "symbols"}

// Generate 按请求算出一批值。它不写库。
func Generate(req GenerateRequest) (*GenerateResult, error) {
	limit := req.Limit
	if limit <= 0 || limit > MaxGeneratedValues {
		limit = MaxGeneratedValues
	}
	switch strings.ToLower(strings.TrimSpace(req.Kind)) {
	case GenerateBrute:
		if req.Brute == nil {
			return nil, &DictInvalidError{Msg: "穷举生成缺少参数：字符集与长度范围"}
		}
		return generateBrute(*req.Brute, limit)
	case GenerateIDCard:
		if req.IDCard == nil {
			return nil, &DictInvalidError{Msg: "身份证生成缺少参数：行政区划、出生日期、顺序码"}
		}
		return generateIDCard(*req.IDCard, limit)
	case GenerateSocial:
		if req.Social == nil {
			return nil, &DictInvalidError{Msg: "社工生成缺少参数：基础词与规则"}
		}
		return generateSocial(*req.Social, limit)
	case "":
		return nil, &DictInvalidError{Msg: "没有指定生成方式（brute / idcard / social）"}
	default:
		return nil, &DictInvalidError{Msg: fmt.Sprintf(
			"不认识的生成方式 %q（只有 brute / idcard / social）", req.Kind)}
	}
}

// generateBrute 穷举：字符集 ^ 长度，加前后缀。
func generateBrute(spec BruteSpec, limit int) (*GenerateResult, error) {
	charset, ok := bruteforceCharsets[spec.Charset]
	if !ok {
		// 自定义字符集：允许，但要挡住"把预设名拼错"这种最常见的错。
		if strings.TrimSpace(spec.Charset) == "" {
			return nil, &DictInvalidError{Msg: "穷举生成需要字符集（预设名或自定义字符）"}
		}
		charset = spec.Charset
	}
	alphabet := []rune(charset)
	if len(alphabet) < 1 {
		return nil, &DictInvalidError{Msg: "字符集是空的"}
	}

	minLen, maxLen := spec.MinLen, spec.MaxLen
	if minLen <= 0 {
		minLen = 1
	}
	if maxLen <= 0 {
		maxLen = minLen
	}
	if maxLen < minLen {
		return nil, &DictInvalidError{Msg: fmt.Sprintf("长度范围反了：%d–%d", minLen, maxLen)}
	}
	// 单个值的长度上限：32 已经远超任何"肉眼可试"的字典。
	//
	// 更重要的一层理由：`长度 8` 的字母数字是 2.8e14 种，算 total 的时候会溢出 int64。
	// 把上限压到 32 之后，36^32 ≈ 6.3e49 仍然会溢出——所以 total 用"封顶"的方式算，
	// 见下面的 countCombinations。
	if maxLen > 32 {
		return nil, &DictInvalidError{Msg: "单个值最长 32 位（更长的穷举结果没有人会真的去试）"}
	}

	total := countCombinations(int64(len(alphabet)), minLen, maxLen)
	out := make([]string, 0, 1024)
	for n := minLen; n <= maxLen && len(out) < limit; n++ {
		// 逐位进位，不用递归：递归深度等于长度，而长度已经被 32 挡在上面。
		idx := make([]int, n)
		for {
			var b strings.Builder
			b.WriteString(spec.Prefix)
			for _, i := range idx {
				b.WriteRune(alphabet[i])
			}
			b.WriteString(spec.Suffix)
			out = append(out, b.String())
			if len(out) >= limit {
				break
			}
			// 进位
			p := n - 1
			for p >= 0 {
				idx[p]++
				if idx[p] < len(alphabet) {
					break
				}
				idx[p] = 0
				p--
			}
			if p < 0 {
				break // 这一长度枚举完了
			}
		}
	}

	res := &GenerateResult{
		Values:   out,
		Count:    len(out),
		Total:    total,
		Filename: "generated-brute.txt",
	}
	res.Truncated = total > int64(len(out))
	res.Note = fmt.Sprintf("字符集 %d 个 × 长度 %d–%d = %s 种",
		len(alphabet), minLen, maxLen, humanCount(total))
	if res.Truncated {
		res.Note += fmt.Sprintf("，本次只生成前 %d 条", len(out))
	}
	return res, nil
}

// countCombinations 算 sum(len^k for k in min..max)，**封顶**在 math.MaxInt64/2。
//
// 为什么要封顶：36^32 远远超出 int64。让它自然溢出的结果是 total 变成一个负数或很小的正数，
// 于是页面上写"共 12 种可能"——一个看起来正常、其实完全错误的数字。封顶之后它至少是对的
// 方向（"很多"），而 Truncated 仍然为真。
func countCombinations(base int64, minLen, maxLen int) int64 {
	const cap = int64(1) << 62
	total := int64(0)
	for n := minLen; n <= maxLen; n++ {
		p := int64(1)
		for i := 0; i < n; i++ {
			if p > cap/base {
				return cap
			}
			p *= base
		}
		if total > cap-p {
			return cap
		}
		total += p
	}
	return total
}

// humanCount 把大数写成指数，避免页面上出现一串数不清的零。
func humanCount(n int64) string {
	if n < 100000000 {
		return fmt.Sprintf("%d", n)
	}
	// 粗略的位数表达：够了，因为它的用途是"让你知道这不可能枚举完"。
	e := 0
	for v := n; v >= 10; v /= 10 {
		e++
	}
	return fmt.Sprintf("约 1e%d", e)
}

// parseYMD 解析 YYYYMMDD。
//
// 不用 dateparse 之类的库：这里只有一个格式，而"接受太多格式"会让 `2024-1-1` 与 `20240101`
// 混用，最后生成出长度不对的号——那种错会一路通过校验位计算，产出一个"看起来对"的错值。
func parseYMD(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, fmt.Errorf("不能为空（格式 YYYYMMDD，如 19900101）")
	}
	if len(s) != 8 {
		return time.Time{}, fmt.Errorf("必须是 8 位 YYYYMMDD（%q 是 %d 位）", s, len(s))
	}
	t, err := time.Parse("20060102", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("不是合法日期：%q", s)
	}
	return t, nil
}

// idCardChecksum 算 18 位身份证的校验位（GB 11643 / ISO 7064:1983 MOD 11-2）。
func idCardChecksum(first17 string) byte {
	weights := [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	sum := 0
	for i := 0; i < 17 && i < len(first17); i++ {
		c := first17[i]
		if c < '0' || c > '9' {
			return 0
		}
		sum += int(c-'0') * weights[i]
	}
	return "10X98765432"[sum%11]
}

// generateIDCard 生成身份证号：行政区划 × 出生日期 × 顺序码，校验位按国标补上。
func generateIDCard(spec IDCardSpec, limit int) (*GenerateResult, error) {
	regions := make([]string, 0, len(spec.Regions))
	for _, r := range spec.Regions {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if len(r) != 6 {
			return nil, &DictInvalidError{Msg: fmt.Sprintf(
				"行政区划码必须是 6 位（%q 是 %d 位）", r, len(r))}
		}
		for _, c := range r {
			if c < '0' || c > '9' {
				return nil, &DictInvalidError{Msg: fmt.Sprintf("行政区划码只能是数字：%q", r)}
			}
		}
		regions = append(regions, r)
	}
	if len(regions) == 0 {
		return nil, &DictInvalidError{Msg: "身份证生成至少要一个 6 位行政区划码（如 110101）"}
	}

	from, err := parseYMD(spec.BirthFrom)
	if err != nil {
		return nil, &DictInvalidError{Msg: "出生日期起：" + err.Error()}
	}
	to, err := parseYMD(spec.BirthTo)
	if err != nil {
		return nil, &DictInvalidError{Msg: "出生日期止：" + err.Error()}
	}
	if to.Before(from) {
		return nil, &DictInvalidError{Msg: "出生日期范围反了：止早于起"}
	}
	seqFrom, seqTo := spec.SeqFrom, spec.SeqTo
	if seqFrom < 0 || seqTo > 999 || seqTo < seqFrom {
		return nil, &DictInvalidError{Msg: fmt.Sprintf(
			"顺序码范围要在 0–999 且止不小于起（给了 %d–%d）", seqFrom, seqTo)}
	}

	days := 0
	for t := from; !t.After(to); t = t.AddDate(0, 0, 1) {
		days++
		if days > 40000 {
			return nil, &DictInvalidError{Msg: "出生日期跨度太大（超过 100 年）"}
		}
	}
	total := int64(len(regions)) * int64(days) * int64(seqTo-seqFrom+1)

	out := make([]string, 0, 1024)
	for _, region := range regions {
		for t := from; !t.After(to) && len(out) < limit; t = t.AddDate(0, 0, 1) {
			ymd := t.Format("20060102")
			for seq := seqFrom; seq <= seqTo && len(out) < limit; seq++ {
				first17 := fmt.Sprintf("%s%s%03d", region, ymd, seq)
				out = append(out, first17+string(idCardChecksum(first17)))
			}
		}
	}

	res := &GenerateResult{
		Values:   out,
		Count:    len(out),
		Total:    total,
		Filename: "generated-idcard.txt",
	}
	res.Truncated = total > int64(len(out))
	res.Note = fmt.Sprintf("行政区划 %d 个 × 出生日期 %d 天 × 顺序码 %d 个 = %d 种（校验位按国标算出）",
		len(regions), days, seqTo-seqFrom+1, total)
	if res.Truncated {
		res.Note += fmt.Sprintf("，本次只生成前 %d 条", len(out))
	}
	return res, nil
}

// generateSocial 社工字典：基础词 × 规则叠加，结果去重但报出丢了几条。
func generateSocial(spec SocialSpec, limit int) (*GenerateResult, error) {
	bases := make([]string, 0, len(spec.Bases))
	for _, b := range spec.Bases {
		if b = strings.TrimSpace(b); b != "" {
			bases = append(bases, b)
		}
	}
	if len(bases) == 0 {
		return nil, &DictInvalidError{Msg: "社工生成至少要一个基础词（姓名全拼、公司名、生日……）"}
	}
	rules := make([]string, 0, len(spec.Rules))
	for _, r := range spec.Rules {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, ok := socialRules[r]; !ok {
			return nil, &DictInvalidError{Msg: fmt.Sprintf(
				"不认识的规则 %q。可用规则：%s", r, strings.Join(SocialRuleNames, "、"))}
		}
		rules = append(rules, r)
	}

	// 变体数：每条规则的变体数相乘。先算出来，好在不生成的情况下报 total。
	perBase := int64(1)
	for _, r := range rules {
		perBase *= int64(len(socialRules[r]("x")))
	}
	total := perBase * int64(len(bases))

	seen := make(map[string]bool, 1024)
	out := make([]string, 0, 1024)
	dropped := 0
	add := func(v string) bool {
		if v == "" {
			return true
		}
		if seen[v] {
			dropped++
			return true
		}
		seen[v] = true
		out = append(out, v)
		return len(out) < limit
	}
	for _, base := range bases {
		// 累加式展开：从 {base} 开始，每过一条规则，把当前每个变体替换成它的变体集。
		cur := []string{base}
		for _, r := range rules {
			fn := socialRules[r]
			next := make([]string, 0, len(cur)*6)
			for _, w := range cur {
				next = append(next, fn(w)...)
			}
			cur = next
		}
		// 基础词本身也进字典：作者写的往往就是最可能的那一个。
		if !add(base) {
			break
		}
		done := false
		for _, w := range cur {
			if !add(w) {
				done = true
				break
			}
		}
		if done {
			break
		}
	}

	res := &GenerateResult{
		Values:   out,
		Count:    len(out),
		Total:    total + int64(len(bases)),
		Dropped:  dropped,
		Filename: "generated-social.txt",
	}
	res.Truncated = res.Total > int64(len(out))+int64(dropped)
	res.Note = fmt.Sprintf("%d 个基础词 × 规则 %d 条（每词 %d 个变体）= %d 种",
		len(bases), len(rules), perBase, total)
	if dropped > 0 {
		res.Note += fmt.Sprintf("，去重丢掉 %d 条", dropped)
	}
	if res.Truncated {
		res.Note += fmt.Sprintf("，本次只生成前 %d 条", len(out))
	}
	return res, nil
}
