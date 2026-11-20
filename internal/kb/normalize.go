// 本文件是字典导入的**归一化层**：把一份任意编码的字典文件读成"UTF-8 无 BOM + LF、一行一个值"。
//
// # 为什么归一化发生在导入，而不是读取时
//
// 每个消费方（Go、页面、MCP、将来的适配器）都各自处理 GBK/UTF-16 的话，迟早有一处乱码，而且
// 只在那一个界面上乱。归一只做一次，做在唯一写入口上。
//
// # 归一只动"文件容器"，不动值
//
// 编码、BOM、换行是文件的容器；值本身一个字符都不改。全角/半角、大小写、首尾空格、Unicode
// NFC、URL 编码**都不动**——payload 的每个字符都可能是攻击的一部分，改了就不是原 payload。
//
// # 失败必须显式
//
// 解不开就拒绝，不写 U+FFFD，不静默猜。这条有两个具体陷阱，都在下面有注释：
//   - GB18030 解码器**几乎总是成功**（它覆盖全部字节范围），失败表现为"结果里出现 U+FFFD"
//     而不是返回错误；
//   - UTF-16 不带 BOM 的文件在字节层是**合法 UTF-8**（ASCII + NUL），直接用 UTF-8 读会得到
//     一堆 \x00，读出来的值全是废的但没有任何错误。
package kb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 归一化的三条硬限制。超限**显式报错、不截断**：截断过的字典是一个"看起来小了一半"的字典，
// 而没有人会去数。
const (
	MaxDictFileBytes = 32 << 20 // 32 MiB
	MaxDictLines     = 200_000
	MaxValueBytes    = 4 << 10 // 单个值 4 KiB
)

// 归一化与解码的错误。它们都是"这一份文件不能用"，不是"程序坏了"。
var (
	// ErrUndecodable：字节解不成文本（x/text 给出 U+FFFD，或 UTF-16 字节数是奇数）。
	ErrUndecodable = errors.New("kb: dictionary bytes cannot be decoded as text")
	// ErrNoValues：整份文件没有一个非空值（只有空行 / 空文件）。
	ErrNoValues = errors.New("kb: dictionary has no non-empty value")
	// ErrTooLarge：越过 MaxDictFileBytes / MaxDictLines / MaxValueBytes。
	ErrTooLarge = errors.New("kb: dictionary exceeds the size limit")
)

// 编码枚举。取值与 spec §3.6 一致，会写进条目头的 source_encoding。
const (
	EncodingUTF8    = "utf-8"
	EncodingGBK     = "gbk"
	EncodingGB18030 = "gb18030"
	EncodingUTF16LE = "utf-16le"
	EncodingUTF16BE = "utf-16be"
)

// 换行枚举，写进条目头的 source_line_terminator。
const (
	TerminatorLF    = "lf"
	TerminatorCRLF  = "crlf"
	TerminatorCR    = "cr"
	TerminatorNone  = "none"
	TerminatorMixed = "mixed"
)

// Normalized 是一次归一化的全部结果：规范化的值列表 + 来源事实。
//
// Values 是**归一后**的值（UTF-8、按行切开、不含换行符）。BlankLines 与 DuplicateLines 是
// 计数，不是删除：spec §3.6 要求空行与重复行"保留并计数"——重复行决定 hit_count，空行说明
// 这份文件怎么来的。
type Normalized struct {
	Values             []string
	Encoding           string
	LineTerminator     string
	SourceSHA256       string
	ValuesSHA256       string
	NonEmpty           int
	BlankLines         int
	DuplicateLines     int
	BOMRemoved         bool
	DecodedFromNonUTF8 bool
}

// NormalizeDictionary 把一份字典文件的原始字节读成规范化值列表。
//
// 识别顺序（spec §3.6）：BOM（UTF-8 / UTF-16）→ 合法 UTF-8 → GB18030 兜底。
// UTF-16 不带 BOM 的文件会被"合法 UTF-8"这一步骗过去，所以那一步里额外检查 NUL 字节的分布，
// 认出 UTF-16 的形状（见 looksLikeUTF16）。
func NormalizeDictionary(raw []byte) (*Normalized, error) {
	if len(raw) > MaxDictFileBytes {
		return nil, fmt.Errorf("%w: file is %d bytes, the limit is %d", ErrTooLarge, len(raw), MaxDictFileBytes)
	}
	out := &Normalized{SourceSHA256: sha256Hex(raw)}

	text, encoding, bom, err := decodeDictionaryBytes(raw)
	if err != nil {
		return nil, err
	}
	out.Encoding = encoding
	out.BOMRemoved = bom
	out.DecodedFromNonUTF8 = encoding != EncodingUTF8

	out.LineTerminator = detectLineTerminator(text)
	values, blank, dup, err := splitValues(text)
	if err != nil {
		return nil, err
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: %d bytes, %d line breaks, no non-empty line",
			ErrNoValues, len(raw), strings.Count(text, "\n")+strings.Count(text, "\r"))
	}
	out.Values = values
	out.NonEmpty = len(values)
	out.BlankLines = blank
	out.DuplicateLines = dup

	// values_sha256 是**归一后内容**的哈希：它回答"这份字典的内容变了吗"。
	// 用它而不是 source_sha256，是因为同一份字典换个编码另存一次，内容没变，不该触发重新入库。
	out.ValuesSHA256 = sha256Hex([]byte(canonicalValues(values)))
	return out, nil
}

// canonicalValues 是"归一后内容"的唯一形式：一行一个值、末尾一个 LF。
// 哈希与导出共用它，于是"哈希相同"就等价于"导出出来的字节相同"。
func canonicalValues(values []string) string {
	var b strings.Builder
	for _, v := range values {
		b.WriteString(v)
		b.WriteByte('\n')
	}
	return b.String()
}

// decodeDictionaryBytes 按 spec 的顺序把字节解成文本，并报告用的是哪种编码。
func decodeDictionaryBytes(raw []byte) (text, encoding string, bom bool, err error) {
	// 1. BOM。UTF-8 BOM 之后仍然是 UTF-8；UTF-16 的两个 BOM 直接决定字节序（不猜）。
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		body := raw[3:]
		if !utf8.Valid(body) {
			return "", "", false, fmt.Errorf("%w: starts with a UTF-8 BOM but the rest is not valid UTF-8", ErrUndecodable)
		}
		return trimBOMOnly(string(body)), EncodingUTF8, true, nil
	case bytes.HasPrefix(raw, []byte{0xFF, 0xFE}):
		s, err := decodeUTF16(raw[2:], false)
		if err != nil {
			return "", "", false, err
		}
		return s, EncodingUTF16LE, true, nil
	case bytes.HasPrefix(raw, []byte{0xFE, 0xFF}):
		s, err := decodeUTF16(raw[2:], true)
		if err != nil {
			return "", "", false, err
		}
		return s, EncodingUTF16BE, true, nil
	}

	// 2. 合法 UTF-8。这里有个陷阱：UTF-16 不带 BOM 的纯 ASCII 文件是**合法 UTF-8**
	//    （每个字符后面跟一个 \x00），直接按 UTF-8 读会得到一堆带 NUL 的值，没有一个错误。
	//    所以合法 UTF-8 之后再看 NUL 的分布：像 UTF-16 就按 UTF-16 解，并且如实报编码。
	if utf8.Valid(raw) {
		if enc, body, ok := looksLikeUTF16(raw); ok {
			s, err := decodeUTF16(body, enc == EncodingUTF16BE)
			if err != nil {
				return "", "", false, err
			}
			return s, enc, false, nil
		}
		return string(raw), EncodingUTF8, false, nil
	}

	// 3. GB18030 兜底。它覆盖全部字节范围，所以**几乎不会返回错误**——失败表现为输出里出现
	//    U+FFFD。不看这一点，一份 Big5 或 Shift-JIS 字典会被"成功"导入成一堆问号。
	decoded, derr := simplifiedchinese.GB18030.NewDecoder().Bytes(raw)
	if derr != nil {
		return "", "", false, fmt.Errorf("%w: neither valid UTF-8 nor decodable GB18030 (%v)", ErrUndecodable, derr)
	}
	// 注意这里必须查**解码后文本里的 U+FFFD 字符**，不是"某段字节解不成 rune"：
	// x/text 把非法字节换成 U+FFFD 的合法 UTF-8 编码（EF BF BD）返回，err 永远是 nil。
	// 用 utf8.DecodeRune 查 size==1 是查不出来的（那是"输入不是合法 UTF-8"的形状）。
	if bytes.ContainsRune(decoded, utf8.RuneError) {
		return "", "", false, fmt.Errorf("%w: not valid UTF-8, and GB18030 decoding produced U+FFFD "+
			"(the bytes contain sequences that are not text in any of the encodings this build accepts)", ErrUndecodable)
	}
	return string(decoded), EncodingGB18030, false, nil
}

// trimBOMOnly 去掉解码后文本里可能残留的 BOM 字符（有些编辑器会把 BOM 当正文再存一次）。
func trimBOMOnly(s string) string {
	return strings.TrimPrefix(s, "\uFEFF")
}

// decodeUTF16 解 UTF-16 字节串；奇数长度是明确的错误，不是"少读一个字节"。
func decodeUTF16(raw []byte, bigEndian bool) (string, error) {
	if len(raw)%2 != 0 {
		return "", fmt.Errorf("%w: UTF-16 payload has an odd number of bytes (%d)", ErrUndecodable, len(raw))
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		if bigEndian {
			units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
		} else {
			units = append(units, uint16(raw[i+1])<<8|uint16(raw[i]))
		}
	}
	// 落单的代理项（0xD800–0xDFFF 不成对）会让 utf16.Decode 塞进 U+FFFD；那说明这份文件
	// 不是真的 UTF-16，拒绝而不是静默塞问号。
	s := string(utf16.Decode(units))
	if strings.ContainsRune(s, utf8.RuneError) {
		return "", fmt.Errorf("%w: UTF-16 payload contains an unpaired surrogate", ErrUndecodable)
	}
	return trimBOMOnly(s), nil
}

// looksLikeUTF16 判断一段**合法 UTF-8** 的字节其实是 UTF-16 吗。
//
// 判据是 NUL 的分布而不是"NUL 的比例"：UTF-16LE 的 ASCII 文本形如 `a\x00b\x00`，NUL 全在
// 奇数位；UTF-16BE 全在偶数位。需要足够多的字节才判断（少于 8 字节的文件不做这个猜测），
// 并且要求"某个奇偶位上的 NUL 占比 ≥ 40% 且另一个奇偶位上几乎为零"——正常的 UTF-8 文本里
// NUL 是罕见字符，不会形成这种规律。
func looksLikeUTF16(raw []byte) (encoding string, body []byte, ok bool) {
	if len(raw) < 8 || !bytes.ContainsRune(raw, 0) {
		return "", nil, false
	}
	var evenNul, oddNul int
	pairs := len(raw) / 2
	for i := 0; i < pairs*2; i += 2 {
		if raw[i] == 0 {
			evenNul++
		}
		if raw[i+1] == 0 {
			oddNul++
		}
	}
	// 阈值用比例而不是绝对个数：一份 10 行的字典与一份 20 万行的字典都适用。
	strong := pairs / 10 * 4 // 40%
	switch {
	case oddNul >= strong && evenNul <= pairs/50:
		return EncodingUTF16LE, raw, true
	case evenNul >= strong && oddNul <= pairs/50:
		return EncodingUTF16BE, raw, true
	}
	return "", nil, false
}

// detectLineTerminator 报告原始文本里的换行形态。它统计全部三种，多于一种就是 mixed——
// 不取"最常见的那个"，因为 mixed 本身就是要报给作者的信息。
func detectLineTerminator(s string) string {
	var crlf, lf, cr int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				crlf++
				i++
			} else {
				cr++
			}
		case '\n':
			lf++
		}
	}
	total := crlf + lf + cr
	switch {
	case total == 0:
		return TerminatorNone
	case crlf > 0 && lf == 0 && cr == 0:
		return TerminatorCRLF
	case lf > 0 && crlf == 0 && cr == 0:
		return TerminatorLF
	case cr > 0 && crlf == 0 && lf == 0:
		return TerminatorCR
	}
	return TerminatorMixed
}

// splitValues 把文本切成值列表，并统计空行与重复行。
//
// 三件必须在这里做对的事：
//   - 三种换行都当分隔符（\r\n 算一个，不是两个）；
//   - 空行**保留计数**但不进 Values（一个空值没有任何用处，但"这份文件里 40 个空行"有用）；
//   - 重复行**保留计数**，第二次出现不进 Values（`(entry_id, value)` 唯一），但 hit_count 会
//     累加——这就是原始 Fuzz Armory 文档里 hint_count 的定义。
func splitValues(text string) (values []string, blank, dup int, err error) {
	text = strings.TrimPrefix(text, "\uFEFF")
	seen := make(map[string]struct{}, 1024)
	for _, line := range splitLines(text) {
		if line == "" {
			blank++
			continue
		}
		if len(line) > MaxValueBytes {
			return nil, 0, 0, fmt.Errorf("%w: a single value is %d bytes, the limit is %d",
				ErrTooLarge, len(line), MaxValueBytes)
		}
		if _, ok := seen[line]; ok {
			dup++
			continue
		}
		seen[line] = struct{}{}
		values = append(values, line)
		if len(values) > MaxDictLines {
			return nil, 0, 0, fmt.Errorf("%w: more than %d values", ErrTooLarge, MaxDictLines)
		}
	}
	return values, blank, dup, nil
}

// splitLines 按 \r\n / \n / \r 切成行，返回值里**不含**换行符，末尾的换行不产生空行。
//
// 不用 strings.Fields/strings.Split(text, "\n")：前者吞掉空行（我们要计数），后者把 \r\n
// 留一个 \r 在值尾巴上（值里混进一个不可见字符，导出时又变一行空行）。
func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := make([]string, 0, strings.Count(s, "\n")+1)
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\n' && c != '\r' {
			continue
		}
		lines = append(lines, s[start:i])
		if c == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			i++
		}
		start = i + 1
	}
	// 末尾没有换行时，最后一段也是行；有换行时 start == len(s)，不产生多余的空行。
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

// SuspiciousKanaRatio 报告解码结果里日文假名（平假名/片假名）的占比。
//
// 它存在的理由是一个**真实的失败模式**：GB18030 的字节范围几乎覆盖一切，所以 Big5 或
// Shift-JIS 的字节会被"成功"解成一批日文假名——没有错误、没有 U+FFFD、utf8.Valid 为真。
// 实测 Big5 的「中文」(A4 A4 A4 E5) 解出来是「いゅ」。
//
// 这种情况下**不能自动拒绝**（中文字典里偶尔真的会有假名，自动拒绝会误杀），也不能静默
// 接受。做法是算出一个比例交给预览层去警告："这份文件里 42% 是假名，确认它不是 Big5？"
func SuspiciousKanaRatio(s string) float64 {
	total, kana := 0, 0
	for _, r := range s {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			continue
		}
		total++
		switch {
		case r >= 0x3040 && r <= 0x309F: // 平假名
			kana++
		case r >= 0x30A0 && r <= 0x30FF: // 片假名
			kana++
		}
	}
	if total == 0 {
		return 0
	}
	return float64(kana) / float64(total)
}

// sha256Hex 是小写十六进制 sha256。空切片也有确定的哈希（e3b0c442…）。
func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
