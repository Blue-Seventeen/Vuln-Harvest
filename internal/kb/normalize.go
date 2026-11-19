// Package kb 提供知识库文件的读取、归一与索引原语。
//
// 本文件实现数据模型 D11：字典导入时把文件归一成 UTF-8（无 BOM）+ LF，
// 值本身一个字符都不改；归一化只发生一次（导入），之后的读取方不再关心
// 原编码与原换行。失败一律显式返回错误，不写入替换字符。
package kb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
)

// SourceEncoding 是字典导入前原文件的编码。
type SourceEncoding string

const (
	SourceUTF8    SourceEncoding = "utf-8"
	SourceGBK     SourceEncoding = "gbk"
	SourceGB18030 SourceEncoding = "gb18030"
	SourceUTF16LE SourceEncoding = "utf-16le"
	SourceUTF16BE SourceEncoding = "utf-16be"
)

// LineEnding 是导入前原文件的换行风格。
type LineEnding string

const (
	LineEndingLF    LineEnding = "lf"
	LineEndingCRLF  LineEnding = "crlf"
	LineEndingCR    LineEnding = "cr"
	LineEndingNone  LineEnding = "none"
	LineEndingMixed LineEnding = "mixed"
)

// DetectedBy 说明编码是怎么定下来的。
type DetectedBy string

const (
	DetectedByBOM             DetectedBy = "bom"
	DetectedByUTF8            DetectedBy = "utf-8"
	DetectedByGB18030Fallback DetectedBy = "gb18030-fallback"
	DetectedByForced          DetectedBy = "forced"
)

const (
	// DefaultMaxBytes 是字典源文件的大小上限（32 MiB）。
	DefaultMaxBytes = 32 << 20
	// DefaultMaxLines 是字典归一后的行数上限。
	DefaultMaxLines = 200_000
	// DefaultMaxValueBytes 是单个值（单行）的字节上限（4 KiB）。
	DefaultMaxValueBytes = 4 << 10
)

var (
	// ErrEmptyDictionary 表示源文件为空，或归一后只有空行、没有有效值。
	ErrEmptyDictionary = errors.New("字典为空")
	// ErrDictionaryTooLarge 表示源文件超过字节上限。
	ErrDictionaryTooLarge = errors.New("字典文件超过大小上限")
	// ErrDictionaryTooMany 表示归一后的行数超过上限。
	ErrDictionaryTooMany = errors.New("字典行数超过上限")
	// ErrDictionaryValueLong 表示某一行超过单值字节上限。
	ErrDictionaryValueLong = errors.New("字典值超过长度上限")
	// ErrDictionaryBinary 表示源文件含 NUL 字节，疑似二进制。
	ErrDictionaryBinary = errors.New("字典疑似二进制文件")
	// ErrUndecodable 表示字节无法严格解码成声明的编码。
	ErrUndecodable = errors.New("字典无法解码")
	// ErrUnsupportedEncoding 表示编码不在支持列表内。
	ErrUnsupportedEncoding = errors.New("不支持的字典编码")
	// ErrEncodingMismatch 表示显式指定的编码与文件 BOM 冲突。
	ErrEncodingMismatch = errors.New("字典编码与 BOM 不一致")
	// ErrInvalidOption 表示归一化参数为负数等非法值。
	ErrInvalidOption = errors.New("字典归一化参数非法")
)

// DictionaryOptions 是 NormalizeDictionary 的可选参数；零值表示使用默认上限。
type DictionaryOptions struct {
	// ForceEncoding 非空时跳过自动识别，按指定编码解码；仍会剥离匹配的 BOM。
	ForceEncoding SourceEncoding
	// MaxBytes 是源文件字节上限；0 用 DefaultMaxBytes，负数报错。
	MaxBytes int
	// MaxLines 是归一后行数上限；0 用 DefaultMaxLines，负数报错。
	MaxLines int
	// MaxValueBytes 是单行（值）的字节上限；0 用 DefaultMaxValueBytes，负数报错。
	MaxValueBytes int
}

// DictionaryResult 是一次成功归一化的结果。Data 是 UTF-8（无 BOM）+ LF 的
// 规范内容；调用方负责落盘，本函数不写任何文件。
type DictionaryResult struct {
	Data              []byte
	SourceSHA256      string
	SHA256            string
	Encoding          SourceEncoding
	DetectedBy        DetectedBy
	NeedsConfirmation bool
	HadBOM            bool
	LineEnding        LineEnding
	Lines             int
	NonEmptyLines     int
	BlankLines        int
	DuplicateLines    int
	SourceBytes       int
	Bytes             int
	FinalNewlineAdded bool
}

var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
	utf32LEBOM = []byte{0xFF, 0xFE, 0x00, 0x00}
	utf32BEBOM = []byte{0x00, 0x00, 0xFE, 0xFF}
)

// NormalizeDictionary 把字典源字节归一成 UTF-8（无 BOM）+ LF。
//
// 流程：识别编码（BOM → 合法 UTF-8 → GB18030 兜底）→ 严格解码 → 统一换行 →
// 补末尾 LF → 统计空行/重复行 → 校验上限。值本身不裁剪、不改大小写、不做
// Unicode 归一化；空行和重复行保留并计数。
//
// 编码识别是启发式的：GB18030 兜底时 NeedsConfirmation=true，调用方必须先
// 展示样本让用户确认；ForceEncoding 可跳过识别。解码器把非法字节替换成
// U+FFFD 时直接报 ErrUndecodable，不会把替换字符写进知识库。
//
// 本函数只读入参、不写文件、不修改 raw；返回的 Data 是新分配的切片。
func NormalizeDictionary(raw []byte, opts DictionaryOptions) (*DictionaryResult, error) {
	if len(raw) == 0 {
		return nil, ErrEmptyDictionary
	}
	opts, err := opts.withDefaults()
	if err != nil {
		return nil, err
	}
	if len(raw) > opts.MaxBytes {
		return nil, fmt.Errorf("%w: 源文件 %d 字节，上限 %d 字节", ErrDictionaryTooLarge, len(raw), opts.MaxBytes)
	}

	enc, body, hadBOM, detectedBy, needsConfirmation, err := detectEncoding(raw, opts.ForceEncoding)
	if err != nil {
		return nil, err
	}

	// UTF-16 的内容天然含 NUL，不能按“二进制”误杀；其它编码里的 NUL 基本就是二进制。
	if enc != SourceUTF16LE && enc != SourceUTF16BE && bytes.IndexByte(body, 0) >= 0 {
		return nil, fmt.Errorf("%w: 含 NUL 字节，可能是二进制文件，或无 BOM 的 UTF-16（请另存为 UTF-8）", ErrDictionaryBinary)
	}

	decoded, err := decode(enc, body)
	if err != nil {
		return nil, err
	}

	normalized, lineEnding, finalNewlineAdded := normalizeLineEndings(append([]byte(nil), decoded...))
	if len(normalized) == 0 {
		return nil, ErrEmptyDictionary
	}

	lines := splitValues(normalized)
	if len(lines) > opts.MaxLines {
		return nil, fmt.Errorf("%w: 归一后 %d 行，上限 %d 行", ErrDictionaryTooMany, len(lines), opts.MaxLines)
	}
	if len(lines) == 0 {
		return nil, ErrEmptyDictionary
	}

	nonEmpty, blank, duplicates := 0, 0, 0
	seen := make(map[string]struct{}, len(lines))
	for i, line := range lines {
		if len(line) > opts.MaxValueBytes {
			return nil, fmt.Errorf("%w: 第 %d 行 %d 字节，上限 %d 字节", ErrDictionaryValueLong, i+1, len(line), opts.MaxValueBytes)
		}
		if len(line) == 0 {
			blank++
		} else {
			nonEmpty++
		}
		key := string(line)
		if _, ok := seen[key]; ok {
			duplicates++
		} else {
			seen[key] = struct{}{}
		}
	}
	if nonEmpty == 0 {
		return nil, fmt.Errorf("%w: 只有空行，没有有效值", ErrEmptyDictionary)
	}

	return &DictionaryResult{
		Data:              normalized,
		SourceSHA256:      sha256Hex(raw),
		SHA256:            sha256Hex(normalized),
		Encoding:          enc,
		DetectedBy:        detectedBy,
		NeedsConfirmation: needsConfirmation,
		HadBOM:            hadBOM,
		LineEnding:        lineEnding,
		Lines:             len(lines),
		NonEmptyLines:     nonEmpty,
		BlankLines:        blank,
		DuplicateLines:    duplicates,
		SourceBytes:       len(raw),
		Bytes:             len(normalized),
		FinalNewlineAdded: finalNewlineAdded,
	}, nil
}

func (o DictionaryOptions) withDefaults() (DictionaryOptions, error) {
	if o.MaxBytes < 0 || o.MaxLines < 0 || o.MaxValueBytes < 0 {
		return o, fmt.Errorf("%w: MaxBytes/MaxLines/MaxValueBytes 不能为负", ErrInvalidOption)
	}
	if o.MaxBytes == 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.MaxLines == 0 {
		o.MaxLines = DefaultMaxLines
	}
	if o.MaxValueBytes == 0 {
		o.MaxValueBytes = DefaultMaxValueBytes
	}
	return o, nil
}

// detectEncoding 返回编码、去掉 BOM 后的字节、是否曾有 BOM、识别方式和是否需要用户确认。
func detectEncoding(raw []byte, force SourceEncoding) (SourceEncoding, []byte, bool, DetectedBy, bool, error) {
	// UTF-32 的 LE BOM 以 FF FE 开头，必须先于 UTF-16 判断。
	if bytes.HasPrefix(raw, utf32LEBOM) || bytes.HasPrefix(raw, utf32BEBOM) {
		return "", nil, false, "", false, fmt.Errorf("%w: UTF-32", ErrUnsupportedEncoding)
	}

	if force != "" {
		return detectForced(raw, force)
	}

	switch {
	case bytes.HasPrefix(raw, utf8BOM):
		return SourceUTF8, raw[len(utf8BOM):], true, DetectedByBOM, false, nil
	case bytes.HasPrefix(raw, utf16LEBOM):
		return SourceUTF16LE, raw[len(utf16LEBOM):], true, DetectedByBOM, false, nil
	case bytes.HasPrefix(raw, utf16BEBOM):
		return SourceUTF16BE, raw[len(utf16BEBOM):], true, DetectedByBOM, false, nil
	}

	if bytes.IndexByte(raw, 0) >= 0 {
		return "", nil, false, "", false, fmt.Errorf("%w: 含 NUL 字节，可能是二进制文件，或无 BOM 的 UTF-16（请另存为 UTF-8）", ErrDictionaryBinary)
	}
	if utf8.Valid(raw) {
		return SourceUTF8, raw, false, DetectedByUTF8, false, nil
	}
	// 不是合法 UTF-8：按 GB18030 兜底。GB18030 是 GBK 的超集，识别结果是否可信
	// 必须由调用方展示样本后确认（NeedsConfirmation=true），不能静默采用。
	return SourceGB18030, raw, false, DetectedByGB18030Fallback, true, nil
}

func detectForced(raw []byte, force SourceEncoding) (SourceEncoding, []byte, bool, DetectedBy, bool, error) {
	switch force {
	case SourceUTF8:
		if bytes.HasPrefix(raw, utf16LEBOM) || bytes.HasPrefix(raw, utf16BEBOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 UTF-8，但文件带 UTF-16 BOM", ErrEncodingMismatch)
		}
		if bytes.HasPrefix(raw, utf8BOM) {
			return SourceUTF8, raw[len(utf8BOM):], true, DetectedByForced, false, nil
		}
		return SourceUTF8, raw, false, DetectedByForced, false, nil

	case SourceUTF16LE:
		if bytes.HasPrefix(raw, utf16BEBOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 UTF-16LE，但文件带 UTF-16BE BOM", ErrEncodingMismatch)
		}
		if bytes.HasPrefix(raw, utf8BOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 UTF-16LE，但文件带 UTF-8 BOM", ErrEncodingMismatch)
		}
		if bytes.HasPrefix(raw, utf16LEBOM) {
			return SourceUTF16LE, raw[len(utf16LEBOM):], true, DetectedByForced, false, nil
		}
		return SourceUTF16LE, raw, false, DetectedByForced, false, nil

	case SourceUTF16BE:
		if bytes.HasPrefix(raw, utf16LEBOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 UTF-16BE，但文件带 UTF-16LE BOM", ErrEncodingMismatch)
		}
		if bytes.HasPrefix(raw, utf8BOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 UTF-16BE，但文件带 UTF-8 BOM", ErrEncodingMismatch)
		}
		if bytes.HasPrefix(raw, utf16BEBOM) {
			return SourceUTF16BE, raw[len(utf16BEBOM):], true, DetectedByForced, false, nil
		}
		return SourceUTF16BE, raw, false, DetectedByForced, false, nil

	case SourceGBK, SourceGB18030:
		if bytes.HasPrefix(raw, utf8BOM) || bytes.HasPrefix(raw, utf16LEBOM) || bytes.HasPrefix(raw, utf16BEBOM) {
			return "", nil, false, "", false, fmt.Errorf("%w: 选了 %s，但文件带 BOM", ErrEncodingMismatch, force)
		}
		return force, raw, false, DetectedByForced, false, nil
	}

	return "", nil, false, "", false, fmt.Errorf("%w: %q", ErrUnsupportedEncoding, force)
}

func decode(enc SourceEncoding, body []byte) ([]byte, error) {
	switch enc {
	case SourceUTF8:
		if !utf8.Valid(body) {
			return nil, fmt.Errorf("%w: 不是合法的 UTF-8", ErrUndecodable)
		}
		return body, nil

	case SourceUTF16LE:
		return decodeUTF16(body, true)
	case SourceUTF16BE:
		return decodeUTF16(body, false)

	case SourceGBK, SourceGB18030:
		var e encoding.Encoding
		if enc == SourceGBK {
			e = simplifiedchinese.GBK
		} else {
			e = simplifiedchinese.GB18030
		}
		out, err := e.NewDecoder().Bytes(body)
		if err != nil {
			return nil, fmt.Errorf("%w: %s 解码失败: %v", ErrUndecodable, enc, err)
		}
		// x/text 的 GBK/GB18030 解码器会把非法字节替换成 U+FFFD 而不报错；
		// 字典不接受替换字符，否则“解不开”就变成了静默写坏数据。
		// 注意：GB18030 里合法编码的 U+FFFD 也会被拒绝；需要保留该字符的字典
		// 请改用 UTF-8 导入（UTF-8 路径只做 utf8.Valid 校验，不查 U+FFFD）。
		if i := bytes.IndexRune(out, utf8.RuneError); i >= 0 {
			line := bytes.Count(out[:i], []byte("\n")) + 1
			return nil, fmt.Errorf("%w: %s 解码后第 %d 行出现替换字符 U+FFFD（原文件可能含非法字节）", ErrUndecodable, enc, line)
		}
		return out, nil
	}

	return nil, fmt.Errorf("%w: %q", ErrUnsupportedEncoding, enc)
}

func decodeUTF16(body []byte, little bool) ([]byte, error) {
	if len(body)%2 != 0 {
		return nil, fmt.Errorf("%w: UTF-16 字节数为奇数（%d）", ErrUndecodable, len(body))
	}
	units := make([]uint16, 0, len(body)/2)
	for i := 0; i+1 < len(body); i += 2 {
		if little {
			units = append(units, binary.LittleEndian.Uint16(body[i:]))
		} else {
			units = append(units, binary.BigEndian.Uint16(body[i:]))
		}
	}
	for i := 0; i < len(units); i++ {
		u := units[i]
		switch {
		case u >= 0xD800 && u <= 0xDBFF:
			if i+1 >= len(units) {
				return nil, fmt.Errorf("%w: UTF-16 结尾缺少低代理项", ErrUndecodable)
			}
			lo := units[i+1]
			if lo < 0xDC00 || lo > 0xDFFF {
				return nil, fmt.Errorf("%w: UTF-16 高代理项后不是低代理项", ErrUndecodable)
			}
			i++
		case u >= 0xDC00 && u <= 0xDFFF:
			return nil, fmt.Errorf("%w: UTF-16 出现孤立低代理项", ErrUndecodable)
		}
	}
	return []byte(string(utf16.Decode(units))), nil
}

// normalizeLineEndings 把 CRLF 和单独的 CR 都统一成 LF，并补一个末尾 LF。
// 返回值里的 LineEnding 描述的是“归一前”的风格。
func normalizeLineEndings(s []byte) ([]byte, LineEnding, bool) {
	crlf := bytes.Count(s, []byte("\r\n"))
	lfTotal := bytes.Count(s, []byte("\n"))
	crTotal := bytes.Count(s, []byte("\r"))
	loneCR := crTotal - crlf

	var style LineEnding
	switch {
	case crlf == 0 && crTotal == 0 && lfTotal == 0:
		style = LineEndingNone
	case crlf == 0 && crTotal == 0:
		style = LineEndingLF
	case crlf > 0 && crTotal == crlf && lfTotal == crlf:
		style = LineEndingCRLF
	case crlf == 0 && lfTotal == 0 && loneCR > 0:
		style = LineEndingCR
	default:
		style = LineEndingMixed
	}

	out := bytes.ReplaceAll(s, []byte("\r\n"), []byte("\n"))
	out = bytes.ReplaceAll(out, []byte("\r"), []byte("\n"))
	added := false
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
		added = true
	}
	return out, style, added
}

// splitValues 按 LF 切行；末尾 LF 不产生额外空行。
func splitValues(data []byte) [][]byte {
	lines := bytes.Split(data, []byte("\n"))
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	return lines
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
