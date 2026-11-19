package kb

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
)

func TestNormalizeDictionaryHappyPaths(t *testing.T) {
	gbk := encodeWith(t, simplifiedchinese.GBK, "管理员\n密码123\n")
	gb18030 := encodeWith(t, simplifiedchinese.GB18030, "龙𠀀\n")
	utf16LE := append(append([]byte(nil), utf16LEBOM...), encodeUTF16("管理员\n", true)...)
	utf16BE := append(append([]byte(nil), utf16BEBOM...), encodeUTF16("管理员\n", false)...)
	utf16LECRLF := append(append([]byte(nil), utf16LEBOM...), encodeUTF16("a\r\nb\r\n", true)...)

	cases := []struct {
		name          string
		raw           []byte
		force         SourceEncoding
		want          string
		wantEnc       SourceEncoding
		wantBy        DetectedBy
		wantConfirm   bool
		wantBOM       bool
		wantLine      LineEnding
		wantAdded     bool
		wantLines     int
		wantNonEmpty  int
		wantBlank     int
		wantDuplicate int
	}{
		{
			name: "utf8 lf", raw: []byte("admin\n123456\n"), want: "admin\n123456\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "utf8 no final newline", raw: []byte("admin\n123456"), want: "admin\n123456\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingLF, wantAdded: true,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "utf8 crlf", raw: []byte("admin\r\n123456\r\n"), want: "admin\n123456\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingCRLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "utf8 cr only", raw: []byte("a\rb"), want: "a\nb\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingCR, wantAdded: true,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "utf8 mixed", raw: []byte("a\r\nb\nc\rd"), want: "a\nb\nc\nd\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingMixed, wantAdded: true,
			wantLines: 4, wantNonEmpty: 4,
		},
		{
			name: "utf8 no line ending", raw: []byte("single"), want: "single\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingNone, wantAdded: true,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "utf8 bom", raw: append(append([]byte(nil), utf8BOM...), []byte("admin\n")...), want: "admin\n",
			wantEnc: SourceUTF8, wantBy: DetectedByBOM, wantBOM: true, wantLine: LineEndingLF,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "utf8 chinese", raw: []byte("管理员\n"), want: "管理员\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingLF,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "values are not trimmed", raw: []byte("Admin \n\tpassword\n"), want: "Admin \n\tpassword\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "utf16le bom", raw: utf16LE, want: "管理员\n",
			wantEnc: SourceUTF16LE, wantBy: DetectedByBOM, wantBOM: true, wantLine: LineEndingLF,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "utf16be bom", raw: utf16BE, want: "管理员\n",
			wantEnc: SourceUTF16BE, wantBy: DetectedByBOM, wantBOM: true, wantLine: LineEndingLF,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "utf16le crlf", raw: utf16LECRLF, want: "a\nb\n",
			wantEnc: SourceUTF16LE, wantBy: DetectedByBOM, wantBOM: true, wantLine: LineEndingCRLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "gbk forced", raw: gbk, force: SourceGBK, want: "管理员\n密码123\n",
			wantEnc: SourceGBK, wantBy: DetectedByForced, wantLine: LineEndingLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "gb18030 fallback from gbk bytes", raw: gbk, want: "管理员\n密码123\n",
			wantEnc: SourceGB18030, wantBy: DetectedByGB18030Fallback, wantConfirm: true, wantLine: LineEndingLF,
			wantLines: 2, wantNonEmpty: 2,
		},
		{
			name: "gb18030 four byte", raw: gb18030, want: "龙𠀀\n",
			wantEnc: SourceGB18030, wantBy: DetectedByGB18030Fallback, wantConfirm: true, wantLine: LineEndingLF,
			wantLines: 1, wantNonEmpty: 1,
		},
		{
			name: "blank and duplicate lines", raw: []byte("a\n\nb\na\n"), want: "a\n\nb\na\n",
			wantEnc: SourceUTF8, wantBy: DetectedByUTF8, wantLine: LineEndingLF,
			wantLines: 4, wantNonEmpty: 3, wantBlank: 1, wantDuplicate: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeDictionary(tc.raw, DictionaryOptions{ForceEncoding: tc.force})
			if err != nil {
				t.Fatalf("NormalizeDictionary() error = %v", err)
			}
			if string(got.Data) != tc.want {
				t.Fatalf("Data = %q, want %q", got.Data, tc.want)
			}
			if got.Encoding != tc.wantEnc {
				t.Errorf("Encoding = %q, want %q", got.Encoding, tc.wantEnc)
			}
			if got.DetectedBy != tc.wantBy {
				t.Errorf("DetectedBy = %q, want %q", got.DetectedBy, tc.wantBy)
			}
			if got.NeedsConfirmation != tc.wantConfirm {
				t.Errorf("NeedsConfirmation = %v, want %v", got.NeedsConfirmation, tc.wantConfirm)
			}
			if got.HadBOM != tc.wantBOM {
				t.Errorf("HadBOM = %v, want %v", got.HadBOM, tc.wantBOM)
			}
			if got.LineEnding != tc.wantLine {
				t.Errorf("LineEnding = %q, want %q", got.LineEnding, tc.wantLine)
			}
			if got.FinalNewlineAdded != tc.wantAdded {
				t.Errorf("FinalNewlineAdded = %v, want %v", got.FinalNewlineAdded, tc.wantAdded)
			}
			if got.Lines != tc.wantLines || got.NonEmptyLines != tc.wantNonEmpty ||
				got.BlankLines != tc.wantBlank || got.DuplicateLines != tc.wantDuplicate {
				t.Errorf("counts = lines %d nonEmpty %d blank %d dup %d, want %d %d %d %d",
					got.Lines, got.NonEmptyLines, got.BlankLines, got.DuplicateLines,
					tc.wantLines, tc.wantNonEmpty, tc.wantBlank, tc.wantDuplicate)
			}
			if got.SourceBytes != len(tc.raw) || got.Bytes != len(tc.want) {
				t.Errorf("bytes = source %d normalized %d, want %d %d", got.SourceBytes, got.Bytes, len(tc.raw), len(tc.want))
			}
			if got.SourceSHA256 != sha256Hex(tc.raw) {
				t.Errorf("SourceSHA256 = %q, want %q", got.SourceSHA256, sha256Hex(tc.raw))
			}
			if got.SHA256 != sha256Hex([]byte(tc.want)) {
				t.Errorf("SHA256 = %q, want %q", got.SHA256, sha256Hex([]byte(tc.want)))
			}
		})
	}
}

func TestNormalizeDictionaryIsIdempotentAndDoesNotMutateInput(t *testing.T) {
	raw := []byte("a\r\nb\nc\rd")
	original := append([]byte(nil), raw...)

	first, err := NormalizeDictionary(raw, DictionaryOptions{})
	if err != nil {
		t.Fatalf("first normalize: %v", err)
	}
	if !bytes.Equal(raw, original) {
		t.Fatalf("NormalizeDictionary mutated the input: got %q, want %q", raw, original)
	}

	second, err := NormalizeDictionary(first.Data, DictionaryOptions{})
	if err != nil {
		t.Fatalf("second normalize: %v", err)
	}
	if !bytes.Equal(first.Data, second.Data) {
		t.Errorf("idempotence: first %q, second %q", first.Data, second.Data)
	}
	if second.Encoding != SourceUTF8 || second.LineEnding != LineEndingLF || second.FinalNewlineAdded {
		t.Errorf("second normalize should be already canonical: encoding=%q line=%q added=%v",
			second.Encoding, second.LineEnding, second.FinalNewlineAdded)
	}
	if second.SHA256 != first.SHA256 {
		t.Errorf("second hash = %q, want %q", second.SHA256, first.SHA256)
	}
}

func TestNormalizeDictionaryErrors(t *testing.T) {
	gbkBytes := encodeWith(t, simplifiedchinese.GBK, "管理员\n")
	utf16Odd := append(append([]byte(nil), utf16LEBOM...), 0x41)
	utf16High := append(append([]byte(nil), utf16LEBOM...), []byte{0x00, 0xD8}...)
	utf16Low := append(append([]byte(nil), utf16LEBOM...), []byte{0x00, 0xDC}...)
	utf16HighThenA := append(append([]byte(nil), utf16LEBOM...), []byte{0x00, 0xD8, 0x41, 0x00}...)

	cases := []struct {
		name string
		raw  []byte
		opts DictionaryOptions
		want error
	}{
		{name: "empty", raw: nil, want: ErrEmptyDictionary},
		{name: "bom only", raw: append([]byte(nil), utf8BOM...), want: ErrEmptyDictionary},
		{name: "blank only", raw: []byte("\n\n"), want: ErrEmptyDictionary},
		{name: "nul byte", raw: []byte("a\x00b"), want: ErrDictionaryBinary},
		{name: "utf32 le bom", raw: append(append([]byte(nil), utf32LEBOM...), 'a'), want: ErrUnsupportedEncoding},
		{name: "utf32 be bom", raw: append(append([]byte(nil), utf32BEBOM...), 'a'), want: ErrUnsupportedEncoding},
		{name: "forced utf8 invalid", raw: []byte{0xC4, 0xE3}, opts: DictionaryOptions{ForceEncoding: SourceUTF8}, want: ErrUndecodable},
		{name: "forced gbk invalid", raw: []byte{0x81, 0x20}, opts: DictionaryOptions{ForceEncoding: SourceGBK}, want: ErrUndecodable},
		{name: "fallback invalid", raw: []byte{0xFF, 0xFF, 0xFF}, want: ErrUndecodable},
		{name: "utf16 odd bytes", raw: utf16Odd, want: ErrUndecodable},
		{name: "utf16 isolated high surrogate", raw: utf16High, want: ErrUndecodable},
		{name: "utf16 isolated low surrogate", raw: utf16Low, want: ErrUndecodable},
		{name: "utf16 high followed by bmp", raw: utf16HighThenA, want: ErrUndecodable},
		{name: "force gbk on utf8 bom", raw: append(append([]byte(nil), utf8BOM...), gbkBytes...), opts: DictionaryOptions{ForceEncoding: SourceGBK}, want: ErrEncodingMismatch},
		{name: "force utf16le on utf16be bom", raw: append(append([]byte(nil), utf16BEBOM...), encodeUTF16("a", false)...), opts: DictionaryOptions{ForceEncoding: SourceUTF16LE}, want: ErrEncodingMismatch},
		{name: "force utf16le on utf8 bom", raw: append(append([]byte(nil), utf8BOM...), 'a'), opts: DictionaryOptions{ForceEncoding: SourceUTF16LE}, want: ErrEncodingMismatch},
		{name: "unknown force encoding", raw: []byte("a\n"), opts: DictionaryOptions{ForceEncoding: SourceEncoding("big5")}, want: ErrUnsupportedEncoding},
		{name: "negative max bytes", raw: []byte("a\n"), opts: DictionaryOptions{MaxBytes: -1}, want: ErrInvalidOption},
		{name: "negative max lines", raw: []byte("a\n"), opts: DictionaryOptions{MaxLines: -1}, want: ErrInvalidOption},
		{name: "negative max value bytes", raw: []byte("a\n"), opts: DictionaryOptions{MaxValueBytes: -1}, want: ErrInvalidOption},
		{name: "too large", raw: []byte("abcd"), opts: DictionaryOptions{MaxBytes: 3}, want: ErrDictionaryTooLarge},
		{name: "too many lines", raw: []byte("a\nb\nc\n"), opts: DictionaryOptions{MaxLines: 2}, want: ErrDictionaryTooMany},
		{name: "value too long", raw: []byte("abcd\n"), opts: DictionaryOptions{MaxValueBytes: 3}, want: ErrDictionaryValueLong},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeDictionary(tc.raw, tc.opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestNormalizeDictionaryLimitsAreInclusive(t *testing.T) {
	if _, err := NormalizeDictionary([]byte("abc\n"), DictionaryOptions{MaxBytes: 4}); err != nil {
		t.Fatalf("MaxBytes exact should pass: %v", err)
	}
	if _, err := NormalizeDictionary([]byte("a\nb\n"), DictionaryOptions{MaxLines: 2}); err != nil {
		t.Fatalf("MaxLines exact should pass: %v", err)
	}
	if _, err := NormalizeDictionary([]byte(strings.Repeat("a", 4096)+"\n"), DictionaryOptions{MaxValueBytes: 4096}); err != nil {
		t.Fatalf("MaxValueBytes exact should pass: %v", err)
	}
}

func TestNormalizeDictionaryRejectsReplacementCharacterInGBK(t *testing.T) {
	// 0x81 0x20 是非法 GBK（第二字节 0x20 不在合法范围），x/text 会替换成 U+FFFD；
	// 字典必须报错，而不是把替换字符写进知识库。
	_, err := NormalizeDictionary([]byte{0x81, 0x20}, DictionaryOptions{ForceEncoding: SourceGBK})
	if !errors.Is(err, ErrUndecodable) {
		t.Fatalf("error = %v, want ErrUndecodable", err)
	}
	if !strings.Contains(err.Error(), "U+FFFD") {
		t.Errorf("error should mention U+FFFD: %v", err)
	}
}

func TestNormalizeDictionaryAcceptsLegitimateReplacementCharacterInUTF8(t *testing.T) {
	raw := []byte("a\uFFFD\n")
	got, err := NormalizeDictionary(raw, DictionaryOptions{})
	if err != nil {
		t.Fatalf("valid UTF-8 U+FFFD should pass: %v", err)
	}
	if string(got.Data) != string(raw) {
		t.Errorf("Data = %q, want %q", got.Data, raw)
	}
}

func encodeWith(t *testing.T, e encoding.Encoding, s string) []byte {
	t.Helper()
	out, err := e.NewEncoder().Bytes([]byte(s))
	if err != nil {
		t.Fatalf("encode %q: %v", s, err)
	}
	return out
}

func encodeUTF16(s string, little bool) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, len(units)*2)
	for i, u := range units {
		if little {
			binary.LittleEndian.PutUint16(out[i*2:], u)
		} else {
			binary.BigEndian.PutUint16(out[i*2:], u)
		}
	}
	return out
}

func TestSHA256Helper(t *testing.T) {
	sum := sha256.Sum256([]byte("abc"))
	want := hex.EncodeToString(sum[:])
	if got := sha256Hex([]byte("abc")); got != want {
		t.Fatalf("sha256Hex = %q, want %q", got, want)
	}
}
