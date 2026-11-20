// 本文件是字典导入的**流程层**：读文件 → 归一化 → 预览 → 确认 → 入库 → 对账。
//
// # 先预览后写盘
//
// 归一化会改变字节（GBK → UTF-8、CRLF → LF）。在用户确认之前一个字节都不写：预览里给出检测
// 到的编码、值数、空行数、重复值数、前几个值。作者看到"我以为是 2000 条，结果 40 条"时应该
// 在写盘之前就发现。
//
// # 对账不用回写文件
//
// 条目头里的 `values_sha256` 是"上次导入时这份文件的内容哈希"。判断"库里现在是不是与文件
// 一致"不必去改文件头：把库里现有的值按规范格式渲染一遍、算哈希、与文件哈希比。相等 = 一致。
// 这样导入流程完全不碰文件层（P1a 没有写文件的权限，也不需要）。
package kb

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrPathEscape 是"这个相对路径跑到 KB 根外面去了"。
//
// 它是显式的：`values_file` 来自条目文件，而条目文件可能是别人给的（导入包、共享盘）。
// 一个 `../../../../etc/passwd` 会被 filepath.Join 悄悄清理成看起来合法的路径。
var ErrPathEscape = errors.New("kb: path escapes the knowledge base root")

// ResolveKBRootPath 把一个**相对**路径解析到 KB 根下，并保证它真的在根里面。
//
// 判据是"清理后仍以根为前缀"，而不是"里面没有 .."：后者会被 `a/../../b` 这种写法绕过，
// 也会被 Windows 的 `..\\` 与符号链接绕过一半。
func ResolveKBRootPath(kbRoot, rel string) (string, error) {
	rel = strings.TrimSpace(rel)
	if rel == "" {
		return "", errors.New("kb: relative path is empty")
	}
	norm := filepath.FromSlash(rel)
	if filepath.IsAbs(norm) || (len(norm) > 1 && norm[1] == ':') {
		return "", fmt.Errorf("%w: %q is absolute", ErrPathEscape, rel)
	}
	root, err := filepath.Abs(kbRoot)
	if err != nil {
		return "", fmt.Errorf("kb: resolve root %s: %w", kbRoot, err)
	}
	full := filepath.Join(root, norm)
	abs, err := filepath.Abs(full)
	if err != nil {
		return "", fmt.Errorf("kb: resolve %s: %w", rel, err)
	}
	if abs != root && !strings.HasPrefix(abs, root+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q resolves to %s, outside %s", ErrPathEscape, rel, abs, root)
	}
	return abs, nil
}

// ImportPreview 是"写盘之前"能看到的一切。它**不写任何东西**。
//
// Problem 非空表示这份文件不能用（解不开、超限、没有值、文件不存在）。它不是 Go 的 error：
// 预览的职责是把"为什么不能用"连同"检测到了什么"一起显示出来——一个只回 500 的预览，
// 作者看不出是编码问题还是文件放错了地方。
type ImportPreview struct {
	EntryID string `json:"entry_id"`
	Path    string `json:"path"` // 相对 KB 根
	Exists  bool   `json:"exists"`
	Size    int    `json:"size"`

	Encoding       string `json:"encoding"`
	LineTerminator string `json:"line_terminator"`
	BOMRemoved     bool   `json:"bom_removed"`

	Values         int `json:"values"`
	BlankLines     int `json:"blank_lines"`
	DuplicateLines int `json:"duplicate_lines"`
	TotalLines     int `json:"total_lines"`

	Sample       []string `json:"sample"`
	SourceSHA256 string   `json:"source_sha256"`
	ValuesSHA256 string   `json:"values_sha256"`

	// Problem 非空 = 这份文件现在不能入库。Error 字段名留给"程序出错"，两者不混。
	Problem string `json:"problem"`
	// Warning 非空 = 能入库，但作者该看一眼（最典型的是"这份文件看起来像 Big5 被当成 GB18030"）。
	Warning string `json:"warning"`
}

// PreviewImport 读一个条目的值文件并给出预览。它只读。
//
// db 可以为 nil：页面在没有字典库时也要能预览（"文件在这、库还没建"）。
func PreviewImport(kbRoot, entryID, valuesFile string, db *DictDB) (*ImportPreview, error) {
	entryID = strings.TrimSpace(entryID)
	if entryID == "" {
		return nil, errors.New("kb: entry id is empty")
	}
	out := &ImportPreview{EntryID: entryID, Path: strings.TrimSpace(valuesFile), Sample: []string{}}
	if out.Path == "" {
		out.Problem = "条目头里没有 values_file：这份字典没有指定值文件。"
		return out, nil
	}

	full, err := ResolveKBRootPath(kbRoot, out.Path)
	if err != nil {
		out.Problem = err.Error()
		return out, nil
	}
	info, err := os.Stat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			out.Problem = "值文件不在这里：" + out.Path
			return out, nil
		}
		out.Problem = "值文件读不动：" + err.Error()
		return out, nil
	}
	if info.IsDir() {
		out.Problem = "values_file 指向一个目录，不是一个文件：" + out.Path
		out.Exists = true
		return out, nil
	}
	out.Exists = true
	out.Size = int(info.Size())
	if info.Size() > MaxDictFileBytes {
		out.Problem = fmt.Sprintf("文件 %d 字节，超过上限 %d 字节（%d MiB）。请拆分成多份字典。",
			info.Size(), MaxDictFileBytes, MaxDictFileBytes>>20)
		return out, nil
	}

	raw, err := os.ReadFile(full)
	if err != nil {
		out.Problem = "值文件读不动：" + err.Error()
		return out, nil
	}
	if _, err := fillPreview(out, raw); err != nil {
		out.Problem = err.Error()
	}
	return out, nil
}

// kanaWarning 把"解出来一大半是假名"这件事变成一句作者看得懂的话。
//
// 阈值 20%：中文字典里偶有假名（日文产品名、用户名），但不会占到五分之一。低于阈值不说话，
// 高于阈值才提醒——警告太多等于没有警告。
func kanaWarning(norm *Normalized) string {
	if norm == nil || norm.Encoding != EncodingGB18030 {
		return ""
	}
	ratio := SuspiciousKanaRatio(canonicalValues(norm.Values))
	if ratio < 0.2 {
		return ""
	}
	return fmt.Sprintf("这份文件按 GB18030 解出来，但其中 %.0f%% 是日文假名。"+
		"它很可能本来是 Big5 或 Shift-JIS：请把原文件另存为 UTF-8 再导入，否则入库的字是错的。", ratio*100)
}

// fillPreview 归一化并把结果写进预览。归一化失败时也把"已经解出来的部分事实"留下：
// 检测到的编码比"解不开"更有用。
func fillPreview(out *ImportPreview, raw []byte) (*Normalized, error) {
	norm, err := NormalizeDictionary(raw)
	if err != nil {
		// 编码可以单独探测：NormalizeDictionary 失败通常发生在 splitValues 之后，
		// 但解码失败时连编码都不知道。这里保守地再试一次解码探测。
		if enc, _, _, derr := decodeDictionaryBytes(raw); derr == nil {
			out.Encoding = enc
		}
		return nil, err
	}
	out.Encoding = norm.Encoding
	out.LineTerminator = norm.LineTerminator
	out.BOMRemoved = norm.BOMRemoved
	out.Values = norm.NonEmpty
	out.BlankLines = norm.BlankLines
	out.DuplicateLines = norm.DuplicateLines
	out.TotalLines = norm.NonEmpty + norm.BlankLines + norm.DuplicateLines
	out.SourceSHA256 = norm.SourceSHA256
	out.ValuesSHA256 = norm.ValuesSHA256
	n := len(norm.Values)
	if n > 20 {
		n = 20
	}
	out.Sample = append([]string{}, norm.Values[:n]...)
	out.Warning = kanaWarning(norm)
	return norm, nil
}

// ImportResult 是 ApplyImport 的结果：预览事实 + 入库差量。
type ImportResult struct {
	Preview ImportPreview `json:"preview"`
	Outcome ImportOutcome `json:"outcome"`
}

// ApplyImport 归一化并写进字典库。它是**唯一的写入口**。
//
// raw 是调用方刚读到的文件字节。这里重新归一化而不是信调用方给的哈希：预览与写盘之间文件
// 可能被改过（编辑器自动保存、同步盘），拿旧哈希去写新内容会让"入库的内容"与"文件的内容"
// 静默不一致。两次归一化的结果不同 → 拒绝，让调用方重新预览。
//
// expectedHash 是预览时算出的 values_sha256；传空表示"不校验"（脚本化导入）。
func ApplyImport(ctx context.Context, db *DictDB, entryID string, raw []byte, expectedHash string) (*ImportResult, error) {
	if db == nil {
		return nil, errors.New("kb: dictionary database is not open")
	}
	norm, err := NormalizeDictionary(raw)
	if err != nil {
		return nil, err
	}
	if expectedHash != "" && norm.ValuesSHA256 != expectedHash {
		return nil, fmt.Errorf(
			"kb: the file changed between preview and import (previewed %s, now %s); preview it again",
			short(expectedHash), short(norm.ValuesSHA256))
	}

	hits := make(map[string]int, norm.NonEmpty)
	for _, v := range norm.Values {
		hits[v] = 1
	}
	// 重复计数：同一行出现 N 次 → hint_count = N。归一化阶段只给了"重复了几行"，
	// 这里按文件顺序重扫一遍拿每行的出现次数（值本身可能很长，所以用规范渲染后的文本扫，
	// 而不是再存一份原始行）。
	values, hintCounts := countOccurrences(raw, norm)

	outcome, err := db.ImportValues(ctx, entryID, values, hintCounts)
	if err != nil {
		return nil, err
	}

	preview := ImportPreview{
		EntryID: entryID, Exists: true, Size: len(raw),
		Encoding: norm.Encoding, LineTerminator: norm.LineTerminator, BOMRemoved: norm.BOMRemoved,
		Values: norm.NonEmpty, BlankLines: norm.BlankLines, DuplicateLines: norm.DuplicateLines,
		TotalLines:   norm.NonEmpty + norm.BlankLines + norm.DuplicateLines,
		SourceSHA256: norm.SourceSHA256, ValuesSHA256: norm.ValuesSHA256,
		Sample: []string{}, Warning: kanaWarning(norm),
	}
	n := len(norm.Values)
	if n > 20 {
		n = 20
	}
	preview.Sample = append([]string{}, norm.Values[:n]...)
	return &ImportResult{Preview: preview, Outcome: outcome}, nil
}

// countOccurrences 重扫一次归一化后的文本，给每个值算出"在文件里出现几次"。
//
// 为什么不在 NormalizeDictionary 里直接返回这张表：归一化的职责是"把字节变成值列表"，计数
// 是导入的职责。分开之后，任何调用方都能只归一化不计数（预览就不需要这张表）。
func countOccurrences(raw []byte, norm *Normalized) ([]string, map[string]int) {
	text, _, _, err := decodeDictionaryBytes(raw)
	if err != nil {
		// 归一化已经成功过，这里失败几乎不可能；退化成"每个值出现一次"，但仍然返回可用的值。
		hits := make(map[string]int, len(norm.Values))
		for _, v := range norm.Values {
			hits[v] = 1
		}
		return norm.Values, hits
	}
	counts := make(map[string]int, len(norm.Values))
	for _, line := range splitLines(text) {
		if line == "" {
			continue
		}
		counts[line]++
	}
	// 顺序按归一化给出的顺序（去重后），计数从这一遍里取。
	out := make([]string, 0, len(norm.Values))
	hits := make(map[string]int, len(norm.Values))
	for _, v := range norm.Values {
		n := counts[v]
		if n <= 0 {
			n = 1
		}
		out = append(out, v)
		hits[v] = n
	}
	return out, hits
}

// ImportState 是"库里的值，与磁盘上那份值文件，还一致吗"。
//
// 比的对象是**文件当前内容**，不是条目头里的 values_sha256：本批次不回写条目文件（P1a 不碰
// 文件层），所以头里的哈希只反映"上次谁手工写过它"，与库里的现状无关。拿它去比较，
// in_sync 会永远为假——那比没有这个字段更糟，因为页面会一直提示"需要重新导入"。
type ImportState struct {
	EntryID    string `json:"entry_id"`
	DBHash     string `json:"db_hash"` // 库里现有值按规范格式渲染后算出的哈希
	DBValues   int    `json:"db_values"`
	FileHash   string `json:"file_hash"` // 文件归一化后的 values_sha256；文件读不到时为空
	FileValues int    `json:"file_values"`
	InSync     bool   `json:"in_sync"`
	// NeverImported：库里一条都没有（文件有或没有都可能）。
	NeverImported bool `json:"never_imported"`
	// Note：为什么对不了账（文件读不到、文件太大跳过等）。空 = 比对过。
	Note string `json:"note,omitempty"`
}

// maxInspectFileBytes 是对账时愿意读的文件上限。
//
// 对账要读整份文件算哈希；32 MiB 的字典在每次打开书架页时读一遍是不可接受的。超过这个
// 大小就**明确跳过**并写 Note，而不是偷偷用行数估算——"没对账"与"对上了"必须能分辨。
const maxInspectFileBytes = 4 << 20

// InspectImport 对账一个条目：库里的值 vs 文件当前内容。
//
// raw 为 nil 表示"文件没有读"（不存在或太大），此时 Note 会说明原因，InSync 保持 false。
// db 为 nil（字典库还没建）时只报 NeverImported。
func InspectImport(ctx context.Context, db *DictDB, entryID string, raw []byte, note string) (*ImportState, error) {
	st := &ImportState{EntryID: entryID, Note: note}
	if db != nil {
		values, err := db.ExportValues(ctx, entryID)
		if err != nil {
			return nil, err
		}
		st.DBValues = len(values)
		st.DBHash = sha256Hex([]byte(canonicalValues(values)))
	}
	if raw == nil {
		st.NeverImported = st.DBValues == 0
		if st.Note == "" {
			st.Note = "值文件读不到，未对账"
		}
		return st, nil
	}
	norm, err := NormalizeDictionary(raw)
	if err != nil {
		// 文件读得到但解不开：那是"文件坏了"，对账无从谈起，但要把原因留住。
		st.Note = "值文件解不开，未对账：" + err.Error()
		st.NeverImported = st.DBValues == 0
		return st, nil
	}
	st.FileHash = norm.ValuesSHA256
	st.FileValues = norm.NonEmpty
	st.InSync = st.DBValues > 0 && st.FileHash == st.DBHash
	st.NeverImported = st.DBValues == 0
	return st, nil
}

// InspectImportFromFile 读值文件（有上限）并对账。它是 handler 的便捷入口。
func InspectImportFromFile(ctx context.Context, db *DictDB, kbRoot, entryID, valuesFile string) (*ImportState, error) {
	if strings.TrimSpace(valuesFile) == "" {
		return InspectImport(ctx, db, entryID, nil, "条目头里没有 values_file")
	}
	full, err := ResolveKBRootPath(kbRoot, valuesFile)
	if err != nil {
		return InspectImport(ctx, db, entryID, nil, "values_file 路径不合法："+err.Error())
	}
	info, err := os.Stat(full)
	if err != nil {
		return InspectImport(ctx, db, entryID, nil, "值文件不在这里："+valuesFile)
	}
	if info.Size() > maxInspectFileBytes {
		return InspectImport(ctx, db, entryID, nil, fmt.Sprintf(
			"值文件 %d MiB，超过对账读取上限 %d MiB，未对账（打开预览会读出实际条数）",
			info.Size()>>20, maxInspectFileBytes>>20))
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return InspectImport(ctx, db, entryID, nil, "值文件读不动："+err.Error())
	}
	return InspectImport(ctx, db, entryID, raw, "")
}

// short 把哈希截短，用在给人看的错误信息里。
func short(h string) string {
	if len(h) <= 12 {
		return h
	}
	return h[:12] + "…"
}

// LoadValuesFile 读 KB 根下的值文件（安全解析）。导入端点用它，页面预览也用它。
func LoadValuesFile(kbRoot, rel string) ([]byte, string, error) {
	full, err := ResolveKBRootPath(kbRoot, rel)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, full, err
	}
	if info.IsDir() {
		return nil, full, fmt.Errorf("kb: %s is a directory, not a values file", rel)
	}
	if info.Size() > MaxDictFileBytes {
		return nil, full, fmt.Errorf("%w: %s is %d bytes", ErrTooLarge, rel, info.Size())
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return nil, full, err
	}
	return raw, full, nil
}
