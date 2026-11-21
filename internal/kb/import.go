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
	"time"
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
	Path   string `json:"path"` // 相对 KB 根
	Exists bool   `json:"exists"`
	Size   int    `json:"size"`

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

	// PathSlash 是"路径类值去掉前导斜杠"这条规则做了什么（spec §17.5 Q）。
	//
	// 规则会**改值**，所以它必须出现在预览里：作者在写盘之前就应该看到 /admin 会变成 admin，
	// 而不是导完之后才发现值是别的样子。
	PathSlash PathSlashReport `json:"path_slash"`

	// Problem 非空 = 这份文件现在不能入库。Error 字段名留给"程序出错"，两者不混。
	Problem string `json:"problem"`
	// Warning 非空 = 能入库，但作者该看一眼（最典型的是"这份文件看起来像 Big5 被当成 GB18030"）。
	Warning string `json:"warning"`
}

// PreviewImport 读一个值文件并给出预览。它只读。
//
// valuesFile 是**相对 KB 根**的路径（导入的就是这个文件；不再经过"字典条目"那一层）。
// db 可以为 nil：页面在没有字典库时也要能预览（"文件在这、库还没建"）。
//
// categories 参与预览，因为它会**改变值**：归到路径类的那批值要去掉前导斜杠（spec §17.5 Q）。
// 早先预览只认 file（"分类是写下去的参数，预览不写盘就不该接受"），那条理由在分类能改值之后
// 不成立了——不带分类的预览会显示一批**不会被入库的样子**。
func PreviewImport(kbRoot, valuesFile string, categories []string, db *DictDB) (*ImportPreview, error) {
	out := &ImportPreview{Path: strings.TrimSpace(valuesFile), Sample: []string{}}
	if out.Path == "" {
		out.Problem = "没有指定值文件：先选一个文件，或填一个相对知识库目录的路径。"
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
	if _, err := fillPreview(out, raw, categories); err != nil {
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
func fillPreview(out *ImportPreview, raw []byte, categories []string) (*Normalized, error) {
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

	// 路径规则：只报告，不改 norm —— norm 的哈希是**文件内容**的哈希，对账靠它，
	// 一旦按规则算哈希，"库里的值"与"文件里的值"就再也对不上了（见 ApplyImport 的注释）。
	if CategoriesHavePath(categories) {
		values, occurrences := countOccurrences(raw, norm)
		normed, _, rep, err := applyPathSlashRule(values, occurrences)
		if err != nil {
			return norm, err
		}
		out.PathSlash = rep
		// 预览里显示的值要是**入库之后的样子**，否则"看到 2000 条、入库 1999 条"。
		out.Values = len(normed)
		sample := normed
		if len(sample) > 20 {
			sample = sample[:20]
		}
		out.Sample = append([]string{}, sample...)
	}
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
// categories / tags 打给这批值（只增不减，见 ImportBatch 的注释）。
func ApplyImport(ctx context.Context, db *DictDB, importPath string, raw []byte, expectedHash string,
	categories, tags []string) (*ImportResult, error) {
	if db == nil {
		return nil, errors.New("kb: dictionary database is not open")
	}
	importPath = strings.TrimSpace(importPath)
	if importPath == "" {
		return nil, errors.New("kb: import path is empty")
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

	// 每个值在这份文件里出现几次。归一化阶段只给了"重复了几行"，这里按文件顺序重扫一遍；
	// 值本身可能很长，所以用规范渲染后的文本扫，而不是再存一份原始行。
	values, hintCounts := countOccurrences(raw, norm)

	// 路径规则在这里落地（spec §17.5 Q）：归到路径类的值不带前导斜杠。
	//
	// **哈希仍按文件内容算**（norm.ValuesSHA256，上面已经校验过）。这是刻意的：哈希的职责是
	// "文件有没有变"，而不是"库里存的是什么形状"。假如按规则后的值算哈希，那么批量导入之后
	// InspectImport 拿文件重算一次就对不上（它不知道当时用了哪些分类），会把"一致"报成
	// "不一致"，逼用户无意义地重导。
	var slashRep PathSlashReport
	if CategoriesHavePath(categories) {
		values, hintCounts, slashRep, err = applyPathSlashRule(values, hintCounts)
		if err != nil {
			return nil, err
		}
	}

	rec := ImportRecord{
		Path:         importPath,
		ValuesSHA256: norm.ValuesSHA256,
		SourceSHA256: norm.SourceSHA256,
		ValuesCount:  len(values),
		Note:         "",
		ImportedAt:   time.Now().Format(time.RFC3339),
	}
	if w := kanaWarning(norm); w != "" {
		rec.Note = w
	}
	outcome, err := db.ImportBatch(ctx, rec, values, hintCounts, categories, tags)
	if err != nil {
		return nil, err
	}

	preview := ImportPreview{
		Path: importPath, Exists: true, Size: len(raw),
		Encoding: norm.Encoding, LineTerminator: norm.LineTerminator, BOMRemoved: norm.BOMRemoved,
		// Values 与 Sample 用**规则之后**的值列表：这份预览是给"刚导完"看的，
		// 显示的必须是库里真实存在的样子，否则"预览说 2000 条、库里 1999 条"。
		Values: len(values), BlankLines: norm.BlankLines, DuplicateLines: norm.DuplicateLines,
		TotalLines:   norm.NonEmpty + norm.BlankLines + norm.DuplicateLines,
		SourceSHA256: norm.SourceSHA256, ValuesSHA256: norm.ValuesSHA256,
		Sample: []string{}, Warning: kanaWarning(norm), PathSlash: slashRep,
	}
	n := len(values)
	if n > 20 {
		n = 20
	}
	preview.Sample = append([]string{}, values[:n]...)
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

// ImportState 是"库里的值与磁盘上那份值文件，还一致吗"。
//
// 比的对象是**批次记录里的哈希**与**文件当前内容**。v4 之前比的是"条目头里的哈希"，
// 那条路已经不存在了（字典库没有条目）。哈希也可能**为空**——从 v3 迁过来的批次没有哈希，
// 这时 InSync 必须是假并且让人看得出是"不知道"，而不是"不一致"。
type ImportState struct {
	Path       string `json:"path"`
	DBHash     string `json:"db_hash"` // 上次导入时记下的 values_sha256；空 = 不知道
	DBValues   int    `json:"db_values"`
	FileHash   string `json:"file_hash"` // 文件归一化后的 values_sha256；文件读不到时为空
	FileValues int    `json:"file_values"`
	InSync     bool   `json:"in_sync"`
	// NeverImported：这个路径没有任何导入记录（库里一条都没有）。
	NeverImported bool `json:"never_imported"`
	// Note：为什么对不了账（文件读不到、太大跳过、批次没有哈希等）。空 = 比对过。
	Note string `json:"note,omitempty"`
}

// maxInspectFileBytes 是对账时愿意读的文件上限。
//
// 对账要读整份文件算哈希；32 MiB 的字典在每次打开书架页时读一遍是不可接受的。超过这个
// 大小就**明确跳过**并写 Note，而不是偷偷用行数估算——"没对账"与"对上了"必须能分辨。
const maxInspectFileBytes = 4 << 20

// InspectImport 对账一个导入批次：批次记录里的哈希 vs 文件当前内容。
//
// raw 为 nil 表示"文件没有读"（不存在或太大），此时 Note 会说明原因，InSync 保持 false。
// db 为 nil（字典库还没建）时只报 NeverImported。
func InspectImport(ctx context.Context, db *DictDB, importPath string, raw []byte, note string) (*ImportState, error) {
	st := &ImportState{Path: importPath, Note: note}
	var rec ImportRecord
	if db != nil {
		got, err := db.Import(ctx, importPath)
		switch {
		case errors.Is(err, ErrImportMissing):
			st.NeverImported = true
		case err != nil:
			return nil, err
		default:
			rec = got
			st.DBHash = rec.ValuesSHA256
			st.DBValues = rec.ValuesCount
		}
	} else {
		st.NeverImported = true
	}
	if raw == nil {
		if st.Note == "" {
			st.Note = "值文件读不到，未对账"
		}
		return st, nil
	}
	norm, err := NormalizeDictionary(raw)
	if err != nil {
		st.Note = "值文件解不开，未对账：" + err.Error()
		return st, nil
	}
	st.FileHash = norm.ValuesSHA256
	st.FileValues = norm.NonEmpty
	if !rec.HasHash() {
		// 迁移过来的批次没有哈希。**不能**因此说"不一致"：那是把一个"我不知道"报成
		// "它错了"，用户会去重导，然后发现内容本来就没变。说清并指出修法。
		if st.Note == "" {
			st.Note = "这条批次是旧版迁移过来的，没有存文件哈希；重导一次即可补齐"
		}
		return st, nil
	}
	st.InSync = st.FileHash == rec.ValuesSHA256
	return st, nil
}

// InspectImportFromFile 读值文件（有上限）并对账。它是 handler 的便捷入口。
func InspectImportFromFile(ctx context.Context, db *DictDB, kbRoot, importPath string) (*ImportState, error) {
	if strings.TrimSpace(importPath) == "" {
		return InspectImport(ctx, db, importPath, nil, "没有指定值文件")
	}
	full, err := ResolveKBRootPath(kbRoot, importPath)
	if err != nil {
		return InspectImport(ctx, db, importPath, nil, "值文件路径不合法："+err.Error())
	}
	info, err := os.Stat(full)
	if err != nil {
		return InspectImport(ctx, db, importPath, nil, "值文件不在这里："+importPath)
	}
	if info.Size() > maxInspectFileBytes {
		return InspectImport(ctx, db, importPath, nil, fmt.Sprintf(
			"值文件 %d MiB，超过对账读取上限 %d MiB，未对账（打开预览会读出实际条数）",
			info.Size()>>20, maxInspectFileBytes>>20))
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return InspectImport(ctx, db, importPath, nil, "值文件读不动："+err.Error())
	}
	return InspectImport(ctx, db, importPath, raw, "")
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
