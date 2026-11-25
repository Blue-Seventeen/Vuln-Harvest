// Package kb 是知识中心的读侧：条目文件的解析、校验与索引。
//
// # 文件是知识的唯一真相（spec C3）
//
// 一条知识 = 一个文件：`<kb>/entries/<kind>/<slug>.md`，开头一段 JSON 头，后面是 Markdown
// 正文。数据库只做索引缓存，删掉索引能重建；**反过来不成立**——索引里的东西不该是文件里
// 没有的。所以这个包只读文件，不写库、不写文件：写侧（导入、编辑、删除）是后面的批次。
//
// # 头格式
//
//	---json
//	{"schema":1,"id":"vulnerability/weblogic-file-upload", ...}
//	---
//	# 正文
//
// 头用标准库 encoding/json 解（仓库的直接依赖只有 sqlite，不为 YAML 再加一个）。正文原样
// 保留、原样返回；这里不做 Markdown 渲染——渲染器会把知识正文变成可注入的 HTML，而页面
// 只需要把文本显示出来。
//
// # 校验与失败语义
//
// 校验的目的不是"拦住作者"，是让**索引说得准**：id 与路径必须一致（否则引用会指到另一个
// 文件）、kind 必须与 id 前缀一致、必填字段不许空。一个文件坏了，scan 不会静默跳过它——
// 它进 errors 列表，页面把"有几个文件读不动、分别在哪个路径、为什么"显示出来。悄悄跳过
// 等于让一条知识凭空消失，而作者不会知道。
//
// 数值上限（title ≤80、summary ≤200 等）按 **rune** 计：中文标题 80 个字与英文 80 个字母
// 应当同权，按字节算会让中文条目提前失败。
package kb

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Kinds 是六类知识，顺序即界面上书架的固定顺序（字典 → 指纹 → 漏洞 → 对抗 → 流程 → 工具）。
//
// 顺序写死而不是按文件排序：同一个书架在每次打开时都应当在同一位置，谁先建条目不该改变
// 导航的形状。
//
// **对抗库排在漏洞库之后**：读起来是"有什么 → 是什么 → 缺什么 → 拦什么 → 怎么串"。它回答的
// 是"我卡住了，什么在拦我"，紧挨着"这个洞怎么验"才找得到（2026-11-24 用户拍板）。
//
// **skill 不在这里**：技能是 Agent 的概念（一段可被加载的指令），它的家是模型管理下的
// Skills；参考知识（"这是什么"）与指令（"下一步怎么做"）是两件事，混在一个库里会让
// "只读参考、不执行"这条边界说不清。技能条目因此也不再是 kb 的一种 kind。
//
// **tool 也不在这里**（2026-11-25 用户拍板）：工具库装的是自写 POC / EXP / 脚本，那是**文件本体**，
// 而这个库的一条知识被强制成 `entries/<kind>/<slug>.md` —— 存不了文件、也没有附件字段。
// 所以它搬去了资源中心 →「POC 与脚本」。判据是**存储形状**，不是"参考 vs 实物"。
var Kinds = []string{"dictionary", "fingerprint", "vulnerability", "evasion", "playbook"}

// KindLabels 是五类知识的中文名，与 Kinds 一一对应。
var KindLabels = map[string]string{
	"dictionary":    "字典库",
	"fingerprint":   "指纹库",
	"vulnerability": "漏洞库",
	"evasion":       "对抗库",
	"playbook":      "流程库",
}

// Statuses 是条目状态；空值按 active 处理（已发布的知识不必显式写"我在用"）。
var Statuses = []string{"active", "draft", "deprecated"}

// Risks 是风险等级；tool 必填，其余可选。skill 已不在本包（见 Kinds）。
var Risks = []string{"safe", "caution", "destructive"}

const (
	// EntrySchema 是本版本认识的条目格式版本。头里的 schema 不是它 → 报错而不是猜。
	EntrySchema = 1
	// MaxTitleRunes / MaxSummaryRunes 是列表与搜索里显示的两段文字的 rune 上限。
	MaxTitleRunes   = 80
	MaxSummaryRunes = 200
	// MaxWhenToUseRunes / MaxNotForRunes 是"什么时候用/别用"的上限。
	MaxWhenToUseRunes = 200
	MaxNotForRunes    = 120
	// MaxAppliesToRunes / MaxWhyItWorksRunes 是对抗库两个必填字段的上限。前者要短到能当索引键
	// （"宝塔 WAF 3.x"），后者要够写清一段机制，但不必写成文章（正文才是步骤）。
	MaxAppliesToRunes  = 120
	MaxWhyItWorksRunes = 300
)

var (
	// ErrNoHeader 表示文件没有 `---json` 头。
	ErrNoHeader = errors.New("条目缺少 ---json 头")
	// ErrHeaderUnterminated 表示头没有闭合的 `---` 行。
	ErrHeaderUnterminated = errors.New("条目头没有闭合的 --- 行")
	// ErrHeaderJSON 表示头里的 JSON 解不开。
	ErrHeaderJSON = errors.New("条目头的 JSON 解析失败")
	// ErrInvalidEntry 是字段级校验失败（id/kind/title/summary/schema/时间等）。
	ErrInvalidEntry = errors.New("条目字段不合法")
	// ErrPathMismatch 表示文件路径与条目 id 不一致。
	ErrPathMismatch = errors.New("条目 id 与文件路径不一致")
)

// Entry 是一条知识。Header 保留原始字段供详情页逐项显示；下面那些是索引与筛选要用的。
//
// 两者不重复：索引字段来自 Header 的同一份 JSON，只是解成了强类型；一个字段将来改类型时，
// 只需要改索引这一份的解码规则。
type Entry struct {
	ID        string
	Kind      string
	Title     string
	Summary   string
	WhenToUse string
	NotFor    string
	Status    string
	Risk      string
	Stage     []string
	Target    []string
	Tags      []string
	CreatedAt string
	UpdatedAt string
	Header    map[string]any
	Body      string
	Path      string
	Size      int64
	SHA256    string
	ModTime   time.Time
}

// entryHeader 是索引关心的那几个字段。其余字段（kind 专属的那些）留在 Header 里原样显示。
type entryHeader struct {
	Schema    int             `json:"schema"`
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	Title     string          `json:"title"`
	Summary   string          `json:"summary"`
	WhenToUse string          `json:"when_to_use"`
	NotFor    string          `json:"not_for"`
	Status    string          `json:"status"`
	Risk      string          `json:"risk"`
	Stage     []string        `json:"stage"`
	Target    []string        `json:"target"`
	Tags      []string        `json:"tags"`
	CreatedAt string          `json:"created_at"`
	UpdatedAt string          `json:"updated_at"`
	Source    json.RawMessage `json:"source"`
}

// evasionHeader 是「对抗库」专有的两个必填字段。
//
// 它们**不并进 entryHeader**：那两个字段只有这一类用，塞进索引结构会让"entryHeader = 所有
// kind 都有、且要进索引的字段"这条设计说不清。
type evasionHeader struct {
	AppliesTo  string `json:"applies_to"`
	WhyItWorks string `json:"why_it_works"`
}

// ParseEntry 解析一个条目文件的字节。
//
// slashPath 是**相对 KB 根**的路径（形如 `entries/vulnerability/x.md`），只用于两条校验：
// 目录必须与 kind 一致、文件名必须与 slug 一致。id 是权威，路径是形状——两者不一致时以
// "报错"收场，而不是挑一个当真。
func ParseEntry(raw []byte, slashPath string) (*Entry, error) {
	header, body, err := splitHeader(raw)
	if err != nil {
		return nil, err
	}

	// 先解成 map：详情页要显示作者实际写了什么，未知字段也不能丢。
	var anyHeader map[string]any
	if err := json.Unmarshal(header, &anyHeader); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeaderJSON, err)
	}
	var typed entryHeader
	if err := json.Unmarshal(header, &typed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeaderJSON, err)
	}

	kind, slug, err := splitID(typed.ID)
	if err != nil {
		return nil, err
	}
	if typed.Kind == "" {
		return nil, fmt.Errorf("%w: kind 必填", ErrInvalidEntry)
	}
	if typed.Kind != kind {
		return nil, fmt.Errorf("%w: id 前缀 %q 与 kind %q 不一致", ErrInvalidEntry, kind, typed.Kind)
	}
	if err := checkPathMatchesID(slashPath, kind, slug); err != nil {
		return nil, err
	}

	if typed.Schema != EntrySchema {
		return nil, fmt.Errorf("%w: schema=%d，本版本只认识 %d", ErrInvalidEntry, typed.Schema, EntrySchema)
	}
	if err := checkText("title", typed.Title, 1, MaxTitleRunes); err != nil {
		return nil, err
	}
	if err := checkText("summary", typed.Summary, 1, MaxSummaryRunes); err != nil {
		return nil, err
	}
	if err := checkText("when_to_use", typed.WhenToUse, 0, MaxWhenToUseRunes); err != nil {
		return nil, err
	}
	if err := checkText("not_for", typed.NotFor, 0, MaxNotForRunes); err != nil {
		return nil, err
	}

	// 对抗库必须显式写 status：其余 kind 省略 status 是"我在用"，而这一类条目省略就等于把
	// "从资料里抄的、没在真实目标上验证过"冒充成"已验证"。两句话看起来一样，后果差很远。
	if kind == "evasion" && typed.Status == "" {
		return nil, fmt.Errorf("%w: evasion 必须写 status（draft = 还没在真实目标上验证过，"+
			"active = 验证过），不许省略", ErrInvalidEntry)
	}

	status := typed.Status
	if status == "" {
		status = "active"
	}
	if !contains(Statuses, status) {
		return nil, fmt.Errorf("%w: status=%q 不在 %v 里", ErrInvalidEntry, status, Statuses)
	}
	if typed.Risk != "" && !contains(Risks, typed.Risk) {
		return nil, fmt.Errorf("%w: risk=%q 不在 %v 里", ErrInvalidEntry, typed.Risk, Risks)
	}
	// risk 的必填规则曾挂在 kind: tool 上（"跑外部命令必须声明风险"）。tool 搬走后没有哪一类
	// 还以"执行"为核心，所以这条规则随之消失，而不是挂到别的 kind 上——凭空给参考知识要求
	// 一个 risk，只会让每一条都填个占位值。

	// 对抗库多两道必填。这是把"它不许退化成 payload 清单"从一句注释变成机器可查的唯一办法：
	// 只写"这么写就过了"的条目属于字典库（那是值），写得清"为什么能过去"的才是知识。
	if kind == "evasion" {
		var ev evasionHeader
		if err := json.Unmarshal(header, &ev); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrHeaderJSON, err)
		}
		if err := checkEvasionText("applies_to", ev.AppliesTo,
			"什么在拦我，要具体到能当索引键，例如「宝塔 WAF 3.x」「MySQL 5.7 词法」",
			MaxAppliesToRunes); err != nil {
			return nil, err
		}
		if err := checkEvasionText("why_it_works", ev.WhyItWorks,
			"为什么能过去——机制，不是步骤；步骤写正文",
			MaxWhyItWorksRunes); err != nil {
			return nil, err
		}
	}
	if err := checkTime("created_at", typed.CreatedAt, true); err != nil {
		return nil, err
	}
	if err := checkTime("updated_at", typed.UpdatedAt, false); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(raw)
	return &Entry{
		ID:        typed.ID,
		Kind:      kind,
		Title:     typed.Title,
		Summary:   typed.Summary,
		WhenToUse: typed.WhenToUse,
		NotFor:    typed.NotFor,
		Status:    status,
		Risk:      typed.Risk,
		Stage:     typed.Stage,
		Target:    typed.Target,
		Tags:      typed.Tags,
		CreatedAt: typed.CreatedAt,
		UpdatedAt: typed.UpdatedAt,
		Header:    anyHeader,
		Body:      body,
		SHA256:    hex.EncodeToString(sum[:]),
	}, nil
}

// splitHeader 把文件切成头字节与正文字符串。
//
// 头必须从第一行 `---json` 开始（前面允许一个 UTF-8 BOM，编辑器存盘时常会加），到后面某
// 一整行 `---` 结束。行尾接受 LF 与 CRLF：文件是知识，不是这份代码的产物，Windows 上写出来
// 的文件不该因为行尾被拒。
//
// 判定按**整行**比较而不是"找子串"：正文里出现 `---` 是 Markdown 的分隔线，如果按子串找，
// 头会被截在一个正文分隔线之前，JSON 解析随即报出一个与真正原因无关的错。
func splitHeader(raw []byte) ([]byte, string, error) {
	s := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})

	first, rest, ok := nextLine(s)
	if !ok || string(first) != "---json" {
		return nil, "", ErrNoHeader
	}

	offset := 0
	for {
		line, after, ok := nextLine(rest[offset:])
		if !ok {
			return nil, "", ErrHeaderUnterminated
		}
		if string(line) == "---" {
			header := rest[:offset]
			// 去掉头与闭合行之间的最后一个换行：JSON 解器不在乎，但错误信息里的行号会好看些。
			header = bytes.TrimSuffix(header, []byte("\n"))
			header = bytes.TrimSuffix(header, []byte("\r"))
			return header, string(after), nil
		}
		offset += len(rest[offset:]) - len(after)
	}
}

// nextLine 返回第一行（不含行尾）与它之后的内容；没有换行时 ok=false。
func nextLine(s []byte) (line, rest []byte, ok bool) {
	i := bytes.IndexByte(s, '\n')
	if i < 0 {
		return nil, nil, false
	}
	line = s[:i]
	line = bytes.TrimSuffix(line, []byte("\r"))
	return line, s[i+1:], true
}

// splitID 把 `kind/slug` 拆开并校验形状。
//
// slug 的字符集是收窄的：它同时是文件名，也是 MCP 里被引用的字符串。允许空格与大写会让
// "同一个条目的两种写法"变成两个条目。Windows 保留名（con/prn/aux/nul/com1…）也挡掉：
// 在这些名字上建文件，Windows 会把它变成设备而不是文件，症状离原因很远。
func splitID(id string) (string, string, error) {
	i := strings.Index(id, "/")
	if i <= 0 || i == len(id)-1 {
		return "", "", fmt.Errorf("%w: id=%q 必须是 <kind>/<slug>", ErrInvalidEntry, id)
	}
	kind, slug := id[:i], id[i+1:]
	if !contains(Kinds, kind) {
		// 用 Kinds 拼出合法集合而不是写死数字：少写一个 kind 之后，错误信息会立刻变成一句
		// 好查的话（"不是 [dictionary fingerprint …] 之一"），而"不是六类之一"永远是错的。
		return "", "", fmt.Errorf("%w: id 前缀 %q 不是 %v 之一", ErrInvalidEntry, kind, Kinds)
	}
	if strings.Contains(slug, "/") {
		return "", "", fmt.Errorf("%w: slug 里不能再有 /（%q）", ErrInvalidEntry, slug)
	}
	if len(slug) < 2 || len(slug) > 64 {
		return "", "", fmt.Errorf("%w: slug 长度必须在 2..64（%q）", ErrInvalidEntry, slug)
	}
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		ok := c == '-' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !ok {
			return "", "", fmt.Errorf("%w: slug 只允许小写字母、数字与短横线（%q）", ErrInvalidEntry, slug)
		}
	}
	if (slug[0] == '-') || (slug[len(slug)-1] == '-') {
		return "", "", fmt.Errorf("%w: slug 不能以短横线开头或结尾（%q）", ErrInvalidEntry, slug)
	}
	if isWindowsReserved(slug) {
		return "", "", fmt.Errorf("%w: slug %q 是 Windows 保留名，改成别的（例如加一个短横线）", ErrInvalidEntry, slug)
	}
	return kind, slug, nil
}

func isWindowsReserved(slug string) bool {
	base := slug
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7",
		"com8", "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9":
		return true
	}
	return false
}

// checkPathMatchesID 校验 `entries/<kind>/<slug>.md` 与 id 一致。
func checkPathMatchesID(slashPath, kind, slug string) error {
	p := filepath.ToSlash(slashPath)
	if !strings.HasPrefix(p, "entries/") {
		return fmt.Errorf("%w: 条目必须放在 entries/ 下（%s）", ErrPathMismatch, p)
	}
	want := "entries/" + kind + "/" + slug + ".md"
	if p != want {
		return fmt.Errorf("%w: 文件在 %s，按 id 应当是 %s", ErrPathMismatch, p, want)
	}
	return nil
}

func checkText(field, s string, min, max int) error {
	if utf8.RuneCountInString(s) < min {
		return fmt.Errorf("%w: %s 不能为空", ErrInvalidEntry, field)
	}
	if n := utf8.RuneCountInString(s); n > max {
		return fmt.Errorf("%w: %s 有 %d 个字符，上限 %d", ErrInvalidEntry, field, n, max)
	}
	return nil
}

// checkEvasionText 与 checkText 的差别只在"空着的时候"：这两个字段是对抗库存在的理由，
// 空着要连带说出它该写什么，而不是一句通用的"不能为空"——写条目的人多半正卡在这一步。
func checkEvasionText(field, s, hint string, max int) error {
	if strings.TrimSpace(s) == "" {
		return fmt.Errorf("%w: evasion 必须写 %s（%s）", ErrInvalidEntry, field, hint)
	}
	return checkText(field, s, 0, max)
}

func checkTime(field, s string, required bool) error {
	if s == "" {
		if required {
			return fmt.Errorf("%w: %s 必填（RFC3339）", ErrInvalidEntry, field)
		}
		return nil
	}
	if _, err := time.Parse(time.RFC3339, s); err != nil {
		return fmt.Errorf("%w: %s=%q 不是 RFC3339 时间: %v", ErrInvalidEntry, field, s, err)
	}
	return nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// EffectiveUpdatedAt 是"条目最后一次变"的时间：头里写的与文件 mtime 取较晚的那个。
//
// 两者都可能更新：作者改了正文却没改 updated_at（M 时间变了），或者用工具导出一批文件
// 后把时间写了进去、mtime 是拷贝时间。取较晚的那个，两种都不会显示成"很久没更新"。
func (e *Entry) EffectiveUpdatedAt() time.Time {
	var t time.Time
	if e.UpdatedAt != "" {
		if parsed, err := time.Parse(time.RFC3339, e.UpdatedAt); err == nil {
			t = parsed
		}
	}
	if e.ModTime.After(t) {
		return e.ModTime
	}
	return t
}

// SortEntries 是列表的稳定全序：置顶（header.pinned）在前，其次 updated_at 降序，最后 id 升序。
//
// 用 id 兜底而不是依赖 map 顺序：同一天更新的两条知识不能因为遍历顺序不同而换位置，
// 否则截图与"我上次看到它在第三条"都会漂。
func SortEntries(entries []*Entry) {
	sort.SliceStable(entries, func(i, j int) bool {
		pi, pj := pinnedOf(entries[i]), pinnedOf(entries[j])
		if pi != pj {
			return pi
		}
		ti, tj := entries[i].EffectiveUpdatedAt(), entries[j].EffectiveUpdatedAt()
		if !ti.Equal(tj) {
			return ti.After(tj)
		}
		return entries[i].ID < entries[j].ID
	})
}

func pinnedOf(e *Entry) bool {
	v, ok := e.Header["pinned"]
	if !ok {
		return false
	}
	b, ok := v.(bool)
	return ok && b
}

// StringField 读头里的一个字符串字段（详情页显示 kind 专属字段时用）。
func (e *Entry) StringField(name string) string {
	v, ok := e.Header[name]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}
