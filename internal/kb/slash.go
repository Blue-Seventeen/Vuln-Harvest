// 本文件是「路径类值不带前导斜杠」这条规则（spec §17.5 Q）。
//
// # 规则
//
// 如果一批值被归到**路径**（接口路径）分类，那么这批值里不允许以 `/` 开头；以 `/` 开头的，
// 去掉开头的斜杠之后才入库：
//
//	/admin        → admin
//	/admin/upload → admin/upload
//	//admin       → admin
//	/admin/       → admin/      （只去掉**前导**斜杠，尾斜杠保留：目录与文件是两个请求）
//
// # 为什么
//
// 斜杠在工具里属于 **URL 模板**，不属于词：
//
//	ffuf      -u http://host/FUZZ  + admin  → http://host/admin    ✔
//	ffuf      -u http://host/FUZZ  + /admin → http://host//admin   ✘
//	dirsearch -u http://host       + admin  → http://host/admin    ✔
//
// 词里再带一个就是 `//`，而 `//admin` 在部分服务器上是另一个东西（甚至是绕过技巧），结果
// 不可预期。原始手册的例子里 `robots.txt` 也是不带斜杠的。
//
// 更要紧的是：混着写会让**同一个词在池里存成两行**（`/admin` 与 `admin`），各自占一份权重与
// 重复计数，而单池的前提是"一个词一行"。
//
// # 这不是"归一化"
//
// 项目的原则是只动文件容器、不动值（首尾空格都算 payload 的一部分）。这里是**例外**，所以：
//   - 只在作者显式把这个值归到路径类时才做，不是全局猜测；
//   - 每一处改动都在预览里逐条列出来（预演时就能看见），不做静默修改；
//   - 去掉之后变成空值的（`/`、`///`）**拒绝**，不猜也不丢。
package kb

import (
	"fmt"
	"strings"
)

// PathCategoryNames 是"值是接口路径"的分类名。
//
// 有两个名字是因为 `网站路径` 是 v6 之前积下来的旧词，而 `路径` 是新词表里的名字
// （spec §17.5 R）。同时认这两个，是为了让规则在整理词表之前就能正确工作——否则一次
// 导入会因"旧词还没改"而漏掉。两个名字在同一个常量里，也说明了它们是同一件事的两种写法。
var PathCategoryNames = []string{"路径", "网站路径"}

// IsPathCategory 判断一个分类名是不是"路径"类。
func IsPathCategory(name string) bool {
	n := strings.TrimSpace(name)
	for _, p := range PathCategoryNames {
		if n == p {
			return true
		}
	}
	return false
}

// CategoriesHavePath 判断一组分类里有没有路径类。
func CategoriesHavePath(categories []string) bool {
	for _, c := range categories {
		if IsPathCategory(c) {
			return true
		}
	}
	return false
}

// SlashChange 是一处"去掉前导斜杠"的改动，给预览逐条显示。
type SlashChange struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Removed 是这次去掉了几个斜杠（`//admin` 是 2）。>1 时值得让作者看一眼：连写两个斜杠
	// 有时是有意的绕过写法，被规则吃掉这件事本身应该显眼。
	Removed int `json:"removed"`
}

// PathSlashReport 是"这条规则对这批值做了什么"。
//
// 它的存在本身就是要求：规则会改值，所以必须**看得见**改了什么、改了几个。一个只报总数的
// 报告不足以让人核对，所以保留前若干条明细。
type PathSlashReport struct {
	// Applied 表示这次导入的分类里有路径类（规则被**考虑过**）。
	//
	// 它与 Changed 分开，因为"没考虑"和"考虑了但无需改"是两件事：前者说明这批值不会被
	// 规范化，后者说明它们已经是规范形状。只用一个数字会让两者看起来一样。
	Applied bool `json:"applied"`
	// Changed 是被改动的值个数（去重后的值条数，不是文件行数）。
	Changed int `json:"changed"`
	// Merged 是"改动之后撞成同一个值"的组数。>0 说明这批文件里既有 `/admin` 又有 `admin`。
	Merged int `json:"merged"`
	// Changes 是前 MaxSlashReportChanges 条明细；Truncated 表示还有更多没列。
	Changes   []SlashChange `json:"changes"`
	Truncated bool          `json:"truncated"`
}

// MaxSlashReportChanges 是报告里最多列几条明细。
//
// 20 这个数是照预览里"前几个值"的先例：够核对规则行为，又不至于让一份几万行的文件把响应
// 撑大。超过的部分用 Truncated 明确说明"还有更多"，而不是悄悄截断。
const MaxSlashReportChanges = 20

// ErrPathValueEmpty 表示"去掉前导斜杠之后这个值变成空的"。
//
// 典型是值 `/`（以及 `///`）。它不是"没什么可做的"：路径类的空值没有意义（空行在解析阶段就
// 被丢掉了，到不了这里），所以这是一个**明确的拒绝**，而不是丢弃或保留原样。
var ErrPathValueEmpty = fmt.Errorf("kb: 路径类的值去掉前导斜杠之后不能是空")

// StripLeadingSlashes 去掉值开头所有的 `/`，返回结果与去掉的个数。
//
// 只认 **ASCII 正斜杠**：反斜杠在某些工具里另有所指（Windows 路径、某些注入载荷），不在这条
// 规则的处置范围内。全角的 `／` 同样不动——它是值的一部分，改了就是改 payload。
func StripLeadingSlashes(v string) (string, int) {
	n := 0
	for n < len(v) && v[n] == '/' {
		n++
	}
	return v[n:], n
}

// applyPathSlashRule 对一批值应用路径规则。
//
// values 是文件顺序、去重后的值列表；occurrences 是"每个值在这份文件里出现几次"。规则会
// 让两条不同的值变成同一条（`/admin` 与 `admin`），所以这两者必须**一起**处理：合并之后
// occurrences 相加（它们确实是同一个目标被写了三次），位置取第一次出现的那个。
//
// 返回的顺序仍是文件顺序：导出与"原始顺序"排序都依赖它，重排会让一次导入看起来像动了别的值。
func applyPathSlashRule(values []string, occurrences map[string]int) (
	out []string, outOcc map[string]int, report PathSlashReport, err error,
) {
	report.Applied = true
	report.Changes = []SlashChange{}

	if occurrences == nil {
		occurrences = make(map[string]int, len(values))
	}
	seen := make(map[string]bool, len(values))
	sources := make(map[string]int, len(values)) // 一个目标值由几条原值合并而来
	outOcc = make(map[string]int, len(values))

	for _, v := range values {
		stripped, removed := StripLeadingSlashes(v)
		if removed == 0 {
			stripped = v
		} else {
			if stripped == "" {
				return nil, nil, report, fmt.Errorf("%w（原来的值是 %q）", ErrPathValueEmpty, v)
			}
			report.Changed++
			if len(report.Changes) < MaxSlashReportChanges {
				report.Changes = append(report.Changes, SlashChange{From: v, To: stripped, Removed: removed})
			} else {
				report.Truncated = true
			}
		}

		hits := occurrences[v]
		if hits <= 0 {
			hits = 1
		}
		sources[stripped]++
		outOcc[stripped] += hits
		if seen[stripped] {
			continue // 撞车：/admin 与 admin 是同一个目标，计数已经加上去了
		}
		seen[stripped] = true
		out = append(out, stripped)
	}

	// 组数单独数：三条原值撞成一个目标只该报"1 组"，而不是"撞了 2 次"。
	for _, n := range sources {
		if n > 1 {
			report.Merged++
		}
	}
	return out, outOcc, report, nil
}
