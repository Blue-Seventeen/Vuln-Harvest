// 本文件是**分类的封闭词表**（spec §17.5 R）。
//
// # 为什么封闭
//
// 用户 2026-11-21 选了这一条：分类回答"这个值是什么"，标签回答"怎么用它 / 有什么特别"。
// 分类因此必须是一个**小而稳定**的集合，像类型系统；标签才是开放、随手加的。
//
// 开放分类的实际后果是会长出近义词：同一个概念在两处各长一个名字（`网站路径` 与 `后台路径`、
// `弱口令` 与 `弱口令字典`），于是"筛选"这件事不再可信——你要找路径类的值，得记得同时勾两个
// 下拉框。这不是洁癖问题，是筛选用不了。
//
// # 判定轴
//
// 一个分类 = **一种消费工具 + 一种"成功"的判据**。
//
//	/admin 交给 dirsearch，成功 = 返回 200/301/403
//	admin  交给 hydra，成功 = 该账号存在
//
// 判据不同就必须是两个分类；判据相同就该合并。这条把"要不要细分"从口味问题变成可验证问题。
//
// # 为什么"凭据 · 默认"单列
//
// 它一个值里含**两个字段**（`admin:admin`）。丢进"凭据 · 密码"，hydra 会把整串当成一个密码
// 去试，永远不中。这是唯一一个"判据相同但形态不同、必须分开"的情况。
package kb

import (
	"fmt"
	"sort"
	"strings"
)

// DictionaryCategories 是分类的封闭词表，**顺序即界面里的显示顺序**。
//
// 顺序照使用的先后排：先找得到（路径/参数/子域/扩展名），再进得去（三种凭据），最后打得穿
// （攻击载荷）。这不是字母序，是作业顺序。
var DictionaryCategories = []string{
	"接口路径",
	"接口参数",
	"子域名",
	"文件扩展名",
	"凭据 · 账号",
	"凭据 · 密码",
	"凭据 · 默认",
	"攻击载荷",
}

// PathCategoryName 是"值是接口路径"的分类名（spec §17.5 Q）。
//
// 只有一个名字。曾经为了兼容旧词而同时认两个，用户判定"系统还没发布，不用维护双线"。
const PathCategoryName = "接口路径"

// CredentialPairCategoryName 是"值是成对凭据"的分类名（一个值里含账号与口令两个字段）。
const CredentialPairCategoryName = "凭据 · 默认"

// IsPathCategory 判断一个分类名是不是"接口路径"。
func IsPathCategory(name string) bool {
	return strings.TrimSpace(name) == PathCategoryName
}

// IsKnownCategory 判断一个名字在不在封闭词表里。
func IsKnownCategory(name string) bool {
	n := strings.TrimSpace(name)
	for _, c := range DictionaryCategories {
		if c == n {
			return true
		}
	}
	return false
}

// CategoriesHavePath 判断一组分类里有没有"接口路径"。
func CategoriesHavePath(categories []string) bool {
	for _, c := range categories {
		if IsPathCategory(c) {
			return true
		}
	}
	return false
}

// ValidateCategories 检查一批分类名是否都合法。
//
// 空列表是合法的（值可以没有分类）。名字照原样比较：`凭据·账号`（没有空格）不算
// `凭据 · 账号`，因为它会被当成第三类新词建进去——那正是封闭词表要防的事。错误信息里列出
// 合法取值，让调用方一眼能改对，而不是猜。
func ValidateCategories(categories []string) error {
	var bad []string
	for _, c := range categories {
		if strings.TrimSpace(c) == "" {
			continue
		}
		if !IsKnownCategory(c) {
			bad = append(bad, c)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	return &DictInvalidError{Msg: fmt.Sprintf(
		"分类不在词表里：%s。可用分类只有 %d 个：%s（分类是封闭词表，标签才是随手加的）",
		strings.Join(bad, "、"), len(DictionaryCategories), strings.Join(DictionaryCategories, "、"))}
}

// CanonicalCategories 把一批分类名规范成词表里的写法（去空白、按词表顺序去重）。
//
// 按**词表顺序**而不是用户输入顺序输出：同一个值的分类在页面、导出、接口里始终是同一个次序，
// 否则两个值看起来"分类不一样"，只是勾选顺序不同。
func CanonicalCategories(categories []string) []string {
	want := make(map[string]bool, len(categories))
	for _, c := range categories {
		n := strings.TrimSpace(c)
		if n != "" {
			want[n] = true
		}
	}
	out := make([]string, 0, len(want))
	for _, c := range DictionaryCategories {
		if want[c] {
			out = append(out, c)
		}
	}
	// 词表外的名字理论上到不了这里（ValidateCategories 会先拒绝），但导出/旧数据可能带进来；
	// 排在最后而不是丢掉，丢掉等于静默改数据。
	var extra []string
	for c := range want {
		if !IsKnownCategory(c) {
			extra = append(extra, c)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}
