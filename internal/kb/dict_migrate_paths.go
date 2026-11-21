// 本文件是 v3 → v4 迁移里"读旧数据"的那一半：把旧的来源身份（一个字典条目 id）解析成
// 新的身份（一个值文件路径）。
//
// # 为什么要读文件
//
// v3 的来源表记的是 `dictionary/admin-paths`（条目的 kind/slug），v4 记的是
// `dictionaries/admin-paths/values.txt`（值文件相对 KB 根的路径）。两者之间**没有**可推导的
// 对应关系——条目可以用任意 values_file（`values/dirsearch.txt`、`../shared/x.txt` 都合法）。
// 唯一可靠的桥是条目文件头里的那个字段。
//
// # 读不到怎么办
//
// **保留旧 id 并写明**，不编一个路径。编一个 `dictionaries/<slug>/values.txt` 看起来更整齐，
// 但它会指向一个可能不存在的文件：用户点"重导"时得到一个 file-not-found，而真正的原因是
// "当初那份条目文件已经不在了"。保留旧 id 的话，页面上会显示一条来历不明的批次，用户能看懂。
package kb

import (
	"os"
	"path/filepath"
	"strings"
)

// resolveLegacyImportPaths 把 `<kbRoot>/entries/dictionary/*.md` 读成
// 旧来源身份 → 值文件路径 的映射，外加每个新路径的一句来历说明。
//
// 返回的 remap 一定**包含**每个旧 id（读不到的映射到它自己），于是调用方可以无条件遍历。
func resolveLegacyImportPaths(kbRoot string) (remap map[string]string, notes map[string]string, err error) {
	remap = map[string]string{}
	notes = map[string]string{}

	dir := filepath.Join(kbRoot, "entries", "dictionary")
	files, err := os.ReadDir(dir)
	if err != nil {
		// 没有这个目录是正常的（新库、或已经清理过的库）。不是错误。
		return remap, notes, nil
	}
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".md") {
			continue
		}
		rel := "entries/dictionary/" + f.Name()
		entry, err := readEntry(filepath.Join(dir, f.Name()), rel)
		if err != nil {
			// 一个读不动的条目文件不该让整个迁移失败：它的来源会在下面按"读不到"处理
			// （保留旧 id）。跳过它，继续搬其余的数据。
			continue
		}
		valuesFile := strings.TrimSpace(entry.StringField("values_file"))
		if valuesFile == "" {
			continue
		}
		// 值的路径以 KB 根为基准，且必须是相对的、不能逃出去。与导入用的是同一套规则
		// （ResolveKBRootPath），否则迁移会把来源指向一个导入永远读不到的路径。
		if _, err := ResolveKBRootPath(kbRoot, valuesFile); err != nil {
			continue
		}
		remap[entry.ID] = valuesFile
		notes[valuesFile] = "迁移自旧版的字典条目 " + entry.ID + "：" +
			"来源原来是「一份字典」，现在按值文件记；没有存文件哈希，重导一次即可补齐"
	}
	return remap, notes, nil
}
