// 本文件守的是**知识详情页显示的字段**，不是它的数据。
//
// 起因是一个真实漂移：spec 把字典的 `values_sha256` 删掉了（对账比的是文件当前内容，不是头里
// 的哈希），`metadata_file` 更是整套 values.meta.jsonl 方案一起没了，但 kbHeaderOrder 里还留着
// 它们。后果很具体——详情页会把这两个字段排在"字典专属字段"里，读者据此以为它们是现行字段，
// 于是**照着页面去写条目文件**，写出两个谁也不读的字段。当时没有任何测试会红。
//
// 判据的选择：只做**单向**（页面顺序 ⊆ spec 声明的字段）。反向（spec 有的字段必须出现在顺序里）
// 不做，因为 kbHeaderOrder 只决定顺序，没列进顺序的字段仍然会以"未知字段"渲染在最后——少排一个
// 只是顺序不好看，多排一个才是"宣传一个不存在的字段"。
package httpapi

import (
	"strings"
	"testing"
)

// kbSpecEnvelope 是 spec §2 的通用信封字段（六个 kind 同名字段）。
//
// 这张表**手写**，不与被测代码共享：如果它从 kbHeaderOrder 里生成，"字段有没有多"就成了
// 自己跟自己比，永远相等。
var kbSpecEnvelope = []string{
	"schema", "id", "kind", "title", "summary", "when_to_use", "not_for",
	"stage", "target", "tags", "source", "status", "risk",
	"created_at", "updated_at", "pinned",
}

// kbSpecKindFields 是 spec §3–§8 各 kind 的专属字段，**逐节抄下来**（含 “ `a` / `b` / `c` “
// 这种合写行里的每一个名字；第一版漏了合写行，把 cwe/owasp/exp_level/outputs 误判成"代码多出来的"，
// 而它们确实在 spec 里）。
//
// dictionary 一栏不含 `associated_id`：它是 dict_association 表的列，不是条目头字段。
var kbSpecKindFields = map[string][]string{
	"dictionary": {"values_file", "values_version", "categories",
		"source_sha256", "source_encoding", "source_line_terminator"},
	"fingerprint":   {"product_id", "match", "weight", "version_extract", "notes"},
	"vulnerability": {"layer", "parent_id", "class_key", "product_id", "version_constraints", "patch_status", "patch_status_as_of", "source_vuln_id", "cve", "cwe", "owasp", "advisory_urls", "severity_default", "severity_rule", "poc_level", "exp_level", "checks", "report", "overrides", "notes"},
	"skill":         {"prerequisites", "inputs", "outputs", "tool_refs", "vuln_refs", "success_criteria", "failure_modes"},
	"playbook":      {"entry_node", "nodes", "edges", "success_criteria"},
	"tool":          {"tool_key", "command_argv", "args", "stdout_kind", "notes"},
}

// kbAllKinds 是 spec §1 定的六个 kind。多一个少一个都会让下面几条守卫漏掉一整个书架。
var kbAllKinds = []string{"dictionary", "fingerprint", "vulnerability", "skill", "playbook", "tool"}

// TestKbHeaderOrderAdvertisesOnlySpecFields 钉住"页面不会宣传 spec 里不存在的字段"。
//
// 这条能抓住的实际后果：读者照着页面写条目文件，写进一个谁也不读的字段；更糟的是写进一个
// **曾经有过、后来语义变了**的字段（比如头部哈希），然后以为自己在做对账。
func TestKbHeaderOrderAdvertisesOnlySpecFields(t *testing.T) {
	for _, kind := range kbAllKinds {
		specFields, ok := kbSpecKindFields[kind]
		if !ok {
			t.Fatalf("%s: 没有在 kbSpecKindFields 里声明 spec 字段，这条守卫对它就是空话", kind)
		}
		allowed := map[string]bool{}
		for _, f := range kbSpecEnvelope {
			allowed[f] = true
		}
		for _, f := range specFields {
			allowed[f] = true
		}
		for _, got := range kbHeaderOrder(kind) {
			if !allowed[got] {
				t.Errorf("%s: 详情页会把 %q 排在专属字段里，但 spec 没有声明它。"+
					"读者会照着页面写条目文件，写出一个谁也不读的字段", kind, got)
			}
		}
	}
}

// TestKbSpecFieldsAllHaveLabels 钉住"spec 里的每个字段都有中文标签"。
//
// 反面是：字段有值、没有标签，页面就把 `values_file` 这种名字端给读者。这条覆盖 spec 里
// **全部**字段，包括没排进 kbHeaderOrder 的那些（它们会以未知字段渲染在最后）。
func TestKbSpecFieldsAllHaveLabels(t *testing.T) {
	for _, kind := range kbAllKinds {
		for _, key := range append(append([]string{}, kbSpecEnvelope...), kbSpecKindFields[kind]...) {
			label := kbFieldLabel(key)
			if label == key {
				t.Errorf("%s: 字段 %q 没有中文标签（页面会显示英文 key）", kind, key)
			}
			if strings.TrimSpace(label) == "" {
				t.Errorf("%s: 字段 %q 的标签是空白", kind, key)
			}
		}
	}
}

// TestKbEnvelopeComesFirst 钉住"信封字段在专属字段之前"。
//
// 这是页面上可见的分组依据，不是审美偏好：详情页第一节是"这条知识是什么"（所有 kind 同形），
// 第二节才是"这一类特有的字段"。交叉出现时读者看不出哪里是分组边界。
func TestKbEnvelopeComesFirst(t *testing.T) {
	isEnvelope := map[string]bool{}
	for _, f := range kbSpecEnvelope {
		isEnvelope[f] = true
	}
	for _, kind := range kbAllKinds {
		seenSpecific := false
		for _, f := range kbHeaderOrder(kind) {
			if isEnvelope[f] {
				if seenSpecific {
					t.Errorf("%s: 信封字段 %q 出现在专属字段之后（页面按这个顺序分组）", kind, f)
				}
				continue
			}
			seenSpecific = true
		}
	}
}

// TestKbRemovedDictionaryFieldsAreNotAdvertised 钉住"已删掉的字典字段不会回到详情页"。
//
// 这几个的来历各不相同，但都是**曾经存在、现在不存在**的字段：
//   - values_sha256：不进条目头了（对账比的是文件当前内容）；
//   - values_count / values_imported_at：同上，库自己就是记录；
//   - metadata_file / metadata_sha256：values.meta.jsonl 那套值级元数据的方案整个没了。
//
// 它们仍然保留中文标签（有人手写过就显示中文而不是英文 key），但**不许**出现在显示顺序里——
// 显示顺序是"这个 kind 的现行字段"的声明。
func TestKbRemovedDictionaryFieldsAreNotAdvertised(t *testing.T) {
	removed := []string{"values_sha256", "values_count", "values_imported_at",
		"metadata_file", "metadata_sha256"}
	order := kbHeaderOrder("dictionary")
	for _, f := range removed {
		for _, got := range order {
			if got == f {
				t.Errorf("字典的显示顺序里还有已删字段 %q：它会以一个现行字段的样子出现在详情页", f)
			}
		}
	}
}
