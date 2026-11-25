// 本文件是**知识中心页面的源码级守卫**：它钉住"这一页是真的"——五个书架、二级目录、筛选、
// 列表、详情都在，而且没有假按钮、没有手抄的数字、没有把导入知识渲染成 HTML 的注入面。
//
// 为什么要有这么一组"读源码"的测试：知识中心从一张"诚实空态"页变成了两层真页面（/kb 总览 +
// /kb/<kind> 五个书架），而页面的形状容易在后续改动里悄悄退化（少一个书架、多一个 disabled
// 按钮、把正文塞进 innerHTML）。浏览器实测由 scripts/ui-audit.mjs 负责；这里只保证"源码里
// 不存在那几种已知的错误形状"。
package httpapi

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/kb"
)

// kbShelves 是五个书架的 id 与名字，与 app.js 的 KB_SHELVES 一致。
//
// **技能库不在这里**：技能是 Agent 的概念，它在模型管理下面的 Skills（见 sectionPages 的
// /models/skills）。**工具库也不在这里**：它是文件本体，搬去了资源中心「附件资源」
// （2026-11-25）。少一个书架、或多一个，这条守卫都要红。
var kbShelves = []struct{ id, label string }{
	{"dictionary", "字典库"},
	{"fingerprint", "指纹库"},
	{"vulnerability", "漏洞库"},
	{"evasion", "对抗库"},
	{"playbook", "流程库"},
}

// kbBootBlock 取出 app.js 里 bootKb 的源码片段（到下一页的注释边界为止）。
func kbBootBlock(t *testing.T, js string) string {
	t.Helper()
	start := strings.Index(js, "async function bootKb")
	if start < 0 {
		t.Fatal("app.js 里没有 bootKb：知识中心页的逻辑不见了")
	}
	end := strings.Index(js[start:], "// ---------------------------------------------------------------- 页面：为什么文本框")
	if end < 0 {
		t.Fatal("找不到 bootKb 的结束边界：下面的检查会读错范围")
	}
	return js[start : start+end]
}

// arrayIds 从 app.js 里解出某个数组常量的第一列（形如 const X = [ ['id', '名字', …], … ]）。
//
// 为什么要解源码而不是抄一份清单：这条用例的全部意义是"两份清单不许漂开"，而抄一份到自己
// 这边的清单在漂开时仍然是绿的。
func arrayIds(t *testing.T, js, constName string) []string {
	t.Helper()
	start := strings.Index(js, "const "+constName+" = [")
	if start < 0 {
		t.Fatalf("app.js 里没有 %s：这条守卫失去了比对的一方", constName)
	}
	end := strings.Index(js[start:], "\n];")
	if end < 0 {
		t.Fatalf("找不到 %s 的结束边界：下面的检查会读错范围", constName)
	}
	block := js[start : start+end]
	var ids []string
	for _, m := range regexp.MustCompile(`\['([a-z][a-z0-9]*)',`).FindAllStringSubmatch(block, -1) {
		ids = append(ids, m[1])
	}
	return ids
}

// TestShelfTablesMatchTheImplementationExactly 钉住"多一点、少一点都不行"。
//
// 这一条补的是前两条留下的缺口：那两条都只查"该有的在"，用的是本文件手写的清单。手写清单里
// 少一项时，它自己也是那么少——于是 app.js 里**多出一个书架**（指向一个 404 地址）或**多出
// 一个分区**，两条都会绿。故障注入实测确认过：把 tool 塞回 KB_SHELVES，当时的两条守卫全绿。
//
// 判据是**集合相等**，而且是跟实现里的那份清单比（kb.Kinds），不是跟手写表比：
//
//	app.js 的 KB_SHELVES  ==  kb.Kinds（顺序也要一致：顺序就是左栏的次序）
//	app.js 的 RESOURCE_SECTIONS 的每个 id  ==  sectionPages 里 /resources/ 开头的每个地址
func TestShelfTablesMatchTheImplementationExactly(t *testing.T) {
	js := pageSources(t)["app.js"]

	got := arrayIds(t, js, "KB_SHELVES")
	if strings.Join(got, ",") != strings.Join(kb.Kinds, ",") {
		t.Errorf("app.js 的 KB_SHELVES = %v，kb.Kinds = %v：两边必须一一对应且同序",
			got, kb.Kinds)
	}

	// 资源中心：三个分区必须与 sectionPages 里 /resources/ 的地址逐一对应。
	var want []string
	for path := range sectionPages {
		if strings.HasPrefix(path, "/resources/") {
			want = append(want, strings.TrimPrefix(path, "/resources/"))
		}
	}
	sort.Strings(want)
	gotRes := arrayIds(t, js, "RESOURCE_SECTIONS")
	sort.Strings(gotRes)
	if strings.Join(gotRes, ",") != strings.Join(want, ",") {
		t.Errorf("app.js 的 RESOURCE_SECTIONS = %v，sectionPages 的 /resources/ = %v：两边必须一一对应",
			gotRes, want)
	}
}

// TestKbShelvesAreTheirOwnURLs 钉住"每个库是一个地址"。
//
// 这是用户直接提的那个要求：知识中心左侧要有二级目录，每个库单独成一项。判据不是"页面上有
// 几个可点的东西"，而是 **sectionPages 里真的有这些地址**且都由 kb.html 承载、app.js 的
// 二级目录表与之一一对应。把库塞回 /kb?kind=… 会让这条测试红。
func TestKbShelvesAreTheirOwnURLs(t *testing.T) {
	kbSection := map[string]string{}
	for path, name := range sectionPages {
		if strings.HasPrefix(path, "/kb/") {
			kbSection[path] = name
		}
	}
	if len(kbSection) != len(kbShelves) {
		t.Fatalf("sectionPages 声明了 %d 个书架地址，want %d", len(kbSection), len(kbShelves))
	}
	pages := pageSources(t)
	js := pages["app.js"]

	for _, shelf := range kbShelves {
		url := "/kb/" + shelf.id
		if name, ok := sectionPages[url]; !ok {
			t.Errorf("sectionPages 没有 %s：每个库都该有自己的地址", url)
		} else if name != "kb.html" {
			t.Errorf("%s 用的是 %s：书架应当共用一份页面文件，否则同一份布局有多个副本可漂", url, name)
		}
		if !strings.Contains(js, "'"+shelf.id+"', '"+shelf.label+"'") {
			t.Errorf("app.js 的 KB_SHELVES 里没有 %s（%s）", shelf.id, shelf.label)
		}
	}
	// 每个书架的地址必须真的进了 pageFiles（守卫与路由共用一份清单）。
	for _, shelf := range kbShelves {
		if _, ok := pageFiles["/kb/"+shelf.id]; !ok {
			t.Errorf("pageFiles 里没有 /kb/%s：新页面不会自动进入页面守卫", shelf.id)
		}
	}
	// 总览仍在 /kb 上（不是 /kb/all 之类）。
	if sectionPages["/kb"] != "" {
		t.Error("/kb 不该在 sectionPages 里：它由 globalPages 承载，是这一层的落点")
	}
	// 技能已经搬走：它既不该再是书架地址，也不该再是知识条目。
	//
	// 这里查的是**真的** kb.Kinds，不是本文件手写的书架表：手写表少写一项时它自己也是那么少，
	// 一条"我的表里没有 skill"的断言永远为真。要抓住"kb 仍然接受 skill 条目"这件事，只能看
	// 实现里那份清单。
	if _, ok := sectionPages["/kb/skill"]; ok {
		t.Error("/kb/skill 不该存在：技能属于 Agent，它在 /models/skills")
	}
	for _, kind := range kb.Kinds {
		if kind == "skill" {
			t.Error("kb.Kinds 里还有 skill：知识中心不再收指令类条目")
		}
	}
}

// TestModelSectionsAreTheirOwnURLs 钉住模型管理的四个分区各有地址，且共用 models.html。
//
// 与知识中心同一条规则：分区是"我在哪"，不是筛选器状态；四个地址共用一份页面文件，
// 否则同一份布局有四个副本可漂。
func TestModelSectionsAreTheirOwnURLs(t *testing.T) {
	js := pageSources(t)["app.js"]
	want := []struct{ id, path string }{
		{"presets", "/models/presets"},
		{"mcp", "/models/mcp"},
		{"skills", "/models/skills"},
		{"providers", "/models/providers"},
	}
	modelSection := 0
	for path, name := range sectionPages {
		if !strings.HasPrefix(path, "/models/") {
			continue
		}
		modelSection++
		if name != "models.html" {
			t.Errorf("%s 用的是 %s：四个分区应当共用 models.html", path, name)
		}
	}
	if modelSection != len(want) {
		t.Fatalf("sectionPages 声明了 %d 个模型分区，want %d", modelSection, len(want))
	}
	for _, s := range want {
		if _, ok := sectionPages[s.path]; !ok {
			t.Errorf("sectionPages 没有 %s", s.path)
		}
		if _, ok := pageFiles[s.path]; !ok {
			t.Errorf("pageFiles 里没有 %s：新页面不会自动进入页面守卫", s.path)
		}
		if !strings.Contains(js, "'"+s.id+"'") {
			t.Errorf("app.js 的 MODEL_SECTIONS 里没有 %s", s.id)
		}
	}
	if _, ok := sectionPages["/models"]; ok {
		t.Error("/models 不该在 sectionPages 里：它由 globalPages 承载，是这一层的落点")
	}
}

// TestEverySectionPageHasAGlobalParent 钉住"子页的父地址是一个真实全局页"。
//
// 一个父页不存在的子页是点不进去的死页：路由能把它写出来，左栏却永远没有入口，而页面守卫
// 只会说"这一页存在"。这条检查很便宜，但它挡的正是新加一个区时最容易漏的一步。
func TestEverySectionPageHasAGlobalParent(t *testing.T) {
	for path := range sectionPages {
		parent := path[:strings.LastIndex(path, "/")]
		if _, ok := globalPages[parent]; !ok {
			t.Errorf("子页 %s 的父地址 %s 不在 globalPages 里：它没有入口", path, parent)
		}
	}
	for path := range sectionPages {
		if strings.Count(path, "/") != 2 {
			t.Errorf("子页 %s 不是两层地址：sectionPages 只描述「父/子」这一层", path)
		}
	}
}

// TestRailSecondLevelIsSharedBetweenAreas 钉住"二级目录是共用的机制，不是知识中心的特例"。
//
// 上一版 renderRail 里写的是 `if (page.path === '/kb' && kbSectionActive())`。加第二个区时
// 那种写法要再抄一条 if，而抄出来的第二条迟早与第一条不一样（忘了认尾斜杠、忘了 aria-current）。
// 判据：renderRail 走 subListFor，且源码里不再有对 /kb 的特判；两个区都在 SECTION_GROUPS 里。
func TestRailSecondLevelIsSharedBetweenAreas(t *testing.T) {
	js := pageSources(t)["app.js"]

	if !strings.Contains(js, "function railSubList(") {
		t.Fatal("app.js 没有 railSubList：左栏没有二级目录")
	}
	if !strings.Contains(js, "function subListFor(") {
		t.Fatal("app.js 没有 subListFor：二级目录没有共用的入口")
	}
	if !strings.Contains(js, "const sub = subListFor(page.path);") {
		t.Error("renderRail 没有通过 subListFor 决定要不要画二级目录")
	}
	if strings.Contains(js, "page.path === '/kb'") {
		t.Error("renderRail 里还有对 /kb 的特判：第二个区会需要再抄一条 if")
	}
	// 每个区都要在同一张表里，否则左栏只会画其中一个。
	for _, want := range []string{"parent: '/kb'", "parent: '/models'", "parent: '/resources'"} {
		if !strings.Contains(js, want) {
			t.Errorf("SECTION_GROUPS 里没有 %s", want)
		}
	}
	// 地址由父地址拼出来，不写死 '/kb/'。
	if !strings.Contains(js, "a.href = sub.parent + '/' + id;") {
		t.Error("railSubList 没有按父地址拼子项地址")
	}
	if !strings.Contains(js, "aria-current") {
		t.Error("二级目录没有标记当前项（aria-current）")
	}
}

// TestResourceSectionsAreTheirOwnURLs 钉住资源中心的三个分区各有地址，且共用 resources.html。
//
// 与模型管理、知识中心同一条规则。这里另钉一条这个区特有的：**三个分区都在"平台自己的本地
// 文件"这一侧**，而插件的地址不出现在资源中心的清单里——插件管外部软件，资源中心管平台数据，
// 两者的生命周期归属不同（spec §15）。
func TestResourceSectionsAreTheirOwnURLs(t *testing.T) {
	js := pageSources(t)["app.js"]
	sections := []struct{ id, label string }{
		{"runtimes", "运行环境"},
		{"attachments", "附件资源"},
		{"assets", "图片素材"},
	}
	for _, want := range sections {
		url := "/resources/" + want.id
		name, ok := sectionPages[url]
		if !ok {
			t.Errorf("sectionPages 没有 %s：每个分区都该有自己的地址", url)
			continue
		}
		if name != "resources.html" {
			t.Errorf("%s 用的是 %s：三个分区应当共用一份页面文件", url, name)
		}
		if _, ok := pageFiles[url]; !ok {
			t.Errorf("pageFiles 里没有 %s：新页面不会自动进入页面守卫", url)
		}
		if !strings.Contains(js, "'"+want.id+"', '"+want.label+"'") {
			t.Errorf("app.js 的 RESOURCE_SECTIONS 里没有 %s（%s）", want.id, want.label)
		}
	}
	// 父地址本身由 globalPages 承载，是这一层的落点。
	if sectionPages["/resources"] != "" {
		t.Error("/resources 不该在 sectionPages 里：它由 globalPages 承载")
	}
}

// TestResourcePageSaysWhatEachSectionNeeds 钉住三个分区各自写清"缺什么"。
//
// 诚实页的判据不是"有一句空话"，而是**每一段**都能回答"放什么 / 缺什么"。各段共用一份
// resources.html，所以按 data-section 逐个查；少一段，那条检查就没有输入。
//
// 另钉三条这个区特有的：
//   - 不出现计数（"共 0 个"与"真的一个都没有"长得一样，而这里两者都是废话）；
//   - 不出现"下载 / 安装 / 升级"这类动作用词——这一版没有任何获取能力的实现，
//     写上去就是在暗示它已经能获取；
//   - 不出现按钮（点不动的按钮比一句说明更坏）。
func TestResourcePageSaysWhatEachSectionNeeds(t *testing.T) {
	src := pageSources(t)["resources.html"]
	// 分区名单**从 app.js 解**，不是在这里手写一份。手写的那份已经漂过一次：加了 pocs 之后
	// 这里仍是 {runtimes, assets}，于是"新分区有没有写清缺什么"根本没被检查（故障注入时发现：
	// 把新分段的 data-section 改错，这条测试照样绿）。
	ids := arrayIds(t, pageSources(t)["app.js"], "RESOURCE_SECTIONS")
	if len(ids) == 0 {
		t.Fatal("app.js 里解不出 RESOURCE_SECTIONS：这条守卫失去了比对的一方")
	}
	for _, id := range ids {
		if !strings.Contains(src, `data-section="`+id+`"`) {
			t.Errorf("resources.html 缺少 %s 这一段", id)
		}
	}
	if n := strings.Count(src, `class="foot-note"`); n < len(ids) {
		t.Errorf("resources.html 只有 %d 条 foot-note：%d 段要各说一次缺什么", n, len(ids))
	}
	if strings.Contains(src, "<button") {
		t.Error("resources.html 出现了按钮：这一版三个分区都不可操作")
	}
	for _, banned := range []string{"下载", "安装", "升级"} {
		if strings.Contains(src, banned) {
			t.Errorf("resources.html 写了 %q：这一版没有任何获取能力的实现", banned)
		}
	}
}

// TestMcpToolsListedInExactlyOnePlace 钉住"MCP 工具清单只出现一次"。
//
// 用户反复说"插件/工具/MCP/技能感觉重复了"（2026-11-24）。其中一处**真重复**是：同一份
// /api/meta 的五个工具名曾被渲染在三个地方——插件页的「MCP 工具」子区、模型管理 MCP 段的
// "我们对外暴露的工具"、以及左栏底部的计数。同一个事实画三遍，就是"看起来重复"的来源。
//
// 2026-11-25 用户把 MCP 定性为双向（连出去 + 开出去）之后，插件页那一份被删掉了：插件管外部
// 软件，MCP 是模型管理的另一个方向。这条守卫让那份清单**不许爬回插件页**。
func TestMcpToolsListedInExactlyOnePlace(t *testing.T) {
	pages := pageSources(t)
	// 插件页不许再有 MCP 工具清单的容器。
	if strings.Contains(pages["plugins.html"], `id="plugin-tools"`) {
		t.Error("plugins.html 又出现了 #plugin-tools：MCP 工具清单只属于模型管理 → MCP 管理")
	}
	js := pages["app.js"]
	if strings.Contains(js, `fillMcpTools($('plugin-tools')`) {
		t.Error("app.js 又往 plugin-tools 里画 MCP 清单了")
	}
	// 而且它必须在模型管理那一段里真的画出来（否则"只出现一次"变成"一次都不出现"）。
	if !strings.Contains(js, `fillMcpTools($('model-tools')`) {
		t.Error("app.js 不再往 model-tools 画 MCP 清单了：开出去那一组会永远是空的")
	}
}

// TestMcpSectionShowsBothDirections 钉住 MCP 管理同时说两个方向。
//
// 用户 2026-11-25：「既要允许平台内置 AI 连接外部的工具，通过 MCP，即我们连别人。也要允许
// 别人连我们，我们这个平台可以有一个开关，开启 MCP 服务。」所以这一段里必须**两组都在**，
// 而且那两句旧话不许回来——它们把方向说反了：
//   - "本产品是 MCP 服务端，不是客户端"（§15.3 定案做客户端之后就已经是错的）
//   - 把"缺反方向"当成唯一的缺项（现在两个方向各有缺项）
func TestMcpSectionShowsBothDirections(t *testing.T) {
	src := pageSources(t)["models.html"]
	// 钉**结构**而不是钉这两个词。第一版钉的是 `strings.Contains(src, "开出去")`，而文件顶部的
	// 注释里就有"连出去与开出去都要"——把整个分组删掉，那条检查照样绿。注释满足的检查等于没有。
	for _, want := range []struct{ name, marker string }{
		{"连出去", `<div class="sub-h">连出去`},
		{"开出去", `<div class="sub-h">开出去`},
		{"连出去那一组的内容位", `id="model-mcp-client"`},
		{"开出去那一组的内容位", `id="model-tools"`},
	} {
		if !strings.Contains(src, want.marker) {
			t.Errorf("models.html 缺少 %s（找不到 %q）：MCP 的两个方向必须各有实际分组，不能只在注释里提一句",
				want.name, want.marker)
		}
	}
	for _, banned := range []string{"不是客户端", "MCP 服务端（", "缺：反方向的连接管理（我们作为客户端）。"} {
		if strings.Contains(src, banned) {
			t.Errorf("models.html 还留着 %q：这句话把方向说反了", banned)
		}
	}
	// 开出去的开关必须**明说还没有**，并且要点出它默认关闭 / 只监听回环——那是安全边界。
	if !strings.Contains(src, "开关还没有") {
		t.Error("models.html 没有说清「开出去」的界面开关还没做")
	}
	if !strings.Contains(src, "默认关闭") || !strings.Contains(src, "回环") {
		t.Error("models.html 的开关缺口没有写明「默认关闭、只监听回环」这条边界")
	}
}

// TestSettingsPageIsNotEditable 钉住系统设置最要紧的那条：**它现在什么都改不了**。
//
// 这一页唯一可能造成的伤害，是画出一个能改东西的界面：一个输入框、一个下拉、一个"保存"，
// 每一个都会让人以为设置可以在这里改，而实际上数据目录、并发、代理端口、日志级别全都在启动时
// 定死。所以判据是**源码里不存在任何可编辑控件**，不只是"没有按钮"。
//
// 另钉两条：不得预先列"将来管什么"的清单（用户 2026-11-24：这个模块里放什么他后面再想，
// 提前列出来就成了承诺）；以及必须有一句 foot-note 说清"全都在启动时定死"。
func TestSettingsPageIsNotEditable(t *testing.T) {
	src := pageSources(t)["settings.html"]
	for _, banned := range []string{"<input", "<select", "<textarea", "<button"} {
		if strings.Contains(src, banned) {
			t.Errorf("settings.html 出现了可编辑控件 %q：这一页现在什么都改不了，画出来就是在承诺能改", banned)
		}
	}
	if !strings.Contains(src, "启动时定死") {
		t.Error("settings.html 没有说清设置都在启动时定死")
	}
	// "将来放什么"只能写到"还没定"这一步。出现具体条目（比如"并发"）就是在预告功能。
	if !strings.Contains(src, "还没有定") {
		t.Error("settings.html 没有写明这个模块将来放什么还没定")
	}
	if n := strings.Count(src, `class="foot-note"`); n < 2 {
		t.Errorf("settings.html 只有 %d 条 foot-note：要各说一次'改不了'与'内容待定'", n)
	}
}

// TestModelPageSaysWhatEachSectionNeeds 钉住四个分区各自写清"缺什么"。
//
// 诚实页的判据不是"有一句空话"，而是**每一段**都能回答"放什么 / 为什么是空的 / 缺什么才有"。
// 四段共用一份 models.html，所以按 data-section 逐个查：少一段，那条检查就没有输入。
func TestModelPageSaysWhatEachSectionNeeds(t *testing.T) {
	src := pageSources(t)["models.html"]
	for _, id := range []string{"presets", "mcp", "skills", "providers"} {
		if !strings.Contains(src, `data-section="`+id+`"`) {
			t.Errorf("models.html 缺少 %s 这一段", id)
		}
	}
	if n := strings.Count(src, `class="foot-note"`); n < 4 {
		t.Errorf("models.html 只有 %d 条 foot-note：四段要各说一次缺什么", n)
	}
	if strings.Contains(src, "<button") {
		t.Error("models.html 出现了按钮：这一版四段都不可操作，按钮只会让人以为能点")
	}
	for _, banned := range []string{"敬请期待", "coming soon"} {
		if strings.Contains(src, banned) {
			t.Errorf("models.html 写了 %q：缺什么就说什么，不承诺时间", banned)
		}
	}
}

// kbKinds 是 spec §1 的六类知识（skill 已搬到模型管理下的 Skills）。
//
// 它**不与 kb.Kinds 共享**：两者相比才有意义（见 TestKbKindsMatchTheImplementation）。
var kbKinds = []string{"dictionary", "fingerprint", "vulnerability", "evasion", "playbook"}

// TestKbKindsMatchTheImplementation 钉住"spec 声明的六类"与"kb.Kinds 实现的那几类"是同一批。
//
// 两边都必须存在：spec 表是本文件手写的（不共享才能比），kb.Kinds 是真正的路由与校验依据。
// 只有它们对得上，"五类"这句话才同时是文档与代码。技能搬走时这条会一起把两边拉住——
// 只改一边（比如只删 kb.Kinds 里的 skill、忘了 spec 表）当场红。
func TestKbKindsMatchTheImplementation(t *testing.T) {
	if strings.Join(kb.Kinds, ",") != strings.Join(kbKinds, ",") {
		t.Errorf("kb.Kinds = %v，spec 表 = %v：顺序与内容都该一致", kb.Kinds, kbKinds)
	}
	if len(kb.Kinds) != len(kb.KindLabels) {
		t.Errorf("Kinds（%d）与 KindLabels（%d）数量不一致", len(kb.Kinds), len(kb.KindLabels))
	}
}

// TestKbShelfComesFromTheURL 钉住"在哪个书架"只从地址读。
//
// 书架是"我在哪"，不是页面上一个筛选器状态：存进 JS 变量，刷新、后退、贴链接之后就与地址栏
// 说的不一致，而界面会继续按变量画——这是这一版在项目层修过的同一个错误。
func TestKbShelfComesFromTheURL(t *testing.T) {
	js := pageSources(t)["app.js"]
	if !strings.Contains(js, "function kbShelf()") {
		t.Fatal("app.js 没有 kbShelf：书架不是从地址解析的")
	}
	block := kbBootBlock(t, js)
	if !strings.Contains(block, "const shelf = kbShelf();") {
		t.Error("bootKb 没有从地址读当前书架")
	}
	// 两种形态由 hidden 切换，而不是靠两个不同的页面文件。
	for _, want := range []string{"$('kb-overview'), !isShelf", "$('kb-list'), isShelf"} {
		if !strings.Contains(block, want) {
			t.Errorf("bootKb 没有按地址切换区块：缺 %q", want)
		}
	}
}

// TestKbOverviewIsRealContent 钉住总览页是有内容的一层，不是一个空壳。
//
// "一个界面太水" 是用户对这一页的原话。总览的判据：六张卡、每张卡有名字/条数/说明/条目预览，
// 而且卡片是真的链接到 /kb/<kind>。
func TestKbOverviewIsRealContent(t *testing.T) {
	src := pageSources(t)["kb.html"]
	for _, want := range []string{`id="kb-overview"`, `id="kb-cards"`, `id="kb-shelf-tools"`, `id="kb-list"`} {
		if !strings.Contains(src, want) {
			t.Errorf("kb.html 缺少 %s", want)
		}
	}
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)
	for _, want := range []string{"function renderCards", "kb-card-name", "kb-card-n", "kb-card-blurb", "kb-card-list"} {
		if !strings.Contains(block, want) && !strings.Contains(js, want) {
			t.Errorf("总览卡片缺少 %q", want)
		}
	}
	if !strings.Contains(block, "card.href = '/kb/' + id;") {
		t.Error("总览卡片没有链接到各自的库")
	}
}

// TestKbPageShowsNoHandwrittenCounts 钉住"数字来自接口"。
//
// 页面上凡是计数/路径都必须是占位符，由 app.js 从 /api/kb/* 填入；源码里写死一个数字，就会变成
// "库里 0 条时页面写着 12 条"这种谎。
func TestKbPageShowsNoHandwrittenCounts(t *testing.T) {
	pages := pageSources(t)
	src := pages["kb.html"]
	js := pages["app.js"]

	if !strings.Contains(src, `id="kb-count">共 — 条`) {
		t.Error("kb.html 的总数应当是占位符「共 — 条」，等接口填")
	}
	// 左栏的六个计数也必须是占位符：railSubList 里写死数字同样会撒谎。
	if !strings.Contains(js, "const k = el('span', 'k none', '—');") {
		t.Error("二级目录的计数应当先写 —，由 /api/kb/summary 填真值")
	}
	for _, bad := range []string{"共 0 条", "共 12 条"} {
		if strings.Contains(src, bad) {
			t.Errorf("kb.html 手写了一个计数 %q：数字只能来自接口", bad)
		}
	}
}

// TestKbDetailDoesNotRenderKnowledgeAsHTML 钉住注入面。
//
// 知识正文是导入来的、不受信的文本。用 innerHTML 渲染它，等于把"导入一条知识"变成"在界面上
// 执行一段 HTML"。整个 app.js 一律 textContent，这里针对知识块再钉一次——这一块最容易被
// "正文是 Markdown，渲染一下更好看"的念头改掉。
func TestKbDetailDoesNotRenderKnowledgeAsHTML(t *testing.T) {
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)

	for _, banned := range []string{"innerHTML", "insertAdjacentHTML", "outerHTML", "document.write"} {
		if strings.Contains(block, banned) {
			t.Errorf("bootKb 用了 %s：知识正文是导入来的不可信文本，只能 textContent", banned)
		}
	}
	if !strings.Contains(block, "pre.textContent = data.body") {
		t.Error("bootKb 没有把正文以纯文本写进 <pre>：原样显示 Markdown 源文本是这里唯一的实现")
	}
}

// TestKbPageAppliesRealFilters 钉住三个筛选维度都真的发到接口上，并且用满三条端点。
func TestKbPageAppliesRealFilters(t *testing.T) {
	js := pageSources(t)["app.js"]
	block := kbBootBlock(t, js)

	for _, want := range []string{"kind", "query", "include_draft", "include_old"} {
		if !strings.Contains(block, want) {
			t.Errorf("bootKb 没有把 %q 发到接口：筛选必须在服务端做", want)
		}
	}
	for _, endpoint := range []string{"/api/kb/summary", "/api/kb/entries", "/api/kb/entry"} {
		if !strings.Contains(block, endpoint) {
			t.Errorf("bootKb 没有用上 %s", endpoint)
		}
	}
	if !strings.Contains(block, "e.path") || !strings.Contains(block, "e.error") {
		t.Error("bootKb 没有把坏文件的路径与原因都显示出来")
	}
}

// TestKbShelfRouting 钉住路由行为：五个书架各自 200，走错的 /kb/<x> 是 404。
//
// 悄悄退回总览会让一个打错的地址看起来像"这个库是空的"。
func TestKbShelfRouting(t *testing.T) {
	srv, _ := newTestServer(t)
	for _, shelf := range kbShelves {
		rec := getPath(t, srv, "/kb/"+shelf.id)
		if rec.Code != 200 {
			t.Errorf("GET /kb/%s = %d, want 200", shelf.id, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `data-page="kb"`) {
			t.Errorf("/kb/%s 返回的不是知识中心那一页", shelf.id)
		}
	}
	if rec := getPath(t, srv, "/kb"); rec.Code != 200 {
		t.Errorf("GET /kb = %d, want 200", rec.Code)
	}
	// 尾斜杠是同一页（handlePage 统一去掉尾斜杠），不是走错的书架。
	if rec := getPath(t, srv, "/kb/"); rec.Code != 200 {
		t.Errorf("GET /kb/ = %d, want 200（与 /kb 是同一页）", rec.Code)
	}
	for _, bad := range []string{"/kb/nope", "/kb/dictionary/extra", "/kb/skill"} {
		rec := getPath(t, srv, bad)
		if rec.Code != 404 {
			t.Errorf("GET %s = %d, want 404（走错的书架不该悄悄退回总览，也不该跳到别处）", bad, rec.Code)
		}
	}
	// 模型管理的四个分区：同一个机制、另一张表。它们与知识中心共用页面守卫，所以一起在这里钉。
	for _, s := range []string{"presets", "mcp", "skills", "providers"} {
		rec := getPath(t, srv, "/models/"+s)
		if rec.Code != 200 {
			t.Errorf("GET /models/%s = %d, want 200", s, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), `data-page="models"`) {
			t.Errorf("/models/%s 返回的不是模型管理那一页", s)
		}
	}
	if rec := getPath(t, srv, "/models"); rec.Code != 200 {
		t.Errorf("GET /models = %d, want 200", rec.Code)
	}
	if rec := getPath(t, srv, "/models/nope"); rec.Code != 404 {
		t.Errorf("GET /models/nope = %d, want 404", rec.Code)
	}
}

// TestKbHiddenSectionsAreReallyHidden 钉住"hidden 属性真的藏得住"。
//
// 起因是一次真实事故：值表在总览页上也画了出来。原因是 .page-fill 声明了 display:flex，
// 而 `hidden` 只是 UA 样式表里一条低优先级的 display:none —— 类选择器赢，元素照画。
// 修法是在 CSS 里对每个这样的区块写 `#id[hidden] { display:none !important }`。
//
// 这条测试守的是"名单别漏"：app.js 里那个显示/隐藏数组每加一项，CSS 里就必须有一项。
// 漏了不会报错，只会在某个页面上多出一个空表格 —— 而空表格看起来像"加载失败"，不像"不该显示"。
func TestKbHiddenSectionsAreReallyHidden(t *testing.T) {
	// 用现成的 pageSources（它读的是真的 embed FS，不是磁盘上的文件），
	// 这样"测试读的东西"和"服务发出去的东西"是同一份。
	sources := pageSources(t)
	script, style := sources["app.js"], sources["app.css"]

	// 从 app.js 的 `for (const [node, show] of [[$(...), ...], ...])` 里抠出所有 $('kb-...')。
	block := regexp.MustCompile(`(?s)for \(const \[node, show\] of \[(.*?)\]\)`).FindStringSubmatch(script)
	if block == nil {
		t.Fatal("没找到 app.js 里那个显示/隐藏数组：这条测试的锚点变了，先修测试锚点再信它的结果")
	}
	ids := regexp.MustCompile(`\$\('(kb-[a-z-]+)'\)`).FindAllStringSubmatch(block[1], -1)
	if len(ids) < 5 {
		t.Fatalf("只抠出 %d 个 id，明显不对（那个数组现在应该有 5 项以上）", len(ids))
	}

	for _, m := range ids {
		id := m[1]
		rule := "#" + id + "[hidden]"
		if !strings.Contains(style, rule) {
			t.Errorf("app.js 会切换 #%s 的 hidden，但 app.css 里没有 `%s { display:none !important }`：\n"+
				"\t这个区块自己可能声明了 display，于是 hidden 压不过它，元素照画。", id, rule)
		}
	}
}

// TestHiddenAttributeAlwaysHides 守一条 CSS 兜底：`[hidden]` 必须无条件藏住。
//
// 为什么不能只靠逐个 #id[hidden] 补丁：
// 本项目先后踩过五次同一个坑（.kb-tabs、.kb-dlg、#kb-drawer、#kb-playbook-panel，
// 以及 2026-11-25 流程库报的非字典书架泄漏「+ 导入值文件」按钮——.btn 那一例）。
// 每次形状都一样：JS 里把 hidden 设上了，页面上元素照画，因为某个类选择器
// （.btn 是 inline-flex、.page-fill 是 flex）的 display 压过了 UA 的 [hidden] 规则。
//
// 逐个补的代价是"新加一个带 display 的类就要再补一条"，而漏掉的那次不是被测试抓到的，
// 是被用户在验收时看到的。所以这里改成守兜底本身：
// app.css 里必须有一条**不受 id/class 限定**的 [hidden] 规则，且带 !important。
// TestHiddenAttributeAlwaysHides 守一条 CSS 兜底：`[hidden]` 必须无条件藏住。
//
// 为什么不能只靠逐个 #id[hidden] 补丁：
// 本项目先后踩过五次同一个坑（.kb-tabs、.kb-dlg、#kb-drawer、#kb-playbook-panel，
// 以及 2026-11-25 流程库报的非字典书架泄漏「+ 导入值文件」按钮——.btn 那一例）。
// 每次形状都一样：JS 里把 hidden 设上了，页面上元素照画，因为某个类选择器
// （.btn 是 inline-flex、.page-fill 是 flex）的 display 压过了 UA 的 [hidden] 规则。
//
// 逐个补的代价是"新加一个带 display 的类就要再补一条"，而漏掉的那次不是被测试抓到的，
// 是被用户在验收时看到的。所以这里改成守兜底本身：app.css 里必须有一条
// **不受 id/class 限定**的 [hidden] 规则，且带 !important。只要它在，
// 任何元素——包括将来新加的——都不可能"设了 hidden 还画出来"。
func TestHiddenAttributeAlwaysHides(t *testing.T) {
	sources := pageSources(t)
	style := sources["app.css"]

	// 先剥掉注释：注释里可能写着示例规则（本书这条兜底的注释里就写了
	// "[hidden] { display:none !important }"），不剥会把示例当成真规则；
	// 反过来，被注释掉的规则也不该让这条测试变绿。
	clean := commentRe.ReplaceAllString(style, "")

	// 抓每一个规则块，看 selector 里有没有一条以 [hidden] 开头的。
	// 允许 [hidden]:not(...) 这类后缀，但不允许前面挂 #id / .class——
	// 那是逐个补丁，挡不住新元素。
	blockRe := regexp.MustCompile(`(?s)([^{}]*?)\{([^}]*)\}`)
	ok := false
	var tried []string
	for _, m := range blockRe.FindAllStringSubmatch(clean, -1) {
		selector, body := strings.TrimSpace(m[1]), m[2]
		// 多行 selector 列表：逐个看，只要有一项以 [hidden] 开头就算全局。
		for _, sel := range strings.Split(selector, ",") {
			sel = strings.TrimSpace(sel)
			if !strings.HasPrefix(sel, "[hidden]") {
				continue
			}
			tried = append(tried, sel)
			if strings.Contains(body, "display") && strings.Contains(body, "none") &&
				strings.Contains(body, "!important") {
				ok = true
			}
		}
		if ok {
			break
		}
	}
	if !ok {
		t.Fatalf("app.css 里没有一条全局 `[hidden] { display:none !important }` 兜底。\n"+
			"没有它，.btn / .page-fill / .kb-tabs 这类自己声明了 display 的元素，"+
			"JS 设了 hidden 也照样画出来——本项目已经因此踩过五次。\n"+
			"扫到的 [hidden] 全局选择器只有：%v", tried)
	}
}

// commentRe 匹配 CSS 注释，用于把注释从规则匹配里剔除。
var commentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)