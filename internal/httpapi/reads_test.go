package httpapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"
)

// 本文件给 lists.go 的"这里没有任何状态变更"配一条机械守卫（I-2）。
//
// 上一版注释写的是"这件事是被**结构保证**的"，而当时没有任何东西在保证它：没有守卫、没有
// 覆盖这个文件的测试，只有报告端点那一条被钉住。同一类缺陷（把"我刚修好"写成"结构上不可能"）
// 在上一轮已经出现过一次，所以这里补的是保证本身，而不是再改一次措辞。
//
// 判据走 **AST** 而不是源码文本：注释里出现 "DELETE FROM" 这几个字不该让守卫红（本文件的
// 注释就写着它），而真正危险的东西是**字符串字面量里的写 SQL**、`.Exec(` 调用、以及会建
// 批次/插请求的 store 入口——这三样都能从语法树里精确认出来。

// sqlWriteRe 匹配 SQL 写语句的关键字组合，只对字符串字面量使用。
var sqlWriteRe = regexp.MustCompile(`(?is)\b(?:insert\s+(?:or\s+\w+\s+)?into|update\s+\w+\s+set|delete\s+from|replace\s+into)\b`)

// storeWriters 是会写库（或建库）的 store 入口：读侧一个都不许用。
//
// 名单里必须是**真的会被调用**的那些入口。以前这里列着 PurgeRun / PurgeAll——两个已经没有任何
// 调用方的包装（生产与测试都不用，本轮已删），而真正会不可逆地删数据的 store.PurgeScope 不在
// 名单里。于是"读侧不许删数据"这条守卫漏掉了唯一那个能删数据的入口：一个 handler 写下
// `store.PurgeScope(db, store.AllScope())` 时它是绿的。
var storeWriters = map[string]bool{
	"Open":                        true,
	"OpenExisting":                true,
	"OpenBare":                    true,
	"OpenRegistry":                true,
	"OpenRegistryExisting":        true,
	"EnsureRun":                   true,
	"InsertOrMergeRequest":        true,
	"InsertOrMergeIntoDefaultRun": true,
	"InsertOrMergeIntoProjectRun": true,
	"PurgeScope":                  true,
	"Migrate":                     true,
	// 目标范围的保存入口：读侧文件调用它 = 一个 GET 会改用户的配置（scope_json）。
	"SaveProjectScopeJSON": true,
}

// registryWriters 是**注册表**上的写方法（多库布局之后，写侧不再只经 store.Xxx 函数，
// 也经 s.registry.Xxx）。它们与 storeWriters 是同一条纪律的两半：读侧文件一个都不许出现。
//
// 名字不带包前缀，因为它们是方法；探测器按"选择器链里出现 registry"来认。
var registryWriters = map[string]bool{
	"CreateProject": true,
	"UpdateProject": true,
	"DeleteProject": true,
}

// kbWriters 是**知识中心**的写/建库入口（internal/kb）。字典的值以 kb.db 为源，所以
// internal/kb 里也有会写库的函数：读侧文件一个都不许出现它们。
//
// 这一条是补的：探测器原先只认 internal/store 的入口，于是 kb_dict_write.go 调用
// kb.ApplyImport（真的在建表、真的在插值）却被判成"没有写"——反向守卫当场抓住了它。
// 名字不带包前缀，探测器按"选择器链里出现 kb"来认。
var kbWriters = map[string]bool{
	"OpenDictDB":                 true, // 建表 + 写 schema_version
	"OpenDictDBExistingReadOnly": false,
	"ApplyImport":                true,
	"ImportValues":               true,
	"UpdateValue":                true,
	"AddAssociation":             true,
	"RemoveAssociation":          true,
	"DeleteEntryValues":          true,
	"EnsureCategories":           true,
	"EnsureTags":                 true,
}

// kbDictWriters 是 *kb.DictDB（字典库句柄）上的写方法。与 registryWriters 同形：
// 名字不带包前缀，探测器按"选择器链里出现 db"来认。
var kbDictWriters = map[string]bool{
	"ImportValues":      true,
	"DeleteEntryValues": true,
	"UpdateValue":       true,
	"AddAssociation":    true,
	"RemoveAssociation": true,
	"EnsureCategories":  true,
	"EnsureTags":        true,
	// RecordHit 是唯一一处真的会改 success_count 的地方。不登记它，"记录一次命中"可以
	// 被搬进任何读侧文件而这条守卫仍是绿的——而它改的正是权重里那 90 分的唯一来源。
	"RecordHit": true,
}

// pipelineWriters 是**管线**上的写入口。目前只有一个：Ingest（解析 + 落库 + 去重合并）。
//
// 被动收集的入库就是调它（collect_write.go 的 collectSink.Capture）。少了这一条，
// 那个文件里"真的在写请求记录"的调用会被判成"没有写"，于是反向守卫静默失效——
// 而那正是这条守卫最不该失效的地方：它守的是"只有一条写路径"。
var pipelineWriters = map[string]bool{
	"Ingest": true,
}

// scanForWrites 解析一段 Go 源码，返回所有"会写数据库"的迹象（人类可读的描述）。
// 解析失败是测试失败（不是"没有迹象"）：扫不动一个文件不等于这个文件是干净的。
func scanForWrites(t *testing.T, name, src string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, 0) // 不带注释：注释不是代码
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	var hits []string
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CallExpr:
			if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
				switch sel.Sel.Name {
				case "Exec", "ExecContext":
					hits = append(hits, fset.Position(v.Pos()).String()+" calls "+sel.Sel.Name)
				}
			}
		case *ast.SelectorExpr:
			// store.Xxx(...) / store.Xxx(...) 只在 X 是标识符 store 时成立。
			if x, ok := v.X.(*ast.Ident); ok && x.Name == "store" && storeWriters[v.Sel.Name] {
				hits = append(hits, fset.Position(v.Pos()).String()+" uses store."+v.Sel.Name)
			}
			// s.registry.Xxx(...)：注册表上的写方法。判据是选择器链里有一环叫 registry。
			if registryWriters[v.Sel.Name] && selectorChainNames(v.X)["registry"] {
				hits = append(hits, fset.Position(v.Pos()).String()+" uses registry."+v.Sel.Name)
			}
			// kb.Xxx(...)：知识中心的写/建库入口。判据与上面两条同形——X 是标识符 kb。
			// 少了这一条，kb_dict_write.go 里真的在建表、真的在插值的调用会被判成"没有写"，
			// 于是"写侧必须真的在写"这条反向守卫会静默失效。
			if x, ok := v.X.(*ast.Ident); ok && x.Name == "kb" && kbWriters[v.Sel.Name] {
				hits = append(hits, fset.Position(v.Pos()).String()+" uses kb."+v.Sel.Name)
			}
			// db.Xxx(...)：*kb.DictDB 上的写方法。判据与 registry 那条同形——选择器链里有一环
			// 叫 db。少了这一条，kb_dict_edit.go 里真的在改库的 UpdateValue / AddAssociation
			// 会被判成"没有写"。
			if kbDictWriters[v.Sel.Name] && selectorChainNames(v.X)["db"] {
				hits = append(hits, fset.Position(v.Pos()).String()+" calls db."+v.Sel.Name)
			}
			// pipeline.Xxx(...)：管线上的写入口（目前只有 Ingest）。判据同形——X 是标识符 pipeline。
			if x, ok := v.X.(*ast.Ident); ok && x.Name == "pipeline" && pipelineWriters[v.Sel.Name] {
				hits = append(hits, fset.Position(v.Pos()).String()+" uses pipeline."+v.Sel.Name)
			}
		case *ast.BasicLit:
			if v.Kind == token.STRING && sqlWriteRe.MatchString(v.Value) {
				hits = append(hits, fset.Position(v.Pos()).String()+" contains a write statement: "+v.Value)
			}
		}
		return true
	})
	return hits
}

// selectorChainNames 把一个选择器表达式链上出现的标识符名字收集起来。
// 例如 s.registry.CreateProject 的 X（s.registry）会给出 {"s": true, "registry": true}。
func selectorChainNames(expr ast.Expr) map[string]bool {
	names := map[string]bool{}
	for {
		switch v := expr.(type) {
		case *ast.Ident:
			names[v.Name] = true
			return names
		case *ast.SelectorExpr:
			names[v.Sel.Name] = true
			expr = v.X
		default:
			return names
		}
	}
}

// readSideFiles 是**读侧**的全部文件。它是清单而不是通配：加一个读端点时把文件加到这里，
// 于是"这个文件不写库"这句话就有了守卫，而不是靠人记得。
//
// scope.go 是这一轮新增的（范围条、请求详情、主机清单、报告预览）。它一开始就是读端点，
// 所以从第一天起就在守卫之内——上一轮的缺陷正是"新增的读端点没人扫"。
var readSideFiles = map[string][]string{
	"lists.go": {
		// 下限：这些名字必须真的在这个文件里，否则守卫可能在看一个空文件。
		"func (s *Server) handleReportMarkdown",
		"store.LoadRequests",
		"store.LoadFindings",
	},
	"scope.go": {
		"func (s *Server) handleScope",
		"func (s *Server) handleRequestDetail",
		"func (s *Server) handleReportPreview",
		"store.LoadRequestDetail",
		"registry.LoadProjects",
		"store.LatestRunOfProject", // runFromQuery 的缺省范围
	},
	// projects.go 是项目读侧（GET /api/projects）。它**只**有读：建项目在
	// projectcreate.go 里，编辑/删除在 projectedit.go / projectdelete.go 里；那三个文件
	// 刻意不在这张清单上——一个文件里同时有 GET 与写端点，这条守卫就只能对整份文件弃权。
	"projects.go": {
		"func (s *Server) handleProjects",
		"registry.LoadProjectSummaries",
	},
	// kb.go 是知识中心的条目读侧（summary / entries / entry）。
	//
	// v4 之后它**不再碰字典库**：字典库没有条目了（spec §17.5 J），"每份字典有几个值"这个
	// 列也随之消失。值全部走 kb_dict.go 自己的端点与自己的只读打开方式
	// （dictDBIfPresent → OpenDictDBExistingReadOnly）。约束因此从"必须只读打开"变成
	// "根本不打开"——更强，所以锚点换成它确实处理的三件事。
	"kb.go": {
		"func (s *Server) handleKbEntries",
		"func (s *Server) handleKbSummary",
		"func (s *Server) handleKbEntry",
		"kb.ScanRoot",
	},
	// kb_dict.go 是字典值读侧（值列表 / 值详情）。它与 kb_dict_write.go 分开的理由与
	// projectcreate.go 相同：一个文件里同时放 GET 与写端点，守卫就只能对整份文件弃权。
	"kb_dict.go": {
		"func (s *Server) handleKbValues",
		"func (s *Server) handleKbValue",
		"kb.InspectImportFromFile",
	},
	// kb_dict_tools.go 是字典库的工具面板：统计、导出、生成预览。
	//
	// 它从第一天起就在守卫之内，因为"生成"这两个字很容易让人以为它要写库——而它只算值。
	// 真正把值放进池的是 kb_dict_write.go 的导入。这个界线一旦松掉，生成就会出现自己的
	// 一套写库路径，于是"来源/重复"的口径多出一份。
	"kb_dict_tools.go": {
		"func (s *Server) handleKbDictStats",
		"func (s *Server) handleKbDictExport",
		"func (s *Server) handleKbDictExportFile",
		"func (s *Server) handleKbDictGenerate",
		"kb.Generate",
	},
	// collect.go 是被动收集的读侧（状态 / 证书下载）。写侧拆在 collect_write.go，
	// 理由与 projectcreate.go 相同：一个文件里同时放 GET 与写端点，守卫只能对整份文件弃权。
	"collect.go": {
		"func (s *Server) handleCollectStatus",
		"func (s *Server) handleCollectCAFile",
		"collect.DetectCert",
	},
	// scope_policy.go 是目标范围的读侧**与执行点**（projectGate）。它不写任何东西：
	// 判定只读 scope_json 与内存里的被拦记录。保存拆在 scope_policy_write.go。
	"scope_policy.go": {
		"func (s *Server) handleScopePolicyGet",
		"func (g projectGate) Check",
		"scope.Match",
		"store.LoadProjectScopeJSON",
	},
	// assets.go 是资产视图的读端点：两条聚合查询，没有写。
	"assets.go": {
		"func (s *Server) handleAssets",
		"store.LoadAssetTree",
	},
}

// 反向守卫：写侧文件**必须**真的在写（否则"读侧干净"这句话可能只是因为它什么都没做）。
var writeSideFiles = map[string][]string{
	"projectcreate.go": {
		"func (s *Server) handleCreateProject",
		"registry.CreateProject",
		"http.StatusConflict", // 重名是 409，不是"又一次 400"
	},
	"projectedit.go": {
		"func (s *Server) handleUpdateProject",
		"registry.UpdateProject",
		"http.StatusConflict",
	},
	"projectdelete.go": {
		"func (s *Server) handleDeleteProject",
		"registry.DeleteProject",
		"ErrProjectConfirmMismatch",
	},
	// 字典的写侧。两条反向守卫各有分工：import 那条必须真的调用入库（否则"导入成功了"
	// 可能只是回了个 200），edit 那条必须真的改库（否则分类/标签/关联三列永远是空的）。
	"kb_dict_write.go": {
		"func (s *Server) handleKbDictImport",
		"func (s *Server) handleKbDictPreview",
		"kb.ApplyImport",
		"http.StatusConflict",
	},
	"kb_dict_edit.go": {
		"func (s *Server) handleKbDictValueEdit",
		"func (s *Server) handleKbDictAssociation",
		"db.UpdateValue",
		"db.AddAssociation",
	},
	// 记录命中的写侧。锚点必须证明它真的写：`db.RecordHit` 是那次 UPDATE。少了它，这个
	// 文件可以被改成"页面说记上了、库里 success_count 一点没动"而守卫仍是绿的。
	"kb_dict_hit.go": {
		"func (s *Server) handleKbDictHit",
		"db.RecordHit",
		"http.StatusNotFound",
	},
	// 被动收集的写侧。锚点必须证明它真的在写：开关本身不写库，真正落库的是 collectSink
	// 调 pipeline.Ingest —— 少了那个锚点，这个文件可以被改成"开关能开、但什么都不入库"
	// 而守卫仍是绿的。
	"collect_write.go": {
		"func (s *Server) handleCollectStart",
		"func (s *Server) handleCollectStop",
		"func (s *Server) handleCollectCAInstall",
		"pipeline.Ingest",
	},
	// 目标范围的写侧。锚点必须证明它真的在写：`store.SaveProjectScopeJSON` 是那次 UPDATE，
	// 少了它，这个文件可以被改成"页面说保存成功、库里什么都没变"而守卫仍是绿的。
	"scope_policy_write.go": {
		"func (s *Server) handleScopePolicySave",
		"store.SaveProjectScopeJSON",
		"http.StatusUnprocessableEntity",
	},
}

func TestReadSideCannotWriteToTheDatabase(t *testing.T) {
	texts := make(map[string]string, len(readSideFiles))
	for name, want := range readSideFiles {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(src)
		texts[name] = text
		// 下限一：真的读到了那个文件，而且它确实有读路径（否则这条守卫可能在看一个空文件或
		// 别的文件）。条数来源在 W3-2 从"这里自己写 SELECT"换成了 store 的 loader：
		// 读路径变成了函数调用，这条下限跟着换成"它真的在调那些 loader"。
		for _, needle := range want {
			if !strings.Contains(text, needle) {
				t.Fatalf("%s no longer contains %q: the guard is looking at the wrong file", name, needle)
			}
		}
	}

	// 下限二：探测器对一段**已知会写库**的样本必须把三类迹象都认出来，否则"lists.go 干净"
	// 只说明探测器瞎了。样本里的 store.PurgeScope 就是那个"真的会删数据"的入口：它出现在
	// 名单里、也必须被这条样本证明是认得出的。
	const sample = `package x

func f(db *sql.DB) {
	db.Exec("DELETE FROM run")
	store.EnsureRun(db, "session", "")
	_, _ = store.PurgeScope(db, store.AllScope())
	_, _ = db.Exec(` + "`INSERT INTO run(seed_kind) VALUES('x')`" + `)
}

type Server struct{ registry *Registry }

func g(s *Server) { s.registry.DeleteProject(1, "") }
`
	hits := scanForWrites(t, "sample.go", sample)
	var sawExec, sawStore, sawSQL, sawPurge, sawRegistry bool
	for _, h := range hits {
		switch {
		case strings.Contains(h, "calls Exec"):
			sawExec = true
		case strings.Contains(h, "uses store."):
			sawStore = true
		case strings.Contains(h, "contains a write statement"):
			sawSQL = true
		}
		if strings.Contains(h, "uses store.PurgeScope") {
			sawPurge = true
		}
		if strings.Contains(h, "uses registry.DeleteProject") {
			sawRegistry = true
		}
	}
	if !sawExec || !sawStore || !sawSQL {
		t.Fatalf("the write detector missed a class in a sample that has all three (Exec=%v store=%v SQL=%v): %v\n"+
			"the guard cannot be trusted if it cannot see these", sawExec, sawStore, sawSQL, hits)
	}
	if !sawPurge {
		t.Fatalf("the detector did not recognise store.PurgeScope, the one store entry that deletes rows "+
			"irreversibly; a read-side handler could call it and this guard would stay green: %v", hits)
	}
	if hits := scanForWrites(t, "sample_hit.go",
		"package httpapi\nvar _ = func(db *kb.DictDB) { db.RecordHit(nil, kb.WeightRule{}, 1, 1, time.Now()) }\n"); len(hits) == 0 {
		t.Fatalf("the detector did not recognise db.RecordHit: a read-side handler could record a hit " +
			"and this guard would stay green")
	}
	if hits := scanForWrites(t, "sample_kb.go", "package httpapi\nvar _ = kb.ApplyImport\n"); len(hits) == 0 {
		t.Fatalf("the detector did not recognise kb.ApplyImport: a read-side handler could import " +
			"a dictionary and this guard would stay green")
	}
	if !sawRegistry {
		t.Fatalf("the detector did not recognise s.registry.DeleteProject: a read-side handler could call "+
			"the registry's delete method and this guard would stay green: %v", hits)
	}

	// 主角：读侧的每一个文件一处都不许有。
	for name, text := range texts {
		if hits := scanForWrites(t, name, text); len(hits) > 0 {
			t.Fatalf("%s writes to the database (%d site(s)): the read side must not create or modify "+
				"anything, not even a run for a report.\n%s", name, len(hits), strings.Join(hits, "\n"))
		}
	}

	// 写侧文件必须真的是写侧：它调用建行入口，而且**不在这张读清单上**——否则上面那句
	// "读侧干净"就成了对一份混合文件的空话。
	for name, want := range writeSideFiles {
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(src)
		for _, needle := range want {
			if !strings.Contains(text, needle) {
				t.Fatalf("%s no longer contains %q: the write side moved and this guard is stale", name, needle)
			}
		}
		if hits := scanForWrites(t, name, text); len(hits) == 0 {
			t.Fatalf("%s is listed as a write-side file but shows no write at all", name)
		}
		if _, mixed := texts[name]; mixed {
			t.Fatalf("%s is scanned as a read-side file too: one file cannot be both (the read guard "+
				"would have to waive the whole file)", name)
		}
	}
}
