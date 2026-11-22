// 本文件守的是 **v3 → v4 迁移**（spec §17.5 J）：字典库不再有"条目"这一层，来源的身份
// 从"一个字典条目 id"变成"一个值文件路径"，并新增 dict_import 批次表。
//
// # 为什么这条必须有两个测试
//
// 它是**迁移里唯一要读文件**的一条：旧来源记的是 `dictionary/<slug>`，新来源要的是
// `dictionaries/<slug>/values.txt`，两者之间没有可推导的关系（条目可以用任意 values_file）。
// 于是它既可能"解析不到"（保留旧 id），也可能"根本没建表"——后者曾经真的发生过：
// migrate() 的 case "3" 直接调迁移函数、没有先跑 dictSchema，于是 dict_import 不存在，
// 写批次记录时静默失败。而**页面上一切正常**，因为值列表的 SELECT 不引用 import_path。
// 这种"看起来跑通、实际没生效"的状态只有测试能拦住。
package kb

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// buildV3DB 造一个真实的 v3 库（来源按条目 id 记）+ 对应的字典条目文件，返回 KB 根。
//
// 数据挑得刚好能验证解析：两条来源都能通过条目头里的 values_file 解析到真实文件；
// 第三条指向一个**不存在的条目**，用来验证"解析不到就保留旧 id 并写明"，而不是编一个路径。
func buildV3DB(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	// 条目文件：values_file 故意用不同形状的路径，证明解析不是靠拼 slug 猜出来的。
	entries := []struct{ slug, valuesFile, id string }{
		{"admin-paths", "dictionaries/admin-paths/values.txt", "dictionary/admin-paths"},
		{"shared", "values/shared-list.txt", "dictionary/shared"},
	}
	for _, e := range entries {
		abs := filepath.Join(root, "entries", "dictionary", e.slug+".md")
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		// title / summary 是条目的**必填**字段（ParseEntry 会校验）；少了它们解析失败，
		// 迁移就退化成"保留旧 id"——所以夹具必须写全，否则测的是退化路径而不是解析路径。
		header := `{"schema":1,"id":"` + e.id + `","kind":"dictionary",` +
			`"title":"x","summary":"y",` +
			`"created_at":"2026-11-20T10:00:00+08:00","updated_at":"2026-11-20T10:00:00+08:00",` +
			`"values_file":"` + e.valuesFile + `"}`
		if err := os.WriteFile(abs, []byte("---json\n"+header+"\n---\n# x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		vals := filepath.Join(root, filepath.FromSlash(e.valuesFile))
		if err := os.MkdirAll(filepath.Dir(vals), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(vals, []byte("a\nb\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	path := filepath.Join(root, DictDBName)
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		// v3 的形状：dict_value_source 用 entry_id 做主键的一部分。
		`CREATE TABLE kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO kb_meta (key, value) VALUES ('schema_version', '3')`,
		`CREATE TABLE dict_value (
			id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL,
			author_weight INTEGER NOT NULL DEFAULT 0, success_count INTEGER NOT NULL DEFAULT 0,
			comment TEXT NOT NULL DEFAULT '', hint_count INTEGER NOT NULL DEFAULT 0,
			UNIQUE (value))`,
		`CREATE TABLE dict_value_source (
			value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
			entry_id TEXT NOT NULL, sort_index INTEGER NOT NULL,
			occurrences INTEGER NOT NULL DEFAULT 1,
			PRIMARY KEY (value_id, entry_id))`,
		`CREATE INDEX dict_source_entry ON dict_value_source(entry_id, sort_index)`,
		`CREATE TABLE dict_category (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE dict_tag (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE dict_value_category (value_id INTEGER NOT NULL, category_id INTEGER NOT NULL,
			PRIMARY KEY (value_id, category_id))`,
		`CREATE TABLE dict_value_tag (value_id INTEGER NOT NULL, tag_id INTEGER NOT NULL,
			PRIMARY KEY (value_id, tag_id))`,
		`CREATE TABLE dict_association (value_id INTEGER NOT NULL, associated_id INTEGER NOT NULL,
			hint_count INTEGER NOT NULL DEFAULT 0, success_count INTEGER NOT NULL DEFAULT 0,
			comment TEXT NOT NULL DEFAULT '', PRIMARY KEY (value_id, associated_id))`,
		`INSERT INTO dict_value (value, hint_count) VALUES ('a', 3), ('b', 1)`,
		`INSERT INTO dict_value_source (value_id, entry_id, sort_index, occurrences) VALUES
			(1, 'dictionary/admin-paths', 0, 2),
			(2, 'dictionary/admin-paths', 1, 1),
			(1, 'dictionary/shared', 5, 1),
			(2, 'dictionary/gone', 0, 1)`,
		`INSERT INTO dict_category (name) VALUES ('弱口令')`,
		`INSERT INTO dict_value_category (value_id, category_id) VALUES (1, 1)`,
		`INSERT INTO dict_association (value_id, associated_id, comment) VALUES (1, 2, '经典组合')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed v3 (%s): %v", q, err)
		}
	}
	db.Close()
	return root
}

func TestMigrateV3ToV4SourcesBecomeFilePaths(t *testing.T) {
	root := buildV3DB(t)
	ctx := context.Background()

	db, err := OpenDictDB(filepath.Join(root, DictDBName))
	if err != nil {
		t.Fatalf("OpenDictDB (migrate v3→v4): %v", err)
	}
	defer db.Close()

	if v, _ := db.SchemaVersion(); v != DictSchemaVersion {
		t.Fatalf("schema = %q, want %q", v, DictSchemaVersion)
	}

	// ① 来源身份被解析成**值文件路径**，不是拼出来的 slug。
	imports, err := db.Imports(ctx)
	if err != nil {
		t.Fatalf("Imports: %v", err)
	}
	got := map[string]int{}
	for _, r := range imports {
		got[r.Path] = r.ValuesCount
	}
	if len(got) != 3 {
		t.Fatalf("批次 = %v，want 3 条（两条能解析 + 一条解析不到）", got)
	}
	if got["dictionaries/admin-paths/values.txt"] != 2 {
		t.Errorf("批次 %v：admin-paths 应该按条目头里的 values_file 解析成 dictionaries/admin-paths/values.txt",
			got)
	}
	if got["values/shared-list.txt"] != 1 {
		t.Errorf("批次 %v：shared 的 values_file 是 values/shared-list.txt，必须照它解析（不能靠拼 slug 猜）", got)
	}
	// ② 解析不到的那条**保留旧 id**，而不是编一个不存在的路径。
	if _, ok := got["dictionary/gone"]; !ok {
		t.Errorf("批次 %v：dictionary/gone 没有条目文件，应该保留旧 id，"+
			"编一个 dictionaries/gone/values.txt 会让「重导」指向一个不存在的文件", got)
	}

	// ③ 每条批次都有一句来历：读者要知道这些是迁移来的、还没有哈希。
	for _, r := range imports {
		if r.HasHash() {
			t.Errorf("批次 %s 不该有哈希（旧模型没存文件哈希）", r.Path)
		}
		if r.Note == "" {
			t.Errorf("批次 %s 没有注明来历：重导时用户会不知道为什么要重导", r.Path)
		}
	}

	// ④ hint_count 与来源仍然一致（迁移重建了来源表，最怕这一处漏算）。
	assertHintCountsConsistent(t, db)

	// ⑤ **索引必须在新表上**。ALTER TABLE RENAME 会把索引带过去，如果不在重建前先 DROP，
	// 那个同名索引会跟着旧表一起被删掉——页面照样能跑，只是每次按文件筛都全表扫。
	var idx int
	if err := db.DB().QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='dict_source_entry'`).Scan(&idx); err != nil {
		t.Fatal(err)
	}
	if idx != 1 {
		t.Fatal("重建来源表之后 dict_source_entry 索引不见了：按文件筛会退化成全表扫")
	}

	// ⑥ 分类与关联没丢。
	v, err := db.GetValue(ctx, DefaultWeightRule(), 1)
	if err != nil || v == nil {
		t.Fatalf("GetValue(1): %v / %v", v, err)
	}
	if len(v.Categories) != 1 || v.Categories[0] != "弱口令" {
		t.Errorf("分类 = %v, want [弱口令]", v.Categories)
	}
	assoc, err := db.AssociationsOf(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(assoc) != 1 || assoc[0].Comment != "经典组合" {
		t.Errorf("关联 = %v, want 1 条「经典组合」", assoc)
	}
}

// TestMigrateV3ToV4IsIdempotent 钉住"再打开一次不会重做迁移、也不会丢批次"。
func TestMigrateV3ToV4IsIdempotent(t *testing.T) {
	root := buildV3DB(t)
	path := filepath.Join(root, DictDBName)
	first, err := OpenDictDB(path)
	if err != nil {
		t.Fatal(err)
	}
	before, err := first.Imports(context.Background())
	if err != nil {
		first.Close()
		t.Fatal(err)
	}
	first.Close()

	second, err := OpenDictDB(path)
	if err != nil {
		t.Fatalf("第二次打开失败：%v", err)
	}
	defer second.Close()
	after, err := second.Imports(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("第二次打开之后批次从 %d 变成 %d 条", len(before), len(after))
	}
}

// TestResolveLegacyImportPathsReadsEntries 单独测解析那一步，不和迁移的其他部分混在一起。
//
// 分开的理由：它失败时症状是"批次路径还是旧 id"，而那个症状在完整迁移测试里与"表没建好"
// 长得一样。先确认这一段对，再去看整条链路。
func TestResolveLegacyImportPathsReadsEntries(t *testing.T) {
	root := buildV3DB(t)
	remap, notes, err := resolveLegacyImportPaths(root)
	if err != nil {
		t.Fatalf("resolveLegacyImportPaths: %v", err)
	}
	if got := remap["dictionary/admin-paths"]; got != "dictionaries/admin-paths/values.txt" {
		t.Errorf("admin-paths 解析成 %q，want dictionaries/admin-paths/values.txt（remap=%v）", got, remap)
	}
	if got := remap["dictionary/shared"]; got != "values/shared-list.txt" {
		t.Errorf("shared 解析成 %q，want values/shared-list.txt（不能靠拼 slug 猜）", got)
	}
	if notes["dictionaries/admin-paths/values.txt"] == "" {
		t.Error("解析出来的路径没有来历说明：页面上会显示一条不知从哪来的批次")
	}
}

// buildV5DB 造一个 v5 库（还带 author_weight 列，权重已按"数文件"算好），返回 KB 根。
func buildV5DB(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, DictDBName)
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`CREATE TABLE kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`,
		`INSERT INTO kb_meta (key, value) VALUES ('schema_version', '5')`,
		`CREATE TABLE dict_value (
			id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL,
			author_weight INTEGER NOT NULL DEFAULT 0,
			success_count INTEGER NOT NULL DEFAULT 0,
			comment TEXT NOT NULL DEFAULT '', hint_count INTEGER NOT NULL DEFAULT 0,
			UNIQUE (value))`,
		`CREATE TABLE dict_value_source (
			value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
			import_path TEXT NOT NULL, sort_index INTEGER NOT NULL,
			occurrences INTEGER NOT NULL DEFAULT 1, PRIMARY KEY (value_id, import_path))`,
		`CREATE INDEX dict_source_entry ON dict_value_source(import_path, sort_index)`,
		`CREATE TABLE dict_import (path TEXT PRIMARY KEY, values_sha256 TEXT NOT NULL DEFAULT '',
			source_sha256 TEXT NOT NULL DEFAULT '', values_count INTEGER NOT NULL DEFAULT 0,
			note TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL)`,
		`CREATE TABLE dict_category (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE dict_tag (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE)`,
		`CREATE TABLE dict_value_category (value_id INTEGER NOT NULL, category_id INTEGER NOT NULL,
			PRIMARY KEY (value_id, category_id))`,
		`CREATE TABLE dict_value_tag (value_id INTEGER NOT NULL, tag_id INTEGER NOT NULL,
			PRIMARY KEY (value_id, tag_id))`,
		`CREATE TABLE dict_association (value_id INTEGER NOT NULL, associated_id INTEGER NOT NULL,
			hint_count INTEGER NOT NULL DEFAULT 0, success_count INTEGER NOT NULL DEFAULT 0,
			comment TEXT NOT NULL DEFAULT '', PRIMARY KEY (value_id, associated_id))`,
		// 有作者分 / 没有作者分 / 只有作者分没有备注 —— 三种都要验。
		// hint_count 必须等于来源行数（这是 v5 的不变量），所以下面来源也要按这个数铺。
		`INSERT INTO dict_value (value, author_weight, comment, hint_count) VALUES
			('tagged', 80, '现场经验：第一个试', 2),
			('plain', 0, '', 1),
			('only', 35, '', 1)`,
		`INSERT INTO dict_value_source (value_id, import_path, sort_index, occurrences) VALUES
			(1, 'dictionaries/a/values.txt', 0, 1),
			(1, 'dictionaries/b/values.txt', 0, 1),
			(2, 'dictionaries/a/values.txt', 1, 1),
			(3, 'dictionaries/a/values.txt', 2, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed v5 (%s): %v", q, err)
		}
	}
	db.Close()
	return root
}

// TestMigrateV5ToV6DropsAuthorWeightKeepingItAsComment 钉住"删列但不删信息"。
//
// 用户 2026-11-21：*"我原本的 Fuzz Armory 应该没有这个值吧，删掉吧"*（spec §17.5 P）。
// 手册里确实没有——它的权重只由 hint_count 与 success_count 两项得出。
//
// 删列是容易的一半。难的是：那一列里装着**人曾经写下过的判断**（"admin 我一定是第一个试的"）。
// 直接 DROP COLUMN 会让这个判断凭空消失，而且没有任何痕迹能让人发现它消失过。所以先折进备注，
// 再删列——备注在页面上看得见，用户可以自己决定要不要保留那句话。
func TestMigrateV5ToV6DropsAuthorWeightKeepingItAsComment(t *testing.T) {
	root := buildV5DB(t)
	db, err := OpenDictDB(filepath.Join(root, DictDBName))
	if err != nil {
		t.Fatalf("OpenDictDB (migrate v5→v6): %v", err)
	}
	defer db.Close()

	if v, _ := db.SchemaVersion(); v != DictSchemaVersion {
		t.Fatalf("schema = %q, want %q", v, DictSchemaVersion)
	}

	// ① 列真的没了（不是"留着但不用"——那种状态以后会被谁重新读出来）。
	var cols []string
	rows, err := db.DB().Query(`SELECT name FROM pragma_table_info('dict_value')`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		cols = append(cols, n)
	}
	rows.Close()
	for _, c := range cols {
		if c == "author_weight" {
			t.Fatal("author_weight 列还在：schema 说 v6，库里却是 v5 的形状")
		}
	}

	// ② 填过的分数折进了备注；原本就有备注的不覆盖，是追加。
	ctx := context.Background()
	page, err := db.QueryValues(ctx, DefaultWeightRule(), DictFilter{Sort: "value"})
	if err != nil {
		t.Fatal(err)
	}
	byValue := map[string]DictValue{}
	for _, it := range page.Items {
		byValue[it.Value] = it
	}
	tagged := byValue["tagged"]
	if !strings.Contains(tagged.Comment, "现场经验：第一个试") {
		t.Errorf("tagged 的原备注丢了：%q", tagged.Comment)
	}
	if !strings.Contains(tagged.Comment, "原版作者分 80") {
		t.Errorf("tagged 的作者分没有折进备注（等于静默丢弃）：%q", tagged.Comment)
	}
	if only := byValue["only"]; !strings.Contains(only.Comment, "原版作者分 35") {
		t.Errorf("only 只有作者分、没有备注，折进去之后备注应非空：%q", only.Comment)
	}
	// 作者分是 0（从没标过）的**不该**被写一句"原版作者分 0"：那是噪声，不是信息。
	if plain := byValue["plain"]; plain.Comment != "" {
		t.Errorf("plain 从没标过作者分，备注却变成了 %q", plain.Comment)
	}

	// ③ 权重只由两个计数得出，不再是"作者分 + ..."。
	//    tagged: 作者分本来 80，现在只剩"被 2 份文件收录"那一项 = 10·2/(2+20)。
	if w, want := tagged.Weight, 10.0*2/22; math.Abs(w-want) > 1e-9 {
		t.Errorf("tagged 的权重 = %v，want %v（作者分不再计入；只剩收录 2 份）", w, want)
	}
	assertHintCountsConsistent(t, db)
}

// TestMigrateV5ToV6IsIdempotent 钉住"再打开一次不会重复追加那句备注"。
func TestMigrateV5ToV6IsIdempotent(t *testing.T) {
	root := buildV5DB(t)
	path := filepath.Join(root, DictDBName)
	first, err := OpenDictDB(path)
	if err != nil {
		t.Fatal(err)
	}
	v1, err := first.GetValue(context.Background(), DefaultWeightRule(), 1) // tagged
	if err != nil || v1 == nil {
		first.Close()
		t.Fatalf("GetValue: %v / %v", v1, err)
	}
	firstWow := v1.Comment
	first.Close()

	second, err := OpenDictDB(path)
	if err != nil {
		t.Fatalf("第二次打开失败：%v", err)
	}
	defer second.Close()
	v2, err := second.GetValue(context.Background(), DefaultWeightRule(), 1)
	if err != nil || v2 == nil {
		t.Fatalf("GetValue: %v / %v", v2, err)
	}
	if v2.Comment != firstWow {
		t.Fatalf("第二次打开又追加了一句：\n第一次 %q\n第二次 %q", firstWow, v2.Comment)
	}
}

// TestMigrateChainReachesLatestFromEveryVersion 钉住"每个老版本都能一路走到最新"。
//
// 这条守的是一个**静默**缺陷：migrate() 曾经每个 case 只跑自己那一步，然后把版本号直接盖成
// 最新。于是 v1 的库只走完 v1→v2 就被标成最新版，后面全部跳过。跳过的若是"改形状"的步骤，
// 因为 dictSchema 永远是当前形状，看不出毛病；但跳过的若是"改语义"的步骤——v5 的 hint_count
// 重算、v6 的删列——库里就留下"版本号说最新、数据其实是旧的"，而页面一切正常。
//
// 反向验证：把 migrate() 的链式循环改回"一个 case 跑一步就 setVersion(最新)"，v1 那条会报
// "author_weight 列还在"。
func TestMigrateChainReachesLatestFromEveryVersion(t *testing.T) {
	// 每个 builder 都返回**那个 .db 的路径**（不是目录）：v1/v2 直接用 kb.db，v3/v5 在 KB 根下。
	builders := map[string]func(t *testing.T) string{
		"v1": buildV1DB,
		"v2": buildV2DB,
		"v3": func(t *testing.T) string { return filepath.Join(buildV3DB(t), DictDBName) },
		"v5": func(t *testing.T) string { return filepath.Join(buildV5DB(t), DictDBName) },
	}
	for from, build := range builders {
		t.Run(from+"→latest", func(t *testing.T) {
			db, err := OpenDictDB(build(t))
			if err != nil {
				t.Fatalf("从 %s 迁移失败：%v", from, err)
			}
			defer db.Close()
			if v, _ := db.SchemaVersion(); v != DictSchemaVersion {
				t.Fatalf("从 %s 迁出来的 schema = %q，want %q", from, v, DictSchemaVersion)
			}
			// 不管从哪一版来，终点的形状必须是**当前**形状：没有 author_weight、有 dict_import。
			var hasAuthor, hasImport int
			if err := db.DB().QueryRow(
				`SELECT COUNT(*) FROM pragma_table_info('dict_value') WHERE name = 'author_weight'`).
				Scan(&hasAuthor); err != nil {
				t.Fatal(err)
			}
			if hasAuthor != 0 {
				t.Fatalf("从 %s 迁完 author_weight 列还在：链式迁移漏了 v5→v6", from)
			}
			if err := db.DB().QueryRow(
				`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='dict_import'`).
				Scan(&hasImport); err != nil {
				t.Fatal(err)
			}
			if hasImport != 1 {
				t.Fatalf("从 %s 迁完没有 dict_import 表：链式迁移漏了 v3→v4", from)
			}
			assertHintCountsConsistent(t, db)
		})
	}
}
