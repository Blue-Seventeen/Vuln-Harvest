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
	"os"
	"path/filepath"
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
