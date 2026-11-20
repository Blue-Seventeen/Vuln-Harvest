// 本文件守的是 **v1 → v2 迁移**（spec §3.9）：把"每份字典一批值"合并成"全局一池 + 来源表"。
//
// 为什么这条必须有测试：迁移是唯一一处**会改写用户已有数据**的代码。它错了，用户的分类、标签、
// 备注、关联就没了，而且没有备份路径（kb.db 是权威）。所以这里手工造一个 v1 库——用 v1 自己的
// 建表语句，不是用现在的 dictSchema——再跑迁移，逐项检查东西还在。
package kb

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// v1Schema 是**冻结的** v1 建表语句（从 82b8409 那一版抄下来）。
//
// 它故意不引用 dictSchema：迁移测试要能在"现在的建表语句已经变了"的情况下继续跑，否则它
// 测的是"现在的代码能不能读现在的表"，那是同义反复，永远绿。
const v1Schema = `
CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id      TEXT    NOT NULL,
    value         TEXT    NOT NULL,
    sort_index    INTEGER NOT NULL,
    author_weight INTEGER NOT NULL DEFAULT 0  CHECK (author_weight BETWEEN 0 AND 100),
    hint_count    INTEGER NOT NULL DEFAULT 0  CHECK (hint_count >= 0),
    success_count INTEGER NOT NULL DEFAULT 0  CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    UNIQUE (entry_id, value)
);
CREATE TABLE IF NOT EXISTS dict_category (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS dict_tag      (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS dict_value_category (
    value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    category_id INTEGER NOT NULL REFERENCES dict_category(id) ON DELETE CASCADE,
    PRIMARY KEY (value_id, category_id)
);
CREATE TABLE IF NOT EXISTS dict_value_tag (
    value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    tag_id   INTEGER NOT NULL REFERENCES dict_tag(id) ON DELETE CASCADE,
    PRIMARY KEY (value_id, tag_id)
);
CREATE TABLE IF NOT EXISTS dict_association (
    value_id      INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    associated_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    hint_count    INTEGER NOT NULL DEFAULT 0 CHECK (hint_count >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (value_id, associated_id),
    CHECK (value_id <> associated_id)
);
`

// buildV1DB 造一个真实的 v1 库，返回它的路径。
//
// 数据是精心挑的，覆盖迁移里每一处会丢东西的地方：
//   - `admin` 同时出现在两份字典里（要归并成一行、两条来源）；
//   - 两行的 author_weight / success_count 不同（取 id 最小那行）；
//   - 两行的 comment 不同且都非空（**不许丢**，第二条要变成「另注：…」）；
//   - `123456` 只在一份字典里（hint_count=3，要变成 occurrences=3）；
//   - `admin` 与 `123456` 之间有分类、标签、关联（value_id 重映射后必须还在）。
func buildV1DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kb.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatalf("open v1 db: %v", err)
	}
	defer db.Close()
	stmts := []string{
		v1Schema,
		`INSERT INTO kb_meta (key, value) VALUES ('schema_version', '1')`,
		// admin 在 A 字典（第 0 行，权重 10，命中 2，备注「来自 A」）
		`INSERT INTO dict_value (entry_id, value, sort_index, author_weight, hint_count, success_count, comment)
		 VALUES ('dictionary/a', 'admin', 0, 10, 2, 1, '来自 A 字典')`,
		// 123456 只在 A 字典（第 1 行，文件里出现 3 次）
		`INSERT INTO dict_value (entry_id, value, sort_index, author_weight, hint_count, success_count, comment)
		 VALUES ('dictionary/a', '123456', 1, 0, 3, 0, '')`,
		// admin 又在 B 字典（第 5 行，权重 90，命中 4，备注「来自 B 字典」→ 必须保留成另注）
		`INSERT INTO dict_value (entry_id, value, sort_index, author_weight, hint_count, success_count, comment)
		 VALUES ('dictionary/b', 'admin', 5, 90, 4, 7, '来自 B 字典')`,
		`INSERT INTO dict_category (name) VALUES ('弱口令')`,
		`INSERT INTO dict_tag (name) VALUES ('后台路径')`,
		// 分类与标签挂在 A 字典那一行的 admin（id=1）上。
		`INSERT INTO dict_value_category (value_id, category_id) VALUES (1, 1)`,
		`INSERT INTO dict_value_tag (value_id, tag_id) VALUES (1, 1)`,
		// 关联：A 字典的 admin(1) → 123456(2)
		`INSERT INTO dict_association (value_id, associated_id, hint_count, success_count, comment)
		 VALUES (1, 2, 5, 0, '经典组合')`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("seed v1 (%s): %v", q, err)
		}
	}
	return path
}

func TestMigrateV1ToV2SinglePool(t *testing.T) {
	path := buildV1DB(t)
	ctx := context.Background()

	db, err := OpenDictDB(path) // 打开就会迁移
	if err != nil {
		t.Fatalf("OpenDictDB (migrate): %v", err)
	}
	defer db.Close()

	if v, err := db.SchemaVersion(); err != nil || v != DictSchemaVersion {
		t.Fatalf("schema_version = %q (err %v), want %q", v, err, DictSchemaVersion)
	}

	// ① 值被归并：三条 v1 行 → 两行（admin 只留一行）。
	var values int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM dict_value`).Scan(&values); err != nil {
		t.Fatal(err)
	}
	if values != 2 {
		t.Fatalf("池里有 %d 个值，want 2（admin 在两份字典里，必须归并成一行）", values)
	}

	// ② 来源：三条（a/admin、a/123456、b/admin），行号与出现次数都搬过来了。
	page, err := db.QueryValues(ctx, WeightRule{}, DictFilter{Sort: "value"})
	if err != nil {
		t.Fatalf("QueryValues: %v", err)
	}
	byValue := map[string]DictValue{}
	for _, it := range page.Items {
		byValue[it.Value] = it
	}
	admin, ok := byValue["admin"]
	if !ok {
		t.Fatal("迁移后 admin 不见了")
	}
	if admin.SourceCount != 2 {
		t.Errorf("admin 的来源 = %d 条，want 2", admin.SourceCount)
	}
	// hint_count 是派生量 = 2 + 4（两条来源的 occurrences 之和）。
	if admin.HintCount != 6 {
		t.Errorf("admin 的 hint_count = %d, want 6（2 + 4，跨字典累加）", admin.HintCount)
	}
	// 作者态字段取 id 最小那行（A 字典的 10 / 1）。
	if admin.AuthorWeight != 10 || admin.SuccessCount != 1 {
		t.Errorf("admin 的作者态 = weight %d / success %d，want 10 / 1（取最早进池那行）",
			admin.AuthorWeight, admin.SuccessCount)
	}
	// 被归并掉的那句备注不许丢。
	if !strings.Contains(admin.Comment, "来自 A 字典") || !strings.Contains(admin.Comment, "来自 B 字典") {
		t.Errorf("admin 的备注 = %q：归并时把某一份字典里写的备注丢了", admin.Comment)
	}

	// ③ 分类、标签、关联都还在，而且指向归并后的那一个 id。
	if len(admin.Categories) != 1 || admin.Categories[0] != "弱口令" {
		t.Errorf("admin 的分类 = %v, want [弱口令]", admin.Categories)
	}
	if len(admin.Tags) != 1 || admin.Tags[0] != "后台路径" {
		t.Errorf("admin 的标签 = %v, want [后台路径]", admin.Tags)
	}
	assoc, err := db.AssociationsOf(ctx, admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(assoc) != 1 {
		t.Fatalf("admin 的关联 = %d 条，want 1", len(assoc))
	}
	if assoc[0].AssociatedValue != "123456" || assoc[0].Comment != "经典组合" {
		t.Errorf("关联 = %v → %v (%q)，want admin → 123456 (经典组合)",
			assoc[0].Value, assoc[0].AssociatedValue, assoc[0].Comment)
	}

	// ④ 按字典导出：每份字典只导出它自己收录的那些值，顺序按原行号。
	exportA, err := db.ExportValues(ctx, "dictionary/a")
	if err != nil {
		t.Fatal(err)
	}
	if len(exportA) != 2 || exportA[0] != "admin" || exportA[1] != "123456" {
		t.Errorf("A 字典导出 = %v, want [admin 123456]", exportA)
	}
	exportB, err := db.ExportValues(ctx, "dictionary/b")
	if err != nil {
		t.Fatal(err)
	}
	if len(exportB) != 1 || exportB[0] != "admin" {
		t.Errorf("B 字典导出 = %v, want [admin]", exportB)
	}

	// ⑤ 迁移是幂等的：再打开一次不会重复搬（版本已经是 2，走的是"补建表"那条路）。
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	db2, err := OpenDictDB(path)
	if err != nil {
		t.Fatalf("reopen after migration: %v", err)
	}
	defer db2.Close()
	var values2 int
	if err := db2.db.QueryRow(`SELECT COUNT(*) FROM dict_value`).Scan(&values2); err != nil {
		t.Fatal(err)
	}
	if values2 != 2 {
		t.Fatalf("再次打开之后池里有 %d 个值，want 2（迁移被跑了两遍）", values2)
	}
}

// TestMigrateRefusesNewerSchema 钉住"认不出的版本显式拒绝"。
//
// 读一个比自己新的库，最可能的后果是静默丢掉它不认识的列——那比报错难查得多。
func TestMigrateRefusesNewerSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kb.db")
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO kb_meta (key, value) VALUES ('schema_version', '99')`); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if _, err := OpenDictDB(path); err == nil {
		t.Fatal("版本 99 的库被接受了：一个更老的构建会静默丢掉它不认识的列")
	}
}
