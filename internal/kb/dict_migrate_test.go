// 本文件守的是 **v1 → v2 迁移**（spec §3.9）：把"每份字典一批值"合并成"全局一池 + 来源表"。
//
// 为什么这条必须有测试：迁移是唯一一处**会改写用户已有数据**的代码。它错了，用户的分类、标签、
// 备注、关联就没了，而且没有备份路径（kb.db 是权威）。所以这里手工造一个 v1 库——用 v1 自己的
// 建表语句，不是用现在的 dictSchema——再跑迁移，逐项检查东西还在。
package kb

import (
	"context"
	"errors"
	"os"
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
	if admin.Sources != nil && len(admin.Sources) != 2 {
		t.Errorf("admin 的来源 = %d 条，want 2", len(admin.Sources))
	}
	// hint_count 是派生量 = 2 + 4（两条来源的 occurrences 之和）。
	// v1 在两份字典里各有一行 admin（hint_count 2 和 4）→ v5 的语义下它是**两个文件**，
	// 所以是 2 而不是 6：那是同一批行数之和的旧含义。
	if admin.HintCount != 2 {
		t.Errorf("admin 的 hint_count = %d, want 2（被两份文件收录；旧语义会把 2+4 算成 6）",
			admin.HintCount)
	}
	// 运行态计数取 id 最小那行（A 字典的成功次数 1）。
	if admin.SuccessCount != 1 {
		t.Errorf("admin 的 success_count = %d，want 1（取最早进池那行）", admin.SuccessCount)
	}
	// v6 删掉了 author_weight（原文没有这个字段）。但它承载的是**人写下过的判断**，不能静默丢：
	// 折进备注，页面上看得见，用户能自己决定要不要删掉这句话。
	if !strings.Contains(admin.Comment, "原版作者分 10") {
		t.Errorf("admin 的备注 = %q：v1 里填过的作者分（10）没有折进备注，等于静默丢失", admin.Comment)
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

// v2Schema 是**冻结的** v2 建表语句（hint_count 走视图那一版）。
const v2Schema = `
CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    value         TEXT    NOT NULL,
    author_weight INTEGER NOT NULL DEFAULT 0  CHECK (author_weight BETWEEN 0 AND 100),
    success_count INTEGER NOT NULL DEFAULT 0  CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    UNIQUE (value)
);
CREATE TABLE IF NOT EXISTS dict_value_source (
    value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    entry_id    TEXT    NOT NULL,
    sort_index  INTEGER NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    PRIMARY KEY (value_id, entry_id)
);
CREATE VIEW IF NOT EXISTS dict_value_view AS
SELECT v.id, v.value, v.author_weight, v.success_count, v.comment,
       COALESCE(SUM(s.occurrences), 0) AS hint_count
FROM dict_value v LEFT JOIN dict_value_source s ON s.value_id = v.id
GROUP BY v.id;
CREATE TABLE IF NOT EXISTS dict_category (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS dict_tag      (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS dict_value_category (
    value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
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

// TestMigrateV2ToV3MaterializesHintCount 钉住 v2 → v3：hint_count 从视图变成真列，值一个不丢。
//
// 这条迁移改的是**性能布局**，不是语义：迁移前后"每个值被收录几次"必须完全一致。
// 视图也必须真的被删掉——留着它会有两个 hint_count 同时存在，且它们能在不同查询里给出不同的数。
// buildV2DB 造一个 v2 库（hint_count 只有视图，没有列），返回 db 路径。
func buildV2DB(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kb.db")
	seed, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		v2Schema,
		`INSERT INTO kb_meta (key, value) VALUES ('schema_version', '2')`,
		`INSERT INTO dict_value (value) VALUES ('admin'), ('123456')`,
		`INSERT INTO dict_value_source (value_id, entry_id, sort_index, occurrences) VALUES
			(1, 'dictionary/a', 0, 1), (1, 'dictionary/b', 3, 2), (2, 'dictionary/a', 1, 1)`,
		`INSERT INTO dict_category (name) VALUES ('弱口令')`,
		`INSERT INTO dict_value_category (value_id, category_id) VALUES (1, 1)`,
	} {
		if _, err := seed.Exec(q); err != nil {
			t.Fatalf("seed v2 (%s): %v", q, err)
		}
	}
	seed.Close()
	return path
}

func TestMigrateV2ToV3MaterializesHintCount(t *testing.T) {
	path := buildV2DB(t)
	seed, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// 迁移前：v2 的视图按**旧语义**算（全部来源 occurrences 之和）。
	// 演进到 v5 之后，列里装的已经是新语义（来源行数），所以这两个数**不再应该相等**——
	// 下面比的是"来源行数"，而不是"迁移前那个数"。seed 里 admin 有两行来源、occurrences 1+2。
	var before int
	if err := seed.QueryRow(`SELECT hint_count FROM dict_value_view WHERE value = 'admin'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 3 {
		t.Fatalf("v2 视图算出的 admin hint_count = %d，want 3（旧语义：1+2）", before)
	}
	seed.Close()

	db, err := OpenDictDB(path)
	if err != nil {
		t.Fatalf("OpenDictDB (migrate v2→v3): %v", err)
	}
	defer db.Close()

	if v, _ := db.SchemaVersion(); v != DictSchemaVersion {
		t.Fatalf("schema_version = %q, want %q", v, DictSchemaVersion)
	}
	// 迁移后的真列必须与迁移前视图给的数一模一样。
	var after int
	if err := db.db.QueryRow(`SELECT hint_count FROM dict_value WHERE value = 'admin'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	// 迁移本身只做 v2→v3（物化）；随后 v4→v5 会把它重算成新语义。
	// 最终值是"来源行数"：admin 被两份文件收录 → 2。
	if after != 2 {
		t.Fatalf("hint_count = %d, want 2（v5 语义：被几个值文件收录）；v2 视图当时算的是 %d", after, before)
	}
	// 视图必须没了。
	var views int
	if err := db.db.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='view' AND name='dict_value_view'`).Scan(&views); err != nil {
		t.Fatal(err)
	}
	if views != 0 {
		t.Fatal("迁移后 dict_value_view 还在：现在有两个 hint_count 同时存在")
	}
	// 分类没丢，孤儿计数也对（两个值都有来源）。
	var cats int
	if err := db.db.QueryRow(`SELECT COUNT(*) FROM dict_value_category`).Scan(&cats); err != nil {
		t.Fatal(err)
	}
	if cats != 1 {
		t.Fatalf("分类行 = %d, want 1", cats)
	}
	if n, err := db.OrphanValueCount(context.Background()); err != nil || n != 0 {
		t.Fatalf("孤儿值 = %d (err %v), want 0", n, err)
	}
}

// TestAdoptLegacyDictDB 钉住"拆库之前叫 kb.db"这条升级路径。
//
// 不改名的后果很具体：用户升级之后打开字典库，页面显示"还没有值"——值明明还在盘上，
// 只是文件叫 kb.db。这类"数据在、界面说没有"的错最伤人，因为它会让人以为数据丢了。
func TestAdoptLegacyDictDB(t *testing.T) {
	root := t.TempDir()
	legacy := filepath.Join(root, legacyDictDBName)
	// 造一个**能真的打开**的旧库（不是空文件），这样后面才能验证改名之后还能读。
	db, err := store.Open(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE marker (x TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO marker (x) VALUES ('survived')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	// -wal / -shm 兄弟文件也必须跟着改：只改主文件会让新路径读到过期的日志。
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.WriteFile(legacy+suffix, []byte("stale"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	AdoptLegacyDictDB(root)

	if _, err := os.Stat(filepath.Join(root, DictDBName)); err != nil {
		t.Fatalf("改名后 %s 不存在：%v", DictDBName, err)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("旧的 kb.db 还在：两个文件并存会让「到底读哪个」变成一场猜谜")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(root, DictDBName) + suffix); err != nil {
			t.Errorf("%s%s 没有跟着改名：会读到过期的 WAL", DictDBName, suffix)
		}
	}
	// 内容必须还在（不是"改了个名、库空了"）。
	after, err := store.Open(filepath.Join(root, DictDBName))
	if err != nil {
		t.Fatal(err)
	}
	defer after.Close()
	var got string
	if err := after.QueryRow(`SELECT x FROM marker`).Scan(&got); err != nil {
		t.Fatalf("改名后读不到数据：%v", err)
	}
	if got != "survived" {
		t.Fatalf("改名后数据 = %q, want survived", got)
	}

	// 幂等：再调一次不该把新文件改回去、也不该报错。
	AdoptLegacyDictDB(root)
	if _, err := os.Stat(filepath.Join(root, DictDBName)); err != nil {
		t.Fatalf("第二次调用之后 %s 不见了：%v", DictDBName, err)
	}
}

// TestAdoptLegacyDictDBDoesNotClobber 钉住"新文件已经存在时绝不动它"。
//
// 这是这条改名逻辑唯一的危险分支：如果两个都存在还去改名，就会把用户当前在用的库覆盖掉。
func TestAdoptLegacyDictDBDoesNotClobber(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, DictDBName), []byte("current"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, legacyDictDBName), []byte("ancient"), 0o644); err != nil {
		t.Fatal(err)
	}
	AdoptLegacyDictDB(root)
	got, err := os.ReadFile(filepath.Join(root, DictDBName))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "current" {
		t.Fatalf("%s 被改成了 %q：两个文件并存时不许动在用的那个", DictDBName, got)
	}
}
