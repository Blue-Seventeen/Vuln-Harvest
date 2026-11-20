// 本文件是字典值的**存储层**：`<data>/kb/kb.db`（spec §3，D12 + D13）。
//
// # 值池是全局的（单池，D13）
//
// 一份 KB 只有**一个值池**，`dict_value.value` 全局唯一。这是原始 Fuzz Armory 文档的模型
// （它的 `dictionary` 表就是一张全局值表），也是 `hint_count` 语义成立的前提：
//
//	hint_count = 这个值在**所有字典**里的总出现次数
//
// 上一版按"每份字典一批值"隔离，`hint_count` 就只能表示"同一文件内重复"，原文那个
// "一个值被 dirsearch / top100 / 弱口令三份字典都收进去了 → 权重上升"就没了。
//
// # "哪份字典"由来源表表达
//
// 原文没有来源概念（值只在导入时进池）。但没有来源表做不到两件必须做到的事：原样导出某一份
// 字典；删掉一份字典而**不删值**。所以加 `dict_value_source(value_id, entry_id, sort_index,
// occurrences)`。
//
// # 两个权威，不重叠
//
//   - 条目文件（`entries/dictionary/<slug>.md`）：身份与元数据（title/summary/分类/状态）；
//   - `kb.db`：值与值级事实。
//
// 文件里没有 `value`，库里没有 title/summary。两边对不上时**显式报出来**（见 OrphanEntryIDs、
// OrphanValueCount），绝不静默。
//
// # 计数语义（照原始文档，别改）
//
//	occurrences  这个值在**某一份**字典文件里出现几次（导入时重算）
//	hint_count   所有来源的 occurrences 之和 —— 派生量，不是列（视图 dict_value_view）
//	success_count 实战命中次数（运行态，导入不动它）
//
// 权重是算出来的，不是人写的（spec §3.3）。`author_weight` 是作者态优先级，与两个计数分开存。
package kb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// DictSchemaVersion 是 kb.db 的 schema 版本，存进 kb_meta。
//
// v1：值按 entry_id 隔离（每份字典一批值），hint_count 是列。
// v2：单池（value 全局唯一）+ dict_value_source 来源表 + hint_count 派生（视图）。
const DictSchemaVersion = "2"

// DictDBPath 是字典库在 KB 根下的位置。
func DictDBPath(kbRoot string) string { return filepath.Join(kbRoot, "kb.db") }

// dictSchema 是 v2 的建表语句。全部 IF NOT EXISTS：重复打开是幂等的。
//
// 外键必须靠 DSN 的 `_foreign_keys=1` 打开（store.Open 的 pragmaParams 里有），SQLite 默认
// 是关的——关着的时候 ON DELETE CASCADE 只是句注释。
const dictSchema = `
CREATE TABLE IF NOT EXISTS kb_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 值：**全局唯一**的一池（原文 dictionary 表）。没有 entry_id：值不属于某份字典，
-- 它属于知识本身；一个值可以被多份字典收录（见 dict_value_source）。
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    value         TEXT    NOT NULL,
    author_weight INTEGER NOT NULL DEFAULT 0  CHECK (author_weight BETWEEN 0 AND 100),
    success_count INTEGER NOT NULL DEFAULT 0  CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    UNIQUE (value)
);

-- 来源：这个值被哪份字典收录、在那份字典的第几行、出现了几次。
-- 单池的合并点在这里：同一个值被三份字典收录 = 一行值 + 三条来源。
CREATE TABLE IF NOT EXISTS dict_value_source (
    value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    entry_id    TEXT    NOT NULL,
    sort_index  INTEGER NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    PRIMARY KEY (value_id, entry_id)
);
CREATE INDEX IF NOT EXISTS dict_source_entry ON dict_value_source(entry_id, sort_index);

-- hint_count = 这个值在所有字典里的总出现次数。**派生，不是列**。
--
-- 原文把 calculated_weight 存成列（"直接计算后的结果，所以省略"），理由是它的池只在导入时
-- 变大、不回头改。单池 + 可重导之后，任何"存下来的汇总"都会在第二次导入时变成错的；派生
-- 就没有这个窗口。视图把它固定成一个可查询的名字，查询层与页面都用它。
CREATE VIEW IF NOT EXISTS dict_value_view AS
SELECT v.id, v.value, v.author_weight, v.success_count, v.comment,
       COALESCE(SUM(s.occurrences), 0) AS hint_count
FROM dict_value v
LEFT JOIN dict_value_source s ON s.value_id = v.id
GROUP BY v.id;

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

-- 值 ↔ 值：admin : 123456 这种配套关系，自带计数（原文核心诉求）。
-- 单池之下这条关系天然跨字典：用户名的值和密码的值可以来自两份不同的字典。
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

// WeightRule 是权重的计算规则（spec §3.3）。它从 kb.json 读，有默认值；改系数不改历史计数。
//
// 原始文档只说"值权重 = hint_count * 系数 + success_count * 系数"，没给系数。把系数写死成
// 常量等于编一个数；写进配置则是可调的数据，改的时候不用迁移数据库。
type WeightRule struct {
	RuleVersion int     `json:"rule_version"`
	HitPer      float64 `json:"hit_per"`
	HitCap      float64 `json:"hit_cap"`
	SuccessPer  float64 `json:"success_per"`
	SuccessCap  float64 `json:"success_cap"`
}

// DefaultWeightRule 是缺省系数：hint 每次 +0.5 分（最多 +10），success 每次 +3 分（最多 +60）。
//
// 理由是实战命中比"字典里重复出现"强得多——一个只被多份字典重复收录、从没打中过的值不该排在
// 前面。系数可调，所以这个判断本身就是数据。
func DefaultWeightRule() WeightRule {
	return WeightRule{RuleVersion: 1, HitPer: 0.5, HitCap: 10, SuccessPer: 3, SuccessCap: 60}
}

// CalculatedWeight 算一个值的权重：
//
//	clamp(0, 100, author + min(hint*HitPer, HitCap) + min(success*SuccessPer, SuccessCap))
//
// 返回值保留一位小数：整数会让"1 次命中"和"0 次命中"在页面上完全一样（0.5 分被截成 0）。
func (r WeightRule) CalculatedWeight(author, hint, success int) float64 {
	r = r.WithDefaults()
	w := float64(author)
	if add := float64(hint) * r.HitPer; add > r.HitCap {
		w += r.HitCap
	} else {
		w += add
	}
	if add := float64(success) * r.SuccessPer; add > r.SuccessCap {
		w += r.SuccessCap
	} else {
		w += add
	}
	if w < 0 {
		w = 0
	}
	if w > 100 {
		w = 100
	}
	// 一位小数，避免 0.30000000000000004 这种浮点尾巴跑进页面与 JSON。
	return float64(int64(w*10+0.5)) / 10
}

// DictDB 是 kb.db 的句柄。零值不可用；用 OpenDictDB 打开。
type DictDB struct {
	db   *sql.DB
	path string
}

// OpenDictDB 打开（必要时创建）字典库并迁移到当前 schema。
//
// 建表走 store.Open 的同一条 DSN：它给每条新连接下发 foreign_keys=1 / busy_timeout / WAL，
// 于是 ON DELETE CASCADE 在任何一条池化连接上都真的生效。
func OpenDictDB(path string) (*DictDB, error) {
	if path == "" {
		return nil, errors.New("kb: dictionary database path is empty")
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fmt.Errorf("kb: create directory for %s: %w", path, err)
		}
	}
	db, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	d := &DictDB{db: db, path: path}
	if err := d.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return d, nil
}

// OpenDictDBExistingReadOnly 打开**已存在**的字典库，只读，不建表、不迁移。
//
// 用途是"列表页顺便读一下每份字典收录了多少值"。它必须满足两个条件：
//   - 文件不在就返回 nil, nil（不是错误：一个还没有字典的 KB 本来就该没有 kb.db）；
//   - **不发任何写语句**：internal/httpapi/reads_test.go 逐行扫读侧文件，建表语句会让
//     "读侧不写库"这条守卫变红，而且"打开一个列表页就把库建出来"本身就是副作用。
//
// 代价是它不迁移：一个 v1 的库在这里读到的是旧形状，查询会报 "no such column/table"，
// 由调用方当成"需要先打开一次写侧"处理（页面写「字典库需要升级」）。
func OpenDictDBExistingReadOnly(path string) (*DictDB, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("kb: stat %s: %w", path, err)
	}
	db, err := store.Open(path)
	if err != nil {
		return nil, err
	}
	return &DictDB{db: db, path: path}, nil
}

// Close 释放句柄。
func (d *DictDB) Close() error {
	if d == nil || d.db == nil {
		return nil
	}
	return d.db.Close()
}

// Path 返回这个库的文件路径（页面与错误信息里要显示）。
func (d *DictDB) Path() string { return d.path }

// DB 暴露底层的 *sql.DB，只给"按 id 反查所属条目"这种一次性小查询用。
//
// 它**不**用来写：写入口是 ImportValues / UpdateValue / AddAssociation，它们在事务里做完整的
// 差量。一个外部拿到底层句柄就能绕过所有约束。
func (d *DictDB) DB() *sql.DB { return d.db }

// SchemaVersion 读库里的 schema 版本（只读，不解码、不迁移）。空库返回 ""。
func (d *DictDB) SchemaVersion() (string, error) {
	var v string
	err := d.db.QueryRow(`SELECT value FROM kb_meta WHERE key = 'schema_version'`).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		// kb_meta 可能不存在（v1 之前的库或外来文件）：把它当成"没有版本"而不是错误。
		return "", nil
	}
	return v, nil
}

// ------------------------------------------------------------------ 迁移

// migrate 把库升到 DictSchemaVersion。
//
// 三条规矩：
//   - 空库（没有 kb_meta / 没有版本）→ 建 v2 表，写版本；
//   - v1 → 走 upgradeV1ToV2（保留数据，绝不删库重建）；
//   - 认不出的版本 → **显式拒绝**。读一个比自己新的库，最可能的后果是静默丢掉它不认识的列。
func (d *DictDB) migrate() error {
	if err := d.ensureMeta(); err != nil {
		return err
	}
	version, err := d.SchemaVersion()
	if err != nil {
		return err
	}
	switch version {
	case "":
		// 新库，或一个从来没写过版本的库。建表 + 记版本。
		if _, err := d.db.Exec(dictSchema); err != nil {
			return fmt.Errorf("kb: create dictionary tables in %s: %w", d.path, err)
		}
		return d.setVersion(DictSchemaVersion)
	case "1":
		if err := d.upgradeV1ToV2(); err != nil {
			return err
		}
		return d.setVersion(DictSchemaVersion)
	case DictSchemaVersion:
		// 已经是最新：仍然跑一遍 IF NOT EXISTS 建表，补上可能缺的（比如新增的视图）。
		if _, err := d.db.Exec(dictSchema); err != nil {
			return fmt.Errorf("kb: ensure dictionary tables in %s: %w", d.path, err)
		}
		return nil
	default:
		return fmt.Errorf("kb: %s has schema version %q, this build understands %q "+
			"(a newer build wrote it; using an older build here would silently drop columns it does not know)",
			d.path, version, DictSchemaVersion)
	}
}

// ensureMeta 建 kb_meta（v1 也有这张表；这里只是保证它存在，不改版本）。
func (d *DictDB) ensureMeta() error {
	if _, err := d.db.Exec(
		`CREATE TABLE IF NOT EXISTS kb_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("kb: create kb_meta in %s: %w", d.path, err)
	}
	return nil
}

// setVersion 写 schema 版本。
func (d *DictDB) setVersion(v string) error {
	if _, err := d.db.Exec(
		`INSERT INTO kb_meta (key, value) VALUES ('schema_version', ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, v); err != nil {
		return fmt.Errorf("kb: record schema version %s: %w", v, err)
	}
	return nil
}

// upgradeV1ToV2 是 spec §3.9 的迁移：把"每份字典一批值"合并成"全局一池 + 来源表"。
//
// 做法是把旧表改名让位（`ALTER TABLE ... RENAME` 会让外键引用自动跟着改），再建新表、
// 按 value 归并、把关联/分类/标签按归并后的 id 重写，最后删旧表。全程一个事务。
//
// **不删用户数据**：
//   - 同一个值在多份字典里的多行合并成一行，取 id 最小那行的 author_weight/success_count；
//   - 被合并掉的行如果带着**不同的非空备注**，追加成「另注：…」保留，不静默丢弃；
//   - 每行的 hint_count 变成来源行的 occurrences（它记的就是"在那份文件里出现几次"）。
func (d *DictDB) upgradeV1ToV2() error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("kb: begin v1→v2 migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 幂等：重复跑不会因为"表已经改名了"而失败。
	var hasOld bool
	if err := tx.QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='dict_value'`).Scan(&hasOld); err != nil {
		return fmt.Errorf("kb: probe v1 tables: %w", err)
	}
	var oldHasEntryID bool
	if hasOld {
		rows, err := tx.Query(`SELECT name FROM pragma_table_info('dict_value')`)
		if err != nil {
			return fmt.Errorf("kb: read v1 columns: %w", err)
		}
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				rows.Close()
				return fmt.Errorf("kb: scan v1 column: %w", err)
			}
			if name == "entry_id" {
				oldHasEntryID = true
			}
		}
		rows.Close()
	}
	if !oldHasEntryID {
		// 已经是单池形状（或空库）：只补建表。
		if _, err := tx.Exec(dictSchema); err != nil {
			return fmt.Errorf("kb: create v2 tables: %w", err)
		}
		return tx.Commit()
	}

	steps := []string{
		`ALTER TABLE dict_value RENAME TO zz_v1_value`,
		`ALTER TABLE dict_value_category RENAME TO zz_v1_vc`,
		`ALTER TABLE dict_value_tag RENAME TO zz_v1_vt`,
		`ALTER TABLE dict_association RENAME TO zz_v1_assoc`,
	}
	for _, q := range steps {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("kb: v1→v2 rename (%s): %w", q, err)
		}
	}

	// 新表（视图会在最后单独建，因为它依赖 dict_value 的最终形状）。
	if _, err := tx.Exec(strings.Replace(dictSchema, "CREATE VIEW IF NOT EXISTS dict_value_view AS", "-- view 稍后建\n--", 1)); err != nil {
		return fmt.Errorf("kb: v1→v2 create tables: %w", err)
	}

	// 归并：按 value 分组，每组取 id 最小那行的作者态字段。
	if _, err := tx.Exec(`
		INSERT INTO dict_value (value, author_weight, success_count, comment)
		SELECT value, author_weight, success_count, comment FROM (
			SELECT value, author_weight, success_count, comment,
			       ROW_NUMBER() OVER (PARTITION BY value ORDER BY id) AS rn
			FROM zz_v1_value
		) WHERE rn = 1`); err != nil {
		return fmt.Errorf("kb: v1→v2 merge values: %w", err)
	}

	// 来源：每一条旧行（值 × 字典）变一条来源，occurrences 取旧的 hint_count（缺省 1）。
	if _, err := tx.Exec(`
		INSERT INTO dict_value_source (value_id, entry_id, sort_index, occurrences)
		SELECT nv.id, ov.entry_id, ov.sort_index, MAX(1, ov.hint_count)
		FROM zz_v1_value ov
		JOIN dict_value nv ON nv.value = ov.value`); err != nil {
		return fmt.Errorf("kb: v1→v2 build sources: %w", err)
	}

	// 分类 / 标签：按归并后的 value_id 重写，重复的合并掉。
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO dict_value_category (value_id, category_id)
		SELECT nv.id, ovc.category_id
		FROM zz_v1_vc ovc
		JOIN zz_v1_value ov ON ov.id = ovc.value_id
		JOIN dict_value nv ON nv.value = ov.value`); err != nil {
		return fmt.Errorf("kb: v1→v2 rewrite categories: %w", err)
	}
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO dict_value_tag (value_id, tag_id)
		SELECT nv.id, ovt.tag_id
		FROM zz_v1_vt ovt
		JOIN zz_v1_value ov ON ov.id = ovt.value_id
		JOIN dict_value nv ON nv.value = ov.value`); err != nil {
		return fmt.Errorf("kb: v1→v2 rewrite tags: %w", err)
	}
	// 关联：两端都要按归并后的 id 重写；归并后可能撞成同一对，OR IGNORE 去重。
	if _, err := tx.Exec(`
		INSERT OR IGNORE INTO dict_association (value_id, associated_id, hint_count, success_count, comment)
		SELECT n1.id, n2.id, a.hint_count, a.success_count, a.comment
		FROM zz_v1_assoc a
		JOIN zz_v1_value o1 ON o1.id = a.value_id
		JOIN zz_v1_value o2 ON o2.id = a.associated_id
		JOIN dict_value n1 ON n1.value = o1.value
		JOIN dict_value n2 ON n2.value = o2.value
		WHERE n1.id <> n2.id`); err != nil {
		return fmt.Errorf("kb: v1→v2 rewrite associations: %w", err)
	}

	// 被合并掉的那些行如果带着不同的非空备注，追加进去，不静默丢。
	if err := mergeDroppedComments(tx); err != nil {
		return err
	}

	for _, q := range []string{
		`DROP TABLE zz_v1_assoc`, `DROP TABLE zz_v1_vt`, `DROP TABLE zz_v1_vc`, `DROP TABLE zz_v1_value`,
	} {
		if _, err := tx.Exec(q); err != nil {
			return fmt.Errorf("kb: v1→v2 drop old (%s): %w", q, err)
		}
	}

	// 视图最后建：它引用 dict_value 与 dict_value_source，两者此时都是最终形状。
	if _, err := tx.Exec(`
		CREATE VIEW IF NOT EXISTS dict_value_view AS
		SELECT v.id, v.value, v.author_weight, v.success_count, v.comment,
		       COALESCE(SUM(s.occurrences), 0) AS hint_count
		FROM dict_value v
		LEFT JOIN dict_value_source s ON s.value_id = v.id
		GROUP BY v.id`); err != nil {
		return fmt.Errorf("kb: v1→v2 create view: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit v1→v2 migration: %w", err)
	}
	return nil
}

// mergeDroppedComments 把"被归并掉的行"里不同的非空备注追加到保留下来的那一行。
//
// 为什么单独做而不是塞进 SQL：这是唯一一处**会丢用户文字**的地方（同一个值在两份字典里各写了
// 一句备注，归并后只剩一句）。用一次扫描把它做完，比在 SQL 里写聚合子查询便宜且可读。
func mergeDroppedComments(tx *sql.Tx) error {
	rows, err := tx.Query(`
		SELECT value, comment FROM (
			SELECT value, comment, ROW_NUMBER() OVER (PARTITION BY value ORDER BY id) AS rn
			FROM zz_v1_value WHERE comment <> ''
		) WHERE rn > 1`)
	if err != nil {
		return fmt.Errorf("kb: read merged-away comments: %w", err)
	}
	type pending struct{ value, comment string }
	var extra []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.value, &p.comment); err != nil {
			rows.Close()
			return fmt.Errorf("kb: scan merged-away comment: %w", err)
		}
		extra = append(extra, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("kb: read merged-away comments: %w", err)
	}
	for _, p := range extra {
		// 保留原备注，把"另一份字典里写的那句"接在后面，并标明来源，读者才知道为什么有两句。
		if _, err := tx.Exec(`
			UPDATE dict_value
			SET comment = CASE WHEN comment = '' THEN ?1 ELSE comment || char(10) || ?1 END
			WHERE value = ?2`, "另注："+strings.TrimSpace(p.comment), p.value); err != nil {
			return fmt.Errorf("kb: append merged-away comment for %q: %w", p.value, err)
		}
	}
	return nil
}

// ------------------------------------------------------------------ 写入

// ImportOutcome 是一次入库的结果。
//
// 计数单位是**来源行**（这份字典收录了几个值），因为导入这个动作改的就是来源。`NewValues`
// 单独报：其中有多少个是池里原本没有的——那是单池的合并点，也是"这份字典带来了多少新知识"。
type ImportOutcome struct {
	Inserted   int  `json:"inserted"`   // 新增来源行（这份字典新收录）
	Removed    int  `json:"removed"`    // 删掉的来源行（文件里已经没有）
	Kept       int  `json:"kept"`       // 内容没变的来源行
	NewValues  int  `json:"new_values"` // 其中池里原本没有的值（单池合并点）
	NoOp       bool `json:"no_op"`
	TotalAfter int  `json:"total_after"` // 这份字典现在收录多少个值
}

// ImportValues 把一份归一化后的值列表写进单池，并把这份字典的来源换成文件的内容。
//
// 三步，一个事务：
//  1. INSERT OR IGNORE 把值放进池（已存在就什么都不做——这是单池的合并点）；
//  2. 写/更新 (value_id, entry_id) 的来源行（sort_index + occurrences）；
//  3. 删掉这份字典里已经不在文件中的来源行。
//
// 三条保证：
//   - **幂等**：同样的输入跑两次，第二次 NoOp（来源行内容全同，没有要删的）；
//   - **不重置任何计数**：success_count / author_weight / comment / 分类 / 标签都挂在值上，
//     导入只碰来源与 occurrences。攒了半年的实战命中不会因为重导一次文件而清零；
//   - **全有或全无**：整批在一个事务里，中途失败回滚。
//
// occurrences 是"这个值在这份文件里出现几次"，由归一化阶段算出来；缺省按 1 处理。
func (d *DictDB) ImportValues(ctx context.Context, entryID string, values []string, occurrences map[string]int) (ImportOutcome, error) {
	var out ImportOutcome
	if entryID == "" {
		return out, errors.New("kb: entry id is empty")
	}

	existing, err := d.existingSources(ctx, entryID)
	if err != nil {
		return out, err
	}

	type want struct {
		index int
		occ   int
	}
	wanted := make(map[string]want, len(values))
	order := make([]string, 0, len(values))
	for i, v := range values {
		occ := 1
		if occurrences != nil {
			if n, ok := occurrences[v]; ok && n > 0 {
				occ = n
			}
		}
		wanted[v] = want{index: i, occ: occ}
		order = append(order, v)
	}

	// 幂等判断：这份字典的来源行与目标完全一致 → 什么都不做。
	if len(existing) == len(wanted) {
		same := true
		for v, cur := range existing {
			w, ok := wanted[v]
			if !ok || w.index != cur.sortIndex || w.occ != cur.occurrences {
				same = false
				break
			}
		}
		if same {
			out.NoOp = true
			out.Kept = len(existing)
			out.TotalAfter = len(existing)
			return out, nil
		}
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return out, fmt.Errorf("kb: begin import transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 3. 先删：这份字典里已经不在新集合里的来源行。
	for v := range existing {
		if _, keep := wanted[v]; keep {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM dict_value_source WHERE entry_id = ? AND value_id =
			   (SELECT id FROM dict_value WHERE value = ?)`, entryID, v); err != nil {
			return out, fmt.Errorf("kb: delete stale source %q: %w", v, err)
		}
		out.Removed++
	}

	// 1+2. 插池 + 写来源。
	for _, v := range order {
		w := wanted[v]

		// 池里有没有这个值？这一步同时告诉我们"这次导入带来多少新知识"。
		var valueID int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM dict_value WHERE value = ?`, v).Scan(&valueID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			res, ierr := tx.ExecContext(ctx, `INSERT INTO dict_value (value) VALUES (?)`, v)
			if ierr != nil {
				return out, fmt.Errorf("kb: insert value %q: %w", v, ierr)
			}
			valueID, ierr = res.LastInsertId()
			if ierr != nil {
				return out, fmt.Errorf("kb: read new value id for %q: %w", v, ierr)
			}
			out.NewValues++
		case err != nil:
			return out, fmt.Errorf("kb: look up value %q: %w", v, err)
		}

		if cur, ok := existing[v]; ok && cur.sortIndex == w.index && cur.occurrences == w.occ {
			out.Kept++
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO dict_value_source (value_id, entry_id, sort_index, occurrences)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(value_id, entry_id) DO UPDATE
			   SET sort_index = excluded.sort_index, occurrences = excluded.occurrences`,
			valueID, entryID, w.index, w.occ); err != nil {
			return out, fmt.Errorf("kb: upsert source for %q: %w", v, err)
		}
		if _, ok := existing[v]; !ok {
			out.Inserted++
		} else {
			out.Kept++
		}
	}

	if err := tx.Commit(); err != nil {
		return out, fmt.Errorf("kb: commit import: %w", err)
	}
	out.TotalAfter = len(wanted)
	return out, nil
}

// existingSources 读一份字典已有的来源行（值 → 序号与出现次数），供差量计算用。
func (d *DictDB) existingSources(ctx context.Context, entryID string) (map[string]struct {
	sortIndex   int
	occurrences int
}, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT v.value, s.sort_index, s.occurrences
		FROM dict_value_source s JOIN dict_value v ON v.id = s.value_id
		WHERE s.entry_id = ?`, entryID)
	if err != nil {
		return nil, fmt.Errorf("kb: read existing sources of %s: %w", entryID, err)
	}
	defer rows.Close()
	out := map[string]struct {
		sortIndex   int
		occurrences int
	}{}
	for rows.Next() {
		var v string
		var idx, occ int
		if err := rows.Scan(&v, &idx, &occ); err != nil {
			return nil, fmt.Errorf("kb: scan existing source of %s: %w", entryID, err)
		}
		out[v] = struct {
			sortIndex   int
			occurrences int
		}{sortIndex: idx, occurrences: occ}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read existing sources of %s: %w", entryID, err)
	}
	return out, nil
}

// ValueCount 返回一份字典收录了多少个值。文件在、这里是 0 → 页面写"值还没入库"。
func (d *DictDB) ValueCount(ctx context.Context, entryID string) (int, error) {
	var n int
	err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value_source WHERE entry_id = ?`, entryID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("kb: count values of %s: %w", entryID, err)
	}
	return n, nil
}

// CountsByEntry 一次读出每份字典收录了多少值，供书架页避免 N+1 查询。
func (d *DictDB) CountsByEntry(ctx context.Context) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT entry_id, COUNT(*) FROM dict_value_source GROUP BY entry_id`)
	if err != nil {
		return nil, fmt.Errorf("kb: count values per entry: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, fmt.Errorf("kb: scan value count: %w", err)
		}
		out[id] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: count values per entry: %w", err)
	}
	return out, nil
}

// OrphanEntryIDs 返回"来源表里有、但对应的条目文件不在 known 里"的条目 id（排序后）。
//
// 这是 §3.1 要求的两种不一致之一：一份字典的文件被删了，它的来源行还在库里。它必须显式出现
// ——否则下一次有人建同名条目，会得到一批"凭空出现"的值。
func (d *DictDB) OrphanEntryIDs(ctx context.Context, known map[string]bool) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT DISTINCT entry_id FROM dict_value_source`)
	if err != nil {
		return nil, fmt.Errorf("kb: read entry ids with sources: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("kb: scan entry id: %w", err)
		}
		if !known[id] {
			out = append(out, id)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read entry ids with sources: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// OrphanValueCount 返回"池里没有**任何**来源"的值有多少个。
//
// 单池之下这是正常的中间状态（删掉一份字典后，只被它收录的值就变成孤儿），也**不自动删**：
// 它可能是作者手写的、或另一份字典只是还没导回来。页面报数字 + 给清理入口。
func (d *DictDB) OrphanValueCount(ctx context.Context) (int, error) {
	var n int
	err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value v
		 WHERE NOT EXISTS (SELECT 1 FROM dict_value_source s WHERE s.value_id = v.id)`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("kb: count orphan values: %w", err)
	}
	return n, nil
}

// DeleteEntrySources 删掉一份字典的**全部来源行**。值留在池里（它可能被别的字典收录，
// 也可能作为独立知识留着）。返回删了几条来源。
func (d *DictDB) DeleteEntrySources(ctx context.Context, entryID string) (int, error) {
	res, err := d.db.ExecContext(ctx, `DELETE FROM dict_value_source WHERE entry_id = ?`, entryID)
	if err != nil {
		return 0, fmt.Errorf("kb: delete sources of %s: %w", entryID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("kb: delete sources of %s: %w", entryID, err)
	}
	return int(n), nil
}

// PurgeOrphanValues 删掉没有任何来源的值（连分类/标签/关联）。**只在用户明确要求时调用**，
// 因为它是不可逆的。
func (d *DictDB) PurgeOrphanValues(ctx context.Context) (int, error) {
	res, err := d.db.ExecContext(ctx, `
		DELETE FROM dict_value WHERE id IN (
			SELECT v.id FROM dict_value v
			WHERE NOT EXISTS (SELECT 1 FROM dict_value_source s WHERE s.value_id = v.id))`)
	if err != nil {
		return 0, fmt.Errorf("kb: purge orphan values: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("kb: purge orphan values: %w", err)
	}
	return int(n), nil
}

// ------------------------------------------------------------------ 值级编辑

// ErrDictValueMissing 表示要改的那个值不存在。
var ErrDictValueMissing = errors.New("kb: dictionary value not found")

// DictNotFoundError / DictInvalidError 让 handler 能把"找错了"与"给错了"分开报。
type DictNotFoundError struct{ Msg string }

func (e *DictNotFoundError) Error() string        { return e.Msg }
func (e *DictNotFoundError) Is(target error) bool { return target == ErrDictValueMissing }

type DictInvalidError struct{ Msg string }

func (e *DictInvalidError) Error() string { return e.Msg }

// 值级编辑的边界。它们不是性能限制，是"这个名字还要不要放进去"的判断：
// 一个 200 字的分类名在任何界面上都显示不出来。
const (
	MaxVocabNameRunes = 40
	MaxCommentRunes   = 500
	MaxVocabPerValue  = 20
)

// ValueEdit 是一次值级编辑。指针为 nil 表示"这个字段不动"。
type ValueEdit struct {
	ValueID      int64
	AuthorWeight *int
	Comment      *string
	Categories   *[]string
	Tags         *[]string
}

// UpdateValue 改一个值的作者态字段。整组替换 categories/tags，不是增量——
// "把这个值的分类改成这组"比"加一个分类"更接近作者的意思（后者会让删分类无处可去）。
//
// 注意这是**全局**的改动：单池之下值只有一份，改一次所有收录它的字典都看到同一个数
// （spec §3.2.1）。
func (d *DictDB) UpdateValue(ctx context.Context, in ValueEdit) error {
	if in.ValueID <= 0 {
		return &DictInvalidError{Msg: "值 id 必须是正整数"}
	}
	var exists int64
	err := d.db.QueryRowContext(ctx, `SELECT id FROM dict_value WHERE id = ?`, in.ValueID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return &DictNotFoundError{Msg: fmt.Sprintf("没有 id 为 %d 的值", in.ValueID)}
	}
	if err != nil {
		return fmt.Errorf("kb: look up value %d: %w", in.ValueID, err)
	}

	if in.AuthorWeight != nil {
		w := *in.AuthorWeight
		if w < 0 || w > 100 {
			return &DictInvalidError{Msg: fmt.Sprintf("作者权重必须在 0–100 之间（给了 %d）", w)}
		}
		if _, err := d.db.ExecContext(ctx,
			`UPDATE dict_value SET author_weight = ? WHERE id = ?`, w, in.ValueID); err != nil {
			return fmt.Errorf("kb: update author weight of %d: %w", in.ValueID, err)
		}
	}
	if in.Comment != nil {
		c := strings.TrimSpace(*in.Comment)
		if n := len([]rune(c)); n > MaxCommentRunes {
			return &DictInvalidError{Msg: fmt.Sprintf("备注最多 %d 字（给了 %d 字）", MaxCommentRunes, n)}
		}
		if _, err := d.db.ExecContext(ctx,
			`UPDATE dict_value SET comment = ? WHERE id = ?`, c, in.ValueID); err != nil {
			return fmt.Errorf("kb: update comment of %d: %w", in.ValueID, err)
		}
	}
	if in.Categories != nil {
		if err := d.replaceVocabLinks(ctx, "dict_value_category", "category_id", "dict_category", in.ValueID, *in.Categories); err != nil {
			return err
		}
	}
	if in.Tags != nil {
		if err := d.replaceVocabLinks(ctx, "dict_value_tag", "tag_id", "dict_tag", in.ValueID, *in.Tags); err != nil {
			return err
		}
	}
	return nil
}

// replaceVocabLinks 用一组名字整体替换某个值在某个词表上的关联。
//
// 三件事在一个事务里：建词（不存在就插入）、删旧链、插新链。分开做的话，中途失败会留下
// "分类建出来了但没链上"这种半截状态，而它看起来和"分类没变"一模一样。
func (d *DictDB) replaceVocabLinks(ctx context.Context, linkTable, linkCol, vocabTable string, valueID int64, names []string) error {
	// 名字先清洗与校验，再动库：一个超长名字不该让整个事务走到一半才失败。
	clean := make([]string, 0, len(names))
	seen := map[string]bool{}
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || seen[n] {
			continue
		}
		if len([]rune(n)) > MaxVocabNameRunes {
			return &DictInvalidError{Msg: fmt.Sprintf("分类/标签名最多 %d 字：%q", MaxVocabNameRunes, n)}
		}
		seen[n] = true
		clean = append(clean, n)
	}
	if len(clean) > MaxVocabPerValue {
		return &DictInvalidError{Msg: fmt.Sprintf("一个值最多挂 %d 个分类/标签（给了 %d 个）",
			MaxVocabPerValue, len(clean))}
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("kb: begin vocabulary transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	ids := make([]int64, 0, len(clean))
	for _, name := range clean {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO `+vocabTable+` (name) VALUES (?)`, name); err != nil {
			return fmt.Errorf("kb: ensure %s %q: %w", vocabTable, name, err)
		}
		var id int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM `+vocabTable+` WHERE name = ?`, name).Scan(&id); err != nil {
			return fmt.Errorf("kb: read %s id for %q: %w", vocabTable, name, err)
		}
		ids = append(ids, id)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+linkTable+` WHERE value_id = ?`, valueID); err != nil {
		return fmt.Errorf("kb: clear %s of value %d: %w", linkTable, valueID, err)
	}
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO `+linkTable+` (value_id, `+linkCol+`) VALUES (?, ?)`, valueID, id); err != nil {
			return fmt.Errorf("kb: link %s to value %d: %w", linkTable, valueID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit vocabulary change: %w", err)
	}
	return nil
}

// AddAssociation 连一条 value → associated 的配套关系（已存在就只更新备注）。
func (d *DictDB) AddAssociation(ctx context.Context, valueID, associatedID int64, comment string) error {
	if valueID == associatedID {
		return &DictInvalidError{Msg: "一个值不能与它自己配对"}
	}
	comment = strings.TrimSpace(comment)
	if len([]rune(comment)) > MaxCommentRunes {
		return &DictInvalidError{Msg: fmt.Sprintf("备注最多 %d 字", MaxCommentRunes)}
	}
	for _, id := range []int64{valueID, associatedID} {
		var got int64
		err := d.db.QueryRowContext(ctx, `SELECT id FROM dict_value WHERE id = ?`, id).Scan(&got)
		if errors.Is(err, sql.ErrNoRows) {
			return &DictNotFoundError{Msg: fmt.Sprintf("没有 id 为 %d 的值", id)}
		}
		if err != nil {
			return fmt.Errorf("kb: look up value %d: %w", id, err)
		}
	}
	// **只存一条有向记录**（value → associated），查询时两个方向都看。
	//
	// 曾经存过两条（正反各一行），结果是 AssociationsOf 把同一对关系读了两次，页面上
	// "admin : 123456" 出现两遍——一条标 →、一条标 ←，看起来像配了两遍。有向存储 + 双向查询
	// 既保住"谁指向谁"，又不会重复。
	if _, err := d.db.ExecContext(ctx,
		`INSERT INTO dict_association (value_id, associated_id, comment) VALUES (?, ?, ?)
		 ON CONFLICT(value_id, associated_id) DO UPDATE SET comment = excluded.comment`,
		valueID, associatedID, comment); err != nil {
		return fmt.Errorf("kb: add association %d → %d: %w", valueID, associatedID, err)
	}
	return nil
}

// RemoveAssociation 删掉一条配套关系（双向一起删）。
func (d *DictDB) RemoveAssociation(ctx context.Context, valueID, associatedID int64) error {
	if _, err := d.db.ExecContext(ctx,
		`DELETE FROM dict_association
		 WHERE (value_id = ?1 AND associated_id = ?2) OR (value_id = ?2 AND associated_id = ?1)`,
		valueID, associatedID); err != nil {
		return fmt.Errorf("kb: remove association %d ↔ %d: %w", valueID, associatedID, err)
	}
	return nil
}

// ------------------------------------------------------------------ 导出

// ExportValues 按 sort_index 返回一份字典收录的值，用于导出规范格式。
//
// 单池之下要 join 来源表：值属于池，顺序属于"这份字典"。
func (d *DictDB) ExportValues(ctx context.Context, entryID string) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT v.value
		FROM dict_value_source s JOIN dict_value v ON v.id = s.value_id
		WHERE s.entry_id = ?
		ORDER BY s.sort_index, v.id`, entryID)
	if err != nil {
		return nil, fmt.Errorf("kb: export values of %s: %w", entryID, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("kb: scan export value: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: export values of %s: %w", entryID, err)
	}
	return out, nil
}

// RenderCanonical 把值列表渲染成规范格式（UTF-8 / LF / 一行一值 / 末尾一个 LF）。
//
// 与归一化共用 canonicalValues：于是"导入再导出"得到同一份字节，可以 diff。
func RenderCanonical(values []string) []byte {
	return []byte(canonicalValues(values))
}

// EnsureCategories 保证这些分类名在受控词表里存在（不存在就插入），返回 name → id。
func (d *DictDB) EnsureCategories(ctx context.Context, names []string) (map[string]int64, error) {
	return d.ensureVocab(ctx, "dict_category", names)
}

// EnsureTags 同上，标签词表。
func (d *DictDB) EnsureTags(ctx context.Context, names []string) (map[string]int64, error) {
	return d.ensureVocab(ctx, "dict_tag", names)
}

func (d *DictDB) ensureVocab(ctx context.Context, table string, names []string) (map[string]int64, error) {
	out := make(map[string]int64, len(names))
	if len(names) == 0 {
		return out, nil
	}
	// table 只来自本文件的常量，不是用户输入；值仍然全部走占位符。
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, err := d.db.ExecContext(ctx, `INSERT OR IGNORE INTO `+table+` (name) VALUES (?)`, name); err != nil {
			return nil, fmt.Errorf("kb: ensure %s %q: %w", table, name, err)
		}
		var id int64
		if err := d.db.QueryRowContext(ctx, `SELECT id FROM `+table+` WHERE name = ?`, name).Scan(&id); err != nil {
			return nil, fmt.Errorf("kb: read %s id for %q: %w", table, name, err)
		}
		out[name] = id
	}
	return out, nil
}

// VocabList 读一个受控词表的全部词，供筛选下拉用。table 只接受两个常量名。
func (d *DictDB) VocabList(ctx context.Context, kind string) ([]string, error) {
	table := "dict_category"
	if kind == "tag" {
		table = "dict_tag"
	}
	rows, err := d.db.QueryContext(ctx, `SELECT name FROM `+table+` ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("kb: list %s: %w", table, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("kb: scan %s name: %w", table, err)
		}
		out = append(out, name)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: list %s: %w", table, err)
	}
	return out, nil
}
