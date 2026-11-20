// 本文件是字典值的**存储层**：`<data>/kb/kb.db`（spec §3，D12）。
//
// # 为什么字典破例进数据库
//
// 别的 kind 一份条目就是"一段说明 + 若干字段"；字典不是——一份字典里几万个值，每个值有自己
// 的权重、分类、标签、关联、命中次数。压成一个附件之后，页面看不到值、按值搜不到、
// `admin : 123456` 这种配套关系做不了。原始的 Fuzz Armory 文档（doc/ 下）就是按"值是一行
// 数据"设计的，六张表照抄它的形状。
//
// # 两个权威，不重叠
//
//   - 条目文件（`entries/dictionary/<slug>.md`）：身份与元数据（title/summary/分类/状态）；
//   - `kb.db`：值与值级事实。
//
// 文件里没有 `value`，库里没有 title/summary。两边对不上时**显式报出来**（见 OrphanEntryIDs、
// ValueCount），绝不静默——"文件在、值没入库"必须与"这个字典是空的"分开说。
//
// # 计数语义（照原始文档，别改）
//
//	hint_count   该值在这份字典里重复出现的次数（导入时算出，重新导入会重算，不累加）
//	success_count 该值实战命中的次数（运行态，导入不动它）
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
const DictSchemaVersion = "1"

// DictDBPath 是字典库在 KB 根下的位置。
func DictDBPath(kbRoot string) string { return filepath.Join(kbRoot, "kb.db") }

// dictSchema 是建表语句。全部 IF NOT EXISTS：重复打开是幂等的，不会因为"表已存在"失败。
//
// 外键必须靠 DSN 的 `_foreign_keys=1` 打开（store.Open 的 pragmaParams 里有），SQLite 默认
// 是关的——关着的时候 ON DELETE CASCADE 只是句注释。
const dictSchema = `
CREATE TABLE IF NOT EXISTS kb_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 值：一份字典里的一行。value 在**同一份字典内**唯一（不是全库唯一：同一个 /admin 会出现在
-- 多份字典里，各自有不同权重与排序；全库唯一会逼所有字典共享一行）。
--
-- author_weight 缺省 **0**，不是"中性 50"：导入一份字典时没有任何人标过优先级，写成 50 等于
-- 替作者编了一个"全都中等重要"，而且它会把 0–100 的量程一次性吃掉一半，让权重看起来总是
-- 五十几分却分不出高下。0 的意思是"还没标"，显示成 0 分是诚实的。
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
CREATE INDEX IF NOT EXISTS dict_value_entry_sort ON dict_value(entry_id, sort_index);
CREATE INDEX IF NOT EXISTS dict_value_entry_val  ON dict_value(entry_id, value);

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

-- 值 ↔ 值：admin : 123456 这种配套关系，自带计数（原始文档 §4 的核心诉求）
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

// DefaultWeightRule 是缺省系数。数值的选择标准是"两个计数各能贡献多少分"：
// 文件里出现 20 次就顶到上限（20 × 0.05 = 1.0... 见下），实战命中 25 次顶到上限。
//
// 实际取值：hint 每次 +0.5 分，最多 +10；success 每次 +3 分，最多 +60。理由是实战命中比
// "字典里重复出现"强得多——一个只被重复收录、从没打中过的值不该排在前面。
func DefaultWeightRule() WeightRule {
	return WeightRule{RuleVersion: 1, HitPer: 0.5, HitCap: 10, SuccessPer: 3, SuccessCap: 60}
}

// CalculatedWeight 算一个值的权重：
//
//	clamp(0, 100, author + min(hint*HitPer, HitCap) + min(success*SuccessPer, SuccessCap))
//
// 返回值保留一位小数：整数会让"1 次命中"和"0 次命中"在页面上完全一样（0.5 分被截成 0）。
// 调用方应当先过一遍 WithDefaults（零值字段在这里会按默认规则补上，两处逻辑一致）。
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

// OpenDictDB 打开（必要时创建）字典库并建表。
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

// OpenDictDBExistingReadOnly 打开**已存在**的字典库，只读，不建表。
//
// 用途是"列表页顺便读一下每份字典有多少值"。它必须满足两个条件：
//   - 文件不在就返回 nil, nil（不是错误：一个还没有字典的 KB 本来就该没有 kb.db）；
//   - **不发任何写语句**：internal/httpapi/reads_test.go 逐行扫读侧文件，OpenDictDB 里的
//     CREATE TABLE 会让"读侧不写库"这条守卫变红，而且"打开一个列表页就把库建出来"本身
//     就是副作用。
//
// 代价是它不校验表是否存在：库在但表不在时，查询会报 "no such table"，由调用方当成
// "这份库还不完整"处理。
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

// migrate 建表并写 schema 版本。它只 ADD，不重建——见 README 的"旧库自动升"约定。
func (d *DictDB) migrate() error {
	if _, err := d.db.Exec(dictSchema); err != nil {
		return fmt.Errorf("kb: create dictionary tables in %s: %w", d.path, err)
	}
	var current string
	err := d.db.QueryRow(`SELECT value FROM kb_meta WHERE key = 'schema_version'`).Scan(&current)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := d.db.Exec(`INSERT INTO kb_meta (key, value) VALUES ('schema_version', ?)`, DictSchemaVersion); err != nil {
			return fmt.Errorf("kb: record schema version: %w", err)
		}
	case err != nil:
		return fmt.Errorf("kb: read schema version: %w", err)
	case current != DictSchemaVersion:
		// 未来的版本在这里显式拒绝，而不是"凑合着用"：读一个比自己新的库，最可能的后果是
		// 静默丢掉它不认识的列。
		return fmt.Errorf("kb: %s has schema version %q, this build understands %q",
			d.path, current, DictSchemaVersion)
	}
	return nil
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
// 它**不**用来写：写入口是 ImportValues / DeleteEntryValues，它们在事务里做完整的差量。
// 一个外部拿到底层句柄就能绕过所有约束（比如跳过幂等判断直接 INSERT），所以这里只允许读。
func (d *DictDB) DB() *sql.DB { return d.db }

// ------------------------------------------------------------------ 写入

// ImportOutcome 是一次入库的结果。
type ImportOutcome struct {
	Inserted   int  `json:"inserted"`
	Removed    int  `json:"removed"`
	Kept       int  `json:"kept"`
	NoOp       bool `json:"no_op"`
	TotalAfter int  `json:"total_after"`
}

// ImportValues 把一份归一化后的值列表写进某个条目，并返回差量。
//
// 三条保证：
//
//  1. **幂等**：同样的输入跑两次，第二次是 NoOp（不新建、不删除、不重置计数）。判据是
//     "库里已有的 (sorted value, sort_index) 与这次完全一致"，不是调用方说的哈希——调用方
//     可能对着旧文件调它。
//  2. **保留计数**：值没变时 hint_count/success_count/author_weight/comment 都保留。
//     "重新导入"不该把用户攒了半年的 success_count 清零。
//  3. **全有或全无**：整批在一个事务里；中途失败回滚，不会留下半份字典。
//
// hitCounts 是"这个值在文件里重复出现了几次"，由归一化阶段算出来；缺省按 1 处理。
func (d *DictDB) ImportValues(ctx context.Context, entryID string, values []string, hitCounts map[string]int) (ImportOutcome, error) {
	var out ImportOutcome
	if entryID == "" {
		return out, errors.New("kb: entry id is empty")
	}

	existing, err := d.existingValues(ctx, entryID)
	if err != nil {
		return out, err
	}

	// 目标状态：(value → sort_index, hint_count)，顺序即文件顺序。
	type want struct {
		index int
		hint  int
	}
	wanted := make(map[string]want, len(values))
	order := make([]string, 0, len(values))
	for i, v := range values {
		hint := 1
		if hitCounts != nil {
			if n, ok := hitCounts[v]; ok && n > 0 {
				hint = n
			}
		}
		wanted[v] = want{index: i, hint: hint}
		order = append(order, v)
	}

	// 幂等判断：值集合、顺序、重复计数三者都没变 → 什么都不做。
	if len(existing) == len(wanted) {
		same := true
		for v, cur := range existing {
			w, ok := wanted[v]
			if !ok || w.index != cur.sortIndex || w.hint != cur.hintCount {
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

	// 删除不在新集合里的值（连带关联，靠 ON DELETE CASCADE）。
	for v := range existing {
		if _, keep := wanted[v]; keep {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM dict_value WHERE entry_id = ? AND value = ?`, entryID, v); err != nil {
			return out, fmt.Errorf("kb: delete stale value %q: %w", v, err)
		}
		out.Removed++
	}

	// 新值插入、老值只更新"文件决定的那几个字段"（sort_index 与 hint_count）。
	for _, v := range order {
		w := wanted[v]
		if cur, ok := existing[v]; ok {
			if cur.sortIndex == w.index && cur.hintCount == w.hint {
				out.Kept++
				continue
			}
			if _, err := tx.ExecContext(ctx,
				`UPDATE dict_value SET sort_index = ?, hint_count = ? WHERE entry_id = ? AND value = ?`,
				w.index, w.hint, entryID, v); err != nil {
				return out, fmt.Errorf("kb: update value %q: %w", v, err)
			}
			out.Kept++
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO dict_value (entry_id, value, sort_index, hint_count) VALUES (?, ?, ?, ?)`,
			entryID, v, w.index, w.hint); err != nil {
			return out, fmt.Errorf("kb: insert value %q: %w", v, err)
		}
		out.Inserted++
	}

	if err := tx.Commit(); err != nil {
		return out, fmt.Errorf("kb: commit import: %w", err)
	}
	out.TotalAfter = len(wanted)
	return out, nil
}

// existingValues 读一个条目已有的值（值 → 序号与重复计数），供差量计算用。
func (d *DictDB) existingValues(ctx context.Context, entryID string) (map[string]struct {
	sortIndex int
	hintCount int
}, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT value, sort_index, hint_count FROM dict_value WHERE entry_id = ?`, entryID)
	if err != nil {
		return nil, fmt.Errorf("kb: read existing values of %s: %w", entryID, err)
	}
	defer rows.Close()
	out := map[string]struct {
		sortIndex int
		hintCount int
	}{}
	for rows.Next() {
		var v string
		var idx, hint int
		if err := rows.Scan(&v, &idx, &hint); err != nil {
			return nil, fmt.Errorf("kb: scan existing value of %s: %w", entryID, err)
		}
		out[v] = struct {
			sortIndex int
			hintCount int
		}{sortIndex: idx, hintCount: hint}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read existing values of %s: %w", entryID, err)
	}
	return out, nil
}

// ValueCount 返回一个条目在库里的值条数。文件在、这里是 0 → 页面写"值还没入库"。
func (d *DictDB) ValueCount(ctx context.Context, entryID string) (int, error) {
	var n int
	err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_value WHERE entry_id = ?`, entryID).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("kb: count values of %s: %w", entryID, err)
	}
	return n, nil
}

// CountsByEntry 一次读出每个条目的值条数，供书架页避免 N+1 查询。
func (d *DictDB) CountsByEntry(ctx context.Context) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT entry_id, COUNT(*) FROM dict_value GROUP BY entry_id`)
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

// OrphanEntryIDs 返回"库里有值、但对应的条目文件不在 known 里"的条目 id（排序后）。
//
// 这是 §3.1 要求的两种不一致之一。它必须显式出现：一个删掉的条目把值留在库里，下一次有人
// 建同名条目就会得到一批"凭空出现"的值。
func (d *DictDB) OrphanEntryIDs(ctx context.Context, known map[string]bool) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `SELECT DISTINCT entry_id FROM dict_value`)
	if err != nil {
		return nil, fmt.Errorf("kb: read entry ids with values: %w", err)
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
		return nil, fmt.Errorf("kb: read entry ids with values: %w", err)
	}
	sort.Strings(out)
	return out, nil
}

// DeleteEntryValues 删掉一个条目的全部值（连带分类/标签/关联）。返回删了几个值。
//
// 这是孤儿清理与"删除条目"用的；它不删条目文件——文件归文件层管。
func (d *DictDB) DeleteEntryValues(ctx context.Context, entryID string) (int, error) {
	res, err := d.db.ExecContext(ctx, `DELETE FROM dict_value WHERE entry_id = ?`, entryID)
	if err != nil {
		return 0, fmt.Errorf("kb: delete values of %s: %w", entryID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("kb: delete values of %s: %w", entryID, err)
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
func (d *DictDB) UpdateValue(ctx context.Context, in ValueEdit) error {
	if in.ValueID <= 0 {
		return &DictInvalidError{Msg: "值 id 必须是正整数"}
	}
	var exists int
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

// AddAssociation 连一条 value → associated 的配套关系（已存在就只更新备注与计数不动）。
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

// ExportValues 按 sort_index 返回一个条目的值，用于导出规范格式。
func (d *DictDB) ExportValues(ctx context.Context, entryID string) ([]string, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT value FROM dict_value WHERE entry_id = ? ORDER BY sort_index, id`, entryID)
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
