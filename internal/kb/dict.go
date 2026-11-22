// 本文件是字典值的**存储层**：`<data>/kb/dictionary.db`（spec §3，D12 + D13 + §17.5 H）。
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
// 字典；删掉一份字典而**不删值**。所以加 `dict_value_source(value_id, import_path, sort_index,
// occurrences)`。
//
// # 两个权威，不重叠
//
//   - 条目文件（`entries/dictionary/<slug>.md`）：身份与元数据（title/summary/分类/状态）；
//   - `dictionary.db`：值与值级事实。
//
// 文件里没有 `value`，库里没有 title/summary。两边对不上时**显式报出来**（见 OrphanImportPaths、
// OrphanValueCount），绝不静默。
//
// # 计数语义（照原始文档，别改）
//
//	occurrences  这个值在**某一份**字典文件里出现几次（导入时重算）
//	hint_count   被几个值文件收录 —— **物化列**，由导入单点维护（见 DictSchemaVersion）
//	success_count 实战命中次数（运行态，导入不动它）
//
// 权重是算出来的，不是人写的（spec §3.3）：只由上面两个计数得出（原文如此，v6 起不再有
// "作者分"这第三个输入）。
package kb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Blue-Seventeen/vuln-harvest/internal/store"
)

// DictSchemaVersion 是 dictionary.db 的 schema 版本，存进 kb_meta。
//
// v1：值按 import_path 隔离（每份字典一批值），hint_count 是列。
// v2：单池（value 全局唯一）+ dict_value_source 来源表 + hint_count 派生（视图）。
// v3：hint_count **物化成列**（由导入单点维护），视图取消。
// v4：**字典库不再有"条目"这一层**。来源的身份从 `import_path`（一份字典条目）换成
//
//	`import_path`（一个导入的值文件）；新增 `dict_import` 记导入批次。
//
// 为什么从"派生"退回"物化"：v2 用视图每次查询重算，实测 20 万值时打开一页值要 1900 ms
// （视图对全部来源行做 GROUP BY，连"按值排序"都被拖慢，因为 GROUP BY 挡掉了 value 唯一索引）。
// 换成真列后：按值排 0 ms（走索引）、按权重排 ~100 ms。
//
// 代价是"多一个同步点"，但这个同步点只有**一个写入方**——导入（以及删来源）。
// success_count 才有两个写入方（导入不动它、以后的 AI/工具写它），所以 calculated_weight
// 仍然派生：把两个写入方都要记得重算的东西存进库，才是真的容易错。
//
// v4 为什么去掉条目层（spec §17.5 J）：用户定的模型是"所有字典汇成一个仓库，靠分类与标签
// 区分这组值什么时候用"。条目承载的标题/摘要/什么时候用对一个值池没有意义；"这是哪份字典"
// 由分类+标签回答。于是 `entries/dictionary/*.md` 不再是字典库的一部分，导入的幂等与溯源
// 改由 `dict_import`（一个文件一行）承担。
//
// v5：`hint_count` 的含义从"所有来源的 occurrences 之和"改成"**被几个值文件收录**"（来源行数）。
// 同一份文件里把同一个值写五遍只算一次——那是排版噪声，不是重要性。
//
// v6：**删掉 `author_weight`（作者分）**。原文 Fuzz Armory 里没有这个字段，它的权重只由
// `hint_count` 与 `success_count` 两项得出；作者分是本项目自己加的，用户 2026-11-21 判定去掉。
// 已经填过的分数折进 `comment`，不静默丢（见 upgradeV5ToV6）。
//
// v7：新增 `last_hit_at`（最近一次实战命中的时间）。理由是**命中是一次事件，不记时间就永远
// 补不回来**：先落地"记录一次命中"、把时间存下来，时间衰减那一步可以之后按需算（权重是派生
// 值，什么时候开始用它都不需要迁移）；反过来先做衰减再加列，中间那段命中就永远没有时间。
// 空串表示"从没记录过命中"，不是 1970 年。
const DictSchemaVersion = "7"

// DictDBName 是字典库的文件名。
//
// **一个库一个 .db 文件**（spec §17.5 H）：`dictionary.db` / `fingerprint.db` / …，全部放在
// `<data>/kb/` 下统一管理。不把六类塞进一个文件，是因为一个库损坏会搬倒全部，且大库会把
// 小库的查询与备份一起拖慢。
const DictDBName = "dictionary.db"

// legacyDictDBName 是拆库之前的名字。整库只有一个 kb.db 的时代留下来的文件要能认出来，
// 否则用户升级之后会看到"字典库是空的"——值还在盘上，只是名字变了。
const legacyDictDBName = "kb.db"

// DictDBPath 是字典库在 KB 根下的位置。
func DictDBPath(kbRoot string) string { return filepath.Join(kbRoot, DictDBName) }

// AdoptLegacyDictDB 把旧的 kb.db 改名成 dictionary.db（一次性）。
//
// 只在"新名字不存在、旧名字存在"时动，且改名失败**不算错**：最坏结果是这次按"没有字典库"
// 处理，而不是把一个能用的库弄坏。SQLite 的 -wal/-shm 兄弟文件跟着一起改，否则会读到过期的
// 日志（这是最容易忘的一步）。
func AdoptLegacyDictDB(kbRoot string) {
	newPath := filepath.Join(kbRoot, DictDBName)
	oldPath := filepath.Join(kbRoot, legacyDictDBName)
	if _, err := os.Stat(newPath); err == nil {
		return // 已经是新名字了
	}
	if _, err := os.Stat(oldPath); err != nil {
		return // 两个都没有：确实还没有字典库
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if err := os.Rename(oldPath+suffix, newPath+suffix); err != nil && suffix == "" {
			return // 主文件都改不了，就放弃，按"没有库"处理
		}
	}
}

// dictSchema 是 v2 的建表语句。全部 IF NOT EXISTS：重复打开是幂等的。
//
// 外键必须靠 DSN 的 `_foreign_keys=1` 打开（store.Open 的 pragmaParams 里有），SQLite 默认
// 是关的——关着的时候 ON DELETE CASCADE 只是句注释。
const dictSchema = `
CREATE TABLE IF NOT EXISTS kb_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 导入批次：**一个值文件一行**。这是字典库里唯一还带"文件名/时间"的东西。
--
-- 它不叫"字典"，因为它不是字典：它只记"这批值是从哪个文件、什么时候、以什么内容进来的"。
-- 三条用途，每条都有具体的地方在用：
--   1. 幂等：同一个路径重导，来源行按新内容重算，不翻倍；
--   2. 溯源：这个值是从哪来的（页面上"来自哪些文件"，冲突时能解释 hint_count）；
--   3. 差量：重导时能算出"新增 N、删除 M"。
--
-- 为什么不记标题/摘要/什么时候用：那是知识条目的字段，对一个值池没有意义——同一份文件导进来
-- 之后，这组值"什么时候用"由它们身上的分类与标签回答（spec §17.5 A/J）。
CREATE TABLE IF NOT EXISTS dict_import (
    path          TEXT PRIMARY KEY,              -- 相对 KB 根，如 dictionaries/top-common/values.txt
    values_sha256 TEXT    NOT NULL,              -- 归一后值的哈希：判断"这次和上次一样吗"
    source_sha256 TEXT    NOT NULL DEFAULT '',   -- 原件哈希：追溯"从哪个原始文件来的"
    values_count  INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    imported_at   TEXT    NOT NULL
);

-- 值：**全局唯一**的一池（原文 dictionary 表）。没有 import_path：值不属于某份字典，
-- 它属于知识本身；一个值可以被多份字典收录（见 dict_value_source）。
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    value         TEXT    NOT NULL,
    -- v6 起没有 author_weight：原文没有"作者分"这个概念，权重只由下面两个计数得出。
    success_count INTEGER NOT NULL DEFAULT 0  CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    -- 这个值在**所有**字典里的总出现次数（= 所有来源行的 occurrences 之和）。
    -- 物化的派生量：只有导入与删来源会改它，改完立刻按来源重算（见 refreshHintCounts）。
    hint_count    INTEGER NOT NULL DEFAULT 0  CHECK (hint_count >= 0),
    -- 最近一次实战命中的时刻（UTC RFC3339）。空串 = 从没记录过命中。
    -- v7 才有；命中和它同一条 UPDATE 写入，见 RecordHit。
    last_hit_at   TEXT    NOT NULL DEFAULT '',
    UNIQUE (value)
);

CREATE TABLE IF NOT EXISTS dict_value_source (
    value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    import_path TEXT    NOT NULL,
    sort_index  INTEGER NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    PRIMARY KEY (value_id, import_path)
);
CREATE INDEX IF NOT EXISTS dict_source_entry ON dict_value_source(import_path, sort_index);
-- hint_count 两用：排序键（"重复次数"），以及孤儿值判定（hint_count = 0 ⟺ 没有来源）。
CREATE INDEX IF NOT EXISTS dict_value_hint ON dict_value(hint_count);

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

// WeightRule 是权重的计算规则（spec §3.3）。它从 kb.json 读，有默认值；改常数不改历史计数。
//
// 公式本体在 weight.go（WeightSQL / Weight），这里只放两个可调的常数。为什么常数放配置而
// 不是写死：它是可辩论的业务判断，不是物理常数；写成文件则改的时候不用迁移数据库，改动本身
// 还能进 git。
//
// 2026-11-22 起公式从"系数×次数 + 硬上限"改成渐近式（理由见 weight.go），RuleVersion 升到 2。
// 旧的四个键（hit_per / hit_cap / success_per / success_cap）不再读取：系统尚未发布，不留双线
// ——一份旧 kb.json 里的这四个键会被 json 静默忽略，两个新键取默认值，行为与"没配过"一致。
type WeightRule struct {
	RuleVersion int     `json:"rule_version"`
	HintHalf    float64 `json:"hint_half"`
	SuccessHalf float64 `json:"success_half"`
	// DecayHalfLifeDays 是时间衰减的半衰期（天）：命中项的分数每过这么多天掉一半。
	//
	// 2026-11-22 引入，RuleVersion 随之升到 3。它和上面两个常数同类——可辩论的业务判断，
	// 所以放 kb.json 而不是写死在代码里。
	DecayHalfLifeDays float64 `json:"decay_half_life_days"`
}

// DefaultWeightRule 是缺省常数：拿到一半预算所需的次数，两项都是 20 次。
//
//	hint=20    → 5.0 分（预算 10 的一半）
//	success=20 → 45.0 分（预算 90 的一半）
//
// 20 这个数的判据是"几次命中该占掉一半分"：20 次实战命中是强而不罕见的信号，再多就该
// 由别的信息（时间衰减、命中率）来区分，而不是继续加分。
func DefaultWeightRule() WeightRule {
	return WeightRule{RuleVersion: 3, HintHalf: 20, SuccessHalf: 20, DecayHalfLifeDays: 180}
}

// DictDB 是 dictionary.db 的句柄。零值不可用；用 OpenDictDB 打开。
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
//   - 文件不在就返回 nil, nil（不是错误：一个还没有字典的 KB 本来就该没有 dictionary.db）；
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
	// **一步一步往上走，每一步只走一级**。
	//
	// 曾经是"每个 case 跑自己那一步，然后把版本号直接盖成最新"——那样一个 v1 的库跑完 v1→v2
	// 就被标成最新版，后面的步骤全被跳过。跳过改形状的步骤也许看不出来（因为 dictSchema 永远
	// 是当前形状），但跳过**改语义**的步骤（v5 的 hint_count 重算、v6 的删列）会留下一个
	// "版本号说对了、数据其实没改"的库，而页面上一切正常。
	for hop := 0; hop <= 16; hop++ {
		if version == DictSchemaVersion {
			break
		}
		if hop == 16 {
			return fmt.Errorf("kb: migration of %s does not converge (stuck at %q)", d.path, version)
		}
		var err error
		next := ""
		switch version {
		case "":
			// 新库，或一个从来没写过版本的库。建表之后就是最新形状。
			if _, err = d.db.Exec(dictSchema); err == nil {
				next = DictSchemaVersion
			}
		case "1":
			err, next = d.upgradeV1ToV2(), "2"
		case "2":
			err, next = d.upgradeV2ToV3(), "3"
		case "3":
			err, next = d.upgradeV3ToV4(), "4"
		case "4":
			err, next = d.upgradeV4ToV5(), "5"
		case "5":
			err, next = d.upgradeV5ToV6(), "6"
		case "6":
			err, next = d.upgradeV6ToV7(), "7"
		default:
			return fmt.Errorf("kb: %s has schema version %q, this build understands %q "+
				"(a newer build wrote it; using an older build here would silently drop columns it does not know)",
				d.path, version, DictSchemaVersion)
		}
		if err != nil {
			return err
		}
		if err := d.setVersion(next); err != nil {
			return err
		}
		version = next
	}

	// 已经是最新：仍然跑一遍 IF NOT EXISTS 建表，补上可能缺的（比如新增的视图）。
	if _, err := d.db.Exec(dictSchema); err != nil {
		return fmt.Errorf("kb: ensure dictionary tables in %s: %w", d.path, err)
	}
	return nil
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
//   - 同一个值在多份字典里的多行合并成一行，取 id 最小那行的 success_count；
//   - 那一行的 author_weight 折进备注（这个列在 v6 已经删了，见 upgradeV5ToV6）；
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

	// 新表（v3 没有视图，所以直接建）。
	if _, err := tx.Exec(dictSchema); err != nil {
		return fmt.Errorf("kb: v1→v2 create tables: %w", err)
	}

	// 归并：按 value 分组，每组取 id 最小那行的作者态字段。
	//
	// v6 起 `dict_value` 没有 author_weight，所以旧库里填过的分数**折进备注**。这里必须处理，
	// 而不是等到 v5→v6：这条 INSERT 直接对着"当前形状"的 DDL 写，列不存在就整条失败。
	if _, err := tx.Exec(`
		INSERT INTO dict_value (value, success_count, comment)
		SELECT value, success_count,
		       CASE WHEN author_weight > 0
		            THEN comment || char(10) || '（原版作者分 ' || author_weight || '）'
		            ELSE comment END
		FROM (
			SELECT value, author_weight, success_count, comment,
			       ROW_NUMBER() OVER (PARTITION BY value ORDER BY id) AS rn
			FROM zz_v1_value
		) WHERE rn = 1`); err != nil {
		return fmt.Errorf("kb: v1→v2 merge values: %w", err)
	}

	// 来源：每一条旧行（值 × 字典）变一条来源，occurrences 取旧的 hint_count（缺省 1）。
	if _, err := tx.Exec(`
		INSERT INTO dict_value_source (value_id, import_path, sort_index, occurrences)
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

	// hint_count 物化一次：它现在是列，不是视图。
	if _, err := tx.Exec(`
		UPDATE dict_value SET hint_count = (
			SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id)`); err != nil {
		return fmt.Errorf("kb: v1→v2 materialize hint_count: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit v1→v2 migration: %w", err)
	}
	return nil
}

// upgradeV2ToV3 把 v2 的"hint_count 派生（视图）"改成"hint_count 物化列"。
//
// 只做两件事：给 dict_value 加列、按来源填一次、把视图删掉。数据一行不动——这是这条迁移
// 最该保持的样子：它改的是**性能布局**，不是语义。
//
// 视图必须真的 DROP：留着它会有两个"hint_count"同时存在（列与视图），而 SQLite 在
// `SELECT ... FROM dict_value_view` 与 `FROM dict_value` 上给出不同的数，排查起来极其难受。
func (d *DictDB) upgradeV2ToV3() error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("kb: begin v2→v3 migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 已经有这一列就不用再加（迁移可能被中断后重跑）。
	var hasColumn bool
	rows, err := tx.Query(`SELECT name FROM pragma_table_info('dict_value')`)
	if err != nil {
		return fmt.Errorf("kb: read v2 columns: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("kb: scan v2 column: %w", err)
		}
		if name == "hint_count" {
			hasColumn = true
		}
	}
	rows.Close()
	if !hasColumn {
		if _, err := tx.Exec(`ALTER TABLE dict_value ADD COLUMN hint_count INTEGER NOT NULL DEFAULT 0 CHECK (hint_count >= 0)`); err != nil {
			return fmt.Errorf("kb: v2→v3 add hint_count: %w", err)
		}
	}
	if _, err := tx.Exec(`
		UPDATE dict_value SET hint_count = (
			SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id)`); err != nil {
		return fmt.Errorf("kb: v2→v3 backfill hint_count: %w", err)
	}
	if _, err := tx.Exec(`DROP VIEW IF EXISTS dict_value_view`); err != nil {
		return fmt.Errorf("kb: v2→v3 drop view: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit v2→v3 migration: %w", err)
	}
	return nil
}

// upgradeV3ToV4 把"来源属于某份字典条目"改成"来源属于某个导入的值文件"。
//
// 改两处，值本身一行不动：
//  1. `dict_value_source.entry_id` → `import_path`（SQLite 改列名要重建表，因为要一并改主键）；
//  2. 给每个出现过的来源身份补一条 `dict_import`。
//
// 迁移过来的 `dict_import` 行**没有哈希**（旧模型里哈希在条目文件头上，库这边没存），
// 所以 `values_sha256` 留空、`note` 写明来历。留空而不是编一个：一个假的哈希会让"这份文件
// 重导过吗"永远答错。空哈希的含义是"不知道"，页面据此显示"来历不明，重导一次即可补齐"。
func (d *DictDB) upgradeV3ToV4() error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("kb: begin v3→v4 migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 已经改过就不用再来（迁移可能被中断后重跑）。
	var hasLegacyColumn bool
	rows, err := tx.Query(`SELECT name FROM pragma_table_info('dict_value_source')`)
	if err != nil {
		return fmt.Errorf("kb: read v3 columns: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("kb: scan v3 column: %w", err)
		}
		if name == "entry_id" {
			hasLegacyColumn = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("kb: read v3 columns: %w", err)
	}

	if hasLegacyColumn {
		// 索引必须**先删**再重建：SQLite 在 RENAME TABLE 时会把索引一起带过去，于是
		// `CREATE INDEX IF NOT EXISTS dict_source_entry` 会因为"这个名字已经存在"什么都不做，
		// 而那个同名索引随后被 DROP TABLE 一起删掉 —— 最后新表上**一个索引都没有**，
		// 页面还能跑，只是每次按文件筛都全表扫。这种"性能悄悄退化"最难发现。
		steps := []string{
			`DROP INDEX IF EXISTS dict_source_entry`,
			`ALTER TABLE dict_value_source RENAME TO zz_v3_source`,
			`CREATE TABLE dict_value_source (
				value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
				import_path TEXT    NOT NULL,
				sort_index  INTEGER NOT NULL,
				occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
				PRIMARY KEY (value_id, import_path)
			)`,
			`INSERT INTO dict_value_source (value_id, import_path, sort_index, occurrences)
			 SELECT value_id, entry_id, sort_index, occurrences FROM zz_v3_source`,
			`DROP TABLE zz_v3_source`,
			`CREATE INDEX IF NOT EXISTS dict_source_entry ON dict_value_source(import_path, sort_index)`,
		}
		for _, q := range steps {
			if _, err := tx.Exec(q); err != nil {
				return fmt.Errorf("kb: v3→v4 rebuild sources: %w", err)
			}
		}
	}

	// **建表必须排在重建之后**。
	//
	// 两件事都被这个顺序卡住：
	//   1. dictSchema 里的 `CREATE INDEX ... ON dict_value_source(import_path, ...)` 在旧表（只有
	//      entry_id）上会直接报 `no such column: import_path`。曾经它在重建**之前**跑，只是碰巧
	//      没炸——同名索引恰好已经存在，`IF NOT EXISTS` 让它变成空操作。一个 v2 的库顺着链式
	//      迁移走到这一步（没有那个索引），立刻炸出来。
	//   2. dict_import 必须存在，否则后面写批次记录报 `no such table`（也踩过：迁移静默失败，
	//      而值列表照样能跑，因为那条 SELECT 不引用 import_path）。
	//
	// 重建之后表已经是新形状，dictSchema 里全是 IF NOT EXISTS，跑它是幂等的。
	if _, err := tx.Exec(dictSchema); err != nil {
		return fmt.Errorf("kb: v3→v4 create tables: %w", err)
	}

	// 把来源身份从"条目 id"解析成"值文件路径"。
	//
	// 旧的来源身份是 `dictionary/<slug>`（一个条目），现在要的是值文件路径。两者之间唯一可靠的
	// 桥是条目文件头里的 values_file —— 所以迁移要**读文件**。读不到就保留旧 id 并写明，
	// 而不是编一个路径：一个编出来的路径会让"重导这份字典"指向一个不存在的文件。
	remap, notes, err := resolveLegacyImportPaths(filepath.Dir(d.path))
	if err != nil {
		return fmt.Errorf("kb: v3→v4 resolve entry files: %w", err)
	}
	for oldID, newPath := range remap {
		if newPath == oldID {
			continue
		}
		if _, err := tx.Exec(
			`UPDATE dict_value_source SET import_path = ? WHERE import_path = ?`, newPath, oldID); err != nil {
			return fmt.Errorf("kb: v3→v4 remap %s → %s: %w", oldID, newPath, err)
		}
	}

	// 补 dict_import：每个出现过的来源身份一条，值数取它的来源行数。
	rows2, err := tx.Query(`SELECT import_path, COUNT(*) FROM dict_value_source GROUP BY import_path`)
	if err != nil {
		return fmt.Errorf("kb: v3→v4 read sources: %w", err)
	}
	type pending struct {
		path  string
		count int
	}
	var pendings []pending
	for rows2.Next() {
		var p pending
		if err := rows2.Scan(&p.path, &p.count); err != nil {
			rows2.Close()
			return fmt.Errorf("kb: v3→v4 scan source: %w", err)
		}
		pendings = append(pendings, p)
	}
	rows2.Close()
	if err := rows2.Err(); err != nil {
		return fmt.Errorf("kb: v3→v4 read sources: %w", err)
	}
	now := time.Now().Format(time.RFC3339)
	for _, p := range pendings {
		note := notes[p.path]
		if note == "" {
			note = "迁移自旧版：当时每个来源是一份「字典条目」，没有存文件哈希；重导一次即可补齐"
		}
		if err := upsertImport(context.Background(), tx, ImportRecord{
			Path: p.path, ValuesCount: p.count, Note: note, ImportedAt: now,
		}); err != nil {
			return fmt.Errorf("kb: v3→v4 backfill imports: %w", err)
		}
	}

	// hint_count 重算一次。刚重建过来源表，顺手把它对齐——迁移的职责是"搬完之后数据仍然
	// 自洽"，而不是"搬完就算"。v3 的 hint_count 本该已经对，但那是一个靠每日写入维护的物化
	// 列，没有理由在一个已经重写来源表的迁移里还去信它。
	if _, err := tx.Exec(`
		UPDATE dict_value SET hint_count = (
			SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id)`); err != nil {
		return fmt.Errorf("kb: v3→v4 refresh hint_count: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit v3→v4 migration: %w", err)
	}
	return nil
}

// upgradeV4ToV5 把 hint_count 从"occurrences 之和"改成"来源行数"。
//
// **只改含义、不改列**：一条 UPDATE 就够，没有重建表。这是最轻的一次迁移，但它改变的是
// 每个值的排序依据，所以必须显式记版本——不记的话，一个 v4 库里存的是旧含义的数，
// 页面上却按新含义去解释，两者差多少完全取决于当初那些文件里重复了多少行。
func (d *DictDB) upgradeV4ToV5() error {
	if _, err := d.db.Exec(`
		UPDATE dict_value SET hint_count = (
			SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id)`); err != nil {
		return fmt.Errorf("kb: v4→v5 recompute hint_count: %w", err)
	}
	return nil
}

// upgradeV5ToV6 删掉 `author_weight`（作者分）。
//
// 为什么会删：原文 Fuzz Armory 的 `dictionary` 表里**没有这个字段**，它的权重只有
// `hint_count * 系数 + success_count * 系数` 两项。作者分是本项目自己加的"人给的优先级"，
// 用户 2026-11-21 判定应当去掉（spec §17.5 P）。
//
// **不静默丢数据**：已经填过的分数先折进 `comment`（备注那一列在页面上看得见，用户能自己判断
// 要不要删掉这句话）。顺序必须是先折后删——删完列，这个判断就没法做了。
func (d *DictDB) upgradeV5ToV6() error {
	tx, err := d.db.Begin()
	if err != nil {
		return fmt.Errorf("kb: begin v5→v6 migration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// 幂等：列已经没了就只补建表（重跑不会因为"没有这一列"而失败）。
	var hasColumn bool
	rows, err := tx.Query(`SELECT name FROM pragma_table_info('dict_value')`)
	if err != nil {
		return fmt.Errorf("kb: v5→v6 read columns: %w", err)
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return fmt.Errorf("kb: v5→v6 scan column: %w", err)
		}
		if name == "author_weight" {
			hasColumn = true
		}
	}
	rows.Close()
	if !hasColumn {
		if _, err := tx.Exec(dictSchema); err != nil {
			return fmt.Errorf("kb: v5→v6 create tables: %w", err)
		}
		return tx.Commit()
	}

	if _, err := tx.Exec(`
		UPDATE dict_value
		SET comment = CASE WHEN comment = ''
		                   THEN '（原版作者分 ' || author_weight || '）'
		                   ELSE comment || char(10) || '（原版作者分 ' || author_weight || '）' END
		WHERE author_weight > 0`); err != nil {
		return fmt.Errorf("kb: v5→v6 keep author weights as comments: %w", err)
	}
	if _, err := tx.Exec(`ALTER TABLE dict_value DROP COLUMN author_weight`); err != nil {
		return fmt.Errorf("kb: v5→v6 drop author_weight: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit v5→v6 migration: %w", err)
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
//  2. 写/更新 (value_id, import_path) 的来源行（sort_index + occurrences）；
//  3. 删掉这份字典里已经不在文件中的来源行。
//
// 三条保证：
//   - **幂等**：同样的输入跑两次，第二次 NoOp（来源行内容全同，没有要删的）；
//   - **不重置任何计数**：success_count / comment / 分类 / 标签都挂在值上，
//     导入只碰来源与 occurrences。攒了半年的实战命中不会因为重导一次文件而清零；
//   - **全有或全无**：整批在一个事务里，中途失败回滚。
//
// occurrences 是"这个值在这份文件里出现几次"，由归一化阶段算出来；缺省按 1 处理。
//
// 只写来源、不写 dict_import 记录；带记录的是 ImportBatch（页面用那条）。
func (d *DictDB) ImportValues(ctx context.Context, importPath string, values []string, occurrences map[string]int) (ImportOutcome, error) {
	return d.importBatchWithVocab(ctx, ImportRecord{Path: importPath}, values, occurrences, nil, nil, false)
}

// ImportBatch 与 ImportValues 相同，但在**同一个事务**里写下 `dict_import` 记录，并把
// categories / tags 打给这批值。
//
// 为什么必须同一个事务：批次记录与来源行是同一个事实的两个面。只写一边会留下
// "有来源但没记录"（溯源断了）或"有记录但没有来源"（页面显示收录 0 条）——两种都看起来正常。
//
// 分类/标签是**只增不减**的：导入给这批值加上去，但不会摘掉任何东西。原因是值与分类的关联
// 分不清"导入加的"还是"手工加的"，而摘掉会破坏用户手写的判断。要减少就逐个值手工改。
func (d *DictDB) ImportBatch(ctx context.Context, rec ImportRecord, values []string,
	occurrences map[string]int, categories, tags []string) (ImportOutcome, error) {
	// 分类是**封闭词表**（spec §17.5 R）：不在表里的名字直接拒绝。
	//
	// 校验放在最前面：一次导入会建词、建来源、写批次记录，全都已经在一个事务里，但"拒绝"
	// 应该发生在读值、算差量之前——否则一个拼错的分类名会走完整条路才失败，而用户看到的是
	// 一个"导入失败"而不是"你写的分类不存在"。
	if err := ValidateCategories(categories); err != nil {
		return ImportOutcome{}, err
	}
	rec.ValuesCount = len(values)
	return d.importBatchWithVocab(ctx, rec, values, occurrences,
		CanonicalCategories(categories), tags, true)
}

// importBatchWithVocab 是唯一的实现。ImportValues / ImportBatch 都是它的薄包装。
//
// writeRecord 决定要不要写 dict_import：**只有 ImportBatch 写**。低层的 ImportValues 没有
// 文件哈希（它拿到的只是一串值），写一条哈希为空的记录会得到一条"看起来像旧版迁移"的
// 假记录——那条记录会让"重导一次即可补齐"的提示永远对这条来源成立。
func (d *DictDB) importBatchWithVocab(ctx context.Context, rec ImportRecord,
	values []string, occurrences map[string]int, categories, tags []string, writeRecord bool) (ImportOutcome, error) {
	var out ImportOutcome
	importPath := strings.TrimSpace(rec.Path)
	if importPath == "" {
		return out, errors.New("kb: import path is empty")
	}

	existing, err := d.existingSources(ctx, importPath)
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
			// 内容没变，但**批次记录仍然要写**：用户重导了一次同样的文件，那条记录的时间与
			// 哈希应该更新（"我刚导过"这件事发生过）。只有分类/标签还需要应用。
			if writeRecord {
				if err := d.applyImportRecordAndVocab(ctx, rec, categories, tags); err != nil {
					return out, err
				}
			}
			return out, nil
		}
	}

	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return out, fmt.Errorf("kb: begin import transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var touched []int64 // 这次导入碰到过的值 id，用来重算 hint_count

	// 3. 先删：这份字典里已经不在新集合里的来源行。
	for v := range existing {
		if _, keep := wanted[v]; keep {
			continue
		}
		var staleID int64
		if err := tx.QueryRowContext(ctx,
			`SELECT id FROM dict_value WHERE value = ?`, v).Scan(&staleID); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue // 值已经不在池里了，来源行也随之没了（级联）
			}
			return out, fmt.Errorf("kb: look up value %q: %w", v, err)
		}
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM dict_value_source WHERE import_path = ? AND value_id = ?`, importPath, staleID); err != nil {
			return out, fmt.Errorf("kb: delete stale source %q: %w", v, err)
		}
		touched = append(touched, staleID)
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

		touched = append(touched, valueID)
		if cur, ok := existing[v]; ok && cur.sortIndex == w.index && cur.occurrences == w.occ {
			out.Kept++
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO dict_value_source (value_id, import_path, sort_index, occurrences)
			 VALUES (?, ?, ?, ?)
			 ON CONFLICT(value_id, import_path) DO UPDATE
			   SET sort_index = excluded.sort_index, occurrences = excluded.occurrences`,
			valueID, importPath, w.index, w.occ); err != nil {
			return out, fmt.Errorf("kb: upsert source for %q: %w", v, err)
		}
		if _, ok := existing[v]; !ok {
			out.Inserted++
		} else {
			out.Kept++
		}
	}

	// hint_count 的唯一维护点：把这次碰到的值就地重算（范围只有这个批次的值，不会扫全池）。
	if err := refreshHintCounts(ctx, tx, touched); err != nil {
		return out, err
	}

	// 批次记录 + 分类/标签：与来源行在同一个事务里（见 ImportBatch 的注释）。
	if writeRecord {
		if err := writeImportInTx(ctx, tx, rec); err != nil {
			return out, err
		}
	}
	if err := applyVocabInTx(ctx, tx, touched, categories, tags); err != nil {
		return out, err
	}

	if err := tx.Commit(); err != nil {
		return out, fmt.Errorf("kb: commit import: %w", err)
	}
	out.TotalAfter = len(wanted)
	return out, nil
}

// applyImportRecordAndVocab 是"内容没变（NoOp）"那条路的写入：只更新批次记录、只加分类/标签。
//
// 它自己开一个事务，因为 NoOp 分支在主事务之前就返回了。分两个事务是安全的：这里写的两样
// 东西都不影响来源行与 hint_count，失败重来一遍即可（幂等）。
func (d *DictDB) applyImportRecordAndVocab(ctx context.Context, rec ImportRecord, categories, tags []string) error {
	tx, err := d.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("kb: begin record import: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := writeImportInTx(ctx, tx, rec); err != nil {
		return err
	}
	if len(categories) > 0 || len(tags) > 0 {
		// 这批值的 id：按来源路径取（内容没变，来源行还在）。
		rows, err := tx.QueryContext(ctx,
			`SELECT value_id FROM dict_value_source WHERE import_path = ?`, rec.Path)
		if err != nil {
			return fmt.Errorf("kb: read values of %s: %w", rec.Path, err)
		}
		var ids []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return fmt.Errorf("kb: scan value of %s: %w", rec.Path, err)
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("kb: read values of %s: %w", rec.Path, err)
		}
		if err := applyVocabInTx(ctx, tx, ids, categories, tags); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("kb: commit record import: %w", err)
	}
	return nil
}

// writeImportInTx 写批次记录；rec.Path 为空时跳过（老调用方只写值、不记批次）。
func writeImportInTx(ctx context.Context, tx *sql.Tx, rec ImportRecord) error {
	if strings.TrimSpace(rec.Path) == "" {
		return nil
	}
	if rec.Note == "" {
		rec.Note = ""
	}
	return upsertImport(ctx, tx, rec)
}

// applyVocabInTx 把分类/标签打给一批值（**只增不减**，理由见 ImportBatch 的注释）。
//
// 分类/标签都在固定词表里（dict_category / dict_tag），遇到新词先建再挂。
func applyVocabInTx(ctx context.Context, tx *sql.Tx, valueIDs []int64, categories, tags []string) error {
	if len(valueIDs) == 0 || (len(categories) == 0 && len(tags) == 0) {
		return nil
	}
	if err := ensureVocabInTx(ctx, tx, "dict_category", categories); err != nil {
		return err
	}
	if err := ensureVocabInTx(ctx, tx, "dict_tag", tags); err != nil {
		return err
	}
	if err := linkVocabInTx(ctx, tx, "dict_value_category", "category_id", "dict_category", valueIDs, categories); err != nil {
		return err
	}
	return linkVocabInTx(ctx, tx, "dict_value_tag", "tag_id", "dict_tag", valueIDs, tags)
}

// refreshHintCounts 按来源重算这些值的 hint_count。
//
// 这是 hint_count 作为"物化列"的**唯一**更新入口：任何改 dict_value_source 的地方都必须
// 在同一个事务里调它，否则列与来源就会不一致。目前只有两处：ImportValues（写/删来源）
// 与 DeleteEntrySources（删一份字典的全部来源）。
//
// touched 为空时什么都不做（空 IN () 在 SQLite 里是语法错误）。
func refreshHintCounts(ctx context.Context, tx *sql.Tx, touched []int64) error {
	if len(touched) == 0 {
		return nil
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(touched)), ",")
	args := make([]any, len(touched))
	for i, id := range touched {
		args[i] = id
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE dict_value SET hint_count = (
			SELECT COUNT(*) FROM dict_value_source s WHERE s.value_id = dict_value.id)
		WHERE id IN (`+placeholders+`)`, args...); err != nil {
		return fmt.Errorf("kb: refresh hint_count: %w", err)
	}
	return nil
}

// existingSources 读一份字典已有的来源行（值 → 序号与出现次数），供差量计算用。
func (d *DictDB) existingSources(ctx context.Context, importPath string) (map[string]struct {
	sortIndex   int
	occurrences int
}, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT v.value, s.sort_index, s.occurrences
		FROM dict_value_source s JOIN dict_value v ON v.id = s.value_id
		WHERE s.import_path = ?`, importPath)
	if err != nil {
		return nil, fmt.Errorf("kb: read existing sources of %s: %w", importPath, err)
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
			return nil, fmt.Errorf("kb: scan existing source of %s: %w", importPath, err)
		}
		out[v] = struct {
			sortIndex   int
			occurrences int
		}{sortIndex: idx, occurrences: occ}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("kb: read existing sources of %s: %w", importPath, err)
	}
	return out, nil
}

// ValueCount 返回一个导入批次收录了多少个值。
func (d *DictDB) ValueCount(ctx context.Context, importPath string) (int, error) {
	// importPath 为空 = 整个池有多大（页面左栏的"字典库 N"用这个）。
	// 给了路径 = 那个导入批次收录了多少个值。
	if strings.TrimSpace(importPath) == "" {
		var n int
		if err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_value`).Scan(&n); err != nil {
			return 0, fmt.Errorf("kb: count pool values: %w", err)
		}
		return n, nil
	}
	var n int
	err := d.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dict_value_source WHERE import_path = ?`, importPath).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("kb: count values of %s: %w", importPath, err)
	}
	return n, nil
}

// CountsByImport 一次读出每个导入批次收录了多少值（避免 N+1 查询）。
func (d *DictDB) CountsByImport(ctx context.Context) (map[string]int, error) {
	rows, err := d.db.QueryContext(ctx,
		`SELECT import_path, COUNT(*) FROM dict_value_source GROUP BY import_path`)
	if err != nil {
		return nil, fmt.Errorf("kb: count values per import: %w", err)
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
		return nil, fmt.Errorf("kb: count values per import: %w", err)
	}
	return out, nil
}

// OrphanValueCount 返回"池里没有**任何**来源"的值有多少个。
//
// 单池之下这是正常的中间状态（删掉一份字典后，只被它收录的值就变成孤儿），也**不自动删**：
// 它可能是作者手写的、或另一份字典只是还没导回来。页面报数字 + 给清理入口。
func (d *DictDB) OrphanValueCount(ctx context.Context) (int, error) {
	// 判据是 **hint_count = 0**，不是 `NOT EXISTS (SELECT 1 FROM dict_value_source ...)`。
	//
	// 两者等价，因为 dict_value_source.occurrences 有 `CHECK (occurrences >= 1)`：
	// 一个值没有任何来源 ⟺ 它的 occurrences 之和为 0 ⟺ hint_count = 0。
	//
	// 为什么非换不可：`NOT EXISTS` 的版本实测在 20 万值时 **1340 ms**，占了整页耗时的 95%
	// （它要对池里每一行去探测一次来源表）。换成读物化列之后是 0 ms（走 hint_count 索引）。
	// 这也是"把 hint_count 物化成列"顺带赚到的一件事。
	//
	// 保持这个等价关系的前提：**任何改 dict_value_source 的地方都要在同一事务里调
	// refreshHintCounts**。目前只有 ImportValues 与 DeleteEntrySources 两处。
	var n int
	err := d.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dict_value WHERE hint_count = 0`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("kb: count orphan values: %w", err)
	}
	return n, nil
}

// PurgeOrphanValues 删掉没有任何来源的值（连分类/标签/关联）。**只在用户明确要求时调用**，
// 因为它是不可逆的。
func (d *DictDB) PurgeOrphanValues(ctx context.Context) (int, error) {
	// 与 OrphanValueCount 用**同一条**判据（hint_count = 0）。两处写成不同的判据，
	// 会出现"页面说有 3 条孤儿、点了清理删掉 5 条"这种没人能解释的差异。
	res, err := d.db.ExecContext(ctx, `DELETE FROM dict_value WHERE hint_count = 0`)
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
	// MaxValueRunes 是手工新建一个值时的长度上限。
	//
	// 字典里的值最终是要塞进请求里的片段，200 字已经远超任何"肉眼可试"的取值；更长多半是
	// 误粘贴了整行文本。导入那条路有自己的校验，这个只约束"手工建值"这一个入口。
	MaxValueRunes    = 200
	MaxVocabPerValue = 20
)

// ValueEdit 是一次值级编辑。指针为 nil 表示"这个字段不动"。
type ValueEdit struct {
	ValueID    int64
	Comment    *string
	Categories *[]string
	Tags       *[]string
}

// UpdateValue 改一个值的作者可改字段（备注、分类、标签）。整组替换 categories/tags，不是增量——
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
		if err := ValidateCategories(*in.Categories); err != nil {
			return err
		}
		canon := CanonicalCategories(*in.Categories)
		in.Categories = &canon
		// 路径规则（spec §17.5 Q）：把值归到路径类之后，它就不能再以前导斜杠开头。
		//
		// 只在 `Categories` 被设的时候检查：那时作者明确说了"这是一个接口路径"。改备注、改标签
		// 与它无关，不该顺手改值——顺手改值是这条规则最容易被滥用的地方。
		//
		// 撞车时**拒绝**而不是自动合并：合并要迁来源、迁关联、合并备注，是一件需要用户确认的事，
		// 不该藏在一个"保存"按钮背后。错误信息直接给出下一步怎么做。
		if CategoriesHavePath(*in.Categories) {
			var cur string
			if err := d.db.QueryRowContext(ctx, `SELECT value FROM dict_value WHERE id = ?`, in.ValueID).Scan(&cur); err != nil {
				return fmt.Errorf("kb: read value %d: %w", in.ValueID, err)
			}
			if stripped, removed := StripLeadingSlashes(cur); removed > 0 {
				if stripped == "" {
					return &DictInvalidError{Msg: fmt.Sprintf(
						"值 %q 去掉前导斜杠之后是空的，路径类的值不能是空", cur)}
				}
				var other int64
				err := d.db.QueryRowContext(ctx,
					`SELECT id FROM dict_value WHERE value = ? AND id <> ?`, stripped, in.ValueID).Scan(&other)
				switch {
				case err == nil:
					return &DictInvalidError{Msg: fmt.Sprintf(
						"把 %q 归到路径类要去掉前导斜杠，但库里已经有值 %q（id %d）。"+
							"此版本不会自动合并两个值——请直接编辑或删掉那一个。", cur, stripped, other)}
				case !errors.Is(err, sql.ErrNoRows):
					return fmt.Errorf("kb: look up %q: %w", stripped, err)
				}
				if _, err := d.db.ExecContext(ctx,
					`UPDATE dict_value SET value = ? WHERE id = ?`, stripped, in.ValueID); err != nil {
					return fmt.Errorf("kb: rename %q → %q: %w", cur, stripped, err)
				}
			}
		}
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
// ResolveOrCreateValue 按**值文本**找一个值；没有就新建。
//
// 为什么允许新建：关联的入口是"我想让它配 admin"。让人先去查出对方的 id 再回来填，
// 等于把数据库主键推给用户当输入——id 是存储细节，文本才是人认识的标识。
//
// 代价必须说清：新建出来的值**没有任何来源文件**（hint_count = 0），在统计里就是一个孤儿值，
// 权重只能靠命中挣。所以这里把 created 一起返回，让调用方把它讲明白，而不是悄悄建一条。
// DeleteValue 从值池里删掉一个值。返回 false = 没有这个 id。
//
// # 删的是什么，不删什么
//
// 删的是**库里的这一行**，不是来源文件里的那一行。一个来自导入的值删掉之后，下次导入那份
// 文件会把它重新建出来——这个后果调用方必须原样告诉用户，不能装作删干净了。
// 真正想让它消失，要去改值文件。
//
// 关联与来源行靠外键 ON DELETE CASCADE 一起清掉（schema 里已声明，DSN 打开了
// foreign_keys=1，且有测试钉住"关着的话 CASCADE 只是装饰"这件事）。
func (d *DictDB) DeleteValue(ctx context.Context, id int64) (bool, error) {
	res, err := d.db.ExecContext(ctx, `DELETE FROM dict_value WHERE id = ?`, id)
	if err != nil {
		return false, fmt.Errorf("kb: delete value %d: %w", id, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("kb: delete value %d: %w", id, err)
	}
	return n > 0, nil
}

func (d *DictDB) ResolveOrCreateValue(ctx context.Context, text string) (int64, bool, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return 0, false, &DictInvalidError{Msg: "要关联的值不能为空"}
	}
	if len([]rune(text)) > MaxValueRunes {
		return 0, false, &DictInvalidError{Msg: fmt.Sprintf("值不能超过 %d 个字", MaxValueRunes)}
	}

	var id int64
	err := d.db.QueryRowContext(ctx, `SELECT id FROM dict_value WHERE value = ?`, text).Scan(&id)
	if err == nil {
		return id, false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, false, fmt.Errorf("kb: look up value %q: %w", text, err)
	}

	// 先插再看：并发下两个请求可能同时判定"不存在"，靠 UNIQUE(value) 让其中一个落空，
	// 然后统一回查拿 id。直接信 LastInsertId 会在冲突时拿到 0。
	res, err := d.db.ExecContext(ctx,
		`INSERT INTO dict_value (value) VALUES (?) ON CONFLICT(value) DO NOTHING`, text)
	if err != nil {
		return 0, false, fmt.Errorf("kb: create value %q: %w", text, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return 0, false, fmt.Errorf("kb: create value %q: %w", text, err)
	}
	if err := d.db.QueryRowContext(ctx, `SELECT id FROM dict_value WHERE value = ?`, text).Scan(&id); err != nil {
		return 0, false, fmt.Errorf("kb: read back value %q: %w", text, err)
	}
	return id, affected > 0, nil
}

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
func (d *DictDB) ExportValues(ctx context.Context, importPath string) ([]string, error) {
	rows, err := d.db.QueryContext(ctx, `
		SELECT v.value
		FROM dict_value_source s JOIN dict_value v ON v.id = s.value_id
		WHERE s.import_path = ?
		ORDER BY s.sort_index, v.id`, importPath)
	if err != nil {
		return nil, fmt.Errorf("kb: export values of %s: %w", importPath, err)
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
		return nil, fmt.Errorf("kb: export values of %s: %w", importPath, err)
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

// ensureVocabInTx 在调用方的事务里建词（不存在才插）。
//
// 与 ensureVocab 的区别只有一个：事务。导入时分类/标签必须和来源行同一个事务，
// 否则会留下"分类建出来了、值没挂上"的半截状态。
func ensureVocabInTx(ctx context.Context, tx *sql.Tx, table string, names []string) error {
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO `+table+` (name) VALUES (?)`, name); err != nil {
			return fmt.Errorf("kb: ensure %s %q: %w", table, name, err)
		}
	}
	return nil
}

// linkVocabInTx 把命名词表中的这些词挂到一批值上（只增不减，重复的 OR IGNORE）。
//
// **不套用每值 20 个的上限**。那个上限是给手工编辑用的护栏（一个值的标签条太长了读不动）；
// 导入一次给几千个值各加一两个分类，是批量事实，不是某人手工挑了 25 个。批量场景下再算一遍
// "每个值现在挂了几个"要多几万次查询，而收益只是"防止一个值挂到 21 个分类"——不值。
func linkVocabInTx(ctx context.Context, tx *sql.Tx, linkTable, linkCol, vocabTable string,
	valueIDs []int64, names []string) error {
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
	if len(clean) == 0 {
		return nil
	}
	ids := make([]int64, 0, len(clean))
	for _, name := range clean {
		var id int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM `+vocabTable+` WHERE name = ?`, name).Scan(&id); err != nil {
			return fmt.Errorf("kb: read %s id for %q: %w", vocabTable, name, err)
		}
		ids = append(ids, id)
	}
	stmt, err := tx.PrepareContext(ctx,
		`INSERT OR IGNORE INTO `+linkTable+` (value_id, `+linkCol+`) VALUES (?, ?)`)
	if err != nil {
		return fmt.Errorf("kb: prepare %s link: %w", linkTable, err)
	}
	defer stmt.Close()
	for _, vid := range valueIDs {
		for _, cid := range ids {
			if _, err := stmt.ExecContext(ctx, vid, cid); err != nil {
				return fmt.Errorf("kb: link %s %d → %d: %w", linkTable, vid, cid, err)
			}
		}
	}
	return nil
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
