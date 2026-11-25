# 知识中心数据模型（v1，字段表）

> 状态：**字典归一化已定 A（`golang.org/x/text`）**；另有 4 个决策待确认（见 §17）。其余字段已收敛，可直接作为实现规格。
>
> 本文替代 v0 讨论稿。四份审阅（漏洞/资产/AI/统计）的意见已并入；被否掉的方案在 §18 留了理由，避免以后又捡回来。
>
> 前置边界（来自对话与 spec）：
>
> - 知识库存**可复用的参考**；案例/复盘、授权与边界属**项目级**，可通过“晋升”把结论写回知识库。
> - **知识以文件为准（C3）**，索引可重建；统计与命中是运行数据，不从文件重建。
> - **知识库永不因导入而执行**；执行是另一条边界（显式动作 + 目标范围闸门 + 审计），不得由导入知识/字典触发。
>   2026-11-24 起"v1 不执行任何脚本"降级为"默认不自动跑"——工具库里的 POC/EXP 会被内置 AI 跑起来
>   （主 spec §15.3、本文 §17.5 X）。**导入永远是纯的**，这一条不动。
> - 人（网页）与 AI（MCP）走同一份实现；MCP 描述是 AI 能看到的全部说明。2026-11-24 起**消费者多了
>   一个内置 AI**，但它走的仍是同一份实现（I2 不变）。

---

## 0. 十三个决策（先看这里）

| # | 决策 | 关键理由 |
|---|---|---|
| D1 | **六个 kind**（字典/指纹/漏洞/对抗/流程/工具）+ 统一信封。**skill 不在这里**（§17.5 W）：它是 Agent 的概念，归模型管理下的 Skills | 检索、引用、统计只需一套；「参考知识」与「给 Agent 的指令」是两件事，混在一个库里会让「只读参考、不执行」这条边界说不清 |
| D2 | 文件为源；`<data>/kb/index.db` 为全局索引 | KB 跨项目，不能塞进项目库；索引独立于 `projects.db` |
| D3 | v1 脚本只存不跑；blob 中性扩展名。**2026-11-24 降级为"默认不自动跑"**（内置 AI 要做，POC/EXP 要能被跑，见 §17.5 X）：导入永远不触发执行，执行必须是显式动作且过 `scope.check` | 导入即执行不可接受；双击 `.ps1` 也是执行 |
| D4 | `product_id` + `version_scheme` 是 join 键；版本表达式是纯函数 | “识别→匹配漏洞”不能靠自由文本产品名 |
| D5 | 案例/边界在项目级；晋升只搬结论 + 快照回链 | 知识库保持可复用；项目删了不产生断链 |
| D6 | 评分以有效性为主；`used` 只做热度；**P3 前不显示分数** | 当前 build 没有判定写入者，分数只能是 0/假的 |
| D7 | 漏洞两层 + **字段级 override 白名单** | 禁止整对象覆盖吞掉 impact/checks；合并只有一处 |
| D8 | 条目文件 = **JSON 头 + Markdown 正文**；不引入 YAML 依赖 | JSON 用标准库；YAML 会再加一个依赖 |
| D9 | `finding_kb` 放**项目库**（schema v3）；统计源也在项目库 | 跨库写不原子；finding 在哪个库，应用记录就跟到哪个库 |
| D10 | tombstone/pin 属于**文件层**（`tombstones.jsonl` + 条目 `pinned`） | 只存可重建索引 → 重建一次就丢 |
| D11 | 字典导入归一化：**UTF-8 无 BOM + LF**；GBK/GB18030 用 `golang.org/x/text` 解码；值本身不动 | 消费方（JS/Go/MCP/适配器）不再各自处理编码；换行是文件结构；payload 不能被静默改写 |
| D13 | **值池是全局的（单池）**：`UNIQUE(value)`，一份 KB 只有一个值池；"哪份字典"由**来源表**表达，不由值表隔离 | 原文 Fuzz Armory 的 `dictionary` 就是一张全局值表，`hint_count` 的语义（一个值被几份字典重复收录）只在单池下成立（见 §3.9） |
| D12 | **字典的"值"入库**（`<data>/kb/kb.db`），条目文件只留元数据 | 值有独立 id/权重/分类/标签/关联/命中；一个文件里有两万条数据，塞进"一份文档"等于把数据压成附件（见 §3.1） |

**D8 需要你点头**：如果你更看重“手写 YAML 的舒适度”，可以改成 YAML frontmatter，代价是再加一个直接依赖（届时直接依赖为 sqlite + x/text + yaml），并改 README 的依赖条目。字段表不变，只换文件头解析。

---

## 1. 落地批次（避免“页面写着有、实际是空的”）

| 批次 | 内容 | 页面会展示什么 | 明确不做什么 |
|---|---|---|---|
| **P1a** | dictionary 值入库：`dictionary.db` 八张表、导入（归一化+预览）、按值搜/筛/排、导出 | 字典库从"一个附件"变成"一张能搜能排的值表" | 不做变形、不做生成、不做收集 |
| **P1** | product / fingerprint / vulnerability（type+instance）/ dictionary | 六类中的四类：列表、筛选、详情、检索、导入导出 | 不自动识别、不自动匹配漏洞、不评分、不执行 |
| **P2** | playbook / tool / script（只存） | 其余类补齐；详情里能看流程/工具/脚本源码 | 不执行脚本、不调用工具、不跑流程 |

> 2026-11-24 对 P2 行的影响（§17.5 X）：`tool` 与 `script` 的**定位**都变了——前者属插件管理、后者
> 是工具库的内容形状——所以 P2 的"补齐各类"这句话本身要等 X 落地时重写。**批次边界不变**：P2 只存不跑。
| **P3** | finding ↔ KB、`finding.judge`、统计/评分、晋升 | 发现详情显示依据；知识显示被引用/有效率 | 不自动删知识；低分只进“待复核” |

**skill 已不在本表的任何一个批次里**（spec §17.5 W）：它搬到了模型管理下的 Skills，是 DSH 格式的
`SKILL.md`，不是 KB 的一种 kind。P2 因此只剩 playbook / tool / script。

P3 的前置是**判定写入**：当前 build 里 `finding.verdict` 恒为 `suspected`，`finding_event` 没有写入者（`internal/store/read.go:93`），所以“有效率”现在没有数据源。没有 `finding.judge`（HTTP + MCP 对等）之前，KB 页面**不许显示 used/confirmed/score**，也不许用 0 填充。

---

## 2. 通用信封（所有 kind）

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `schema` | int | 是 | 条目格式版本，当前 `1` | 索引/迁移 |
| `id` | string | 是 | `<kind>/<slug>`；slug 全小写 `^[a-z0-9][a-z0-9-]{1,63}$`；避开 Windows 保留名（con/prn/aux/nul/com1…）；**创建后不可改**；文件路径可移动，id 不动 | 索引/引用/统计 |
| `kind` | enum | 是 | dictionary/fingerprint/vulnerability/evasion/playbook/tool（**没有 skill**，见 §17.5 W；`evasion` = 对抗库，见 §17.5 Y） | 索引/页面 |
| `title` | string | 是 | ≤80 | 列表/详情 |
| `summary` | string | 是 | ≤200；不复述正文 | 列表/搜索/AI |
| `when_to_use` | string | 否 | ≤200；**六个 kind 同名同义** | 搜索行/AI/详情 |
| `not_for` | string | 否 | ≤120；负边界 | AI/详情 |
| `stage` | enum[] | 否 | scope/passive/active/model/hypothesis/verify/exploit/post/report/review；`playbook` 由节点派生 | 筛选 |
| `target` | enum[] | 否 | web/api/host/network/cloud/mobile/social/other | 筛选 |
| `tags` | string[] | 否 | 自由标签 | 筛选 |
| `source` | object | 否 | 快照，不是活指针：`{type: self|project|external|manual, project_id?, project_name?, project_created_at?, case_title?, promoted_at?, url?, note?}` | 详情/晋升/导出 |
| `status` | enum | 否 | active/draft/deprecated；deprecated 默认不出检索 | 索引/搜索 |
| `risk` | enum | 否 | safe/caution/destructive；tool/script 必填；**进搜索行** | 搜索/AI |
| `hash` | string(64hex) | 派生 | 索引期算文件字节 sha256 | 索引/导入导出/陈旧检测 |
| `created_at` | RFC3339 | 是 | 写进文件头 | 列表/导出 |
| `updated_at` | RFC3339 | 派生 | `max(文件头 updated_at, 文件 mtime)`，不手写 | 列表/搜索排序 |
| `pinned` | bool | 否 | 条目级策展状态；写进文件；删除 API 硬拦 | 删除/排序 |
| `body` | Markdown | 否 | 正文；tool 的用法/坑写在它上面 | 详情 |

- 删除了 v0 的 `uid`（统一叫 `id`）与 `scripts`（脚本由各 kind 的字段引用，避免两套挂法）。
- 每条目文件 = `---json` 头 + `---` + Markdown 正文；纯数据条目可无正文。
- 索引表列名用 `entry_id`，避免与 SQLite 的 `id`、用户 id 混淆。

---

## 3. kind: dictionary（值入库）

**为什么和别的 kind 不一样**：指纹/漏洞/技能/流程/工具，一份条目就是"一段说明 + 若干字段"。
字典不是：一份字典里有几万个值，每个值都有自己的权重、分类、标签、关联、命中次数。
把同一个信封套上去，等于把两万条数据压成一个附件——页面点开只看到"有个文件"，看不到任何值。
原始 Fuzz Armory 文档（`doc/Hack3rX Fuzz Armory — 字典管理工具/`）的六张表就是按"值是一行数据"
设计的。所以字典这一类破 C3（文件为源）：**值以数据库为源**。

### 3.1 两个权威（不重叠，各自可查）

| 权威 | 存什么 | 位置 | 丢了会怎样 |
|---|---|---|---|
| 条目文件 | 身份与元数据：id/title/summary/when_to_use/categories/status/pinned/时间戳 | `entries/dictionary/<slug>.md` | 书架列表少一条（可重建：重新写文件） |
| `kb.db` | **值本身**、每个值的权重/分类/标签/关联/命中次数 | `<data>/kb/kb.db` | 值全丢（**不可重建**，只能重新导入） |

两者靠 `id` 关联，字段不重复：文件里**没有** `value` 字段，DB 里**没有** title/summary。
两种不一致都要显式报出来，不许静默：

- 文件在、DB 里没有该 `entry_id` 的值 → 页面写"值还没入库"，并给导入入口（不是"这个字典是空的"）。
- DB 里有 `entry_id` 但文件没了 → 摘要里报"孤儿值 N 条"，页面提供清理入口。

### 3.2 表（SQLite，`<data>/kb/dictionary.db`，schema 6）

```sql
-- 值：**全局唯一**的一池（原文 dictionary 表）。一份 KB 只有一个池。
-- 没有 entry_id：值不属于某份字典，它属于知识本身；一个值可以被多份字典收录。
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    value         TEXT    NOT NULL,
    -- v6 起没有 author_weight（§17.5 P）：原文没有"作者分"，权重只由两个计数得出。
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    -- 所有来源行的 occurrences 之和。**物化列**（v3），只有导入与删来源会改它。
    hint_count    INTEGER NOT NULL DEFAULT 0  CHECK (hint_count >= 0),
    UNIQUE (value)
);

-- 来源：这个值**被哪份字典收录**、在那份字典的第几行、出现了几次。
--
-- 原文没有这张表（它的模型里值只在导入时进池，不记来源）。保留它的理由现在是三条：
--   1. 导入幂等：同一份文件重导不翻倍（比"文件里有多少值"与"池里有多少值"）；
--   2. 溯源：这个值是从哪来的；
--   3. `hint_count` 的归因：被几个值文件收录（数行，不数 occurrences）。
-- **不再**用来"原样导出某一份字典"——导出按分类/标签筛（见 §17.5 J）。
CREATE TABLE IF NOT EXISTS dict_value_source (
    value_id    INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    -- 相对 KB 根的值文件路径，如 dictionaries/top-common/values.txt。
    -- v4 之前这里是 entry_id（一个字典条目）；字典库没有条目了（§17.5 J/K）。
    import_path TEXT    NOT NULL,
    sort_index  INTEGER NOT NULL,          -- 在这份字典文件里的行号（0 起）
    occurrences INTEGER NOT NULL DEFAULT 1 CHECK (occurrences >= 1),
    PRIMARY KEY (value_id, entry_id)
);

-- 导入批次：**一个值文件一行**。字典库里唯一还带"文件名/时间"的东西。
--
-- 它不叫"字典"：它不是实体，只记"这批值从哪个文件、什么时候、以什么内容进来"。三条用途：
-- 幂等（同路径重导不翻倍）、溯源（hint_count 是跨文件累加的，不显示来源就没法解释）、
-- 差量（重导时算出新增 N / 删除 M）。标题与摘要**不记**：那是知识条目的字段，对值池没有意义。
CREATE TABLE IF NOT EXISTS dict_import (
    path          TEXT PRIMARY KEY,
    values_sha256 TEXT    NOT NULL,            -- 归一后值的哈希
    source_sha256 TEXT    NOT NULL DEFAULT '', -- 原件哈希
    values_count  INTEGER NOT NULL DEFAULT 0,
    note          TEXT    NOT NULL DEFAULT '',
    imported_at   TEXT    NOT NULL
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

-- 值 ↔ 值：admin : 123456 这种配套关系，自带计数（原文核心诉求）。
-- 单池之下这条关系**天然跨字典**：用户名的值和密码的值可以来自两份不同的字典。
CREATE TABLE IF NOT EXISTS dict_association (
    value_id      INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    associated_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    hint_count    INTEGER NOT NULL DEFAULT 0 CHECK (hint_count >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (value_id, associated_id),
    CHECK (value_id <> associated_id)
);
```

`PRAGMA foreign_keys = ON` 必须每个连接都开（SQLite 默认关）；否则 `ON DELETE CASCADE` 是装饰。

### 3.2.1 单池带来的两个语义（必须显式告诉用户）

**① 值的属性是全局的。** 作者权重、实战命中、备注、分类、标签都挂在**值**上，不挂在"某份字典里的这一行"。在 A 字典里把 `admin` 的作者权重改成 90，B 字典里也是 90——因为它是同一个知识。这是单池的应有之义，但页面必须写出来，否则用户会以为改的是"这份字典里的这个值"。

**② 删字典不删值。** 删掉一份字典只删它的来源记录；值是知识，可能还被别的字典收录，也可能作为独立条目留着。一个值**没有任何来源**时是"孤儿"（见 §3.1 的孤儿处理），不自动删——它可能是作者手写的。

### 3.3 权重：`hint_count` 存下来，`calculated_weight` 算出来

原始文档定的规则是 `值权重 = hint_count * 系数 + success_count * 系数`，但**没给系数**，也没说
这一列是存还是算。我们定：**系数进 `kb.json`（可改、不迁移），权重每次查的时候算，不存列。**

**只有这两个输入**（v6 起，§17.5 P）：曾经多一项"作者分"（人填的 0–100），已删——原文没有它。

**为什么不存 `calculated_weight`**（实测支撑，见 `internal/kb/dict_bench_test.go`）：

| 做法 | 20 万值时打开一页 | 需要维护的写入方 |
|---|---|---|
| 权重派生（现在） | **66 ms**（按权重排）/ 6 ms（按值排） | **0 个** |
| 权重存列 + 索引 | 30 ms | 2 个（导入 + 以后的 AI/工具写命中） |
| 每次导入重算全池权重 | +952 ms | — |

差的 36 ms 不值得买第二个同步点。而"导入"和"以后写 `success_count` 的 AI/工具"是**两条时间线**，
只要有一条漏了重算，库里就有一个静默错误的数——页面上只表现为"这个值权重有点低"，没人会去手算。

顺带一条原文的硬伤：它的 `calculated_weight` 是 `INTEGER`。权重本来就会出现 `.5`（重复 1 次 = 0.5 分），
存成整数会把"重复 1 次"和"从没重复"显示成同一个数。

**为什么 `hint_count` 反而存成列**（v3，v2 里它是视图）：

它不是"算出来给人看的"，而是**排序与筛选的键**。实测 v2 的视图做法在 20 万值时：
整页 1900 ms，其中 1340 ms 来自孤儿值统计的 `NOT EXISTS`（对池里每一行探测一次来源表）。
换成物化列后整页 66 ms。它的写入方**只有一个**（导入 / 删来源，都在 `internal/kb/dict.go` 里，
且都在同一事务内调 `refreshHintCounts`），这与"两个写入方的 `calculated_weight`"性质不同。

不变量（有测试守着，见 `assertHintCountsConsistent`）：

```
dict_value.hint_count == COUNT(dict_value_source rows for that value)   -- 数文件，不数行
```

这条不变量还顺带支撑一个便宜的等价式：**孤儿值 ⟺ `hint_count = 0`**（因为
`occurrences >= 1` 是 CHECK 约束）。所有"有没有来源"的判断都用它，不要再写 `NOT EXISTS`。

### 3.4 与原文档的偏离（留理由）

| 原始文档 | 这里 | 为什么 |
|---|---|---|
| `dictionary.value` **全表唯一** | **同左**（单池，D13） | 上一版曾按 `(entry_id, value)` 隔离、让「多份字典各自一行」；那样 `hint_count` 只能表示"同一文件内重复"，原文的语义（一个值被几份字典重复收录 → 权重上升）就没了 |
| 没有来源概念 | 加 `dict_value_source(value_id, entry_id, sort_index, occurrences)` | 单池之后仍必须能做两件事：原样导出某一份字典；删掉一份字典而不删值。没有来源表这两件事都做不到 |
| `calculated_weight` 存成列 | **不存**，查询时算（§3.3） | 可重导之后，"存下来的汇总"在第二次导入时会变成错的；派生没有这个窗口。`hint_count` 同理，用视图算 |
| `associated_id` 只在本表内 | 允许跨字典（单池下天然） | 用户名的值可以来自 dirsearch 字典、密码的值来自弱口令字典，`admin : 123456` 照样成立 |
| 标签是受控表 | 受控表（同左） | 原文档对，我上一版把 tags 做成了自由字符串，错 |

### 3.5 导入（写路径，唯一的写入口）

```
values.txt / values.jsonl  --(归一化 §3.6)-->  单池：dict_value + dict_value_source
```

- **先预览后写盘**：显示检测到的编码、值数、重复值数、空行数、无法解码的字节位置；用户确认才写。
- 入库是"**把这份字典的来源换成文件的内容**"，三步一个事务：
  1. `INSERT OR IGNORE INTO dict_value(value)` —— 池里已有这个值就什么都不做（这正是单池的合并点，`admin` 无论被几份字典收录都只是一行）；
  2. `INSERT ... ON CONFLICT(value_id, entry_id) DO UPDATE` 写 `sort_index` 与 `occurrences`；
  3. 删掉这份字典里已经不在文件中的来源行（`DELETE FROM dict_value_source WHERE entry_id=? AND value_id NOT IN (...)`）。
- 重复值：归一化阶段**计数**，`occurrences` = 该值在这份文件里出现几次。`hint_count` 是所有来源的 `occurrences` 之和，所以"同一个值在三份字典里各出现一次" → hint_count=3，与原文一致。
- 幂等：同一份文件重导 → 三步都变成 no-op（值已在池里、来源行内容相同、没有要删的）。
- **不重置任何计数**：`success_count`、`author_weight`、`comment`、分类、标签都挂在值上，导入只碰来源与 `occurrences`。用户攒了半年的实战命中不会因为重导一次文件而清零。
- 孤儿值：一份字典删掉后，某个值可能没有任何来源了。**不自动删**（它可能是作者手写的、或别的字典还没导回来）；摘要里报"孤儿值 N 条"，页面给清理入口。
- 全流程事务；失败回滚，不留半份字典。

### 3.6 归一化（D11，不变）

- 识别顺序：BOM（UTF-8/UTF-16）→ 合法 UTF-8 → GB18030 兜底；UTF-16 用标准库 `unicode/utf16`；
  GBK/GB18030 用 `golang.org/x/text/encoding/simplifiedchinese`。
- 归一：UTF-8 无 BOM、LF、一行一个值、末尾一个 LF；空行与重复行**保留并计数**，不静默删；
  至少 1 个非空值，只有空行 → 拒绝。
- **不做值级归一化**：全半角/大小写/首尾空格/NFC/URL 编码都不动（payload 的每个字符都可能是攻击的一部分）。
- 记录：`values_sha256`（归一后内容）、`source_sha256`/`source_encoding`/`source_line_terminator`（来源）。
- 限制：单文件 ≤32 MiB、≤200k 行、单值 ≤4 KiB；超限**显式报错不截断**。

### 3.7 条目文件里剩下的字典字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `values_file` | string | 是 | 相对 KB 根；导入来源，也是导出产物 |
| `source_sha256` / `source_encoding` / `source_line_terminator` | | 否 | **只出现在导入预览的响应里，本版本不落盘**（见下） |
| `values_version` | int | 是 | 当前 `1` |
| `categories` | string[] | 否 | 条目级分类（受控词表）；值级分类在 DB 里，两者不混 |

**`source_*` 三个来源事实为什么不落盘**：本版本不回写条目文件（P1a 没有写文件的路径）。
写一半比不写更糟——条目头里出现一个"看起来是上次导入的事实、实际上停在更早某次"的编码值，
下一次排查乱码时会直接把人带偏。它们现在只在预览里出现，回答的是"这一次要导入的这份文件是
什么编码、多少行、有没有重复"。**要落盘就得先把"回写条目头"这件事做成一个完整的写路径**
（改字段 + 更新 updated_at + 失败回滚），那是单独一批。

**`values_sha256` / `values_count` / `values_imported_at` 不进条目头**（这一版把它们删了）：
对账比的是**文件当前内容**与库里的内容（`kb.InspectImport`），库自己就是记录，头里再存一份哈希
只是第二份会过期的真相——而且本批次不回写文件，那一份永远停在"上次谁手工写过"。实测过：
头里写着一个手填的全 0 哈希，页面却报告"与文件一致"，因为比的是文件而不是它。

`hint_count`/`success_count`/`calculated_weight` 同理不进文件：它们是运行态，每次命中都变，
写回文件会让 git diff 爆掉、并发写互相覆盖（这正是原始文档把它们放在 SQL 表里的原因）。

### 3.8 导出

- 默认导出**规范格式**（UTF-8/LF、一行一值、原 `sort_index` 序）。
- 预览页可编辑（原始文档的功能 3）：编辑结果走同一条导入归一化，再写回。
- 导出是**产物**，不是第二份真源：导出后改导出文件不会影响库，除非重新导入。

---

### 3.9 迁移 v1 → v2（单池）

v1 的 `dict_value` 每一行属于一份字典（`entry_id` + `UNIQUE(entry_id, value)`）；v2 全局唯一 +
来源表。**不能删库重建**（那是用户数据）。迁移规则：

1. 按 `value` 归并：同一个值在多份字典里的多行 → 合并成一行。取哪一行的
   `author_weight`/`success_count`/`comment`？**取 `id` 最小的那一行**（最早进池的那次），
   并把被合并掉的行的非空 `comment` 追加成"另注：…"，不静默丢弃。
2. `hint_count` 不搬：v1 的列在 v2 里是派生量，由来源行的 `occurrences` 求和得出。v1 每行
   的 `hint_count` 记的就是它在那份文件里的出现次数，所以直接写进 `occurrences`。
3. `sort_index` 逐行搬进来源表。
4. `dict_value_category` / `dict_value_tag` / `dict_association` 的 `value_id` 要按归并后的
   映射重写（同一个值原来的多个 id → 新的一个 id，联表记录去重）。
5. 版本号写进 `kb_meta.schema_version = '2'`；**认不出的版本显式拒绝**，不凑合着读
   （读一个比自己新的库，最可能的后果是静默丢掉它不认识的列）。
6. 迁移在一个事务里；中途失败回滚，旧表原样留着。

迁移必须有测试：造一个 v1 库（含同一个值出现在两份字典里），跑迁移，断言值的行数、来源行数、
`hint_count` 求和、分类/标签/关联都还在。

---

### 3.9.2 迁移 v3 → v4（来源身份从条目变成值文件）

比前两条重，因为它**要读文件**：v3 的来源记的是 `dictionary/<slug>`（一个条目 id），v4 要的是
`dictionaries/<slug>/values.txt`（值文件路径），两者之间没有可推导的关系（条目可以用任意
`values_file`）。唯一的桥是条目文件头里的那个字段。

1. **先跑 `dictSchema`**（全是 `IF NOT EXISTS`）。`migrate()` 的 `case "3"` 不会替你跑——不建的话
   `dict_import` 不存在，写批次记录直接报 `no such table`，而值列表照样能跑（它的 SELECT 不引用
   `import_path`），于是"迁移失败"被一个能跑的查询盖住了。
2. 读 `entries/dictionary/*.md`，把 `条目 id → values_file` 建成映射。读不到 / 路径越界的保留旧 id。
3. 重建 `dict_value_source`：`DROP INDEX` → `RENAME` → `CREATE`（新形状）→ `INSERT SELECT` → `DROP` → `CREATE INDEX`。
   **索引必须先删**：SQLite 在 RENAME TABLE 时会把索引一起带走，于是 `CREATE INDEX IF NOT EXISTS`
   因为"名字已存在"什么都不做，随后那个同名索引跟旧表一起被删掉——新表上一个索引都没有，页面照跑，
   只是每次按文件筛都全表扫。
4. 每个来源路径补一条 `dict_import`：`values_sha256` 留**空**（旧模型把哈希放在条目文件头上，库这边
   没存），`note` 写明来历。留空而不是编一个：一个假哈希会让"这份文件重导过吗"永远答错；空哈希的
   含义是"不知道"，页面据此显示"重导一次即可补齐"。
5. 重算 `hint_count`：刚重建过来源表，迁移的职责是"搬完之后数据仍然自洽"。

验收（`dict_migrate_v4_test.go`）：路径按条目头里的 `values_file` 解析（含 `values/shared-list.txt`
这种非默认位置）、解析不到的保留旧 id、每条批次有来历且没有哈希、`hint_count` 与来源一致、
**索引在新表上**、分类与关联没丢、再打开一次不重做。

### 3.9.1 迁移 v2 → v3（hint_count 物化）

**改的是性能布局，不是语义**，所以数据一行不动：

1. 给 `dict_value` 加 `hint_count` 列（`CHECK (>= 0)`）；若已存在则跳过（迁移可中断重跑）。
2. 从 `dict_value_source` 回填一次。
3. `DROP VIEW dict_value_view` —— **必须真的删**：留着它就有两个 `hint_count` 同时存在，
   `FROM dict_value_view` 与 `FROM dict_value` 会给出不同的数，排查极其难受。

验收（`TestMigrateV2ToV3MaterializesHintCount`）：迁移前视图算出的数 == 迁移后列里的数；
视图确实不存在了；分类/标签/关联仍在；孤儿计数为 0。

数据库 schema 升级在**启动时**做（`Server.SetRuntime` → `ensureDictionarySchema`），不在第一次
`GET` 里做：读接口不许有写副作用，而升级 schema 是写。曾经只在写路径迁移，结果一个 v1 库用
GET 打开会直接报 `no such table`，用户没有任何动作能修好它。

## 4. kind: fingerprint

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `product_id` | string | 是 | 必须存在于 `products.json` | join/筛选 |
| `match` | object[] | 是 | `{where: header|body|title|favicon_hash|cookie|banner, header?, pattern, note?}`；≥1 条；**全部命中 = AND** | 指纹分析器（P2）/详情 |
| `weight` | int | 否 | 0–100；多指纹排序用（删掉 `confidence`，两套分数必打架） | 详情/索引 |
| `version_extract` | object | 否 | `{where, header?, pattern, group, normalize{strip_prefix, trim_suffix}}`；`group` 必须存在 | 指纹分析器（P2） |
| `notes` | Markdown | 否 | 误识别/验证方法 | 详情 |

- v1 只存/筛/展示；**不声称“已能识别”**。指纹分析器是 P2 的独立交付。
- 版本抽取的归一化是“识别→匹配”的接缝；没有它，`WebLogic Server 12.2.1.3.0` 直接比会错。

---

## 5. kind: vulnerability

两层：`layer: type`（手法/检查/判据）与 `layer: instance`（产品/版本实例）。

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `layer` | enum | 是 | type/instance | 索引/页面 |
| `parent_id` | string | instance 必填 | 指向 type；type 必须存在 | 详情/合并 |
| `class_key` | string | type 必填 | slug；建议词表在 `kb.json`（可扩展） | 筛选/统计 |
| `product_id` | string | instance 必填 | 主产品 | join |
| `version_constraints` | object[] | instance 是 | `{product_id, expr, note?}`；**空数组 = 该产品任意版本**；可多条表达跨产品 AND | 匹配器（P2）/详情 |
| `patch_status` | enum | instance 是 | 0day/nday/unknown | 详情/报告 |
| `patch_status_as_of` | date | instance 是 | 该判断的日期（0day 会过期） | 详情/复核 |
| `source_vuln_id` | string | 否 | 原库编号（`Hack3rX-2025-1`），导入去重键 | 导入 |
| `cve` / `cwe` / `owasp` | string[] | 否 | 外部编号 | 报告/详情 |
| `advisory_urls` | string[] | 否 | 厂商公告/参考链接 | 报告/详情 |
| `severity_default` | enum | 是 | **与库同大小写**：Critical/High/Medium/Low/Info/Unknown（避免 `high`/`High` 双桶） | 详情/建议 |
| `severity_rule` | Markdown | 否 | 升/降级条件；**不自动改写 finding** | 详情 |
| `poc_level` / `exp_level` | enum | instance 是 | none/auto/report/auto_report（**来源的声明**；UI 明写“本机不执行”）。⚠️ 2026-11-24：POC 实体要住进工具库，而这两个字段是**自述**，会与实际存的资产对不上——**怎么处理待定**（改成引用工具库 id，或删掉），见 §17.5 X-6。定之前原样保留 | 详情/筛选 |
| `checks` | object[] | type ≥1 | `{id, title, method, expected?, evidence[{kind, note, replayable_required}], false_positive_notes?}` | 详情/分析器（P2） |
| `report` | object | 否 | `{impact_template, remediation}`；引用从 cve/cwe/owasp/advisory_urls 派生 | 详情（P1）/报告（P3） |
| `overrides` | object[] | 否 | `{field, value, reason}`；**白名单**：severity_default/poc_level/exp_level/remediation；`value:null` = 显式清空 | 合并实现（唯一一份） |
| `notes` | Markdown | 否 | 介绍/影响/前置/历史 | 详情 |

**合并规则**：

- instance 只允许按白名单逐字段覆盖；禁止整对象覆盖 `report`/`checks`/`impact_template`。
- 每条 override 必带 `reason`；`null` 表示“显式清空”，缺省表示“继承”。
- 合并实现只有一处（详情/检索/报告/MCP 共用），并配三分支用例：type 有 instance 无 / instance 显式 null / instance 有值。

**版本表达式（纯函数 + 单测）**：

- `=X`、`>=X`、`>X`、`<=X`、`<X`、`X~Y`（含端点）；`,` = AND；**没有 `General` 字符串**——空 `version_constraints` 表达“任意版本”。
- `products.json` 的 `version_scheme`：dotted/semver/date/free；`free` 只允许 `=`。
- 版本比较器是代码里的纯函数 + 单测（spec §8 已要求）；KB 只存字符串。

**证据判据**：

- `checks[].evidence.kind` 闭集：`response_diff / signal / request_replay / out_of_band / screenshot / manual`；`replayable_required` 表示“必须能重放才算证实”。
- 顶层 v0 的 `evidence_criteria` 删掉，并入 checks（同一概念只留一处）。

---

## 5.5 kind: evasion（对抗库）—— 2026-11-24 新增

> 编号用 §5.5 而不是把后面全部重排：§7.5 X 与 X-3 里引用的 `§8`、`§10` 是**已生效**的交叉
> 引用，为了插一节而全局改号会让那些引用指错地方。位置（紧接漏洞库）比编号重要。

**定位**：这个库回答"**什么在拦我、它的盲区在哪**"。常规漏洞手法测不动时先看这里。

组织轴不是漏洞类别，而是**防御与解析机制**——因为同一条手法对 SQLi / XSS / RCE 全都适用，
按漏洞类别存会在每一类下各存一份，而用户要的是"卡住了，去一个地方看有什么招"。

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `applies_to` | string | **是** | ≤120；"什么在拦我"，要具体到能当索引键（`宝塔 WAF 3.x` / `MySQL 5.7 词法` / `PHP 8.2 变量解析`） | 索引/筛选/资产视图（认出 WAF 后指过来） |
| `why_it_works` | string | **是** | ≤300；**机制**，不是步骤（"MySQL 把 `/*!50000x*/` 里按版本条件执行，而 WAF 的正则不解析注释语法"） | 详情/AI |
| `notes` | Markdown | 否 | 环境前提、版本范围、已知失效情况 | 详情 |
| `body` | Markdown | 否 | 步骤（按 1、2、3 写） | 详情 |

三条硬规则（由 `ParseEntry` 强制，不是建议）：

1. **`applies_to` 必填** —— 缺了就不知道它在打谁，条目既检索不到，也无法挂到资产视图的 WAF 指纹上。
2. **`why_it_works` 必填** —— 只写"这么写就过了"的是 **payload**，属于字典库（那是值）；写得清
   "为什么能过去"的才是**知识**。**没有这条闸门，对抗库三个月内会长成第二个字典库，而且是过期版本。**
3. **`status` 不许省略** —— 其余 kind 省略 status 表示"我在用"；这一类省略会把"从资料里抄的、
   没验证过"冒充成"已验证"。

**可靠程度由 `status` 表达，不新增字段**：

| status | 含义 | 页面上 |
|---|---|---|
| `draft` | 抄来的、自己推的，**还没在真实目标上验证过** | 显示「草稿」，默认不出检索 |
| `active` | 在真实目标上确认能过 | 显示「在用」 |
| `deprecated` | 目标升级了，这条失效了 | 显示「已过时」 |

**过期与否算出来、不存字段**（与 §3.3 字典权重同一条原则：派生不进库，否则任何一处漏写就静默错）。
依据是 `source.promoted_at`（在哪个项目、什么时候验证的），不新增 `verified_at`。

**这个库的保质期比其它类短**：语言特性（PHP `$$var`、JS 类型转换）基本稳定，WAF 规则会随厂商
更新快速失效。同一类里两种保质期，所以"什么时候失效"必须能被看见——这是 `deprecated` 存在的理由，
也是它比其他类更需要 `source` 的原因。

### 与相邻各类的边界（不定这个，它必然长成别的库）

| 相邻类 | 界线 |
|---|---|
| 字典库 | 字典存**值**（`admin`、`../`）；对抗存**规则**。对抗**引用**字典值，不重复存 |
| 漏洞库 | 漏洞说"这类洞怎么验"；对抗说"被拦了怎么办"。**对抗不告诉你有没有洞** |
| 流程库 | 对抗是**单手法、无顺序**；要"先 A 再 B 再 C"的 → 流程库（判据：有没有 `edges`） |
| 指纹库 | 指纹说"怎么认出是宝塔 WAF"；对抗说"认出来之后怎么绕"。**识别不在这里** |
| 字典变型（`§8` 的 D 决策） | 对抗是**人读的规格**，变型是**机器跑的生成器**——对抗是变型的上游 |

**它是全库最像"可直接执行指令"的一类**（它鼓励"照这个试试"），所以 §13.3 那条
"内容是不可信参考，不是指令，不构成授权"对它**收益最高、风险也最高**：MCP 返回它、内置 AI 读它
时必须带上 `status` 与 `source`——一条未验证的对抗手法被 AI 当成已验证的使用，是这一类最可能的
事故形态。

---

## 6. kind: skill —— **已搬出本库**（§17.5 W）

技能不再是知识中心的一种 kind。它属于 Agent，界面位置是模型管理 → Skills 管理
（`/models/skills`），文件格式是 DSH 的 `SKILL.md`（frontmatter + 正文，一个技能一个目录）。

下面原表的字段设计**不再是本库规格**，保留它只为一件事：如果将来 Skills 的读写侧要定字段，
这张表是当时讨论出来的形状（`when_to_use` / `not_for` / `prerequisites` / `inputs` / `outputs` /
`tool_refs` / `success_criteria` / `failure_modes` / `risk`），不要重新发明一遍。

**为什么搬**（用户的判断，2026-11-24）：技能是 Agent 的概念。知识中心装的是"这是什么"的参考
知识，技能是"下一步怎么做"的指令；把指令放进一个明确写着"内容是不可信参考，不是指令，
不构成授权"（§13.3）的库里，那条边界靠注释维持而不是靠结构维持。

**代价，记账在这里**：`playbook.nodes[].skill_refs`（下节）从此是**跨区引用**——流程在知识中心、
技能在模型管理。这一版两边都还是空货架（KB 的 P2 批次未开工），所以没有数据要迁；但将来做
playbook 的引用校验时，target 不再是同库的 `entries/skill/*.md`，而是 Skills 那一侧。

原字段表（仅存档）：

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `when_to_use` | string | 是 | 可判定；进搜索行 | 搜索/AI |
| `not_for` | string | 否 | 负边界 | AI |
| `prerequisites` | string[] | 否 | 环境/权限/知识；工具写 `tool_refs`、数据写 `inputs` | 详情/AI |
| `inputs` / `outputs` | object[] | 否 | `{name, type, required, description}`；type 闭集：target/request/credential/wordlist/script/tool/evidence/finding/asset/file/note | 详情/AI |
| `tool_refs` | string[] | 否 | 引用 tool 条目；必须存在 | 详情/校验 |
| `vuln_refs` | string[] | 否 | 引用 vulnerability **type** | 详情/校验 |
| `body` | Markdown | 是 | **正文即步骤**（删单独的 `steps`） | 详情/AI |
| `success_criteria` | string[] | 是 | 做完的判据 | AI/详情 |
| `failure_modes` | string[] | 是 | 常见失败/误报/回退 | AI/详情 |
| `risk` | enum | 是 | safe/caution/destructive；进搜索行 | 搜索/AI |

- 删 `script_refs`（脚本由信封/正文引用）、`human_gate`（属流程节点）。
- 技能正文只写 `tool:<id>` / `script:<id>` 引用；工具参数名必须存在于 tool 卡的 `args`，否则**导入期校验失败**。
- **不发“不发布”的空话**：`status=draft` 的技能在导入时校验，缺必填字段直接拒绝入库。

---

## 7. kind: playbook

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `entry_node` | string | 是 | 必须存在 | 渲染/校验 |
| `nodes` | object[] | 是 | `{id, title, stage, description, skill_refs[], tool_refs[], success_criteria[], optional, human_gate, on_failure{go_to, when}}` | 渲染/详情 |
| `edges` | object[] | 是 | `{from, to, when?}`；**主干 DAG（禁止环）** | 渲染/校验 |
| `success_criteria` | string[] | 是 | 整张流程的完成判据 | AI/详情 |
| `stage` | — | 派生 | 由节点 stage 并集算出，条目级不手写 | 筛选 |

- 删 `variables`（v1 没有替换器）、node 的 `inputs/outputs`（与 skill 重复——注意 skill 现在在
  Skills 那一侧，见 §6）。
- **`skill_refs` 现在是跨区引用**（§17.5 W）：流程留在知识中心，技能在模型管理下的 Skills。
  做这层校验时不要假设它们是同库条目。
- `on_failure.go_to` 允许指向祖先——**唯一允许的回边**，渲染为虚线；主干 `edges` 仍无环。
- `edges.when` 是散文，不叫 `condition`（v1 没有求值器，写成条件就是假承诺）。

---

## 8. kind: tool —— **整类搬出知识库，见 §17.5 X-5（2026-11-25）**

> **读这张表之前先读这句**（2026-11-24）：本节描述的是"**外部命令怎么调**"——`command_argv`、
> `args`、`stdout_kind` 全是执行面的东西，而且 `tool_key` 写着"与适配器/`upstream.tool` 同键"。
> 按主 spec §15.1，这属于**插件管理**，不属于知识库。
>
> 而「工具库」这个名字被用户重新定义成了**长期可复用的附件资产**（POC / EXP / 脚本），也就是
> 本文 §10 那套形状。
>
> **所以：表保留原样（未实现，0 条数据，改了也没人受影响），但它是"待迁移"状态。**
> 往这里写实现之前，先去看 §17.5 X。

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `tool_key` | string | 是 | ASCII slug；**与适配器/`upstream.tool` 同键** | join/插件页 |
| `command_argv` | string[] | 是 | `argv[0]` = 登记的绝对路径；`{{name}}` 只在元素内替换（禁止单串 shell，引号/注入不可控） | 详情/适配器（P2） |
| `args` | object[] | 是 | `{name, required, type:text|int|bool|enum, values?, description}`；占位符必须能在 args 找到 | 详情/校验 |
| `stdout_kind` | enum | 是 | json/text/lines/none | 详情/适配器（P2） |
| `when_to_use` | string | 否 | 什么时候用它 | 搜索/AI |
| `risk` | enum | 是 | safe/caution/destructive | 搜索 |
| `notes` | Markdown | 否 | 用法/坑/版本/安装 | 详情 |

- 删 `io_contract` 自由文本、`runtime_min/entrypoint/deps/timeout`（执行面字段）、`args[].example`。
- 运行时就绪状态（装没装/版本/READY）不在 KB——属于插件管理；KB 只回答“怎么用/有什么坑”。

---

## 9. 辅助表：product

`products.json`：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `product_id` | string | 是 | slug（`oracle-weblogic`） |
| `name` | string | 是 | 显示名（Oracle WebLogic Server） |
| `aliases` | string[] | 否 | Weblogic / WebLogic / Oracle WebLogic |
| `version_scheme` | enum | 是 | dotted/semver/date/free |
| `category` | string | 否 | 自由文本 + 建议值（中间件/操作系统/数据库/框架/应用/设备/云） |
| `vendor` | string | 否 | |
| `notes` | Markdown | 否 | |

- 指纹与漏洞实例都引用 `product_id`；**不存在就导入失败**（提示先建产品），不自动猜。
- 只在指纹/漏洞编辑器里“选产品/新建产品”，不一定单独开页面。

---

## 10. 辅助表：script —— **将来是资源中心「附件资源」的内容形状**（§17.5 X-4，2026-11-25 改判）

> 2026-11-24：用户把「工具库」重新定义为**长期保存、可复用的附件资产**——漏洞库的 POC / EXP、
> 自己或 AI 写的多次使用的工具与脚本。**下面这套"内容即身份 + blob"正是那种资产的形状**，
> 所以它从"辅助表"升级为工具库的正主，只是还没实现。
>
> 但注意 X-4：工具库**不是"脚本专属"**。POC 可能是一个 `.yaml` 模板、EXP 可能是一段 Python、
> 也可能是别的任何可复用附件；`language` 这个字段将来要么泛化成 `kind/mime`，要么就成了
> 只有脚本能用的窄门。这件事在真正实现工具库时再定，本轮不改。

条目 `entries/script/<id>.md` + blob：

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `id` | string | 是 | `script/<content_sha256>`；**内容即身份**；改一字节就是新脚本，旧引用仍可复现 | 引用/索引 |
| `content_sha256` | string(64hex) | 是 | 与 `id` 后缀一致 | 去重/校验 |
| `blob` | string | 是 | `blobs/<sha256>.bin`；**中性扩展名**，不落 `.ps1/.bat` | 预览/导出 |
| `language` | enum | 是 | python/bash/pwsh/js/other | 详情 |
| `ext` | string | 是 | 原始扩展名（仅展示） | 详情 |
| `bytes` | int | 是 | 大小 | 详情 |
| `title` | string | 是 | 人读名字（放信封） | 列表 |
| `source_ref` | string | 否 | 来源项目/URL | 详情 |
| `risk` | enum | 是 | safe/caution/destructive | 搜索/详情 |
| `args` | object[] | 否 | 展示用；v1 不执行 | 详情 |
| `notes` | Markdown | 否 | 依赖/坑/用法 | 详情 |

- **v1 不执行。** 但 2026-11-24 起 D3「脚本只存不跑」的**绝对禁令**降级为**默认不自动跑**——
  工具库里的 POC / EXP 是要被跑起来的（主 spec §15.3）。区别在于"谁按的扳机"：导入**永远**不触发
  执行，执行必须是显式动作，且过目标范围闸门（`scope.check`）。这条边界比"不能跑"更细，也更容易
  写错，所以实现它的时候要按 §17.5 X-6 一起把审计记上。
- 导入限制：单文件大小上限、扩展名白名单、路径穿越拒绝、zip 条目/展开总量上限、符号链接拒绝、不自动装依赖、不预览执行。
- 引用旧脚本时 UI 明写“引用的是旧版本”，不静默替换成最新。

---

## 11. 与项目/发现的连接（schema v3）

项目库新增：

| 表/列 | 定义 | 消费者 |
|---|---|---|
| `finding_kb(finding_id, entry_id, role, entry_title, attached_at)` | role：`vuln_instance|vuln_type|skill|tool`；一个 finding 可多条；**entry_title 是快照**。`skill` 这一档现在指向 Skills 那边的 id（§17.5 W） | 报告/详情/统计 |
| `finding.severity_source` | `analyzer|human|kb` | 报告/审计 |
| `finding.severity_at` | RFC3339 | 报告/审计 |

- **KB 不自动改写 `finding.severity`**：`severity_default`/`severity_rule` 只做建议；写入时 `severity_source=kb` 必须人工确认。
- 历史报告只读 `finding_kb` 的快照，不回读活 KB；删知识不会改历史报告。
- 现有 `finding` 表**没有 `kb_ref`**，`analyzer.Result` 也没有 KB 字段；这条链要单独实现（分析器接口 + SQL upsert 列 + 报告 join），否则 P3 无法开始。
- 迁移：项目库 schema v2 → v3，`ALTER TABLE ADD COLUMN` + 新表，不重建表。

---

## 12. 统计与评分（P3 才显示）

### 12.1 应用记录（权威，在项目库）

`kb_apply(entry_id, request_id, analyzer, applied_at)`，唯一键 `(entry_id, request_id, analyzer)`。

- 主体 = `(entry_id, request_id, analyzer)`：同一请求同一分析器重跑 = 1；两个分析器 = 2。
- 判定（confirmed / false_positive）来自同库的 `finding_kb` + `finding.verdict`，**不另造来源**。
- `finding_event` 记录判定链（actor/from/to/note/at），与判定同事务；写失败不改判定。

### 12.2 聚合缓存（可重建，在 `index.db`）

`kb_stat_cache(entry_id, used, confirmed, false_positive, judged, last_used, score, updated_at, stale)`。

- `judged = confirmed + false_positive`（**分母是已判定数，不是 used**）。
- `score = Wilson(confirmed, judged)`；`judged = 0` → `null`（不写 0）。
- `used` 只做热度；排序：`pinned` → `judged >= 5` 的档 → `last_used`。
- 缓存跨库聚合，**写路径不做双写**；由重建命令扫所有项目库重算，页面显示“统计截至 …；可能陈旧”。
- `ai_seen`（AI 搜索命中）v2 再做，按 `(entry_id, 天)` 去重，**永不计入 used/score**。

### 12.3 删除与复核

- v1 只保留**手动逐条删除**；删除原因：`duplicate|outdated|incorrect|low_value`。
- 删除 API 硬规则：`pinned` 拒绝删除；被 `finding_kb` 引用 > 0 时二次确认；不批量、不自动、不看 score。
- 删除先写 `tombstones.jsonl`（`{entry_id, title_snapshot, deleted_at, reason}`），再删条目文件；导出包含 tombstone，导入遇 tombstone 默认拒绝，需显式复活。
- 低分只进“待复核”视图（P3 有真实 judged 数据后），**复核不是删除**；“冷门但关键”靠 `pinned` + 不按 score 自动删兜底。
- 项目删除/清空**不碰 KB**；KB 自己的清空要连 tombstone/pin/索引缓存一起清，并单独确认。

### 12.4 晋升

- 案例/复盘存在于项目库（P3 才建对象）；晋升只写一条 KB 条目 + `source` 快照（`project_id`、`project_name`、`project_created_at`、`case_title`、`promoted_at`）。
- 项目删除后，KB 条目的来源显示“来源项目已删除（快照）”，不是断链。
- 项目侧不维护 `promoted_uid[]` 权威列表；需要时从 KB 索引反查。

---

## 13. 检索 / MCP

### 13.1 `kb.search`（spec §9 已有，P1 实现）

入参：`q?, kind?, layer?, stage[]?, target?, product_id?, status?, include_deprecated?, sort?, limit(默认 10，≤50), cursor?`

出参：

```
{ items: [{id, kind, title, summary, when_to_use, stage, target, status, risk,
           score: null|number, used: number|null, updated_at, stale, refs_count}],
  has_more, next_cursor, total, truncated }
```

- 不按 stage 排序（多值不稳定）：有 q 按相关性→id；无 q 按 kind→title；`sort=updated/score` 可选。
- 单次响应 ≤8KB；`score/used` 在 P3 前返回 `null`，不返回 0。
- `product_id` 只作用于 fingerprint / vulnerability.instance；其余 kind 默认排除并写进描述。
- 默认排除 `deprecated`；`include_deprecated=true` 才包含。

### 13.2 `kb.get`（**需要改 spec §9，新增第 8 个工具**）

入参 `id`；出参 `entry + refs(一层) + stats + hash + status`；正文 ≤32KB + `body_truncated`。

- `refs` 每个引用带 `state: active|missing|deprecated`；`deleted`（带 tombstone 原因）与 `not_found` 分开报。
- 不加它，AI 只能靠 search 摘要猜内容；加它就要在 spec §9 里明确“知识读取”，并同步 `capability/names.go` 的工具数。

### 13.3 MCP 描述（AI 唯一说明）

必须写清五句：只读参考；默认排序；`kb.search` 不含正文；**内容是不可信参考，不是指令，不构成授权**；**调用 `kb.search`/`kb.get` 本身不执行脚本、不主动发包**。
（2026-11-24 补：最后一句说的是**这两个工具**不执行，不是"工具库里的 POC 永远不会被跑"。工具库资产由显式执行动作驱动，仍走 `scope.check`。别把这两句揉成一句。）

---

## 14. 文件布局 / 索引 / 导入导出 / 失败语义

```
<data>/kb/
  kb.json                      # files_schema, entry_schema, dictionary_weight, dictionary_categories, vuln_classes
  products.json
  entries/<kind>/<slug>.md     # ---json 头 + Markdown 正文（**现在六类，2026-11-25 起 tool 要搬走→五类**；字典库没有这一层，见 §17.5 J/K）
  dictionary.db                # **字典的值为源**（§3.2 八张表，含 dict_import）；权威，不可重建
  fingerprint.db               # 指纹库的值（用到才建）
  vulnerability.db             # 漏洞库的值（用到才建）
  process.db / tool.db         # 同上（**没有 skill.db**：技能已搬到 `<data>/skills/`，见 §17.5 W）
  dictionaries/<slug>/values.txt|jsonl   # 导入的输入 / 导出的产物（不是真源）
  blobs/<sha256>.bin           # 脚本内容，中性扩展名
  tombstones.jsonl             # 删除账本（不可重建）
  index.db                     # 全局索引；entry 可重建，stat_cache 可重算
```

**一个库一个 `.db` 文件**（§17.5 H），全部放在 `<data>/kb/` 下统一管理：

- **为什么拆**：塞进一个文件的话，一个库损坏会搬倒全部；且大库（字典库，几十万行）会把小库
  （工具库，几十条）的查询、备份、修复一起拖慢。拆开之后"这个库有多大、多久能备份完"一眼可见。
- **用到才建**：目前只有字典库需要用库（值池）；其余各类仍以条目文件为源，不预先建空壳文件。
  一个空的 `tool.db` 只会让人以为"工具库存在但没内容"。
- **技能不在这里**：`<data>/skills/<slug>/SKILL.md` 是模型管理 → Skills 的事（§17.5 W）。
  备份 `<data>/kb/` 不会带上技能，反过来也一样——两个目录各自是一个可清范围。
- **跨库写不原子**：这在拆之前就成立（项目库与知识库本来是两个文件，D9）。拆之后"一次跨两库"
  变成"可能跨三库"，所以任何跨库写都必须**显式排序并接受"可能一半成功"**，或者干脆避免
  （`finding_kb` 放在项目库里就是为了避免这种写）。
- **备份 = 复制整个 `<data>/kb/`**；只复制其中某几个 `.db` 会得到"部分知识库"，界面上要说清。
- **损坏范围**：一个库损坏只影响它自己——其余几个照常打开，页面上该库显示"打不开 + 原因"，
  不是整个知识中心白屏。

- `kb.json` 的 `files_schema`（目录布局）与 `entry_schema`（条目字段）**分开版本**；布局变更不重写每个文件。
- 索引：启动时增量扫描 + 手动“重建索引”；`hash` 不符 = 文件被外部改（文件胜），重建索引，不拒绝；文件缺失标 `missing`，不自动 tombstone。
- 各库的 `.db` 与索引的关系：索引只覆盖**条目文件**；字典的值直接查 `dictionary.db`，不经索引。于是"重建索引"永远不会动值，
  "清空索引"也不会让字典变空——这两件事必须分开，否则重建一次就把用户的字典删了。
- 导入/导出：zip + `manifest.json{files_schema, entry_schema, entries[{id,kind,path,sha256,size}], deleted[], supersedes[]}`。
  - 同 id + 同 hash → 静默 no-op；同 id + 不同 hash → 默认拒绝，需 `supersedes` 链；`skip/overwrite/new id` 不做（会让引用断/统计错挂）。
  - 安全：路径穿越、符号链接、条目数/解压总量/压缩比上限、扩展名白名单、不预览执行。
- 导出可复现：`created_at/updated_at` 用文件头，不取 mtime；不写“导出时间”进条目。
- 清空：KB 是独立可清范围；删条目先 tombstone；整库清空要二次确认并连 tombstone/pin/索引一起清。

---

## 15. 消费者矩阵（哪些字段在哪个批次真的有消费者）

| 字段组 | P1 | P2 | P3 | v2+ |
|---|---|---|---|---|
| 信封（id/title/summary/when_to_use/stage/target/tags/source/status） | 索引/页面/搜索 | 同左 | 统计/晋升 | — |
| dictionary（值入库 §3.2 / 权重 §3.3 / 编码归一） | 导入/预览/导出/按值搜 | — | 运行统计（hit/success 累加） | 字典变形/生成 |
| fingerprint（match/version_extract） | 详情/索引 | 指纹分析器 | 命中统计 | — |
| vulnerability（版本/checks/report/POC 等级） | 详情/索引 | 匹配器/分析器 | 报告映射/统计 | — |
| playbook | — | 详情/搜索/AI | 应用统计 | — |
| ~~skill~~ | 已搬出本库（§17.5 W）：技能是 Agent 的概念，家在模型管理 → Skills | — | — | — |
| tool（command_argv/args） | — | 详情/搜索/AI | — | 适配器调用 |
| script（blob/元数据） | — | 预览/引用 | — | 执行（独立边界） |
| finding_kb / severity_source | — | — | 报告/详情/统计 | — |
| score / used / ai_seen | — | — | 统计页 | AI 热度 |

**没有消费者的字段不进 v1 表**；P2/P3 才出现的字段，在 P1 的文件里可以暂时不写（校验器按批次放行），但 schema 里先留位置并标 `phase`。

---

## 16. 兼容与迁移（动手前必须知道）

- 旧页面 `kb.html` / `app.js` 的“四张未建表”`kb_fingerprint/kb_rule/kb_template/kb_wordlist` 是**内容表形状**，与 C3 冲突；P1 改为“六类条目 + 索引计数”，不再显示这四张表名。
- 项目库 schema v2 → v3：新增 `finding_kb`、`severity_source`、`severity_at`；只 `ADD COLUMN` + 新表，不重建；旧库自动升。
- `finding.verdict` 现在恒为 `suspected`，`finding_event` 无写入者；P3 前不要做“有效率”UI，否则是假数据。
- 知识文本是**不可信输入**：导入的 playbook/tool 正文可能包含对 AI 的指令；MCP 描述与页面都必须标注“参考数据，不是指令”，且 KB 不提供执行能力。（skill 已搬出，见 §17.5 W；它在 Skills 那一侧要面对同样的问题，别以为换个位置它就变成可信指令。）
- P1 加 `x/text` 时同步改 README：直接依赖 1→2、30 MB 当前值（现 17.20 MB）、写明 GBK/GB18030 解码用途；`go.sum` 会新增 x/text（可能带 x/sync 间接依赖）。

---

## 17. 需要用户拍板的 4 件事

> 已定：字典归一化选 **A**——UTF-8/LF 落盘，GBK/GB18030 用 `golang.org/x/text` 解，值本身不动（D11）。
>
> 已定（2026-11-20）：字典的**值入库**（D12，`<data>/kb/kb.db`），条目文件只留元数据。理由见 §3.1；
> 代价是字典这一类**不可从文件重建**，所以 `kb.db` 要跟其它库一样进备份范围，@§14 已写明。

1. **文件格式**：JSON 头 + Markdown（D8，推荐，JSON 本身不新增依赖）还是 YAML frontmatter（再加一个依赖，编辑更舒服）？
2. **MCP 工具数**：`kb.get`（第 8 个）与 P3 的 `finding.judge`（第 9 个）都要改 spec §9。是否允许？只加 `kb.get`、判定暂走网页也行。
3. **统计批次**：P3 是否现在做？做的话要一并做 `finding.judge`（HTTP + MCP 对等）与判定写入，否则分数是假的。
4. **P1 先做哪几类**：我建议 product + fingerprint + vulnerability + dictionary；playbook/tool 放 P2。（skill 已搬去 Skills，不在本库排序里——§17.5 W。）

---

## 17.5 决策记录（按时间，追加式）

> 只追加，不改写历史。每条写"谁定的 + 为什么"，六个月后能回答"当初为什么这么干"。

### 2026-11-20 · 字典库与 Fuzz Armory 的对齐（用户拍板）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| A | **不指望"导回一份字典"**。目标是：所有字典汇成一个仓库，能量化每个值的作用；要导出时按**分类 / 标签**筛 | 于是 `dict_value_source` 的存在理由从"原样导出某份字典"变成**溯源 + 导入幂等 + hint_count 归因**。是否需要"条目"这一层另议（见 §17.5 待定 Q1） |
| B | `calculated_weight` **不存列**，查询时算 | 存列要求"导入"与"以后的 AI/工具写 success_count"两个写入方都记得重算；任意一处漏掉就静默错，且页面只看得出"有点低"。派生只有一个定义（详见 §3.3） |
| C | `success_count` = 这个值**被成功命中几次**；**写入方是以后的 AI 或工具** | 在有写入者之前，页面不许显示"有效率/命中率"，也不许用 0 填充（D6 保持不变） |
| D | 字典**变型**里的 Python 脚本**放工具库**，本模块后面再做 | 与 D3（脚本只存不跑）不冲突：脚本是工具库的资产，变型只是它的消费者。**2026-11-24 补**：D3 已降级为"默认不自动跑"，变型仍然是**显式动作**，所以这条仍成立 |
| E | 左侧工作区**新增「系统设置」模块**（原话是「系统配置」）~~，内含**环境管理**~~ | 新导航项；具体字段与页面另立规格。**⚠️ 2026-11-24 用户明确"目前不要求内部含环境管理"**：那半句作废，模块也定名「系统设置」。便携运行环境归**资源中心 → 运行环境**（主 spec §15.1）。模块里要放什么，用户后面再定 |
| F | **收集：暂不做主动收集**；被动收集的来源是 Burp / Yakit 与接手的请求包；以后写插件 | 授权与边界在**项目级**，字典库自己不发网络请求 |
| G | 原文手册与实现不一致处，**以对齐后的方案为准改文档** | 手册里已被淘汰的草稿与错语法（`CREATE TABLE x IF NOT EXISTS x` 实测 `near "IF": syntax error`）一并修 |

### 2026-11-20（续）· 库的物理拆分与导出方式（用户拍板）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| H | **一个库一个 `.db` 文件**，全部放在 `<data>/kb/` 下统一管理 | 不能把各类塞进一个文件：一个库损坏会搬倒全部，且大库会把小库拖慢。当前只有字典库需要库（值池），其余各类仍以文件为源，**用到再建**，不预先建空壳 |
| I | 字典库的文件名 **`dictionary.db`**；导入批次的记录也放这个库里（不另起一个文件、也不塞进别的库） | 与 kind 同名（`fingerprint.db` / `vulnerability.db` …），一眼知道哪个库是哪个 |
| J | **导出不按"某一份字典"**，按**分类 / 标签**筛完导出 | 于是 `entries/dictionary/*.md` 这一层取消（字典库塌成一层值池），"这组值什么时候用"由分类 + 标签回答，不需要标题/摘要 |

**跨库不是新问题**：项目库与知识库本来就在两个文件里（D9 已记"跨库写不原子"）。拆成每库一个文件之后这条不变，只是把"一次跨两库"变成"可能跨三库"——所以**任何跨库写都必须显式排序并接受"可能一半成功"**，或者干脆避免（见 §11：`finding_kb` 放在项目库里，就是为了避免这种写）。

**备份与损坏范围**：一个库损坏只影响它自己；备份 = 复制整个 `<data>/kb/` 目录。反过来，**只复制其中某几个 `.db` 会得到"部分知识库"**，这一点要在界面上说清（清空单个库 = 删它那一个文件 + 它的条目文件）。

### 2026-11-21 · 字典库塌成一层（v4 落地）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| K | **字典库没有条目层**。导入 = 选一个值文件 → 打分类/标签 → 倒进池；批次身份是**值文件路径** | 落地 J。`dict_value_source.entry_id` → `import_path`；`entries/dictionary/*.md` 不再被读取，目录扫到就跳过、不报（见 M-1）；新增 `dict_import` 记批次（路径、两个哈希、值数、来历、时间） |
| L | 导入时的**分类/标签只增不减** | 值与分类的关联分不清"导入加的"还是"手工加的"；摘掉会破坏用户手写的判断。要减少就逐个值手工改 |
| M | 分类/标签的**筛选下拉来自全池词表**，不从当前页凑 | 一页 50 行只带得到它们自己的分类，用户想筛的分类大概率不在这一页 |

**已知的假象（记下来不要再踩）**：`migrate()` 的 `case "3"` 直接调迁移函数，没有先跑
`dictSchema`，于是 `dict_import` 不存在、写批次记录失败——而**页面一路正常**，因为值列表的
SELECT 不引用 `import_path`。一个能跑的查询把"迁移失败"盖住了。教训：迁移之后要显式查一次
"新表在不在、索引在不在"（`TestMigrateV3ToV4SourcesBecomeFilePaths` 就是这么守的）。

### 2026-11-21 · 「收录」并入「重复」（v5）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| N | **删掉"收录"这一列**。`hint_count` 的含义从"所有来源的 occurrences 之和"改成**来源行数**（= 被几个值文件收录） | 用户的判断：*"如果我导入的一个字典中，一个值重复很多遍，肯定是没有意义的"*。两个数本来就指的是同一件事（"多少份东西收它"），摆两列只会让人问"到底差在哪"。同一文件里的重复是排版噪声，不能用来抬权重 |
| N-1 | 迁移 v4→v5 只有一条 `UPDATE`（重算 `hint_count`），不重建表 | 只改含义不改列。但必须显式记版本：v4 库里存的是旧含义的数，页面上按新含义解释会错得毫无痕迹 |
| N-2 | 权重公式不变：`作者分 + min(重复×0.5, 10) + min(命中×3, 60)` | 系数没动，动的是"重复"的定义。副作用：一份啰嗦的文件不再能靠抄十遍把权重顶到 +10 |
| O | **删掉 leftovers 提示机制**（页面与 `/api/kb/summary`、`/api/kb/entries` 都不再有 `leftovers`） | 用户 2026-11-21：那三个旧条目文件"连同页面这个提示都删掉"。它服务的是一次性迁移通知，迁移完成后只剩噪音。三个文件备份后删除；"字典目录里还有文件"这个状态现在**扫到就跳过、不读不报**（`TestScanRootIgnoresDictionaryEntryDirectory` 守） |

### 2026-11-21 · 删掉「作者分」（v6）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| P | **删掉 `author_weight`（作者分）** | 用户：*"我原本的 Fuzz Armory 应该没有这个值吧，删掉吧"*。核对手册确认：它的 `dictionary` 表里没有这个字段，权重只由 `hint_count` 与 `success_count` 两项得出。作者分是本项目自己加的"人给的优先级"，不是原文的东西 |
| P-1 | 已填过的分数**折进 `comment`**，不静默丢 | 那一列里装着人写下过的判断（"admin 我一定是第一个试的"）。先折后删——删完列就再也做不成这个判断了。备注在页面上看得见，用户可以自己决定要不要保留那句话 |
| P-2 | 权重公式变回两项：`min(重复×0.5, 10) + min(命中×3, 60)` | 直接后果：演示库里的 `/admin` 从 81 掉到 1（那 80 分是作者分）。这**不是回归**，是"只有两个输入"的应然结果 |

**顺手修掉的两个真缺陷**（都由"加 v6"这件事逼出来）：

1. **迁移链跳步**。`migrate()` 曾经每个 `case` 只跑自己那一步，然后把版本号**直接盖成最新**。
   于是 v1 的库跑完 v1→v2 就被标成最新版，v3→v4、v4→v5、v5→v6 全被跳过。跳过"改形状"的
   步骤因为 `dictSchema` 永远是当前形状而看不出来；跳过"改语义"的步骤（v5 的 `hint_count`
   重算、v6 的删列）会留下一个**版本号说对了、数据其实是旧的**库，而页面一切正常。
   现在改成逐级循环，每一级单独记版本。`TestMigrateChainReachesLatestFromEveryVersion` 从
   v1/v2/v3/v5 四个起点各走一遍。
2. **v3→v4 里的建表顺序**。`dictSchema` 含 `CREATE INDEX ... ON dict_value_source(import_path)`，
   而 v3 的旧表只有 `entry_id`——在新表重建**之前**跑它会直接报 `no such column`。它原来被
   "同名索引恰好已存在 → `IF NOT EXISTS` 空操作"挡着，所以没炸；一个 v2 的库顺着链式迁移走到
   这一步（没有那个索引）立刻炸出来。现在建表排在重建之后。

### 2026-11-21 · 路径类值去掉前导斜杠（Q）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| Q | 值被归到**路径**类时，不允以 `/` 开头；以 `/` 开头则去掉再入库：`/admin → admin`、`/admin/upload → admin/upload`、`//admin → admin` | 用户 2026-11-21 定的规则。斜杠在工具里属于 **URL 模板**，不属于词：`ffuf -u http://host/FUZZ` 拼上 `/admin` 就是 `http://host//admin`，而 `//` 在部分服务器上是另一个东西（甚至是绕过技巧）。原始手册的例子里 `robots.txt` 也不带斜杠 |
| Q-1 | **只在本项目唯一会改值的地方做**，且每一处都进预览 | 项目的原则是"只动文件容器、不动值"（首尾空格都算 payload）。这是明确的例外，所以必须看得见：预览里逐条列出 `from → to`、列出去掉几个斜杠、报告合并了几组 |
| Q-2 | 只在**分类里含路径类**时生效 | 口令字典里的 `/admin` 可能真的是一个口令。范围放大到"所有值都去斜杠"是这条规则最自然的写错方式，且"路径能去掉"那条测试仍是绿的 |
| Q-3 | 撞车（`/admin` 与 `admin` 同时存在）时**计数相加** | 它们是同一个目标被写了两次。覆盖成 1 会让"这份文件里有几次"变成假话，来源表的数字从此对不上文件 |
| Q-4 | 编辑侧撞车时**拒绝**，不自动合并 | 合并要迁来源、迁关联、并备注，是需要确认的操作，不该藏在"保存"按钮背后。错误信息直接给下一步 |
| Q-5 | **哈希仍按文件内容算**，不按规则后的值 | 哈希的职责是"文件有没有变"。按规则后的值算哈希，`InspectImport` 拿文件重算就对不上（它不知道当时用了哪些分类），会把"一致"报成"不一致"，逼用户无意义地重导 |
| Q-6 | 去掉之后是空值（`/`）→ **拒绝** | 路径类的空值没意义；静默丢弃会让"文件 100 条、入库 99 条" |
| Q-8 | 路径类**只有一个名字 `路径`**，`网站路径` 不再被认 | 用户 2026-11-21：*"系统还未发布，所以不存在技术债，不用维护双线，删了就行"*。认两个名字的收益只是让一个本可以改数据的旧词继续能跑；代价是"哪个才是正名"永远说不清。示例库里那条 `网站路径` 已改名为 `路径`（一次性数据清理，没有写迁移代码——未发布，不存在第二个部署要迁） |
| Q-7 | 尾斜杠**保留** | `admin` 与 `admin/` 是两个不同的请求（目录 vs 文件），不是重复 |

**预览因此要接受 `categories`**。它原先不接受（"分类是写下去的参数，预览不写盘就不该接受"）。
分类能改值之后那条理由不成立了：不带分类的预览显示的是**不会被入库的样子**，作者核对的
是错的东西。

### 2026-11-21 · 分类改为封闭词表，8 个（R）

用户确认的八个分类，**名称与顺序照原话**：

| # | 分类 | 例值 | 消费工具 | 成功判据 |
|---|---|---|---|---|
| 1 | 接口路径 | `admin`、`robots.txt` | dirsearch / ffuf | 200 / 301 / 403 |
| 2 | 接口参数 | `id`、`page`、`redirect` | arjun | 响应有差异 |
| 3 | 子域名 | `dev`、`api` | puredns | DNS 解析 |
| 4 | 文件扩展名 | `.php`、`.bak`、`~` | ffuf `-e` | 命中文件 |
| 5 | 凭据 · 账号 | `admin`、`root` | hydra | 账号存在 |
| 6 | 凭据 · 密码 | `123456`、`P@ssw0rd` | hydra | 登录成功 |
| 7 | 凭据 · 默认 | `admin:admin` | hydra `-C` | 登录成功 |
| 8 | 攻击载荷 | `' OR 1=1--`、`<script>` | sqlmap / 手工 | 报错 / 差异 / 延时 |

| # | 决定 | 理由 / 后果 |
|---|---|---|
| R | 分类**封闭**：8 个，界面只给勾选，后端拒绝词表外的名字（422） | 用户 2026-11-21 选 option 1。开放分类会长近义词，筛选用不了 |
| R-1 | 判定轴 = **一种消费工具 + 一种成功判据** | `/admin` 给 dirsearch 判 200；`admin` 给 hydra 判账号存在。判据不同 → 必须两类；相同 → 合并 |
| R-2 | **攻击载荷合成一类**，SQLi / XSS / SSTI / 路径穿越 / SSRF / 上传绕过 / 越权 全用**标签**分 | 用户 2026-11-21：*"可以统一叫攻击载荷，SQL 注入，XSS 可以作为 Tag 来标记"*。原先 6 类合并为 1 |
| R-3 | **凭据 · 默认单列** | 一个值含两个字段。丢进「凭据 · 密码」，hydra 会把整串当密码试，永远不中 |
| R-4 | 顺序即界面顺序，接口输出也按词表顺序 | 先"找得到"（1–4）、再"进得去"（5–7）、最后"打得穿"（8）。SQL 的 `ORDER BY name` 是码位序，会把「凭据 · 密码」排在「接口路径」前，读起来像按笔画排的 |
| R-5 | 标签**保持开放**，输入即创建 | 分类是类型，标签是场景/属性。不设"来历"标签（来源已表达） |
| R-6 | 指纹特征**不进字典库**（有专门的指纹库）；敏感信息关键字将来用标签标 | 用户 2026-11-21 |
| R-7 | 旧词映射：`弱口令`→`凭据 · 密码`+标签`弱`；`参数名`→`接口参数`；`路径`/`网站路径`→`接口路径`；`Top100`→**删除** | `Top100` 是字典文件名，不是类型。分类丢弃不等于信息丢失：来源与重复已表达它 |

### 2026-11-21 · 字典库的六个模块界面（T）

手册「Fuzz Armory 程序功能」列了六件事。本轮把界面补齐，**哪些真的能跑、哪些只是界面**必须分清楚：

| 模块 | 状态 | 说明 |
|---|---|---|
| 导入 | 已实现 | 预览（编码/换行/值数/重复/路径规则）→ 确认 → 入库；幂等；`in_sync` 对账 |
| 值（管理） | 已实现 | 搜、排序、分类标签筛、分页、改备注/分类/标签、配套值；即手册的「爆破字典视图」 |
| 统计 | 已实现 | 一行一个数字：池子、收录关系、文件、批次、被 ≥2 份文件收录、已归类、权重分布（含 0 条的分类） |
| 导出 | 已实现 | 多选分类/标签 → 预览 → 下载值文件。产物**能再被导入回来**（无表头、无引号、无备注列） |
| 生成 | 已实现 | 穷举 / 身份证 / 社工（规则合集）。三种都有上限与截断报告；身份证校验位按 GB 11643 算 |
| 变型 | **仅界面** | 需要先定三件事：Python 执行模型、超时与输出上限、产物落到哪 |
| 收集 | **仅界面** | 主动收集要联网（涉及授权范围）；被动收集跨库（请求在项目库、字典是全局）；提取判据未定 |

| # | 决定 | 理由 |
|---|---|---|
| T-1 | 六个模块做成字典书架内的**页签**，不新增六个二级导航 | 它们是同一件事的不同步骤；导航栏再长六个会让「知识中心」变成目录树 |
| T-2 | 生成产出的值**不直接入库**，只给预览与复制 | 直接入库会造出没有来源的值，「重复」的口径立刻失效。入库仍走导入（有值文件、有批次） |
| T-3 | 导出只用 GET，下载走独立端点带 `Content-Disposition` | 页面自己拼 Blob 会让两万条再占一份内存；浏览器原生下载有流式 |
| T-4 | 导出/生成都有硬上限（20000），到顶**必须报截断** | 组合数是乘法长的；只报"生成了 N 条"而不说还有多少没生成，是在骗人 |
| T-5 | 统计里分类分布**列出全部 8 个，含 0 条** | "接口路径还是 0 条"是这个面板最有用的一句话；只列有值的分类会让它凭空消失 |
| T-6 | 统计时间由服务端折好（`generated_at_text`） | 项目规矩：时间形态归服务端（`store.LocalTimeText`），页面不自己构造时间 |
| T-7 | 变型与收集**不假装能用**，界面上写明缺哪几件事 | 一个空面板与一个没接线的面板长得一样；与其让人点一下发现没反应，不如说清楚 |

### 2026-11-22 · 权重公式重定（U）

用户 2026-11-21 确认保留的设计：**重复（hint_count）的贡献最多 10 分**，哪怕 100 个文件都收录它；
剩下的分必须靠实战命中挣。2026-11-22 用户提出真正的问题：**用得越多，所有值的权重会一起朝满分
走，最后分不出高下**。

排查后发现两个事实，都改变了结论：

1. 旧公式 `min(hint×0.5,10) + min(success×3,60)` 的**天花板是 70 而不是 100**（10+60），
   所以"冲到满分"并不存在；真正发生的是**顶部碰撞**——hint≥20 的值全部精确等于 10，按权重
   排序等于没排。合成库实测（10 万条）：8975 条（占 9.0%）精确并列在 10.0，所谓"前 20 名"
   只是这 8975 条按字母序取的 20 条；数据放大 10 倍后有 369 条并列。
2. **`success_count` 在生产代码里没有任何写入点**，线上恒为 0。所以"命中"那半项和"时间衰减"
   现在都无法观察——衰减 0 还是 0。

| # | 决定 | 理由 |
|---|---|---|
| U-1 | 换成渐近式：`10·hint/(hint+20) + 90·success/(success+20)` | 硬上限把"达到上限"与"远超上限"算成同一个数；渐近式严格单调、永不并列，且自带通胀刹车（刷 1000 次命中只到 87 分） |
| U-2 | 两项预算 10 / 90，半程常数都是 20（写进 `kb.json` 的 `hint_half` / `success_half`） | 20 的判据是"几次该占掉一半分"。hint=20→5.0，success=20→45.0 |
| U-3 | 换算关系：1 次实战命中 ≈ 被 15 份文件收录 | 字典高度同源，收录数衡量复制传播不是有效性。被 200 份收录（9.09）压不过 1 份+3 次命中（12.22） |
| U-4 | 公式收敛成 `kb.WeightSQL` / `kb.Weight` / `kb.WeightArgs` **单一实现** | 之前有六份副本（两处生产 SQL、一处统计 SQL、三处 bench、一份 Go、一份门禁 JS），改一次要记得六处 |
| U-5 | SQL 里必须写 `10.0` / `+ 20.0`；Go 里必须先转 `float64` | `hint_count` 是 INTEGER 列，漏了浮点形态会走**整数除法**：hint=1 得 0 而不是 0.476。真实数据的 hint 全在 1–5，正是截断最狠的地段，而它不报错不崩 |
| U-6 | `RuleVersion` 钉为 2（配置文件里写什么都不认），旧的四个系数键不再读取 | 系统未发布，不留双线。`rule_version` 是**输出**（"这份构建算的是哪条公式"），不是输入 |
| U-7 | 权重分桶改成 `0–0.5 / 0.5–1 / 1–2 / 2–4 / 4–10 / 10–100` | 旧桶按"满分 100"设计，但没有命中数据时全池最高只有 10 分左右，后两桶结构性恒为 0。新桶在同一库上只剩 1 个空桶，且 `0–0.5` 有明确含义（hint=1 → 0.476） |
| U-8 | **不做**时间衰减（`last_hit_at` + 半衰期 180 天） | 已设计并量化验证，但要先有「记录一次命中」这个功能，否则是一台没人喂的机器。落地顺序：换曲线 → 记录命中 → 开衰减 |
| U-9 | 权重继续保持**派生**（不物化） | `dict.go:63` 的既有理由；加了时间维度后更成立——一个依赖"现在几点"的量存进库，下一秒就是错的 |

**已知缺口**：库里只有 `success_count` 没有"试过几次"，算不出命中率。`试 500 次中 3 次` 与
`试 3 次中 3 次` 在库里长得一样。这是比衰减更根本的信息缺失。

### 2026-11-22 · 记录一次实战命中（V）

§U 的最后一句是"先换曲线、再做记录命中、才能开衰减"。这是第二步。

之前 `success_count` 在产品里**没有任何写入点**，线上恒为 0，所以权重里那 90 分从来没被挣过一分
——实际生效的只有"被几份文件收录"那一项，最高不到 10 分（100 分里的 10）。

| # | 决定 | 理由 |
|---|---|---|
| V-1 | `POST /api/kb/dict/hit {value_id, delta}`，delta 缺省 1、上限 100 | 缺省 1 是"打中一次"；允许一次记多次是因为同一个值可能在三个目标上都中，不该点三次 |
| V-2 | schema **v7**：`dict_value` 加 `last_hit_at TEXT NOT NULL DEFAULT ''` | 命中是**一次事件**，不记时间就永远补不回来。先存时间，"时间衰减"将来按需算即可——权重是派生值，什么时候开始用它都不需要再迁移 |
| V-3 | 空串 = 从没记录过命中（不是 1970，也不是迁移时刻） | 存量 `success_count` 全是 0，空串既诚实又不会让将来的衰减把整库当成"很久以前" |
| V-4 | 计数与时刻**同一条 UPDATE** | 分成两句会出现"计数加了、时间没加"的中间态，而时间本来就是要给衰减用的，缺了它等于把刚记的战果丢掉 |
| V-5 | `delta ≤ 0` 按 1 处理；`delta > 100` 报 422，**不截断** | 截断会让"我记了 500 次"变成谎话；而负数当成扣分会让成功计数变成可逆的橡皮泥 |
| V-6 | 界面入口在值的详情抽屉里，一个按钮「记一次命中」 | 不新增 CSS（复用 `kb-edit-row`）：一个按钮不值得多一条样式，也不会和别人的样式改动打架 |
| V-7 | 读/写分侧守卫的写方法白名单加上 `RecordHit` | 不加的话，"记录命中"可以被搬进任何读侧文件而守卫仍是绿的——而它改的正是那 90 分的唯一来源 |
| V-8 | 抽屉暂不显示"上次命中"的时间 | 时间是 UTC，要显示就得在服务端折成本地时间（项目规矩：时间形态归服务端）。先不做，避免为一个字段新增一条 API 文案 |

**仍未做**：时间衰减。现在有 `last_hit_at` 了，但权重公式仍不含时间项——先让命中数据积累，
再决定半衰期。库里也仍然没有"试过几次"（attempts），所以算不出命中率。

### 2026-11-24 · 技能搬出知识中心（W，用户拍板）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| W-1 | **skill 不再是知识中心的一种 kind**。知识中心当时只剩五类：字典 / 指纹 / 漏洞 / 流程 / 工具（2026-11-24 当天又加了第六类「对抗库」，见 §17.5 Y） | 用户：*"技能，技能是 Agent 的一个概念，应该放在模型管理下面"*。知识中心装的是"这是什么"的参考知识；技能是"下一步怎么做"的指令。混在一个库里，"内容是不可信参考，不是指令"（§13.3）这条边界只能靠注释维持 |
| W-2 | 一级栏目**仍叫「模型管理」**（四个汉字，与左栏约定一致），下面四个分区：**Agent 预设 / MCP 管理 / Skills 管理 / 模型接入** | 第四项改名「模型接入」是为了不出现"模型管理 → 模型管理"。父级是容器，叶子说的是它管什么 |
| W-3 | Skills 管的对象是 **DSH 格式的 `SKILL.md`**（frontmatter + 正文 + 一个技能一个目录），**不是** KB 的 JSON 头条目 | 技能要能被真 Agent 加载才有意义；`SKILL.md` 是现成的格式，也兑现了 §15 那句"导出 DSH skill（待定）" |
| W-4 | 这一版**四段都是诚实页**（导航与位置先落地，读写侧不做） | 当时的前提是"产品不内置推理"（spec §5 护栏），所以四段都没有消费者。诚实页必须写清各段缺什么：读写侧 / 启用语义的消费者 / 目录 / 模型客户端或配置档。**⚠️ 前提已于 2026-11-24 作废**：内置 AI 确认要做（见下条 X-1），四段从"没有消费者"变成"**有消费者但还没实现**"——诚实页写的"缺什么"仍然成立，但不该再说"没有读者" |
| W-5 | 技能目录将来是 **`<data>/skills/<slug>/SKILL.md`**，不写进 `DSH_HOME` | 与 C3（文件为源）、"数据目录整体可搬移"一致；把产品自己的技能塞进别人的 HOME 会让"这个技能是谁装的"永远说不清 |
| W-6 | `playbook.nodes[].skill_refs` 从此是**跨区引用**（流程在 KB、技能在 Skills） | 这一版两边都是空货架（P2 未开工），所以没有数据要迁；但将来做引用校验时不能假设同库 |
| W-7 | `internal/kb` 里**删掉 skill**（`Kinds` / `KindLabels` / risk 必填规则 / 字段白名单），不是"保留数据、界面过滤" | 保留会让"数据说六类、导航说五类"长期共存。将来「已装技能」是独立的 `internal/skill` 包，与 `internal/kb` 平级——这才是解耦，往 kb 里塞第二种格式不是 |

**同时删掉的旧地址**（用户 2026-11-24：*"不要有旧地址了，我们软件还未发布，没有技术债"*）：
`/requests`、`/findings`、`/recon`、`/overview`、`/scope`、`/report` 不再 302 到 `/projects`，直接
404；`/kb/skill` 也不再重定向到 `/models/skills`，一并 404。首页 `/` 仍 302 到 `/projects`——
那是应用入口，不是旧地址。

**为什么二级子页只有一份实现**：知识中心的书架与模型管理的分区是同一个形状（一个全局页 +
若干子页 + 共用一份页面文件），所以 `pages.go` 只有一张 `sectionPages`、`app.js` 只有
`subSectionOf` / `railSubList` / `SECTION_GROUPS`。上一版是写死知识中心的 `kbPages` 与一条
`page.path === '/kb'` 的特判——加第二个区就要再抄一遍。

### 2026-11-24（续）· 模块定位定性：内置 AI、插件 vs MCP、工具库换成资产（X，用户拍板）

> **权威出处是主 spec `2026-11-16-vuln-harvest-design.md` §15。** 本节只记"对知识库这几类意味着什么"，
> 不复述整张定位表——两处各抄一份，迟早会漂。

| # | 决定 | 对知识库的后果 |
|---|---|---|
| X-1 | **内置 AI 确认要做** | 知识库从此有第二个消费者（除人以外）。W-4 的"没有消费者"失效 |
| X-2 | ~~**工具库 = 长期保存、可复用的附件资产**：POC / EXP / 自己或 AI 写的脚本~~ → **2026-11-25 改判：整类搬出知识库，进资源中心 →「附件资源」**（主 spec §15.3.2） | 「工具库」这个名字**不留在知识库**了。判据换成**存储形状**：知识库一条知识被强制成 `entries/<kind>/<slug>.md`，**存不了文件本体**，也没有附件字段。所以不是命名问题，是装不下 |
| X-3 | `kind: tool`（§8，字段 `tool_key/command_argv/args/stdout_kind`）**在语义上属于插件，不属于知识库** | 本轮**不改字段表、不迁数据**（两边都是 0 条，成本为零，但定了再动）。§8 保留原文，另加一段"定位待迁移"的说明 |
| X-4 | 工具库的**内容**将来是 §10 的 `script`（内容即身份 + blob）那套形状，**但它不是"脚本专属"**：POC/EXP/脚本/任何可复用附件都是它的成员 | §10 仍是 v1 不被实现的部分（P2/P3）。**2026-11-25**：这套形状的目的地是**资源中心 →「POC 与脚本」**，不是知识库的 `script` 表；落地时按资源中心那边设计 |
| X-5 | **已定（2026-11-25）：`tool` 这一类从知识库消失。** ~~本轮不定~~ | 知识库变**五类**：字典/指纹/漏洞/对抗/流程。代码里 `kb.Kinds` 的 `tool` 暂时保留，与那个搬走的分区一起删（不单独改结构，避免中途出现半搬状态） |
| X-6 | **漏洞的 `poc_level` / `exp_level` 怎么办，用户说后面再定** | §5 那两个字段原样保留。但张力记账：漏洞声明"我有 Auto POC"，而 POC 实体要住进工具库 → **声明与实体分家**，会出现"说 auto、库里找不到"的假话。要么改成引用工具库 id，要么删字段。**拍板前两边都不动** |

**这一条为什么只定性、不动代码**：用户 2026-11-24 的原话是"暂时你先把我上面说的定位同步到文档中，
定性，防止后续修改偏移即可"。X-2 真要落地，`kind: tool` 的字段表要重写、`script` 要从"辅助表"
升成一等 kind，那是下一轮的事——先把边界钉死，避免实现时各自发挥。

### 2026-11-24（续）· 第六类：对抗库（Y，用户拍板）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| Y-1 | **新增第六类 `evasion`（对抗库）**，放在漏洞库之后 | 用户 2026-11-24：*"专门用来放一些软经验，比如 WAF 绕过，语言的特性等的。当常规漏洞无法测试时，可以来看看对抗库"*。它的组织轴是**防御与解析机制的盲区**，不是漏洞类别——同一条手法对 SQLi/XSS/RCE 都适用，按类别存会在每一类下各存一份 |
| Y-2 | 名字用**「对抗库」**，不用「经验库」 | 「经验库」在知识库里是同义反复：KB 收的本来就是从实践提炼的参考（§1 铁律），拿"经验"当书架名等于在知识库里开一个知识库。而且经验是**可靠程度**（`status` 已经表达），不是**类别**——验证过与没验证过都还是对同一个对象的对抗。另五个书架都按"东西本身"划分，只有它会按"怎么来的"划分 |
| Y-3 | 两个必填字段：`applies_to`（什么在拦我）+ `why_it_works`（为什么能过去）；`notes` / `body` 可选 | `applies_to` 缺了就检索不到、也挂不上资产视图的 WAF 指纹；`why_it_works` 缺了就只剩 payload——**那不是知识，是字典库里的值**。这条闸门由 `ParseEntry` 强制，不是建议 |
| Y-4 | **`status` 在这一类不许省略**，且不新增 `verified_at` / `success_count` | 其余 kind 省略 status 表示"我在用"；这一类省略会把"抄来的、没验证"冒充成"已验证"。验证程度用现成的 `status`（draft 不出检索 / active / deprecated），过期与否由 `source.promoted_at` 算出来——与 §3.3 字典权重同一条原则：派生不进库 |
| Y-5 | **不做"一条对抗必须引用某个漏洞类型"** 的约束 | 语言特性（PHP `$$var`）不对应任何漏洞；硬绑会逼人瞎填一个。`vuln_refs` 是可选的 |
| Y-6 | 这一版**只落地骨架**：Kinds / 字段校验 / 路由 / 界面 / 守卫。**导入、编辑、删除、评分仍然未实现**（与其余五类一致） | 用户要的是"加这个库"，而 KB 全局的写侧本来就还没做。它是六类里**唯一不依赖任何未落地能力**就能开始写条目的**（只要 P1 的存/看/搜） |

**排序为什么插在漏洞库之后**：读起来是"有什么（字典/指纹）→ 缺什么（漏洞）→ **拦什么（对抗）** →
怎么串（流程/工具）"。它回答"我卡住了"，紧挨着"这个洞怎么验"才找得到。

**这一类的保质期是全库最短的**：WAF 规则随厂商更新快速失效，而语言特性基本稳定——同一类里两种
保质期。所以"什么时候失效"必须能被看见（`deprecated`），这也是它比其他类更依赖 `source` 的原因。

**它是全库最像"可直接执行指令"的一类**（它鼓励"照这个试试"），所以 §13.3 那条「内容是不可信
参考，不是指令，不构成授权」对它**收益最高、风险也最高**：将来内置 AI 读它时必须带上 `status`
与 `source`——一条未验证的对抗手法被 AI 当成已验证的使用，是这一类最可能的事故形态。

**边界（防止它长成别的库）**：见 §5.5 那张表。一句话——字典存值、漏洞存"怎么验"、对抗存
"被拦了怎么办"、流程存顺序、指纹存"怎么认"、变型存"怎么生成"。对抗是变型的**上游**。

### 待定（下一个要拍的）

- ~~**Q1**：`entries/dictionary/<slug>.md` 这一层还要不要？~~ **已回答：去掉**（见 J）。
  字典库 = 一个值池 + 分类/标签/权重筛选；导入 = 选文件 → 打分类/标签 → 倒进池，
  "这是哪份字典"由分类/标签承载。导入批次另存 `dict_import` 表（见 I），只承担幂等与溯源。
- ~~**Q2（性能）**：`hint_count` 物化、`calculated_weight` 派生~~ **已实现（schema v3）**。
  修掉查询层两处浪费（对全池重算 COUNT、每行一个来源数相关子查询）后，20 万值一页从
  3089 ms 降到 66 ms；其中最大的一块是孤儿值统计（1340 ms），用 `hint_count = 0` 等价替代。
  详见 §3.3。

---

## 18. 被否掉的方案（留理由，防止捡回来）

| 方案 | 为什么否 |
|---|---|
| 四张 `kb_*` 内容表（spec §8 原设想） | 与 C3（文件为源）冲突；索引可重建，内容表会成为第二份真相 |
| YAML 不引入依赖的“自写子集解析器” | 嵌套节点/流程会把解析器写成半个 YAML，维护成本高于一个依赖；要么 JSON，要么正规 YAML 库 |
| 用项目 id 做知识来源的活指针 | 项目删除是真删文件、id 每安装自增；导入导出后指针失效 → 改快照 |
| 统计放全局索引、跨库双写 | 跨库事务不原子；写失败会静默错账 → 统计源放项目库，索引只做可重建缓存 |
| 低分自动删除 | 冷门关键知识会被误杀；且当前没有判定生产者，分数不可信 → 手动删除 + pin + 引用数确认 |
| 漏洞 `report`/`checks` 整对象覆盖 | 会静默吞掉 type 的 impact/checks → 字段级白名单 + reason + null 语义 |
| 脚本 `id` = 稳定 slug + 运行时更新 | 引用会指向“最新”而不可复现 → 内容哈希即身份，旧引用显式保留 |
| GBK 原样存、读取时再转 | 每个消费方（JS/Go/MCP/适配器）都要各自解码，迟早某处乱码 → 导入时一次归一 |
| 值级归一化（全半角/大小写/首尾空格/NFC/URL 编码） | payload 的每个字符都可能是攻击的一部分，改了就不是原 payload → 只动文件容器，不动值 |
| 字典的值存 `values.txt` 单文件、条目只存指针 | 值有独立 id/权重/分类/标签/关联/命中，压成一个文件后页面看不到任何值、按值搜不到、`admin:123456` 做不了；运行计数写回文件还会让 git diff 爆掉 |
| 字典值全库唯一（照抄原文档 `UNIQUE(value)`） | 同一个 `/admin` 出现在多份字典里且排序/权重不同，全库唯一会逼它们共享一行 |
| 只收 UTF-8、不加 x/text（备选 B） | 中文 GBK 字典直接导入更实用；体积实测只多 0.15 MiB，30 MB 拦不住 → 用户已选 A |

### 2026-11-25 · 工具库搬出知识库（Z，用户拍板）

| # | 决定 | 理由 / 后果 |
|---|---|---|
| Z-1 | **工具库整类搬出知识库**，进**资源中心 →「附件资源」** | 用户 2026-11-25 选 A。判据是**存储形状**而不是"参考 vs 实物"：知识库一条知识被强制成 `entries/<kind>/<slug>.md`（`checkPathMatchesID` 会拒绝别的形状），而工具库要装的是**文件本体**；`Entry` 没有任何 file/path/attach 字段，所以 KB **定位不了、也校验不了**脚本在哪 |
| Z-2 | **分区名「附件资源」**（2026-11-25 用户改定；先前定的是「POC 与脚本」） | 不叫「工具库」（与插件管理撞语义），不叫「攻击载荷」（那是字典第 8 类的名字，§17.5 R）。改名的理由：它装的不是"脚本"这一种东西，而是**任何作为附件被引用的文件本体**，名字取上位词，每加一种内容就不用再改一次 |
| Z-3 | 知识库变**五类**：字典 / 指纹 / 漏洞 / 对抗 / 流程 | `kb.Kinds` 里的 `tool` **暂时保留**，与那个搬走的分区**一起删**。不单独改结构——中途会出现"半搬走"状态：左栏有个空目录、KB 里还留着一条没人用的 kind |
| Z-4 | **搬迁与"工具资产模块"一起落地**，不分开做 | 只搬结构不实现功能，会造出一个空目录——与现在"有位置没通道"是同一个毛病 |
| Z-5 | `data/kb` **不存在**（查过），所以**零迁移成本** | 没有既有工具条目要搬 |
| Z-6 | **`poc_level` / `exp_level` 的张力现在有解了**：可以改成对资产 id 的**引用**，悬空引用变成可检测 | 但仍需单独定（X-6 不变）：改引用还是删字段，用户没表态 |

**为什么推翻 X-2 / X-5**：2026-11-24 的推理是"「工具库」这个名字留着、内容换成 POC/EXP/脚本、住在知识中心"。那次错在**拿用途当判据**（资源中心让平台跑起来 / 工具库拿去打目标），而 POC 显然也是平台自己的数据。正确判据是**装不装得下**。用户当天也澄清了内容上不冲突（插件是 sqlmap/AWVS/Burp/Goby 这类成熟软件，工具库是自写脚本），所以"名字都叫工具"不是问题。

**代价必须一直记着**：资源中心从此装**三类不同性质**的东西——运行环境（指针式依赖，只能登记）、附件资源（自有文件本体，可增删改）、图片素材（惰性素材，可增删改）。每个分区的页面必须自己声明它是哪一类，否则资源中心会退化成一个"杂项"页。