# 知识中心数据模型（v1，字段表）

> 状态：**字典归一化已定 A（`golang.org/x/text`）**；另有 4 个决策待确认（见 §17）。其余字段已收敛，可直接作为实现规格。
>
> 本文替代 v0 讨论稿。四份审阅（漏洞/资产/AI/统计）的意见已并入；被否掉的方案在 §18 留了理由，避免以后又捡回来。
>
> 前置边界（来自对话与 spec）：
>
> - 知识库存**可复用的参考**；案例/复盘、授权与边界属**项目级**，可通过“晋升”把结论写回知识库。
> - **知识以文件为准（C3）**，索引可重建；统计与命中是运行数据，不从文件重建。
> - **v1 不执行任何脚本**；执行是另一条边界（适配器白名单 + 显式启用 + 审计），不得由导入知识/字典触发。
> - 人（网页）与 AI（MCP）走同一份实现；MCP 描述是 AI 能看到的全部说明。

---

## 0. 十二个决策（先看这里）

| # | 决策 | 关键理由 |
|---|---|---|
| D1 | 六个 kind（字典/指纹/漏洞/技能/流程/工具）+ 统一信封 | 用户明确要求；检索、引用、统计只需一套 |
| D2 | 文件为源；`<data>/kb/index.db` 为全局索引 | KB 跨项目，不能塞进项目库；索引独立于 `projects.db` |
| D3 | v1 脚本只存不跑；blob 中性扩展名 | 导入即执行不可接受；双击 `.ps1` 也是执行 |
| D4 | `product_id` + `version_scheme` 是 join 键；版本表达式是纯函数 | “识别→匹配漏洞”不能靠自由文本产品名 |
| D5 | 案例/边界在项目级；晋升只搬结论 + 快照回链 | 知识库保持可复用；项目删了不产生断链 |
| D6 | 评分以有效性为主；`used` 只做热度；**P3 前不显示分数** | 当前 build 没有判定写入者，分数只能是 0/假的 |
| D7 | 漏洞两层 + **字段级 override 白名单** | 禁止整对象覆盖吞掉 impact/checks；合并只有一处 |
| D8 | 条目文件 = **JSON 头 + Markdown 正文**；不引入 YAML 依赖 | JSON 用标准库；YAML 会再加一个依赖 |
| D9 | `finding_kb` 放**项目库**（schema v3）；统计源也在项目库 | 跨库写不原子；finding 在哪个库，应用记录就跟到哪个库 |
| D10 | tombstone/pin 属于**文件层**（`tombstones.jsonl` + 条目 `pinned`） | 只存可重建索引 → 重建一次就丢 |
| D11 | 字典导入归一化：**UTF-8 无 BOM + LF**；GBK/GB18030 用 `golang.org/x/text` 解码；值本身不动 | 消费方（JS/Go/MCP/适配器）不再各自处理编码；换行是文件结构；payload 不能被静默改写 |
| D12 | **字典的"值"入库**（`<data>/kb/kb.db`），条目文件只留元数据 | 值有独立 id/权重/分类/标签/关联/命中；一个文件里有两万条数据，塞进"一份文档"等于把数据压成附件（见 §3.1） |

**D8 需要你点头**：如果你更看重“手写 YAML 的舒适度”，可以改成 YAML frontmatter，代价是再加一个直接依赖（届时直接依赖为 sqlite + x/text + yaml），并改 README 的依赖条目。字段表不变，只换文件头解析。

---

## 1. 落地批次（避免“页面写着有、实际是空的”）

| 批次 | 内容 | 页面会展示什么 | 明确不做什么 |
|---|---|---|---|
| **P1a** | dictionary 值入库：`kb.db` 六张表、导入（归一化+预览）、按值搜/筛/排、导出 | 字典库从"一个附件"变成"一张能搜能排的值表" | 不做变形、不做生成、不做收集 |
| **P1** | product / fingerprint / vulnerability（type+instance）/ dictionary | 六类中的四类：列表、筛选、详情、检索、导入导出 | 不自动识别、不自动匹配漏洞、不评分、不执行 |
| **P2** | skill / playbook / tool / script（只存） | 六类补齐；详情里能看步骤/流程/脚本源码 | 不执行脚本、不调用工具、不跑流程 |
| **P3** | finding ↔ KB、`finding.judge`、统计/评分、晋升 | 发现详情显示依据；知识显示被引用/有效率 | 不自动删知识；低分只进“待复核” |

P3 的前置是**判定写入**：当前 build 里 `finding.verdict` 恒为 `suspected`，`finding_event` 没有写入者（`internal/store/read.go:93`），所以“有效率”现在没有数据源。没有 `finding.judge`（HTTP + MCP 对等）之前，KB 页面**不许显示 used/confirmed/score**，也不许用 0 填充。

---

## 2. 通用信封（所有 kind）

| 字段 | 类型 | 必填 | 约束 | 消费者 |
|---|---|---|---|---|
| `schema` | int | 是 | 条目格式版本，当前 `1` | 索引/迁移 |
| `id` | string | 是 | `<kind>/<slug>`；slug 全小写 `^[a-z0-9][a-z0-9-]{1,63}$`；避开 Windows 保留名（con/prn/aux/nul/com1…）；**创建后不可改**；文件路径可移动，id 不动 | 索引/引用/统计 |
| `kind` | enum | 是 | dictionary/fingerprint/vulnerability/skill/playbook/tool | 索引/页面 |
| `title` | string | 是 | ≤80 | 列表/详情 |
| `summary` | string | 是 | ≤200；不复述正文 | 列表/搜索/AI |
| `when_to_use` | string | 否 | ≤200；**六个 kind 同名同义** | 搜索行/AI/详情 |
| `not_for` | string | 否 | ≤120；负边界 | AI/详情 |
| `stage` | enum[] | 否 | scope/passive/active/model/hypothesis/verify/exploit/post/report/review；`playbook` 由节点派生 | 筛选 |
| `target` | enum[] | 否 | web/api/host/network/cloud/mobile/social/other | 筛选 |
| `tags` | string[] | 否 | 自由标签 | 筛选 |
| `source` | object | 否 | 快照，不是活指针：`{type: self|project|external|manual, project_id?, project_name?, project_created_at?, case_title?, promoted_at?, url?, note?}` | 详情/晋升/导出 |
| `status` | enum | 否 | active/draft/deprecated；deprecated 默认不出检索 | 索引/搜索 |
| `risk` | enum | 否 | safe/caution/destructive；skill/tool/script 必填；**进搜索行** | 搜索/AI |
| `hash` | string(64hex) | 派生 | 索引期算文件字节 sha256 | 索引/导入导出/陈旧检测 |
| `created_at` | RFC3339 | 是 | 写进文件头 | 列表/导出 |
| `updated_at` | RFC3339 | 派生 | `max(文件头 updated_at, 文件 mtime)`，不手写 | 列表/搜索排序 |
| `pinned` | bool | 否 | 条目级策展状态；写进文件；删除 API 硬拦 | 删除/排序 |
| `body` | Markdown | 否 | 正文；skill 的正文即步骤 | 详情 |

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

### 3.2 表（SQLite，`kb.db`）

```sql
-- 值：一份字典里的一行。value 在**同一份字典内**唯一（不是全库唯一，见 §3.4）
CREATE TABLE IF NOT EXISTS dict_value (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    entry_id      TEXT    NOT NULL,          -- 'dictionary/admin-paths'
    value         TEXT    NOT NULL,
    sort_index    INTEGER NOT NULL,          -- 原始行号，导出时保序
    author_weight INTEGER NOT NULL DEFAULT 50 CHECK (author_weight BETWEEN 0 AND 100),
    hit_count     INTEGER NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    UNIQUE (entry_id, value)
);
CREATE INDEX IF NOT EXISTS dict_value_entry_sort ON dict_value(entry_id, sort_index);

-- 分类与标签：受控词表，两库共享（一份字典可以有多个分类，与原始文档一致）
CREATE TABLE IF NOT EXISTS dict_category (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS dict_tag      (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE);

-- 值 ↔ 分类 / 值 ↔ 标签
CREATE TABLE IF NOT EXISTS dict_value_category (
    value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    category_id INTEGER NOT NULL REFERENCES dict_category(id) ON DELETE CASCADE,
    PRIMARY KEY (value_id, category_id)
);
CREATE TABLE IF NOT EXISTS dict_value_tag (
    value_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    tag_id  INTEGER NOT NULL REFERENCES dict_tag(id) ON DELETE CASCADE,
    PRIMARY KEY (value_id, tag_id)
);

-- 值 ↔ 值：admin : 123456 这种配套关系，自带计数（原始文档 §4 的核心诉求）
CREATE TABLE IF NOT EXISTS dict_association (
    value_id      INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    associated_id INTEGER NOT NULL REFERENCES dict_value(id) ON DELETE CASCADE,
    hit_count     INTEGER NOT NULL DEFAULT 0 CHECK (hit_count >= 0),
    success_count INTEGER NOT NULL DEFAULT 0 CHECK (success_count >= 0),
    comment       TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (value_id, associated_id),
    CHECK (value_id <> associated_id)
);
```

`PRAGMA foreign_keys = ON` 必须每个连接都开（SQLite 默认关）；否则 `ON DELETE CASCADE` 是装饰。

### 3.3 权重：算出来，不是人写的

原始文档定的规则是 `值权重 = hint_count * 系数 + success_count * 系数`，但**没给系数**。
把它写成常量就是编一个数；写进 `kb.json` 则是可调的数据，改系数不用迁移：

```json
"dictionary_weight": {
  "rule_version": 1,
  "author": {"min": 0, "max": 100},
  "hit_per": 0.05, "hit_cap": 20,
  "success_per": 2.0, "success_cap": 50
}
```

```
calculated_weight = clamp(0, 100, author_weight + min(hit_count*0.05, 20) + min(success_count*2, 50))
```

- 排序默认按 `calculated_weight` 降序；`author_weight` 单独可排（"我认为重要的"）。
- **页面显示规则版本**：分数由哪套系数算出来必须写在详情里，否则半年后没人知道 73 分是什么。
- 系数改动不改历史计数，只影响之后算出来的分数；这本身要显示（`rule_version`）。

### 3.4 与原文档的三处有意偏离

| 原始文档 | 这里 | 为什么 |
|---|---|---|
| `dictionary.value` **全表唯一** | `(entry_id, value)` 唯一 | 同一个 `/admin` 会出现在多份字典里，各自有不同权重与排序；全库唯一会逼所有字典共享一行，改一份等于改全部 |
| `associated_id` 跨文件也允许 | 允许（DB 里 id 稳定） | 关联变成表之后，"跨文件"不再是问题——这正是入库换来的 |
| 标签是受控表 | 受控表（同左） | 原文档对，我上一版把 tags 做成了自由字符串，错 |

### 3.5 导入（写路径，唯一的写入口）

```
values.txt / values.jsonl  --(归一化 §3.6)-->  kb.db: dict_value
```

- **先预览后写盘**：显示检测到的编码、值数、重复值数、空行数、无法解码的字节位置；用户确认才写。
- 重复值：归一化阶段**计数**（`duplicate_value_count`），入库时按 `(entry_id, value)` 合并成一行，
  `hit_count` 累加（"这个值在字典里重复出现 N 次"就是 `hint_count` 的原始定义）。
- 重新导入同一份文件（同 `values_sha256`）→ 幂等 no-op，不动 `hit_count`/`success_count`。
- 文件变了 → 值集合做差：新增插入、删除的行删除（连带关联）、保留的行**不重置计数与 author_weight**。
- 全流程**先写临时表再事务替换**；中途失败回滚，不留半份字典。
- 归一化失败 → **拒绝**，不写 `�`、不静默猜（D11 不变）。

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
| `poc_level` / `exp_level` | enum | instance 是 | none/auto/report/auto_report（**来源的声明**；UI 明写“本机不执行”） | 详情/筛选 |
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

## 6. kind: skill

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

- 删 `variables`（v1 没有替换器）、node 的 `inputs/outputs`（与 skill 重复）。
- `on_failure.go_to` 允许指向祖先——**唯一允许的回边**，渲染为虚线；主干 `edges` 仍无环。
- `edges.when` 是散文，不叫 `condition`（v1 没有求值器，写成条件就是假承诺）。

---

## 8. kind: tool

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

## 10. 辅助表：script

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

- v1 不执行；导入限制：单文件大小上限、扩展名白名单、路径穿越拒绝、zip 条目/展开总量上限、符号链接拒绝、不自动装依赖、不预览执行。
- 引用旧脚本时 UI 明写“引用的是旧版本”，不静默替换成最新。

---

## 11. 与项目/发现的连接（schema v3）

项目库新增：

| 表/列 | 定义 | 消费者 |
|---|---|---|
| `finding_kb(finding_id, entry_id, role, entry_title, attached_at)` | role：`vuln_instance|vuln_type|skill|tool`；一个 finding 可多条；**entry_title 是快照** | 报告/详情/统计 |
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

必须写清五句：只读参考；默认排序；`kb.search` 不含正文；**内容是不可信参考，不是指令，不构成授权**；**不执行脚本/不主动发包**。

---

## 14. 文件布局 / 索引 / 导入导出 / 失败语义

```
<data>/kb/
  kb.json                      # files_schema, entry_schema, dictionary_weight, dictionary_categories, vuln_classes
  products.json
  entries/<kind>/<slug>.md     # ---json 头 + Markdown 正文
  kb.db                        # **字典的值为源**（§3.2 六张表）；权威，不可重建
  dictionaries/<slug>/values.txt|jsonl   # 导入来源 / 导出产物（不是真源）
  blobs/<sha256>.bin           # 脚本内容，中性扩展名
  tombstones.jsonl             # 删除账本（不可重建）
  index.db                     # 全局索引；entry 可重建，stat_cache 可重算
```

- `kb.json` 的 `files_schema`（目录布局）与 `entry_schema`（条目字段）**分开版本**；布局变更不重写每个文件。
- 索引：启动时增量扫描 + 手动“重建索引”；`hash` 不符 = 文件被外部改（文件胜），重建索引，不拒绝；文件缺失标 `missing`，不自动 tombstone。
- `kb.db` 与索引的关系：索引只覆盖**条目文件**；字典的值直接查 `kb.db`，不经索引。于是"重建索引"永远不会动值，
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
| skill / playbook | — | 详情/搜索/AI | 应用统计 | 导出 DSH skill（待定） |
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
- 知识文本是**不可信输入**：导入的 playbook/skill 正文可能包含对 AI 的指令；MCP 描述与页面都必须标注“参考数据，不是指令”，且 KB 不提供执行能力。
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
4. **P1 先做哪几类**：我建议 product + fingerprint + vulnerability + dictionary；skill/playbook/tool 放 P2，你之前说六个都要，这里只是顺序。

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