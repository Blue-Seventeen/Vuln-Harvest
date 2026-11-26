# 页面边界：外壳 / 模块区（2026-11-26 用户裁决，经独立审核修订）

> 这份文件定「谁拥有页面上的哪一块」。模块会话开工前读
> [AGENTS.md](../AGENTS.md) §1 与本文，两份冲突时以本文为准。
>
> **本文第一版被审核否掉**（`不通过`），原因是边界标记不可靠、`.side` 归属推断错误、行数记错。
> 修订记录见 §8。这里的每个数字都用 `[System.IO.File]::ReadAllLines` 核过——
> **本机上裸 `Get-Content` 读这些文件会少行**，别用它数行。

## 0. 用户裁决（原话要点）

1. **按导航架构分两套**：外围（工作区级）一套，项目管理内一套。左栏会变是**设计如此**。
2. **设计选择 C**：系统内部的外观样式**全系统统一**；用户在意的是**模块布局与功能布局**。
3. **`<main>` 内的内容划分给模块**。

## 1. 边界定义（机械可判）

**不要用 `<footer>` 当哨兵**——它是通用标签名，模块在自己地盘里写一个 `<footer class="asset-card-foot">`
就会把切分点前移（实测：假红），而模块删掉外壳的 `</div>` 反而检测不到（实测：假绿）。

正确的三段切法（每个页面 HTML 都是这个形状，15/15 已验证）：

| 段 | 从哪到哪（以 `recon.html` 为例） | 归谁 |
|---|---|---|
| **外壳前缀** | 文件开头 → `<main class="main">` 之前（1–15） | 共享壳 |
| **模块区** | `<main class="main">` → `</main>`（16–72）**加** `<aside class="side"…>` → `</aside>`（73–85） | 该页模块 |
| **外壳后缀** | 关闭 `<div class="body">` 的 `</div>` → 文件末尾（86–93） | 共享壳 |

**结束哨兵用 `id="statusbar"`**（15 个文件唯一，且被 `hud_test.go:109` 钉住），不用 `<footer`。

**外壳前缀里有什么**（模块不许动）：

- `<head>`：`<meta>` / `<title>` / 全部 `<link rel="stylesheet">` 及其**顺序**
- `<body data-page="…">`：决定路由与模块匹配，改错整页失效
- `<header class="top" id="chrome">`、`<aside class="rail" id="rail">`：容器（内容由 JS 画）

**外壳后缀里有什么**（模块不许动）：

- 关闭 `.body` 的 `</div>`、`<footer class="status" id="statusbar">`
- **全部 `<script src=…>` 及其顺序**（`recon.html:89-91`、`kb.html:451-453`）
- `kb.html:450` 的 `<div class="scrim" id="kb-drawer-scrim">`（抽屉遮罩，壳的）

⚠ 第一版把「后缀」写成"`<footer>` + `</div></body></html>`"，漏了脚本行与抽屉遮罩——那是错的。

**文件名不许改**：`pages.go` 按名字映射 URL，`ui-audit` 也按名字。

## 2. 结构红线（这一条第一版漏了，是最危险的）

用户要的"模块只管布局"，**不等于"模块可以重排 DOM 层级"**。现有 CSS 与门禁对层级有强假设，
打断它们会出现「布局塌了但不报错、也不知道哪层断了」：

| 硬约束 | 出处 | 打断后的现象 |
|---|---|---|
| `main > section.page-fill > .panel > .c` 必须是直接子元素链 | `app.css:600, 607-632` | 面板不再撑满；`ui-audit` 的 vertical-fill 报红（阈值 60px），但现象是"空白变多" |
| `.side > .panel > .c` 同上 | `app.css:1110-1117` | 右栏面板塌掉 |
| 第一个 `section` 要有 `.sec-h`；`.statusline` 直挂 `main` | `ui-audit-probe.js:268-283` 的对齐基准 | 基准选择器找不到元素 → 该项检查**静默变成空检查**（假绿） |
| `class="side` 必须存在于每页 | `hud_test.go:108` | Go 测试直接红 |
| 模块不得自带 `<style>` / 内联 `<script>` | `static_pages_test.go:158-164` | 测试红 |

所以模块**可以**：在 section 内部改内容、增删自己的元素、调自己的栅格与分区（用新容器类）。
模块**不可以**：给 `main > section` 再包一层、把 `.panel` 从 section 里挪出来、改 `.side` 的容器类名。

**新增样式文件必须由集成者改 `<head>`**（`static_pages_test.go:271-284` 要求模块 js 与 css 都被某页加载）。

## 3. `.side` 归属：容器归壳，内容归模块

第一版写"`.side` 算模块区，因为内容是本页专属的"——**这条通则不成立**：

| 页面 | `.side` 里是什么 | 谁说了算 |
|---|---|---|
| `recon.html:73-85` | 层级链 `#asset-levels` + 说明文字 | 内容由 `module-assets.js` 画，**确实是模块的** |
| `kb.html:437-446` | 知识详情抽屉（`#kb-detail-*`） | **五个书架共用**；显隐由 `app.js:3807/3818/3821` 三处控制，遮罩 `kb.html:450` 在后缀里 |
| `requests.html:87-108` | 同一套抽屉骨架 | 那页没有模块 → 证明这是**壳层模式** |

**规则**：`<aside class="side">` 这个元素、它的样式（`app.css:1024-1038, 1110-1117`）与抽屉行为归壳；
**里面的内容块**按页归模块。recon 的 `#asset-levels` 归资产模块；kb 的抽屉正文由壳渲染，五个书架共用。

## 4. 共享壳 = 导航骨架，两套

| 导航 | 覆盖页面 | 左栏内容 |
|---|---|---|
| **工作区** | `/projects` `/kb/*` `/models/*` `/plugins` `/resources/*` `/settings` | 项目管理 / 知识中心（五书架）/ 模型管理 / 插件管理 / 资源中心 / 系统设置 |
| **项目管理内** | `/p/{id}/overview` `console` `scope` `recon` `requests` `findings` `report` | 项目概览 / 操作中枢 / 目标范围 / 资产视图 / 请求记录 / 漏洞发现 / 报告导出 |

两套都由 `app.js` 的 `renderRail()` 按 `inProject()` 渲染；顶栏同理（项目内多一条范围条）。
**都归共享壳，模块不碰。**

> **2026-11-26 用户裁决**：左栏导航由架构师（集成者）统一管理，**模块会话不允许改**；
> 同一条也适用于顶栏与底部状态栏。判据：「这个改动会不会在别人的页面上也看得见？」会，就不是模块的。
> 写进了 `AGENTS.md` §1.3。

## 5. 设计选择 C 的具体规则

1. **共享语汇不许模块重定义**：`.panel` `.card` `.tablewrap` `.grid` `.badge` `.btn-link`
   `.statusline` `.msg-note` `.sec-h` `.toolbar` `.tool` `.st` 的形状/边框/内距/字号/颜色，
   由 `app.css` 统一定义。
2. **模块可以**：改自己的布局（栅格、分区、顺序、留白，用新的模块前缀类）、增删自己地盘内的内容元素
   （受 §2 结构红线约束）、改模块区内的文案与子结构。
3. **确实必须改共享语汇时**：在 `body[data-page="X"]` 作用域下改，并在本文记一笔。
   机制可行（已实测），但它是**例外**，理由要写下来。

> 实测证据：`body[data-page="recon"] main .panel { border-top-color: rgb(1,2,3) }`
> → 计算值 `rgb(23,35,47)` 变 `rgb(1,2,3)`，移除注入后还原。所以"不改共享语汇"是**约定**，
> 不是技术限制——正因为是约定，才要写进文档。

## 6. 现状

| 页面 HTML | 模块区行数（`ReadAllLines` 实测） | 归属 | 状态 |
|---|---|---|---|
| `recon.html` | **70**（`<main>` 16-72 = 57 行 + `.side` 73-85 = 13 行） | **资产视图 - 负责人** | ⬜ 待划归 |
| `kb.html` | **431**（`<main>` 16-436 = 421 行 + `.side` 437-446 = 10 行） | **混合**：字典库 + 流程库 + 三个无主书架 | ⚠ 见 §7 |
| 其余 13 个页面 | — | 无并行模块，暂归共享壳 | — |

> 注意 `kb.html` 的 aside 类名是 `"side detail-drawer"`（`kb.html:437`），不是 `"side"`——
> 按 `class="side"` 精确匹配会漏掉它。写守卫时要用 `class="side` 前缀匹配。

`recon.html:86` 与 `kb.html:447` 都是关闭 `<div class="body">` 的 `</div>`，**属外壳后缀**。

## 7. `kb.html` 怎么分：用 owner 注释块（K4）

`pages.go:83-99` 把五个书架全部映射到同一个 `kb.html`，所以它的模块区**不是"一个模块的"**。

**第一版提的 K2「按 section 标归属」不可判定**，两处反例足以否掉：

1. `kb.html:23-42` 是个**没有 id** 的 `<section>`，里面混着共享的 `#kb-title` / `#kb-count` / `#kb-search`
   与字典专属的 `#kb-dict-tabs` / `#kb-dict-gear` / `#kb-value-import-top`；
2. 导出对话框 `kb.html:403-434`（`#kb-export-scrim` / `#kb-export-dlg`）是 `<main>` 的**裸子元素**，
   根本不在任何 section 里，却是字典专属。

**改用注释块当边界（K4）**：

```html
<!-- owner:dict -->   … 字典专属标记 …   <!-- /owner:dict -->
<!-- owner:vb -->     … 三个无主书架共用 …   <!-- /owner:vb -->
```

- 边界由注释对给出，**可机械判定**，且能覆盖"某个 section 里的一段"和"不在 section 里的一段"；
- `pages.go` 一个字都不用改（保留单文件，不复制 head）；
- 代价：`kb.html` 插约 10 对注释（纯注释、零像素）。

字典专属区块（实测，按行）：`#kb-panel-stats` 84-126、`#kb-dict-bar` 129-150、`#kb-values-panel` 152-254、
`#kb-panel-generate` 257-295、`#kb-panel-variant` 298-337、`#kb-panel-collect` 340-370、
`#kb-export-scrim`/`#kb-export-dlg` 403-434。流程库专属：`#kb-playbook-panel` 375（单行容器）。

**K1（拆 5 个文件）否决**：head/顶栏/左栏要在 5 个文件里各写一遍，共享的东西复制 5 份。
**K3（JS 造 DOM）否决**：撞 `static_pages_test.go:162` 禁内联脚本，且 `ui-audit-probe.js` 的对齐基准会全部失效。

⚠ **先补门禁覆盖再动 kb.html**：`ui-audit.mjs:108-166` 的页面清单里**没有 `/kb/fingerprint` 和 `/kb/playbook`**，
在这两个书架上划错查不出来。`/kb/evasion` 由 `ui-audit.mjs:1259` 的专项检查单独访问。

## 8. 守卫：断言不变量，不用 golden 哈希

第一版提的「外壳前缀+后缀算哈希比 golden」**被否**，实测它对两边都失效：
模块在自己地盘加 `<footer>` → 假红；模块删掉外壳的 `</div>` → **假绿**。
而"集成者改顶栏就更新 golden"是常规动作，常规动作会被习惯性更新，剩下一个绿灯。
仓库里也没有 golden / `-update` 这套基础设施（0 命中）。

**改成的守卫**（`TestPageShellInvariants`，约 30 行，无 golden、无 `-update`）：

1. 每页恰好 1 个 `<main class="main">`、恰好 1 个 `id="statusbar"`，且前者在后者之前；
2. 模块区内**不含** `id="statusbar"`、`data-page=`、`<script`、`<link`；
3. 每页 `<div` 与 `</div>` 数量相等（**这条抓"模块删掉外壳 `</div>`"**）；
4. `<link>` 里 `app.css` 必须最前；`app.js` 必须在该页任何 `module-*.js` 之前；
5. 每页 `data-page` 的值与 `pages.go` 期望值一致——把 `project_layer_test.go:413-420` 那张表扩到全部页面
   （注意原表**漏了 console**，`kb` 由 `kb_page_test.go:569` 单独钉）；
6. `404.html` 显式纳入（它不在 `pageFiles` 里，`pages.go:305-322` 单独用它）。

**反向验证**（必做）：逐条故意破坏，确认变红，再还原并校验文件哈希。

## 9. 提交拆分

1. `docs(dev):` 本文档（先改对标记与行数）
2. `docs(agents):` `AGENTS.md` §1/§1.2 + `docs/dev/module-status.md` 同步"页面模块区归模块"
3. `test(static):` 守卫 + 反向验证记录（**不含 HTML 改动**）
4. `refactor(static):` 在 `recon.html` 插归属注释（纯注释、零像素，截图哈希证明）——需用户批准

1-3 可各自独立 revert。第 4 笔之后才开始有"跨会话共享文件"风险。

**关于回滚的一个诚实的提醒**：一旦资产模块改了 `recon.html`，revert「划归」那笔提交只把所有权还给壳，
模块的改动仍留在文件里 → 所有权与内容脱钩。所以划归这件事**要在模块真正需要改 HTML 之前定好**，别反复横跳。

## 10. 修订记录

- **v1（作废）**：模块区 = `<main`→`<footer`；`.side` 一律算模块区；K2 按 section；golden 哈希守卫。
- **v2（本文，经审核修订）**：
  - 结束哨兵改为 `id="statusbar"`，模块区只到 `</aside>`，关闭 `.body` 的 `</div>` 归后缀；
  - 补 §2 结构红线（5 条硬约束）——v1 说"可任意调整 DOM 结构"是错的；
  - `.side` 改为"容器归壳、内容归模块"，并给出三页对照；
  - `kb.html` 改用 K4（owner 注释块）；
  - 守卫改为 6 条不变量；
  - 行数更正：`recon.html` 模块区 **70** 行（`<main>` 16-72 + `.side` 73-85）、
    `kb.html` **431** 行（`<main>` 16-436 + `.side` 437-446）；两者的 `</div>`（86 / 447）属外壳后缀；
  - 补记 `kb.html` 的 aside 类名是 `"side detail-drawer"`，按 `class="side"` 精确匹配会漏；
  - 后缀清单补上三个 `<script>` 与 `#kb-drawer-scrim`。

## 11. 已实施（2026-11-26）

### 11.1 页面归属

| 页面 | 状态 |
|---|---|
| `recon.html` | **已划归资产视图**（`3b78e8e`）：`<main>` 之后插了归属说明注释，模块区 70 行（`<main>` 16–72 + `.side` 73–85） |
| `kb.html` | **已按 owner 标记拆**（`940d26b`），见 11.2 |
| 其余 13 页 | 无并行模块，归共享壳 |

### 11.2 `kb.html` 的 owner 标记（K4 落地）

标记语义：**形如 `owner:X` 的注释表示"从它开始"归 X，直到下一个 `owner` 标记**；
没有标记的部分默认 `shared`。只在归属**变化**处插标记，所以只有 5 个：

| 标记 | 覆盖 |
|---|---|
| `owner:dict`（在 `#kb-panel-stats` 前） | 统计 / 生成 / 变型 / 收集 四块面板 + 词条工具栏 + 值表 |
| `owner:playbook`（在 `#kb-playbook-panel` 前） | 流程库的空容器（内容由 `module-playbook.js` 渲染） |
| `owner:shared`（在 `#kb-list` 前） | 三个无主书架（指纹 / 漏洞 / 对抗）共用的条目表与外框工具 |
| `owner:dict`（在 `#kb-export-scrim` 前） | 导出值文件的对话框（裸放在 `main` 下，不属于任何 section） |
| `owner:shared`（在 `#kb-drawer` 前） | 知识详情抽屉，五书架共用，正文由共享壳渲染 |

**标题行那个 `<section>` 整体标 `shared`**，因为它是共享与字典混排的（`#kb-title` / `#kb-count` /
`#kb-search` 是共享的），拆成嵌套标记得不偿失。但里面有**三个元素归字典**：
`#kb-dict-tabs`、`#kb-dict-gear`、`#kb-value-import-top`——字典可以改它们自己的属性与内容，
**不要动周围的兄弟元素**。

这条"区块级 shared + 元素级例外"的混合约定写在了 `kb.html` 的说明注释里，
是因为纯区块级标记表达不了它（一个 `<div>` 里混着两种归属）。

### 11.3 字典库搬迁的四刀（已全部完成）

| 刀 | 提交 | 内容 |
|---|---|---|
| 1 | `fb1911c` | 页签工具面板 + 勾选/导出状态（`app.js` −585 行） |
| 2 | `b3fa8a3` | chip / 关联值弹层 12 个符号（−121 行），`placePopover` 留作共享点 |
| 3 | `4ed3933` | 值表整层，1154 行逐字搬移（−1130 行） |
| 4 | `f5428c2` | 字典专属 CSS 222 条规则（`app.css` 694→472） |

搬完之后：`module-dict.js` 1975 行、`module-dict.css` 222 条规则；`app.js` 4653 行、`app.css` 472 条规则。

### 11.4 还没做的守卫（诚实记录）

1. **owner 标记没有机械守卫**。有人删掉标记、或把区块挪到别的标记后面，目前没有测试会红。
   建议加一条：断言 `kb.html` 里 `owner:dict` / `owner:playbook` 存在，
   且 `#kb-playbook-panel` 落在 `owner:playbook` 与下一个标记之间。
2. **`TestNoDuplicateTopLevelDeclarations` 只扫 `app.js`**，不扫模块文件。
   模块里若出现与搬入名字重名的顶层声明，抓不到。
3. ~~`ui-audit` 对 `/kb/playbook` 没有页面级覆盖~~ → **已补**：`/kb/fingerprint` 与
   `/kb/playbook` 都进了 `PAGES`（23 页 / 24 状态）。playbook 那 12 条既有违规**按精确签名放行**
   （`页面 × 状态 × 类型 × 选择器` + 条数 + gap 上限），换元素、条数变化、gap 恶化都会红；
   放行了哪 12 条在日志与 `allowlist.allowed[]` 里逐条可见。退役规程见 `scripts/README.md`。
4. **`/models` 没有 `ready` 等待**，`real-data` 检查在服务器繁忙时会量到"加载中…"并假红
   （第三次搬迁时撞到一次，紧接着重跑全绿）。
