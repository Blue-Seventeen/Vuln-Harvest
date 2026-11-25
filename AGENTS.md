# AGENTS.md — 会话须知（所有 Agent 会话开工前先读这一页）

本文件只写**会让人/Agent 互相破坏**的规则。产品定位与架构见 [README.md](README.md) 与
[docs/superpowers/specs/2026-11-16-vuln-harvest-design.md](docs/superpowers/specs/2026-11-16-vuln-harvest-design.md)。

---

## 0. 最高优先级：前端只准按用户批准的方案改（2026-11-26 用户指令）

**当前阶段是「渲染前端」。用户原话：功能完备性暂时不看重，但前端一定不能随便改。**

在动任何**用户看得见的界面**之前——布局、配色、组件形状、字重字号、间距、图标、
动画、页签结构、空态文案、把某个视图换一种画法——**必须先拿到用户对具体方案的批准**。

什么叫「批准」：用户看过那个方案（mockup / 截图 / 明确的文字描述）并说了「就这个」。
**以下都不算批准**：

- 「我觉得这样更好看」；
- 「规格里这么写的」（规格写的是能力，不是这一版的视觉）；
- 「其它模块也这样」；
- 「先做出来再让他看」（做出来再改，等于让他替你审一遍）。

流程是：**出方案 → 用户点头 → 才动代码**。方案可以是 mockup（`mockups/` 不进仓库）、
一张截图、或者一段明确描述，但必须是**用户已经点过头的那个**。

违反这条的后果不是"返工"，是**用户看到的东西被悄悄换掉了**——这是本项目最不能接受的一类错误。

> 判据：如果你不确定「这个改动用户会不会看出来」，按"会"处理，先问。

---

## 1. 前端是模块化并行开发：只改你自己的文件

### 1.1 「我的代码现在在哪」——按这张表找

界面正在从 `app.js` 往模块文件里搬（2026-11-26 起，判据见
[docs/dev/parallel-development.md](docs/dev/parallel-development.md) §7）。**搬过的部分以模块文件为准，
没搬的仍在 app.js。** 不确定时不要猜，用下面这条命令自己查：

```powershell
git log --oneline -3 -- internal/httpapi/static/module-<你的模块>.js
node scripts/handoff.mjs report
```

| 模块 | 你的文件 | 现在归你的部分 | 还在 app.js 里的部分（可读、**不可改**） |
|---|---|---|---|
| **字典库** | `module-dict.js` / `.css` | 模块壳（29 行，待搬） | `bootKb()` 的值表部分、chip 弹层、全选/导出勾选、字典页签工具面板 |
| **流程库** | `module-playbook.js` / `.css` | **列表层已全部在这里**（692 行：三页签/四项统计/卡片列表/新建模板） | `bootKb()` 里流程书架的可见性分支（`isPlaybook`）——⚠ **它在生效，不是死代码**（见下） |
| **资产视图** | `module-assets.js` / `.css`、`asset-levels.js` / `.css` | **整页已全部在这里**（285 行，`ownsPage`） | 无 —— 资产视图已搬完 |
| **共享壳** | `app.js` / `app.css` / `kb.html` / `pages.go` / `server.go` / `scripts/` | — | **只有集成者能改** |

**搬走之后，app.js 里那段就删了。** 如果你在 app.js 里找不到自己模块的代码，那不是丢了——
把它搬走了，请到自己的 `module-*.js` 里找。反过来：**发现自己模块的逻辑还留在 app.js，不要自己搬**，
那是集成者的活（搬家要配像素对比，混进你的功能改动就分不清谁弄坏的）。

> ⚠ **一条踩过的坑（2026-11-26 审计发现）**：不要凭"这段看起来没人用了"就删 app.js 里的分支。
> 流程书的 `#kb-playbook-panel` 在 `kb.html` 上是 `hidden` 写死的，唯一把它显出来的地方是
> `bootKb()` 可见性循环里那一行 `[$('kb-playbook-panel'), isPlaybook]`。它看着像"流程库已经独立了，
> 这行是剩余的死代码"，**但删掉它 `/kb/playbook` 会立刻白屏**。
> 判据：删一段之前先问"这个元素的可见性/内容还有没有别处设置"，并且**在浏览器里真删一次看效果**。

### 1.2 谁能改哪个文件

| 文件 | 谁能改 |
|---|---|
| `internal/httpapi/static/app.js`、`app.css` | **只有集成者（lead）** |
| `internal/httpapi/static/module-dict.js` / `.css` | 字典库 - 负责人 |
| `internal/httpapi/static/module-playbook.js` / `.css` | 流程库 - 负责人 |
| `internal/httpapi/static/module-assets.js` / `.css`、`asset-levels.js` / `.css` | 资产视图 - 负责人 |
| `internal/httpapi/pages.go`、`server.go`、`scripts/ui-audit.mjs`、`scripts/dev-seed.mjs` | **只有集成者** |

模块通过 `window.VHK.registerModule({ name, page, shelf?, ownsPage?, setup })` 挂载；共享设施只在
`window.VHK` 上（`$` / `el` / `getJSON` / `postJSON` / `setStatus` / `projectPath` …）。
**完整规则、模板与新模块步骤见 [docs/dev/parallel-development.md](docs/dev/parallel-development.md)。**

`ownsPage: true` 表示**这一页整个由你的模块画**，此时 app.js 的 `PAGES` 里没有这一页的 legacy 项
（资产视图已经这样）。没有这个标记的模块仍是「页面 boot 之后的增量」。

要改共享文件？停下来问集成者，不要直接改——共享文件上一个像素级改动会让另外两个会话的
diff 全部变脏。

## 2. 环境只有一个：`scripts/dev-env.ps1`

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/dev-env.ps1 start
```

- 固定 **http://127.0.0.1:18080**，数据在 `.dev-env/data`（已 gitignore），已铺好种子
  （项目、请求、发现、知识条目五类、字典值）。
- 已在跑就复用；端口被占就拒绝，**不会**碰别人的进程。
- `-dev-static`：改 CSS/JS/HTML 只需刷新浏览器；改 Go 代码用 `restart`。
- **不要**用 `go run ./cmd/vhk serve`、`start.ps1`、`demo.ps1 start` 起自己的环境。
- `status` 会列出其它 `vhk serve` 进程（都是各自独立的环境）——不要把自己的页面指过去。

## 3. 提交纪律

- **禁止 `git add -A` / `git add .`**：只加你自己的文件，提交前用 `git status --short` 核对。
- 所有会话共用一个 Git 索引：提交必须带路径限定
  `git commit -F <msg> -- <你的文件>`，**不要裸 `git commit`**（会把别人暂存的内容一起提交）。
- 提交信息 `type(scope): 中文摘要`，正文写「为什么 + 门禁命令与输出摘要」；
  **不许写没跑过的断言**。
- 提交前至少跑 `go test ./internal/httpapi -count=1`（静态守卫会扫所有 `module-*.js`）；
  改了界面再跑一次 `powershell -File scripts/ui-audit.ps1`。
- 敏感信息由 pre-commit 钩子扫描；`--no-verify` 是要主动做的决定，不是默认行为。

## 4. 事实源与红线

- 模块边界（六个模块、左栏顺序）的唯一出处：设计规格 **§15**。改边界先改 spec。
- 「界面与 MCP 共用同一份能力实现」（不变式 I2）：新能力不许写成第二份实现。
- 证据（请求/响应原文）不许被"解析后重新渲染"的值替换（不变式 I3）。
- 知识库以文件为准；运行数据（`data/`、`.dev-env/`）、构建产物（`vhk.exe`）与本地的
  设计样稿目录不进仓库——完整清单见 [.gitignore](.gitignore) 与 [SECURITY.md](SECURITY.md)。

## 5. 当前并行模块状态

进度与已知问题的完整表在 [docs/dev/module-status.md](docs/dev/module-status.md)（含证据与归属）。
每轮开工还要读 `.dev-env/handoff/sync/<你的模块>.md` 并把回执填了。

| 模块 | 负责人 | 文件 | 当前状态 |
|---|---|---|---|
| 字典库 | 字典库 - 负责人 | `module-dict.*` | 功能基本齐；**模块壳 29 行，实现仍在 app.js `bootKb()`**（待集成者搬） |
| 流程库 | 流程库 - 负责人 | `module-playbook.*` | 列表层已独立并接进 `/kb/playbook`（692 行，真实数据跑通）；辐射图/DAG 未做 |
| 资产视图 | 资产视图 - 负责人 | `module-assets.*` + `asset-levels.*` | **整页已搬进模块**（285 行，`ownsPage`）；层级图 1078 行独立，门禁已补 |

⚠ **阶段说明（2026-11-26）**：用户当前处在「渲染前端」阶段，**功能完备性暂时不是重点**，
重点是外观与模块边界。所以"某功能还没做"不算落后；但**擅自改外观是红线**（见第 0 节）。

迁移顺序与判据见 [docs/dev/parallel-development.md](docs/dev/parallel-development.md) §7。

## 6. 工单与进度同步：用户报的问题只走 handoff，不要等口头转述

每轮开工**先做两件事**：

1. 读 `.dev-env/handoff/sync/<你的模块>.md`（字典库 / 流程库 / 资产视图），在「回执」区写：
   当前进度、已知问题、下一步、需要共享壳配合什么；
2. 查工单：

```powershell
node scripts/handoff.mjs list --module 字典库      # 换成 流程库 / 资产视图
```

- 有未关闭工单（`open` / `acked` / `fixing` / `fixed`）→ **先处理它，不要开新功能**；
- 认领 `set <id> acked --by <你的名字>` → 开始 `fixing` → 修完 `fixed`，并在工单「回执」
  一节写清：改了哪些文件、提交 hash、验证命令与输出、未验证/风险；
- **不要**自己设 `verified` / `closed` / `rejected`：那是 lead 复验后的状态；
- 只改自己模块的文件；需要改共享文件就在工单里提出，由 lead 处理；
- 修完自己先跑 `go test ./internal/httpapi -count=1`，改了界面再加 `scripts/ui-audit.ps1`；
- 修不了或认为不是缺陷 → 在工单时间线里写原因，不要静默放着。

模块名一律用会话名：**字典库 / 流程库 / 资产视图 / 共享壳**。

## 7. 会话之间**不再**互通：消息由用户人工转达（2026-11-26 起）

`dsh-tool-session-message` 插件已卸载，此前试过的两条自动转发方案（subagent relay、独立对接人会话）
都已停用。**现在没有 `session_send` 这个工具了。**

所以：

- 你的汇报写在**工单回执**与 `.dev-env/handoff/sync/<你的模块>.md` 里，用户会把它们带到 lead；
- 不要去找"对接人"或"relay"——那些会话已经没了；
- 不要尝试自己找别的会话 id 发消息。

**为什么回到人工转达**：试过的两套自动架构，消息量把用户本人的窗口压满了，他反而看不到进度；
而且自动链路一出问题就静默（模块以为发了、对方没收到），排查成本比人工转达高得多。
人工转达慢一点，但每一步都有据可查。

**状态仍以文件为唯一事实源**（这条没变，也是人工转达能用的前提）：

```powershell
node scripts/handoff.mjs report                    # 能测什么 / 谁在修 / 谁卡了 / 等谁定什么
node scripts/handoff.mjs list --module <你的模块>   # 你的未关闭工单
git log --oneline -5 && git status --short          # 改了什么、提交了没
```

谁的进度都不靠"问"，靠这三条命令自己看。

完整流程与验收判据见 [docs/dev/handoff.md](docs/dev/handoff.md)。
（[docs/dev/session-topology.md](docs/dev/session-topology.md) 保留作为历史记录与 DSH 通道能力的实测结论，
其中的会话 id 与拓扑**已失效**，不要照它操作。）

