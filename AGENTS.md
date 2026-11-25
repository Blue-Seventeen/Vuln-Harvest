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

| 文件 | 谁能改 |
|---|---|
| `internal/httpapi/static/app.js`、`app.css` | **只有集成者（lead）** |
| `internal/httpapi/static/module-dict.js` / `.css` | 字典库 - 负责人 |
| `internal/httpapi/static/module-playbook.js` / `.css` | 流程库 - 负责人 |
| `internal/httpapi/static/module-assets.js` / `.css`、`asset-levels.js` / `.css` | 资产视图 - 负责人 |
| `internal/httpapi/pages.go`、`server.go`、`scripts/ui-audit.mjs`、`scripts/dev-seed.mjs` | **只有集成者** |

模块通过 `window.VHK.registerModule({ name, page, shelf?, setup })` 挂载；共享设施只在
`window.VHK` 上（`$` / `el` / `getJSON` / `postJSON` / `setStatus` / `projectPath` …）。
**完整规则、模板与新模块步骤见 [docs/dev/parallel-development.md](docs/dev/parallel-development.md)。**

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
| 字典库 | 字典库 - 负责人 | `module-dict.*` | 功能基本齐；模块壳已建，legacy 在 app.js `bootKb()` |
| 流程库 | 流程库 - 负责人 | `module-playbook.*` | 规格草案 + 五版设计提案；模块壳空，页面仍是通用列表 |
| 资产视图 | 资产视图 - 负责人 | `module-assets.*` + `asset-levels.*` | 层级图已定稿（拖拽/连线/居中）；模块壳空 |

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

## 7. 会话之间可以直接发消息（session_send）

装了 `dsh-tool-session-message` 之后，会话之间不用再靠人转述。**但方向不是对称的，别猜：**

| 方向 | 能不能 |
|---|---|
| 你 → 对接人（`session-25fc39d1-4a92-41ed-a5fa-bc406020c54c`） | ✅ **汇报走这条** |
| 对接人 → 你 | ✅ 派单走这条 |
| 你 → lead | ⚠ 只在对接人不可用时兜底 |
| 你 → 任何 subagent 会话（`relay-*`、对接人起的验收子代理） | ❌ **永远失败**：`session/agent-busy: … owned by subagent routing` |

```js
session_send({ session_id: "session-25fc39d1-4a92-41ed-a5fa-bc406020c54c", message: "……", mode: "followup" })
```

- 只用 `followup`；`steer` 会打断正在跑的回合。
- 投递体自动带 `from: <你的 id>`，回信发给那个 id。
- **只在「有结论」时发**：做完了（附 commit hash + 命令输出）、卡住了、需要拍板的决定、
  发现共享层缺陷。**不要发**：收到确认、正在做什么、中间进展、格式性回执。
  用户的窗口会因为消息变多而被打断——这条是硬要求，不是洁癖。
- `accepted: true` 只代表 host 收了，**不代表对方处理了**——所有"已完成"的结论仍以工单状态 + 复验为准。

完整拓扑与实测证据见 [docs/dev/session-topology.md](docs/dev/session-topology.md)。

完整流程、状态机与验收判据见 [docs/dev/handoff.md](docs/dev/handoff.md)。

