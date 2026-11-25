# 工单交接：用户 → lead → 对接人 → 模块负责人 → 对接人 → lead → 用户

> 状态：现行流程（2026-11-26 定稿）。工具：`scripts/handoff.mjs`；工单与看板在
> `.dev-env/handoff/`（gitignored，属本机协作状态）。
> 拓扑与通道实测证据见 [session-topology.md](session-topology.md)。

## 0. 一句话

用户只对 lead 说问题；**lead 定归属、建工单、核验**，把活交给**对接人**去拆解和验收，
验收结论回到 lead，lead 再交给用户复测。lead **不动手实现**。

```
用户报问题 → lead
              ├─ lead 先复现（HTTP / 真浏览器 / 日志），确认不是"没数据"或环境问题
              ├─ 定模块归属（字典库 / 流程库 / 资产视图 / 共享壳）
              ├─ node scripts/handoff.mjs new ...              ← lead 建单
              ├─ session_send 投给对接人（工单号 + 判据）        ← 见 §0.5
              │     └─ 对接人派给模块负责人 → 模块 acked → fixing → fixed
              │           └─ 对接人起 subagent 验收，汇总证据
              ├─ lead 终验：go test / ui-audit / 浏览器截图
              │     └─ 不通过 → 打回 fixing，写清"哪条判据没过"
              └─ 通过 → verified → 告诉用户「可以测了」（附地址与复测点）
```

## 0.5 直接投递：session_send

DSH 装了 `dsh-tool-session-message` 插件后，会话之间可以直接发消息，不用再靠人转述。

```js
session_send({ session_id: "<对方 id>", message: "……", mode: "followup" })
```

- `followup`（默认）：对方空闲就起一轮，正在跑就排进下一轮；`steer`：插进正在跑的回合（**默认不用**，会打断）。
- 投递体自动带 `from: <发送方 id>`，所以对方**直接回** `session_send` 给那个 id 即可。
- `accepted: true` 只代表 host 接收并入了对方收件箱，**不代表对方已经处理**。监督仍以工单状态和 lead 复验为准。

### 本工作区的会话 id（2026-11-26 更新）

| 会话 | session id | 相对 lead 的角色 |
|---|---|---|
| **对接人**（用户手建**普通会话**） | `session-25fc39d1-4a92-41ed-a5fa-bc406020c54c` | **模块的汇报对象** |
| 共享壳 - 负责人（lead，本会话） | `session-4bb203f4-7a58-4444-b321-da54275bbba6` | 用户的唯一接口 |
| 字典库 - 负责人 | `session-52b10946-3e05-4faf-a8f6-6ba26a957aa7` | 汇报给对接人 |
| 流程库 - 负责人 | `session-4407c108-cd78-435b-8e69-c970a8a3b8cc` | 汇报给对接人 |
| 资产视图 - 负责人 | `session-25fb7182-bceb-4807-8141-e7128817e7b5` | 汇报给对接人 |

id 也记在 `.dev-env/handoff/sessions.json`（gitignored）。**会话重建后 id 会变**，届时重新确认：
各会话的记录最后活动时间应与各自模块文件的 mtime 对得上。

### 已核实的边界（别踩）

- **模块会话无法回信给 relay**：`session_send` 发往 subagent 会话会被 host 拒绝
  （`session/agent-busy: … owned by subagent routing`）。所以模块的汇报对象只有 lead。
  完整拓扑见 [session-topology.md](session-topology.md)。

- 只能投给**同一个 DSH 进程**里的会话（多窗口满足；别的机器不行）。
- 插件是**进程级**注册，所以不只 lead，三个模块会话也拿到了 `session_send` —— 约定只用 `followup`，
  并且只往前表里列出的 id 发。
- 官方远程 schema 只声明 `mode: queue | steer`，插件默认发 `followup`。当前是进程内直调所以没问题；
  哪天 DSH 收紧本地调用，把默认改成 `queue` 即可。

## 1. 为什么是文件工单，不是聊天

DSH 的会话之间**没有互相发消息的接口**。工单是持久、可查、带状态机的：谁在什么时候改了什么、
用什么命令证明的，都留在同一个 `.md` 文件里。会话上下文丢了、换了会话，工单还在。

`AGENTS.md` 会被注入到每个会话的每一轮，所以"开工先查工单"是一条**常驻指令**，不依赖人记得。

## 2. 工单状态机

| 状态 | 谁能设 | 含义 |
|---|---|---|
| `open` | lead（建单） | 已建单，等模块会话认领 |
| `acked` | 模块会话 | 已认领 |
| `fixing` | 模块会话 | 正在修 |
| `fixed` | 模块会话 | 修完，回执必须写：改了哪些文件、提交 hash、验证命令与输出、未验证/风险 |
| `verified` | lead | lead 复验通过（不是"会话说修好了"） |
| `closed` | lead | 用户复测通过，或确认无需再验 |
| `rejected` | lead | 不修，**必须写理由** |

**模块会话不许自己设 `verified` / `closed` / `rejected`。** 自评通过是最常见的假完成。

## 3. 命令

```powershell
node scripts/handoff.mjs list                       # 全部工单
node scripts/handoff.mjs list --module 字典库      # 只看字典库
node scripts/handoff.mjs list --state open          # 只看未认领
node scripts/handoff.mjs show FIX-0003              # 工单全文 + 时间线
node scripts/handoff.mjs new --module 字典库 --title "值表筛选后表头跳动" --severity P1 --body ticket.md
node scripts/handoff.mjs set FIX-0003 fixing --by "字典库 - 负责人" --note "开始排查"
node scripts/handoff.mjs set FIX-0003 fixed --by "字典库 - 负责人" --note "改了 module-dict.css；提交 1a2b3c；ui-audit 0 违规"
node scripts/handoff.mjs board                      # 重新生成 .dev-env/handoff/board.md
node scripts/handoff.mjs stale --minutes 45         # 停在中间态太久的工单（监督用）
node scripts/handoff.mjs sync                        # 三个会话有没有回填进度同步单
```

严重度：`P0` 阻断/数据错、`P1` 功能不对、`P2` 观感/文案、`P3` 建议。

## 4. 模块会话的处理规则（写进 AGENTS.md）

0. **回执规则（2026-11-26 修订，来自一次误判）**：收到建线 / 收到新任务 → 回**一行**回执
   （例「收到 FIX-0003，开始」）；进行中不回；做完 / 卡住 / 要拍板才回正文。
   **沉默 ≠ 失联**：排查「没回」要先做 canary——发一条只要求回两个字的消息，
   看会话记录字节数变不变（`home/sessions/.../<id>/session.v4.jsonl.zstd` 的长度）。
   别拿"消息 mtime 没动"直接判死：「没唤醒」和「醒着但按规矩沉默」处置方式完全相反。

1. 每轮开工先读 `.dev-env/handoff/sync/<你的模块>.md` 填回执，再 `node scripts/handoff.mjs list --module <你的模块>`；有未关闭工单就先处理它，
   **不要开新功能**。
2. 认领 → `acked`；开始 → `fixing`；修完 → `fixed`，并在工单「回执」一节补齐四行。
3. 只改自己模块的文件；需要改共享文件（app.js / app.css / pages.go / ui-audit.mjs）时，
   **在工单里提出**，由 lead 处理，不要自己动。
4. 修完必须自己先跑 `go test ./internal/httpapi -count=1`，改了界面再加
   `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1`。
   回执里贴命令与结论，不要写"应该没问题"。
5. 修不了 / 认为不是缺陷 → 不要静默放着；在工单时间线里写清原因，等 lead 裁决。

## 5. lead 的复验判据（每次都要）

| 层 | 检查 |
|---|---|
| 复现 | 用户描述的现象能在 18080 上复现（先排除"环境里没数据"） |
| 单元/守卫 | `go test ./... -count=1` 全绿 |
| 界面 | `scripts/ui-audit.ps1` 0 违规；必要时 headless Edge 截图对比修复前后 |
| 回归 | 同一条事件链上的相邻行为（单击/双击/拖拽/键盘/窄屏）各验一遍 |
| 证据 | 修复前后各一份可复查的输出；工单里留下命令与结论 |

不满足任一条 → 打回 `fixing`，在时间线里写"哪条判据没过、期望是什么"。

## 6. 监督的节奏

- 用户每次找 lead，lead 先看一遍 `list`：有没有停在 `fixing` 太久的、有没有 `fixed` 等复验的；
- `fixed` 超过一轮没复验 → 下一轮优先复验；
- 模块会话长时间没进展（文件 mtime / 提交都没有变化）→ lead 要么在工单里催，
  要么直接派一个子代理在同一批文件上修（子代理属于 lead 的 agent 树，可以直接对话与监督）。

## 7. 看板

`.dev-env/handoff/board.md` 是按模块分组的当前状态。lead 每次建单/改状态后重新生成；
用户想看整体进度时，直接读这一份。
