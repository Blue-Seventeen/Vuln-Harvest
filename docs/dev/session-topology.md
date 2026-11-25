# 会话拓扑与消息路由（2026-11-25 实测定稿）

> 为什么单独写一页：我们在这上面猜错过一次。lead 让三个模块会话「回信给联络官」，
> 而那条路**在 DSH 层面根本不存在**。下面是实测结论，不是推断。

## 1. 为什么 subagent 不行，普通会话行

DSH 的会话控制器里有一道精确的判断（`@deepseek-ai/dsh-api-session-controller/lib/index.js:129`）：

```js
function hasApiSessionSubagentOwner(session) {
  return session.header.origin === "subagent";
}
```

只要目标会话的 `origin === "subagent"`，`session_send` 就一律被拒：

```
session/agent-busy: session "<id>" is owned by subagent routing
```

**这道检查看的是「目标会话是不是 subagent」，不是「谁在发」。**
所以：

- 发给一个 **subagent 会话**（比如 `relay-*`）→ 永远失败；
- 发给一个**用户手建的普通会话** → 正常，且是**双向**的。

这就是为什么「对接人」必须是用户亲手开的会话，不能是 lead 派出的 subagent。

## 2. 四条通道，逐条实测

| 方向 | 手段 | 实测结果 | 可用 |
|---|---|---|---|
| lead → 模块会话 | `session_send` | 3 次 `accepted:true`，记录同分钟变长 | ✅ |
| 模块会话 → lead | `session_send` | 双向对称 | ✅ |
| **lead ↔ 对接人**（普通会话） | `session_send` | 双向可用 | ✅ |
| **对接人 ↔ 模块会话**（都是普通会话） | `session_send` | 双向可用 | ✅ |
| lead → relay（subagent） | `send_message` | 能唤醒 | ✅ |
| **模块会话 → relay**（subagent） | `session_send` | **被 host 拒绝** | ❌ |
| relay → lead | 完成通知 | 自动入队 | ✅ |

结论：**subagent 只能被它的父代理唤醒，不能被别的会话投递。**
所以任何「让模块回给 subagent」的设计都是死的。

## 3. 定稿架构

```
 用户 ──对话──> lead（只对用户负责：下发任务 + 核验完成）
                 │
                 │ session_send（需求 / 验收判定 / 阻塞裁决）
                 ▼
              对接人（用户手建的普通会话）
                 │
                 ├── session_send ──> 字典库 - 负责人 ─┐
                 ├── session_send ──> 流程库 - 负责人 ─┤ 回信都回给对接人
                 └── session_send ──> 资产视图 - 负责人 ─┘
                 │
                 └── 起 subagents 做验收（在对接人自己的树里）
                        └── 汇总后 session_send 回 lead
```

### 分工

| 角色 | 只负责 | 不负责 |
|---|---|---|
| **用户** | 提需求、拍产品决策、最终验收 | — |
| **lead** | 下发任务、核验完成情况、对外判断 | 不动手实现 |
| **对接人** | 拆解需求、下发模块、收模块回信、起 subagent 验收、回报 lead | 产品决策 |
| **模块负责人** | 自己模块的实现与自测 | 改共享文件、起环境 |

### 消息纪律（三条，全部来自踩过的坑）

1. **只发结论，不发过程。**
   该发：做完了（附 commit hash + 命令输出）、卡住了、需要拍板的决定、发现共享层缺陷。
   不该发：收到确认、正在做什么、中间进展、格式性回执。

2. **状态优先从文件读。**
   `node scripts/handoff.mjs report` 一次读完：能测什么 / 谁在修 / 谁卡了 / 等谁定什么。
   任何时候想「问一下进度」，先看这个命令能不能回答。

3. **验收要有证据。**
   「完成了」= commit hash + 门禁命令 + 真实输出。三者不全就不算完成。

## 4. 验收链路（对接人的 subagent 怎么用）

对接人起 subagent 验收时，subagent 是**对接人的**子代理，所以：

- 对接人可以 `send_message` 唤醒/继续它们；
- 它们做完自动把完成通知投给对接人；
- **模块会话不能给它们发消息**（还是 §1 那道检查）；
- lead 也不需要给它们发消息——验收结论由对接人汇总成一条给 lead。

## 5. 谁能设工单状态

| 状态 | 谁 |
|---|---|
| `open` | lead（建单） |
| `acked` / `fixing` / `fixed` | 模块负责人 |
| `verified` / `closed` / `rejected` | **只有 lead** |

对接人和它的 subagent 提供证据，但不能替 lead 做终验判定。