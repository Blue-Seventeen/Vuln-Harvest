# Vuln-Harvest

一款"外壳型"渗透测试工作台：**不自研能力，把现有安全工具的核心能力拆开、串起来，并给出一份统一的视图**。人类通过网页操作，外部 AI 通过 MCP 操作，**两者走同一份实现**（内置 AI 已定为方向、尚未实现，见 spec §15.3）。

当前版本：`0.1.0-m1`（M1 里程碑）。

---

## 快速开始

双击 **`start.cmd`** 即可（它会选端口、启动、打开浏览器）。命令行方式：

```powershell
go build -o vhk.exe ./cmd/vhk

.\vhk.exe            # 显示数据目录
.\vhk.exe serve      # 启动本地界面，默认 http://127.0.0.1:8080/
.\vhk.exe mcp        # 以 MCP stdio 服务运行，供 AI 客户端接入
.\vhk.exe purge      # 清空数据，见下
```

数据默认存放在**可执行文件同级的 `data/`**；若该位置不可写，回退到 `~/.vuln-harvest`，并在 stderr 明确提示回退原因。

### 源码运行（不产出 exe）

```powershell
$env:VHK_DATA_DIR = "$PWD\data"
go run ./cmd/vhk serve
```

**`VHK_DATA_DIR` 这一步不能省。** `go run` 把二进制放在临时构建目录里，程序据此推导的数据目录会落在 `%TEMP%\go-build…\`，而 `go run` 退出时会删掉整个临时目录——一次导入、停止、再启动就是空库。设了这个变量，数据才固定落在仓库的 `data/` 里。

启动耗时参考：`go run` 热启动约 0.9 秒，`go build` 约 2.4 秒，服务就绪约 2 秒。

`VHK_DATA_DIR` 的失败语义与默认路径不同：默认路径不可写会**退回**主目录并提示；点名了 `VHK_DATA_DIR` 却不可用则**直接报错**，因为换成别的目录等于让你对着空库以为数据丢了。

### 典型流程

1. `vhk serve` → 打开界面（首页就是「请求记录」）
2. 展开「导入原始包 / curl」，把 Burp / Yakit 复制出来的**原始请求**，或一条 **curl 命令**，粘进去 → 导入
3. 在「请求记录」页选一条请求、选一个分析器，点「分析」
4. 点行尾的「详情」打开证据抽屉：请求行、头、体、响应三列、以及这条请求产生的结论
5. 在「漏洞发现」页查看结论（点请求号同样可以打开抽屉）；「报告导出」页看到**渲染后**的报告并下载 Markdown
6. AI 侧：`vhk mcp` 提供 `ingest.request` / `analyze.run` / `query.assets` / `query.findings` / `report.export`，与界面是同一份实现（「报告导出」页底部列着这份清单）

### 清空

```powershell
.\vhk.exe purge --all              # 只打印"将要删除什么"，一个字节都不动
.\vhk.exe purge --all --yes        # 真正执行
.\vhk.exe purge --run N --yes      # 只清某一个批次
```

清空是**不可逆操作**，因此：只在命令行提供（不做成 URL，避免网页触发）；必须显式 `--yes`；执行**前**先探测库是不是本产品的，探测不改动原文件；执行后由一个**独立的重开读取**核对两个问题——范围内是否已空、范围外是否未变。

**清空前必须停掉 `vhk serve`**：运行中的服务缓存了批次号，清空后它的下一次导入会撞外键。

---

## 界面

两层导航，全部四个汉字。**项目在 URL 里**：全局页在根下，项目内页在 `/p/{项目 ID}/` 下。

```
全局（不属于任何项目）：  /projects  /kb  /models  /plugins  /resources  /settings
  └ 第二层子页：          /kb/{dictionary|fingerprint|vulnerability|evasion|playbook}
                          /models/{presets|mcp|skills|providers}
                          /resources/{runtimes|attachments|assets}
项目内（项目在 URL 里）：  /p/{id}/overview  /console  /scope  /recon  /requests  /findings  /report

顶部（全局）： 品牌 —— 没有项目名
顶部（项目内）：项目名  批次 ▾  ← 项目管理
左栏（全局，顺序由用户定）： 项目管理  知识中心  模型管理  插件管理  资源中心  系统设置
  知识中心 ─┬ 字典库 / 指纹库 / 漏洞库 / 对抗库 / 流程库
  模型管理 ─┬ Agent 预设 / MCP 管理 / Skills 管理 / 模型接入
  资源中心 ─┬ 运行环境 / 附件资源 / 图片素材
左栏（项目内）：项目概览  操作中枢  目标范围  资产视图  请求记录  漏洞发现  报告导出
```

工具接入（插件）、平台资源（运行环境 / 图片素材）、Agent 能力（预设 / MCP / 技能 / 模型接入）、
知识库是**跨项目共享**的能力，只在全局区出现——项目内看不到它们是设计，不是缺失。反方向也一样：
全局页上没有"当前项目"，所以没有项目名，也没有批次选择。

**插件与资源中心是两个东西**（spec §15.1）：插件服务的是**外部软件**（像 Goby 那样把外部软件当
插件集合进来、调用并取回结果），资源中心管的是**平台自己的本地文件**（便携运行环境、报告配图）。
判据是**生命周期在谁手里**——外部软件由外面维护，运行环境与图片是我们自己要用的文件。

**知识中心与资源中心也是一对**：那边是**参考**（读了做判断），这边是**实物**（拿来就能用）。
两处都叫"中心"，正是为了让这个反差读得出来。

**技能不属于知识中心。** 知识中心放的是"这是什么"的参考知识（字典 / 指纹 / 漏洞 / **对抗** / 流程 / 工具），
技能是"怎么用本系统"的说明书、是内置 AI 的概念，所以它在模型管理下面的 Skills。两件事混在一个
库里，"只读参考、不执行"那条边界就说不清了（spec §17.5 W）。

### 五个模块各自回答什么（spec §15，2026-11-24 定性）

| 模块 | 回答的问题 | 谁在用 | 生命周期在谁手里 |
|---|---|---|---|
| 插件管理 | 把**外部软件**当插件集合进来，调用它并取回结果 | 我们的流程 + 内置 AI | 外面（我们只写适配壳） |
| 资源中心 | 平台自己的**本地文件**在不在：便携运行环境、报告配图 | 我们的流程 + 内置 AI | **我们**（登记、索引、取用） |
| 模型 · Skills | 教**内置 AI 怎么使用本系统** | 内置 AI | — |
| 模型 · MCP | 连**别人已经封好的** MCP 服务（Burp / Yakit）给内置 AI 用 | 内置 AI | **对方** |
| 知识中心 | **判据类参考知识**：字典 / 指纹 / 漏洞 / 对抗 / 流程 / 工具 | 人 + 内置 AI | — |

两条判据：**壳是我们写的，就是插件；壳是别人写好的，就是 MCP。** **参考 vs 实物**：知识中心读了
做判断，资源中心拿来就能用。完整定性（含内置 AI 确认要做、连带作废的旧护栏、`poc_level` 待定）在
[`docs/superpowers/specs/2026-11-16-vuln-harvest-design.md`](docs/superpowers/specs/2026-11-16-vuln-harvest-design.md) §15。

| URL | 页面 | 这一版有什么 |
|---|---|---|
| `/` | — | 302 到 `/projects`（应用入口，不是旧地址） |
| `/projects` | 项目管理（应用首页） | Yakit 式抬头（共 N 个 + 搜索）+ 四个操作块（只有「新建项目」可用，其余三个未实现且灰掉）+ 一行一项目的表格（项目 / 项目背景 / 存储路径 / 占用大小 / 最近活动 / 编辑·删除·进入）；新建 / 编辑 / 删除都走同一套居中模态框（名称必填，重名 409） |
| `/plugins` | 插件管理 | 诚实页：将来放什么、现在为什么是空的、缺什么才能有；列出真实注册的分析器 |
| `/resources` | 资源中心（总览） | 三段都画：运行环境 / 附件资源 / 图片素材。每段写清"放什么 / 缺什么"，另有两处真数据：数据目录与构建版本。**没有计数**——登记表与探测都还没有，一个"共 0 个"会和"真的一个都没有"长得一模一样 |
| `/resources/{runtimes\|attachments\|assets}` | 资源中心的三个分区 | 各有地址、共用一个 `resources.html`（与知识中心书架、模型管理分区同一套机制）：进到某一段时只显那一段 |
| `/settings` | 系统设置 | 诚实页：**现在没有一项可以在这里改**——数据目录、并发、代理端口、日志级别都在启动时定死。列出当前生效的真值（数据目录 / 构建版本 / schema / 表数）与将来会管什么；不画任何输入框或开关 |
| `/models` | 模型管理（总览） | 四段都画：Agent 预设 / MCP 管理 / Skills 管理 / 模型接入。每段写清"放什么 / 为什么是空的 / 缺什么才有"，另有两处真数据：我们对外暴露的 MCP 工具与 `model_config`/`model_audit` 的真实状态 |
| `/models/{presets\|mcp\|skills\|providers}` | 模型管理的四个分区 | 各有地址、共用一个 `models.html`（与知识中心书架同一套机制）：进到某一段时只显那一段 |
| `/kb` | 知识中心（总览） | 六张书架卡片（各多少条、放什么、最近三条）+ 最近更新六条；卡片与「最近更新」都深链接到具体条目 |
| `/kb/{kind}` | 五个书架 | `dictionary` `fingerprint` `vulnerability` `evasion` `playbook` 各有自己的地址；列表 + 关键词/状态筛选 + 详情栏；数据来自 `<data>/kb/entries/<kind>/<slug>.md`（`---json` 头 + Markdown 正文），每次请求重扫目录，读不动的文件逐个列路径与原因 |
| `/kb/{kind}` 的字典 | 值浏览（两层，单池） | 字典是唯一"内容粒度 ≠ 条目粒度"的一类：一份字典里几万个值，每个值有自己的权重/分类/标签/配套关联。所以字典页是两层——上面"有哪些字典"（多一列**值数**），下面选中那份字典的**值表**（按权重排序、按值/备注搜、按分类/标签筛、分页、翻向），右栏可以改作者权重/备注/分类/标签、配 `admin : 123456` 这种配套值。值以 `<data>/kb/kb.db` 为源，不在 Markdown 里。**值池是全局的**（spec D13）：同一个值不管被多少份字典收录，池里只有一行，靠来源表记录"它被哪几份字典收录、在那份字典第几行"，于是"重复次数"能跨字典累加、删掉一份字典不会删值 |
| `/p/{id}/overview` | 项目概览 | 四个真实数字（请求 / 主机 / 发现 / 高危），来自与报告同一批 loader 的 `total`。**只看结果**：能开启的东西不在这里 |
| `/p/{id}/console` | 操作中枢 | 功能模块的开关与地址：被动收集（本地 MITM 代理，开启后给出 `127.0.0.1:8090`，Yakit/Burp 的上下游代理填它即可）、根证书的下载/一键装/一键卸、实时计数。未实现的模块（主动探测）也列在这里，标「未实现」且不给按钮 |
| `/p/{id}/scope` | 目标范围 | 原样显示 `project.scope_json` 原文与各键的来源（授权到期概念已整体移除：这里没有到期日/天数） |
| `/p/{id}/recon` | 资产视图 | 主机清单（`store.LoadHosts`），每行跳到 `/p/{id}/requests?host=…`。只做已有资产的汇总；主动探测属于操作中枢 |
| `/p/{id}/requests` | 请求记录 | 导入面板 + 列表 + **证据抽屉**（请求行/头/体、响应三列、该请求的结论） |
| `/p/{id}/findings` | 漏洞发现 | 结论列表 + 点请求号打开同一个抽屉 + 规则出处 |
| `/p/{id}/report` | 报告导出 | 渲染后的报告预览（sandbox iframe，带自己的排版与界面同源样式表）+ 下载 Markdown + MCP 连接信息 |

**没有旧地址。** 曾经的扁平页面地址（`/requests`、`/findings`、`/recon`、`/overview`、`/scope`、
`/report`）已经不存在，也不做 302——软件尚未发布，没有部署在用的书签要照顾，而留一条重定向等于
给"两套 URL 都算数"开一个口子。它们与走错的书架（`/kb/skill`、`/models/nope`）一样落到 404；
`/p/{非数字}/…` 与不存在的项目也是同一页 404。

页面共用 `internal/httpapi/static/app.css`（一份样式，CSS 变量统一）与 `app.js`（全部 JS，只用
`textContent`）。仓库里没有构建链、没有 npm、没有 CSS 框架。

### 数据模型（schema v2）

顶层容器从 `run` 上移了一层：

- 新表 `project(id, name, status, scope_json, created_at, notes)`；
- `run` 加 `project_id`（NOT NULL），`scope_json` 从 `run` **移到** `project`；
- `schema_version` = `2`；**`vhk serve` 会把 v1 的库就地升到 v2**（加表、加列、挪字段），不需要删库：
  升级实测过两条会毁数据的路（DROP 父表会级联删掉所有请求；ALTER RENAME 会改写 `request.run_id`
  的 REFERENCES 从而级联删两次），所以升级路径是 `ALTER TABLE ... ADD COLUMN` + 两条触发器，
  而不是重建表。细节见 `internal/store/schema_v2.sql` 末尾的说明。
- 首次启动自动建「默认项目」，已有批次全部挂到它下面。

### 证据保真：为什么网页导入不是逐字节的

（这一节原来写在首页上，界面现在只留一行提示加一个「为什么」链接。）

导入框走的是 JSON，而 **JSON 的字符串只能是 Unicode 文本**。抓到的字节若不是合法 UTF-8
（GBK/GB18030 网页、二进制响应、被截断的报文），在到达服务端之前就已经被改写成 U+FFFD
（替换字符），存下来的不再是抓到的字节。坏在两处：浏览器 `JSON.stringify` 序列化时一次、
服务端 `encoding/json` 反序列化时再一次。只有**非法 UTF-8 的原始字节**会被换掉，`\ufffe`
这种"看起来像替换字符"的合法转义不受影响。

要逐字节保真，用 HTTP API 的 `resp_body_b64` 字段（标准 base64，补不补 `=` 都接受）。它与
`resp_body` 互斥：同一字段的两种形态同时出现会被拒绝。这条限制与「证据必须是抓到的字节，
不是重新渲染的结果」（约束 C1、不变式 I3）直接相关，所以文本通道被明确标注为有损，而不是
假装它无损。

## M1 的能力边界

**已具备**：原始包与 curl 两种导入 / 请求去重与命中计数 / 分析器注册表与内置敏感信息分析器（扫响应体、响应头、请求体、请求头四处）/ 本地 HTTP 界面（两层导航、六个全局页 + 七个项目页 + 十二个二级子页，见下节）/ 报告渲染预览与 Markdown 导出 / MCP 双向能力（读写）/ 可验证的清空 / v1 → v2 的就地升级。

### 报告里写什么（只写算得出来的）

报告头五项**全部从行里算出来**，没有一项是"读 run 上那一列"：

```
- 批次 ID：1
- 请求数：10
- 主机数：4
- 发现数：5
- 时间范围：2026-11-17 17:22 ~ 17:22（本地时间；库里记录 2026-11-17T09:22:29Z ~ 2026-11-17T09:22:29Z）
- 严重度分布：高危 5
```

上一版印的是 `run` 上的 `seed_kind` / `seed_value` / `status`——那三列在本 build 里**没有写入者**
（恒为 `session` / 空 / `running`），印出来就是三句没有任何东西支撑的话。它们已经从报告里拿掉；
`run` 表那几列的清理是另一刀（会动 schema，不混在这次里）。

严重度与判定的**显示**用中文（高危 / 中危 / 疑似 / 已确认 / 误报），映射只有一份
（`store.SeverityLabel` / `store.VerdictLabel`），报告、发现列表、抽屉读的都是它算出来的字段；
**库里的枚举不动**（`High` / `suspected`），MCP 的 JSON 与排序权重仍按枚举走。

**尚未具备**（M2 起）：

| 项 | 现状 |
|---|---|
| 多批次管理 | schema 里已有项目与批次两层（一个项目下多批），但界面只能选、不能建；导入永远写进最新一批 |
| 插件管理 | 诚实页：写清将来放什么、现在为什么空、缺什么才有（没有假按钮） |
| 资源中心 | 三段都是诚实页（`/resources` 下）：运行环境、附件资源、图片素材都还没有登记表、没有探测、没有取用方 |
| 系统设置 | 诚实页：**没有一项能改**。所有设置都在启动时定死（数据目录可经 `VHK_DATA_DIR` 指定），界面上不提供修改 |
| Agent 预设 / MCP 连接 / Skills / 模型接入 | 四段都是诚实页（`/models` 下）。**内置 AI 已确认要做**（spec §15.3），所以四段现在有消费者、只是还没实现——不再是"没有消费者的空位" |
| 知识中心 | 只读：能放、能看、能筛、能搜；**导入 / 编辑 / 删除 / 评分未实现**，脚本只存不跑 |
| 工具库的位置 | **2026-11-25 改判：整类搬出知识中心，进资源中心 →「附件资源」**（spec §15.3.2）。理由不是命名，是**装不下**：知识库一条知识被强制成 `entries/<kind>/<slug>.md`，存不了文件本体，也没有附件字段。所以它仍然**未实现**，且不单独搬——与"工具资产模块"一起落地 |
| 原始报文留存 | `raw_ref` 目前是常量，尚无可回溯的原始包存储 |
| 报告证据章节 | M1 报告只有资产与发现两章 |
| 主动发包 / PoC / 知识库写入 | 未实现 |
| 单元格尺寸上限、服务端读写超时 | 未实现 |

---

## 已知限制（不是缺陷，但要知道）

- **本机无法运行 `-race`**，并发正确性靠结构与互斥量审查，没有动态检测。
- **符号链接相关测试在本机 SKIP**（缺少 `SeCreateSymbolicLinkPrivilege`）。
- **页面的渲染行为只有源码级守卫**，没有浏览器实测；JS 只使用 `textContent`，不使用任何 `innerHTML`。
- **硬链接别名无法与本体区分**：探针可能对同一文件的另一个名字给出不同判定。
- **探针的一致性判定是"文件元数据 + SQLite 头计数器"**，不是全内容比对；理论上存在不移动这些指标的就地改写。
- **`purge` 的验收是计数级**：它分开回答"范围内是否已空"与"范围外是否未变"，但无法识别"范围外同数量替换"。
- MCP 的 `analyze.run` 对显式 `"arguments": null` 会报错（与省略该字段不同）。

---

## 设计约束（实现时严格遵守）

- 单二进制，≤ 30 MB（当前 18.15 MB / 19,028,480 字节）
- **两个第三方直接依赖**：`modernc.org/sqlite`（纯 Go，无 cgo）与 `golang.org/x/text`
  （只用于字典导入时把 GBK / GB18030 解码成 UTF-8；实测给二进制加了约 0.35 MB）
- SQLite 单文件；`auto_vacuum=FULL` 必须在 `journal_mode=WAL` **之前**；每个连接都带 `secure_delete=ON` 与 `foreign_keys=ON`
- 多页 HTML，无框架、无构建链
- MCP **服务端**仅 stdio，不开端口；不扫描 PATH。**客户端**（连别人的 MCP 服务）尚未实现（spec §9.2）
- 失败必须显式：不吞错误、不静默回退
- **原始字节保真**：存下来的证据必须是抓到的字节，不是重新渲染的结果
- 每张表都必须能归属到一个可删除的范围（`run_id`）

设计与实现细节见 `docs/superpowers/specs/` 与 `docs/superpowers/plans/`。

---

## 测试

```powershell
go test ./... -count=1
```

348 个顶层测试 + 118 个子测试（`=== RUN` 计 466 次）；含一个在存储层做往返比对的 fuzz 目标（`FuzzEvidenceRoundTrip`），它会从输入本身推导期望值，而不是从被测结构推导。

界面这一轮新增的守卫（全部是机械检查，不需要浏览器）：

| 测试 | 钉住什么 |
|---|---|
| `TestEveryPageUsesTheSharedStyleAndScript` | 每张页面都引 `app.css` / `app.js`，页面里没有 `<style>`、没有内联脚本 |
| `TestPagesWriteTextNotHTML` | 全站不往 `innerHTML/outerHTML` 里写；报告预览在 `sandbox=""` 的 iframe 里 |
| `TestEveryFetchIsGuarded` | `app.js` 里每个 `fetch` 调用点都在 try/catch 内 |
| `TestListPagesDistinguishEmptyFromFailed` | 列表页区分"空"与"失败"，条数分母来自服务端 `total` |
| `TestStatusZeroIsNeverShownAsZero` | 没抓到响应显示 `—`，时间用服务端折好的本地时间 |
| `TestNavigationAndPagesAgree` | 导航（`app.js`）与页面路由（`pages.go`）指向同一批 URL |
| `TestHonestPagesAnswerThreeQuestions` | 诚实页都写全"将来放什么 / 现在为什么空 / 缺什么才有"，且没有灰按钮 |
| `TestNavigationAndPagesAgree` / `TestImportPanelSaysWhatTheTextChannelLoses` | 导入面板的提示与"为什么"链接真的存在 |
| `TestReadSideCannotWriteToTheDatabase` | 读侧（`lists.go` + `scope.go`）不写库 |
| `TestMigrateUpgradesAV1DatabaseInPlace` | v1 库能就地升到 v2，且证据一个字节都不少 |
| `TestReportHeaderIsComputedAndCarriesNoDeadRunColumns` | 报告头五项都算得出来，且 `种子类型/种子值/批次状态` 一句不剩 |
| `TestSeverityAndVerdictLabelsAreTheDisplayForm` | 中英映射只有一份（含大小写、空值、认不出的值） |
| `TestFindingsCarryBothTheEnumAndTheLabel` | 两个 loader 都带 `severity_label` / `verdict_label` |
| `TestLoadRunStatsCountsTheBatch` | 请求/主机/发现三个数、时间范围、严重度分布（降序、带标签） |
| `TestPreviewDocumentCarriesItsOwnTypography` | 预览自带排版，且不用"变量一坏就整条丢弃"的 `font:` 简写 |
| `TestPreviewDocumentOnlyLinksASameOriginStylesheet` | 预览只允许同源样式表，外链一律忽略 |
| `TestFindingsTableShowsWhereEachConclusionCameFrom` | 发现页第 5 列是「来源」，不是恒定的「判定」 |

界面还有一道**需要真浏览器**的门禁（对比度 / 截断 / 左边缘对齐 / 横向滚动 / 动效降级 /
字号），它自己构建二进制、自己起服务和 headless Edge，把 JSON 打到 stdout，有违规 exit 1：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1
```

退出码与判据见 [`scripts/README.md`](scripts/README.md)。注意它量的是**当前源码**（自己
`go build`）：`internal/httpapi/static/` 是 `//go:embed` 进二进制的，拿旧 `vhk.exe` 去量
只会量到旧样式。
