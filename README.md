# Vuln-Harvest

一款"外壳型"渗透测试工作台：**不自研能力，把现有安全工具的核心能力拆开、串起来，并给出一份统一的视图**。人类通过网页操作，AI 通过 MCP 操作，**两者走同一份实现**。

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

两层导航，全部四个汉字：

```
顶部范围条： 项目 ▾   批次 ▾   授权剩 N 天
全局：      项目管理  插件管理  模型管理  知识中心
项目内：    项目概览  目标范围  资产侦察  请求记录  漏洞发现  报告导出
```

| URL | 页面 | 这一版有什么 |
|---|---|---|
| `/projects` `/plugins` `/models` `/kb` | 项目管理 / 插件管理 / 模型管理 / 知识中心 | 诚实页：将来放什么、现在为什么是空的、缺什么才能有；插件页列出真实注册的分析器 |
| `/overview` | 项目概览 | 四个真实数字（请求 / 主机 / 发现 / 高危），来自与报告同一批 loader 的 `total` |
| `/scope` | 目标范围 | 原样显示 `project.scope_json` 与「授权剩 N 天」的来源；说明还没有写入通道 |
| `/recon` | 资产侦察 | 主机清单（`store.LoadHosts`），每行跳到 `/requests?host=…` |
| `/requests` | 请求记录（= 首页 `/`） | 导入面板 + 列表 + **证据抽屉**（请求行/头/体、响应三列、该请求的结论） |
| `/findings` | 漏洞发现 | 结论列表 + 点请求号打开同一个抽屉 + 规则出处 |
| `/report` | 报告导出 | 渲染后的报告预览（sandbox iframe）+ 下载 Markdown + MCP 连接信息 |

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

**已具备**：原始包与 curl 两种导入 / 请求去重与命中计数 / 分析器注册表与内置敏感信息分析器（扫响应体、响应头、请求体、请求头四处）/ 本地 HTTP 界面（两层导航、十二页，见下节）/ 报告渲染预览与 Markdown 导出 / MCP 双向能力（读写）/ 可验证的清空 / v1 → v2 的就地升级。

**尚未具备**（M2 起）：

| 项 | 现状 |
|---|---|
| 多批次管理 | schema 里已有项目与批次两层（一个项目下多批），但界面只能选、不能建；导入永远写进最新一批 |
| 项目管理 / 插件管理 / 模型管理 / 知识中心 | 四页是"诚实页"：写清将来放什么、现在为什么空、缺什么才有（没有假按钮） |
| 原始报文留存 | `raw_ref` 目前是常量，尚无可回溯的原始包存储 |
| 报告证据章节 | M1 报告只有资产与发现两章 |
| 主动发包 / PoC / 知识库 | 未实现 |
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

- 单二进制，≤ 30 MB（当前 15.64 MB）
- **唯一第三方直接依赖**：`modernc.org/sqlite`（纯 Go，无 cgo）
- SQLite 单文件；`auto_vacuum=FULL` 必须在 `journal_mode=WAL` **之前**；每个连接都带 `secure_delete=ON` 与 `foreign_keys=ON`
- 多页 HTML，无框架、无构建链
- MCP 仅 stdio，不开端口；不扫描 PATH
- 失败必须显式：不吞错误、不静默回退
- **原始字节保真**：存下来的证据必须是抓到的字节，不是重新渲染的结果
- 每张表都必须能归属到一个可删除的范围（`run_id`）

设计与实现细节见 `docs/superpowers/specs/` 与 `docs/superpowers/plans/`。

---

## 测试

```powershell
go test ./... -count=1
```

337 个顶层测试 + 118 个子测试（`=== RUN` 计 455 次）；含一个在存储层做往返比对的 fuzz 目标（`FuzzEvidenceRoundTrip`），它会从输入本身推导期望值，而不是从被测结构推导。

界面这一轮新增的守卫（全部是机械检查，不需要浏览器）：

| 测试 | 钉住什么 |
|---|---|
| `TestEveryPageUsesTheSharedStyleAndScript` | 每张页面都引 `app.css` / `app.js`，页面里没有 `<style>`、没有内联脚本 |
| `TestPagesWriteTextNotHTML` | 全站不往 `innerHTML/outerHTML` 里写；报告预览在 `sandbox=""` 的 iframe 里 |
| `TestEveryFetchIsGuarded` | `app.js` 里每个 `fetch` 调用点都在 try/catch 内 |
| `TestListPagesDistinguishEmptyFromFailed` | 列表页区分"空"与"失败"，条数分母来自服务端 `total` |
| `TestStatusZeroIsNeverShownAsZero` | 没抓到响应显示 `—`，时间用服务端折好的本地时间 |
| `TestNavigationAndPagesAgree` | 导航（`app.js`）与页面路由（`pages.go`）指向同一批 URL |
| `TestHonestPagesAnswerThreeQuestions` | 六个诚实页都写全"将来放什么 / 现在为什么空 / 缺什么才有"，且没有灰按钮 |
| `TestNavigationAndPagesAgree` / `TestImportPanelSaysWhatTheTextChannelLoses` | 导入面板的提示与"为什么"链接真的存在 |
| `TestReadSideCannotWriteToTheDatabase` | 读侧（`lists.go` + `scope.go`）不写库 |
| `TestMigrateUpgradesAV1DatabaseInPlace` | v1 库能就地升到 v2，且证据一个字节都不少 |
