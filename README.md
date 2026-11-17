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

1. `vhk serve` → 打开首页
2. 把 Burp / Yakit 复制出来的**原始请求**，或一条 **curl 命令**，粘进导入框
3. 在「请求」页选中一条，选分析器，点分析
4. 在「发现」页查看结论；点「导出 Markdown 报告」得到可直接交付的报告
5. AI 侧：`vhk mcp` 提供 `ingest.request` / `analyze.run` / `query.assets` / `query.findings` / `report.export`，与界面是同一份实现

### 清空

```powershell
.\vhk.exe purge --all              # 只打印"将要删除什么"，一个字节都不动
.\vhk.exe purge --all --yes        # 真正执行
.\vhk.exe purge --run N --yes      # 只清某一个批次
```

清空是**不可逆操作**，因此：只在命令行提供（不做成 URL，避免网页触发）；必须显式 `--yes`；执行**前**先探测库是不是本产品的，探测不改动原文件；执行后由一个**独立的重开读取**核对两个问题——范围内是否已空、范围外是否未变。

**清空前必须停掉 `vhk serve`**：运行中的服务缓存了批次号，清空后它的下一次导入会撞外键。

---

## M1 的能力边界

**已具备**：原始包与 curl 两种导入 / 请求去重与命中计数 / 分析器注册表与内置敏感信息分析器 / 本地 HTTP 界面（三页）/ Markdown 报告导出 / MCP 双向能力（读写）/ 可验证的清空。

**尚未具备**（M2 起）：

| 项 | 现状 |
|---|---|
| 多批次管理 | 一个进程一个批次；重启即新批次 |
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

300 个测试 + 109 个子测试；含一个在存储层做往返比对的 fuzz 目标（`FuzzEvidenceRoundTrip`），它会从输入本身推导期望值，而不是从被测结构推导。
