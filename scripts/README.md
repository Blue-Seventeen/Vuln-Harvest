# scripts/ —— 仓库自带的机械检查

目前只有一个：界面门禁 `ui-audit`。它是**唯一需要真浏览器**的检查，其余界面守卫都是
Go 测试里不碰浏览器的静态断言（见根 README 的「测试」一节）。

---

## ui-audit：界面门禁

用 CDP 驱动真 Edge/Chrome，在 **1440×900** 下把二十一张页面逐页量一遍：六个全局页（知识中心
两层各占一条：`/kb` 总览与 `/kb/vulnerability` 书架；资源中心 `/resources` 总览一条）、七个项目内页
（`/p/{id}/requests` 多量两个状态）、一页说明与两种 404（不存在的页面 / 不存在的项目）。另外在
**1024×900 / 768×900 / 960×900 / 390×844** 下验请求详情抽屉（打开宽度、遮罩/Esc/关闭按钮、
焦点回归、1440 常驻），在 **2560×1528 / 1920×1080** 下逐页验两件事：`lowestPanelGap`
（最低的**有边框或非页面底色**的面板底边离视口底 ≤60px，硬断言）与 `lastTextGap`
（最后一处**直接带文字**的元素离视口底的距离，报告项，不硬断言），并在真实 DOM 上验**左栏的
两层**（全局页里没有项目内七项、项目页里没有插件/模型/知识中心）与**空态页里的真数据**
（5 个 MCP 工具名、真实表行数、schema/构建/数据目录）。结果以 **JSON 打到 stdout**，有违规则
**exit 1**。

### 跑法

```powershell
# 推荐入口：先确认 node 在，再转发给引擎，退出码原样透传
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1

# 同时把 JSON 存盘（CI 里当制品）
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1 --out ui-audit.json

# 直接调引擎（参数更多）
node scripts/ui-audit.mjs --shots .audit-shots --keep --verbose
```

`scripts/ui-audit.ps1` 是故意**纯 ASCII** 的：Windows PowerShell 5.1 会把没有 BOM 的
UTF-8 `.ps1` 按 ANSI 解码，中文注释在别的机器上会变成乱码甚至语法错误。文档放这里和
`ui-audit.mjs` 的文件头（都是 UTF-8）。

### 前置条件

| 需要 | 说明 |
|---|---|
| `go` | 门禁自己 `go build ./cmd/vhk`。**必须重编**：`internal/httpapi/static/` 是 `//go:embed` 进二进制的，改完 CSS 不重编，量到的还是旧样式（这一条踩过：用仓库里旧 `vhk.exe` 跑同一份脚本，修完仍然报 64 处） |
| Node ≥ 22 | 用内置 `WebSocket`（CDP 客户端）与 `fetch`，无第三方依赖 |
| Edge 或 Chrome | 默认按 `EDGE_PATH` → 常见安装路径 → `CHROME_PATH` 顺序找；也可 `--browser <path>` |

一次完整跑约 **150–250 秒**（构建 + 23 页 + 24 个状态 + 动效降级 + 四个窄屏宽度 +
两个大屏尺寸 × 23 页的纵向填充 + 7 条真数据断言）。

### 退出码

| 码 | 含义 | CI 怎么处理 |
|---|---|---|
| **0** | 通过：**0 条未放行违规**，且放行清单与实测相符（见下面的 allowlist）。注意通过时 `summary.violations` 可能不是 0 —— 那是"总违规数"，其中已知问题被按签名放行了 | 放行 |
| **1** | 有违规：对比度 / 截断 / 左边缘对齐 / 横向滚动 / 动效降级 / 字号 / 窄屏抽屉 / 大屏填充 / 真数据 之一不达标；**或放行清单与实测对不上**（条数变了、换了元素、gap 恶化）。JSON 里 `summary.unexpected` 与 `allowlist.problems[]` 逐条给了页面、选择器、实测值与阈值 | 拦 |
| **2** | 前置条件不满足：没有 `go`、`go build` 失败、找不到浏览器、`vhk serve` 没起来、没有 node（`.ps1` 包装层） | 拦（这是"没测成"，不是"没问题"） |
| **3** | 测量没跑完：超时（默认 240s 看门狗）或内部错误 | 拦，**不许当成通过** |

stdout 永远只有一份 JSON 文档；人读的摘要走 stderr（`--quiet` 可关）。想在管道里只看结论：

```powershell
node scripts/ui-audit.mjs 2>$null | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const r=JSON.parse(s);console.log(r.summary.unexpected, r.summary.violations, r.summary.byType)})"
### 已知问题放行清单（`KNOWN_BAD`）

有些页面有**既有**缺陷，且缺陷落在某个模块自己的文件里（不是共享壳能修的）。给这类页面加覆盖时，
那些既有违规会把真回归淹没掉；不给覆盖，页面将来塌了又没人知道。所以有一份按签名放行的清单。

**判据是"精确签名"，不是"每页每类几条"**：每条清单钉死
`页面 × 状态 × 类型 × 选择器` 与条数，所以

| 情形 | 结果 |
|---|---|
| 条数变多 | 红（`allowlist.problems`：多出来的是新回归） |
| 条数变少 | 红（`allowlist.problems`：可能已修好，逼你删条目） |
| **换了元素、条数不变** | **红**（选择器对不上，进 `summary.unexpected`） |
| 同页别的类型（对齐 / 截断 / 对比度…） | 红（不在清单里） |
| `vertical-fill` 的 gap 恶化超过 `maxValue` | 红（严重度上限） |
| 同一签名出现两条清单 | 红（配置错误） |

> 为什么不用"按条数"：条数口径抓不到"修好一处、同时在别处新增一处"——两件事都发生了、
> 条数不变，门禁会绿。这是 2026-11-26 审核用扰动仿真证明的。

**放行了什么必须可复核**：日志（非 `--quiet`）逐条打印 `[已放行]` 行；
JSON 的 `allowlist.allowed[]` 是**全量**（不是抽样）。`summary` 里
`violations = knownAllowed + unexpected` 恒成立，`knownProblems` 是"清单条目过期数"，不是违规数。

**已知限制**：`page.ready` 只在纵向填充那一轮被等待，**主测量轮不看它**。
所以慢机器上流程库那页的主轮测量理论上可能早于内容渲染（方向是假红，不是假绿）。

**退役规程**：

1. 单子修好后，删掉 `KNOWN_BAD` 里对应的那一行（不要为了让它绿而调大 `count`）；
2. 清单空了就把 `KNOWN_BAD` 与本段说明一起删掉；
3. 改完必须重跑一次**反向验证**：把条数改错或换个选择器，确认它真的会红，再还原并校验文件哈希。

```

### 它自己起什么：不依赖任何外部状态

1. `go build -o <tmp>/vhk ./cmd/vhk`
2. 用**全新的** `VHK_DATA_DIR` 起 `vhk serve`（随机回环端口，跑完删掉临时目录）
3. 通过 HTTP API 导入四条假请求（200 / 500 / 204 / **没有响应状态码**），并对它们跑
   `secret` 分析器 —— 于是表格、徽章、结论页签、"未捕获"那套样式都真的被渲染出来；
   随后读 `/api/projects` 拿到种子数据所在的项目 id（项目内六页的 URL 要按它拼）
4. 起 headless Edge，CDP 设 1440×900，逐页 `Page.navigate` → 等 `readyState=complete` 且
   状态行不再是"加载中…" → 需要交互的页面先点开（导入面板、列表行、结论/原文页签）
5. 注入 `scripts/ui-audit-probe.js` 量一个状态，再 simulate `prefers-reduced-motion: reduce`
   重跑一遍 `/p/{id}/requests`
6. 切 1024×900 / 768×900 / 960×900 / 390×844：`/p/{id}/requests` 点第一行「详情」→ 量抽屉
   `getBoundingClientRect().width` 与 computed `visibility` → 点遮罩、按 Esc、点关闭按钮 →
   量关闭与焦点是否回到触发行/按钮；再切回 1440×900 验常驻右栏、无遮罩、无关闭按钮
7. 切 2560×1528 / 1920×1080：逐页在 `.rail` / `.main` / `.side` 里分别找
   **最后一处直接带文字**的可见元素（`lastTextGap`，报告）与**最低的有边框/非页面底色面板**
   （`lowestPanelGap`，硬断言 ≤60）；只量最后一个子元素会被拉伸的包裹层骗过，不能这么做
8. 真数据：模型页中间栏必须是 `capability.Tools()` 的五个点分工具名，右边必须是
   `model_config` / `model_audit` 的真实状态（schema 没有 → 0 行 + 未建）与 schema 版本；
   模型管理还要查**四个分区**（左栏四项 href/名字、总览四段全可见、进 `/models/skills` 时
   只有那一段可见、每段都有一条 foot-note）；知识中心查六类页签/列表/状态行/知识根目录/坏文件清单，
   插件查真实表与缺失表；项目管理页的抬头总数、四个操作块（三个未实现且 disabled）、6 列
   表格（项目/项目背景/存储路径/占用大小/最近活动/操作）与右栏近期动态必须是真实数据，
   **存储路径可见文本可单行中间省略、但 title 必须等于 API 的 `db_path` 全串**、悬停/聚焦
   出现 fixed 完整路径浮层、点击发 POST reveal（审计拦截）且 404/501 文案可读；**项目背景列
   ≥150px、两行内、非空至少 4 字**、大小是格式化数字；**删除/编辑都必须是居中模态框**（同一
   套 scrim+dialog、aria、body 锁滚动、焦点循环/Esc/遮罩关闭；删除输入项目名确认，编辑预填
   名称/备注、409/400 文案、失败留框内）；搜索/排序、新建模态（与编辑/删除同一壳，空名称禁用创建）各有独立检查；404 与
   两个左栏底栏必须有真实计数、schema v2、构建版本与数据目录
9. 左栏两层：逐个全局页与项目页读 `document.querySelector('.rail').textContent` 与
   `.top` 的文字，断言全局页里没有项目内七项、项目页里没有插件/模型/知识中心
10. 收尾：关浏览器、杀服务（含子进程树）、删临时目录（`--keep` 保留）

### 检查项与判据

| 类型（JSON 里的 `type`） | 判据 | 容差 / 豁免 |
|---|---|---|
| `contrast` | 每个可见文字节点 ≥ **4.5:1**（WCAG AA 正文）。大字号（≥24px，或 ≥18.66px 且粗体 ≥700）放宽到 3:1 | 背景按元素到根的 `background-color` 逐层 alpha 合成；文字用 `color`，SVG `<text>` 用 `fill` |
| `clipping` | `overflow:hidden` / `text-overflow:ellipsis` 把文字切掉且**没有** `title` / `aria-label` 解释 | 有解释的截断是设计（`.ellipsis` 那类），不算违规 |
| `alignment` | `main` 内容左边缘、`h1`、`.sec-h`、`.panel`、`.tablewrap`、`table`、`.matrix`、`.report-shell`、`.statusline` 必须落在同一条 x 上；`main` 左右留白必须相等 | ±0.5px |
| `horizontal-scroll` | `documentElement.scrollWidth ≤ innerWidth` | 面板内部滚动（表格）允许 |
| `reduced-motion` | 样式表里存在 `prefers-reduced-motion` 媒体查询，**并且**模拟成 `reduce` 后没有任何元素还在动画/过渡（`animation-name`、`transition-duration` 逐元素查） | — |
| `font-size` | 没有小于 **11px** 的文字 | SVG 文字按渲染高度算，不参与这一条 |
| `narrow-drawer` | 1024/768/960/390 下 `/p/{id}/requests` 点「详情」后抽屉 `width > 0` 且 `visibility != hidden`；遮罩、Esc、关闭按钮都能关；关闭后焦点回到触发行/按钮；1440 下 `.side` 不是 `fixed`、无遮罩、无关闭按钮 | 抽屉宽 = `min(420px, 92vw)`，容差 ±2px |
| `nav-layer` | 全局页（6 页 + 模型/资源分区子页，顺序按 GLOBAL_LABELS 单调递增校验）的左栏里没有项目内七项；项目页（7 页）的左栏里没有插件/资源/模型/知识中心/系统设置（页面名与功能名都查），顶栏有「← 项目管理」；`/projects` 与 `/p/{id}/scope` 正文都不出现「授权」二字 | 读的是真实 DOM 的 `textContent`，不是源码 |
| `vertical-fill` | 2560×1528 与 1920×1080 下，每页的 `.rail` / `.main` / `.side` 里**最低的有边框/非页面底色面板**底边必须满足 `innerHeight - bottom ≤ 60`；`lastTextGap`（最后一处带文字元素的底边）同时输出，但只作报告，不硬断言 | 三列分别量，取最低面板的最大 gap；拉伸的包裹层不算面板；空页与数据页的 text gap 天然不同 |
| `real-data` 里的字典页 | `/kb/dictionary` 是唯一有第二层的书架：值表每一行必须与 `/api/kb/values` 逐行一致（含顺序）、状态行必须写出「全份 N」、第三列表头必须是「值数」而不是「风险」、字典必须默认选中第一行（否则值面板永远空着）。审计启动时会先铺一份字典条目与值文件、并**真的走一遍** `/api/kb/dict/preview` → `/api/kb/dict/import`，所以「值表是空的」是失败而不是「空库的合理结果」 | 这条能抓到的最典型故障：值其实没显示出来、只显示了一个文件名 |
| `real-data` | 模型页中间栏是 `capability.Tools()` 的五个点分工具名、右边是 `model_config`/`model_audit` 的真实状态与 schema；知识中心分两层各查各的（`/kb/evasion` 另有一条：两个必填字段显示成中文标签、且**草稿默认不进检索**、切到「全部状态」才出场）：`/kb` 总览查左栏六个书架的计数、六张书架卡与「最近更新」（都对着 `/api/kb/summary` 与 `/api/kb/entries` 核）、右栏「知识库状态」、以及总览页不该有列表/搜索框；`/kb/<kind>` 书架查与接口逐行一致的列表、「显示 N / 共 M 条（本库）」状态行、当前书架在左栏被标成 `aria-current`、以及逐文件列出的坏条目提示；插件页显示真实表与缺失表；项目页是 Yakit 式抬头（项目管理 + 共 N 个 + 搜索）、四个操作块（只有新建项目可用，其余三个 disabled + aria-disabled）、6 列表格（项目/项目背景/存储路径/占用大小/最近活动/操作）；**存储路径可见文本可单行中间省略，但 title 必须等于 API `db_path` 全串**，悬停/聚焦的浮层文本也必须等于全串，点击路径必须发 **POST** `/api/projects/{id}/reveal`、带 `application/json` 与 `{}` body（审计用 Fetch 拦截 fulfill，绝不真起 Explorer；404/501 文案分别可读）；**项目背景列实际宽度 ≥150px、两行截断、非空文本 ≥4 字**；**删除必须是居中模态框**（覆盖层 + dialog、输入项目名逐字启用确定、Esc/遮罩关闭、焦点回触发按钮、背景 body overflow hidden、提交中锁住、失败留在框内并显示后端原文）；**编辑也走同一套模态壳**（名称/备注预填、只有两个输入框、名称未改允许保存、Esc/遮罩关闭回焦、按钮各半、409/400 文案、失败留框、成功只更新该行）；**新建也走同一套模态壳**（只有名称/备注两个输入、空名称禁用创建、POST 只发 name/notes、409 留框、201 只加新行）；大小是格式化数字，操作有编辑/删除/进入，**没有「汇总」区块**，运行时只留在左栏底部；404 与两个左栏底栏有真实计数、schema v2、构建版本、数据目录 | 工具名必须带点（`ingest.request`），写成下划线会红；0 行必须伴随「未建」，不能写成「0 条记录」；项目页另有操作块无动作、搜索/排序、项目编辑模态（含 409 与 200 拦截）、删除模态/失败态独立检查，摆设会红 |

两条**刻意的豁免**（都是"量不了"，不是"不合格"）：

- **渐变字**（`background-clip: text` + `color: transparent`）：`<b>Vuln-Harvest</b>` 那种。
  浏览器算出来的 `color` 是透明的，真实亮度由背景渐变决定，量不出来 —— 硬量只会得到 1.04
  这种假阳性。它们会出现在 JSON 的 `diagnostics.gradientTextSkipped[]` 里，看得见、不隐藏。
- **视觉隐藏元素**（rect ≤ 2×2，例如 `.sr-only`）：本来就不显示，不存在可读性问题。把它们
  算成违规只会逼人删掉无障碍标签。

### 输出（JSON）

顶层：`ok`、`target{browser,commit,viewport,baseUrl}`、`thresholds`、
`summary{pages,states,violations,byType}`、`pages[]`（每页：`checkedTextElements`、
`minFontSize`、`alignment{landmarks,spread}`、`paddingSymmetry`、`horizontalScroll`、
`reducedMotion`、`violations[]`、`counts`）、`narrowDrawer[]`（每个宽度：`viewportWidth`、
`want`、`after.width/visibility/open/scrimVisible/closeVisible`、`closedByScrim`、
`focusByScrim`、`closedByEsc`、`focusByEsc`、`closedByButton`、`focusByButton`、`ok`）、
`verticalFill[]`（每个视口 × 页面：三列的 `lastTextGap` / `lowestPanelGap` / 元素信息、
`lowestPanelGap` 的最坏列、`lastTextGap` 的最坏列、`ok`）、
`realData[]`（`models`、`models-rail-foot`、`kb`、`plugins`、`projects`、`not-found`、
`project-rail-foot` 的 `ok` 与实测文本）、
`violations[]`（平铺，带 `page`/`state`）、`diagnostics`。每条违规都有 `type / selector /
text / why`，对比度还带 `ratio / need / fontSize / color / backdrop` —— 够直接改 CSS，不用再猜。

### 反向验证（门禁自己也要被验）

```powershell
# 1) 把 --ink-4 改回旧的 2.17:1 值
#    (app.css 里 --ink-4: #8779a4; → #4e4468;)
node scripts/ui-audit.mjs --quiet   # → exit 1，206 条 contrast，最差 2.17:1
# 2) 改回来
node scripts/ui-audit.mjs --quiet   # → exit 0，0 违规
```

另外做过一次性注入：`.tablewrap` 改回 `border`（→ `alignment`）、删掉
`@media (prefers-reduced-motion)`（→ `reduced-motion`）、`.detail-sub` 改 9px
（→ `font-size`）、给 `.sec-h .r` 加 `max-width:60px;overflow:hidden`（→ `clipping`）。
一次跑出 35 条违规、四类全中，脚本 exit 1。**没做过注入的检查等于没检查。**

大屏填充也做过同一种注入：给概览页右栏临时加
`body[data-page="overview"] .side > .panel { flex: 0 0 auto; }`（面板不再拉伸），重跑门禁：

```text
ok false  violations 2  byType {"vertical-fill":2}
overview vertical-2560  .side  lowestPanelGap 890.8
overview vertical-1920  .side  lowestPanelGap 442.8
```

恢复后 `vertical-fill: 0`、`vertical fill 2560x1528: lowestPanel max=57.9px`、exit 0。它证明
这条检查抓的是**面板边框有没有到底**，不是只看某个被拉伸的包裹层。旧的"只量最后一个子
元素"判据也是在同一轮里被这个注入证伪的（子元素贴底、文字仍在顶部）。

### 已知限制（写清楚，别当已经覆盖）

- 主测量是 **1440×900**；窄屏只测项目内请求记录页（`/p/{id}/requests`）详情抽屉的交互
  （1024/768/960/390），不逐页量对比度/对齐；1360/1180/900 的其它断点仍靠 CSS 静态存在，
  没有逐档全量测量。大屏只测 **2560×1528 / 1920×1080** 的纵向填充，不逐页量那张尺寸下的
  对比度/对齐；1600 只是空态三栏的断点，没有单独量。
- `vertical-fill` 的硬判据是**最低的有边框/非页面底色面板**是否落到视口底（≤60px）；
  `lastTextGap` 只是报告项，空态页的文字天然聚集在顶部，不能用它硬卡。它证明"边框包住
  了这块地"，不证明"文字铺满了这块地"。
- 背景 **渐变/图片**不作采样：元素身后只有 `background-color` 被合成，`background-image`
  上的文字按底色估算（本项目的渐变都叠在实色之上，误差可控）。
- `<iframe>` 里的文档（报告预览）不测：那是另一个文档，且 `sandbox=""`。
- 字体度量依赖系统字体栈，跨机器像素值可能差 1px；对齐容差 0.5px 是按同一台机器定的。
- 不做截图比对；除窄屏详情抽屉、空态页真数据与左栏底栏计数外，不测交互逻辑（那是 Go 测试与手工验收的事）。

### 加一页/加一个状态

在 `scripts/ui-audit.mjs` 的 `buildPages(projectId)` 里加一条（`path` 必填；项目内页用
`'/p/' + projectId + '/…'`；懒渲染的页面加 `states[]`，
`actions` 是一段在页面里跑的 async 表达式）；要新的左侧对齐基准，改
`scripts/ui-audit-probe.js` 里的 `landmarkSelectors`。别把阈值写进 probe —— 阈值只在
`ui-audit.mjs` 顶部的 `THRESHOLDS` 里维护一份。
