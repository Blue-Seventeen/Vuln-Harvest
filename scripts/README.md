# scripts/ —— 仓库自带的机械检查

目前只有一个：界面门禁 `ui-audit`。它是**唯一需要真浏览器**的检查，其余界面守卫都是
Go 测试里不碰浏览器的静态断言（见根 README 的「测试」一节）。

---

## ui-audit：界面门禁

用 CDP 驱动真 Edge/Chrome，在 **1440×900** 下把十三张页面逐页量一遍：四个全局页、六个项目内页
（`/p/{id}/requests` 多量两个状态）、一页说明与两种 404（不存在的页面 / 不存在的项目）。另外在
**1024×900 / 768×900 / 960×900 / 390×844** 下验请求详情抽屉（打开宽度、遮罩/Esc/关闭按钮、
焦点回归、1440 常驻），并在真实 DOM 上验**左栏的两层**（全局页里没有项目内六项、项目页里没有
插件/模型/知识中心）。结果以 **JSON 打到 stdout**，有违规则 **exit 1**。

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

一次完整跑约 **60–90 秒**（构建 + 12 页 + 13 个状态 + 动效降级那一遍 + 四个窄屏宽度）。

### 退出码

| 码 | 含义 | CI 怎么处理 |
|---|---|---|
| **0** | 通过：0 违规 | 放行 |
| **1** | 有违规：对比度 / 截断 / 左边缘对齐 / 横向滚动 / 动效降级 / 字号 / 窄屏抽屉 之一不达标。stdout 的 JSON 里 `violations[]` 逐条给了页面、选择器、实测值与阈值 | 拦 |
| **2** | 前置条件不满足：没有 `go`、`go build` 失败、找不到浏览器、`vhk serve` 没起来、没有 node（`.ps1` 包装层） | 拦（这是"没测成"，不是"没问题"） |
| **3** | 测量没跑完：超时（默认 240s 看门狗）或内部错误 | 拦，**不许当成通过** |

stdout 永远只有一份 JSON 文档；人读的摘要走 stderr（`--quiet` 可关）。想在管道里只看结论：

```powershell
node scripts/ui-audit.mjs 2>$null | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const r=JSON.parse(s);console.log(r.summary.violations, r.summary.byType)})"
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
7. 左栏两层：逐个全局页与项目页读 `document.querySelector('.rail').textContent` 与
   `.top` 的文字，断言全局页里没有项目内六项、项目页里没有插件/模型/知识中心
8. 收尾：关浏览器、杀服务（含子进程树）、删临时目录（`--keep` 保留）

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
| `nav-layer` | 全局页（4 页）的左栏里没有项目内六项，顶栏没有授权胶囊；项目页（6 页）的左栏里没有插件/模型/知识中心（页面名与功能名都查），顶栏有「← 项目管理」与一格授权读数 | 读的是真实 DOM 的 `textContent`，不是源码 |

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

### 已知限制（写清楚，别当已经覆盖）

- 主测量是 **1440×900**；窄屏只测项目内请求记录页（`/p/{id}/requests`）详情抽屉的交互
  （1024/768/960/390），不逐页量对比度/对齐；1360/1180/900 的其它断点仍靠 CSS 静态存在，
  没有逐档全量测量。
- 背景 **渐变/图片**不作采样：元素身后只有 `background-color` 被合成，`background-image`
  上的文字按底色估算（本项目的渐变都叠在实色之上，误差可控）。
- `<iframe>` 里的文档（报告预览）不测：那是另一个文档，且 `sandbox=""`。
- 字体度量依赖系统字体栈，跨机器像素值可能差 1px；对齐容差 0.5px 是按同一台机器定的。
- 不做截图比对；除窄屏详情抽屉的打开/关闭/焦点回归外，不测交互逻辑（那是 Go 测试与手工验收的事）。

### 加一页/加一个状态

在 `scripts/ui-audit.mjs` 的 `buildPages(projectId)` 里加一条（`path` 必填；项目内页用
`'/p/' + projectId + '/…'`；懒渲染的页面加 `states[]`，
`actions` 是一段在页面里跑的 async 表达式）；要新的左侧对齐基准，改
`scripts/ui-audit-probe.js` 里的 `landmarkSelectors`。别把阈值写进 probe —— 阈值只在
`ui-audit.mjs` 顶部的 `THRESHOLDS` 里维护一份。
