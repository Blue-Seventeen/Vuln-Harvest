# 并行前端开发与共享环境

> 状态：现行约定（2026-11-25 起）。适用于所有前端模块会话（字典 / 流程 / 资产，以及后续模块）。
> 目标：**三个模块同时改，不互相挡；所有改动实时出现在同一个环境里；合并时只加文件，不打架。**

---

## 0. 一句话结论

**一个工作树 + 按文件分所有权 + 一个共享环境。**

不是每个 Agent 一个 worktree：worktree 的隔离换来的是"我改的别人看不见"，而用户要的正是"我改的立刻能看见、整体进度能把握"。真正的隔离靠**文件所有权**，不靠目录复制。

---

## 1. 为什么之前会"文件别人在改，我不能改"

因为界面是**单文件巨石**：

- `static/app.js` 6,581 行，所有页面的逻辑都在里面；
- `static/app.css` 4,459 行，所有页面的样式都在里面；
- 每张页面都只加载这两个文件。

三个模块哪怕改的是三张不同的页面，也都在改同一个 `app.js` / `app.css`——Git 只能看到"同一个文件被三个人改"，看不到"改的是三个不同的模块"。这不是 Agent 胆小，是结构没有给出可分割的边界。

**修法**：把"模块独有的东西"从共享文件里拿出来，一个模块一对文件：

```
internal/httpapi/static/
  app.css                 共享壳与设计系统（集成者唯一写）
  app.js                  共享设施 + 旧页面实现（集成者唯一写）
  module-dict.js/.css     字典库（字典库 - 负责人唯一写）
  module-playbook.js/.css 流程库（流程库 - 负责人唯一写）
  module-assets.js/.css   资产视图（资产视图 - 负责人唯一写）
  asset-levels.js/.css    资产层级图组件（资产会话唯一写）
```

模块脚本在 `app.js` 之后加载，通过 `window.VHK.registerModule({...})` 注册；`app.js` 在跑完自己的页面 boot 后，按页面/书架调用模块的 `setup()`。**模块不需要改 app.js 就能挂上去。**

---

## 2. 文件所有权（硬规则）

| 文件 | 谁可以写 | 说明 |
|---|---|---|
| `internal/httpapi/static/app.js` | **只有集成者（lead）** | 共享设施、导航、legacy 页面实现。模块要加能力走 `window.VHK`，不要改这里 |
| `internal/httpapi/static/app.css` | **只有集成者（lead）** | 设计令牌、壳、通用表格/按钮/徽章。模块私有样式放自己的 CSS |
| `internal/httpapi/pages.go`、`server.go` | **只有集成者** | 路由与 API 装配 |
| `scripts/ui-audit.mjs` | **只有集成者** | 门禁是共用的；模块要加检查，先和集成者说，由集成者加到对应页面段 |
| `module-dict.js` / `module-dict.css` | 字典库 - 负责人 | 字典页的新面板、新交互、字典专属样式 |
| `module-playbook.js` / `module-playbook.css` | 流程库 - 负责人 | 概览 / 思路 / 编排三个 tab、两种渲染 |
| `module-assets.js` / `module-assets.css`、`asset-levels.js` / `.css` | 资产视图 - 负责人 | 资产页与层级图 |
| `scripts/dev-seed.mjs` | **只有集成者** | 共享数据种子；模块要加自己的样例数据，先提给集成者 |
| `docs/dev/parallel-development.md` | **只有集成者** | 本约定本身 |

**判据**：如果你要改的文件不在"你的模块"那一行，先停下来问集成者，不要直接改。共享文件上的一个像素级改动，会让另外两个会话的 diff 全部变脏。

---

## 3. 模块合同

### 3.1 注册

模块 JS 必须是 IIFE，并且调用 `window.VHK.registerModule`：

```js
(function () {
  window.VHK.registerModule({
    name: 'dict',            // 出错时页面上会显示这个名字
    page: 'kb',              // body[data-page]
    shelf: 'dictionary',     // 可选；/kb 的某个书架专用
    async setup(ctx) {
      const { $, el, getJSON, setStatus } = ctx.vhk;
      // 在这里做增量：旧页面已经画完骨架与基础数据
    }
  });
})();
```

- `setup` 在 `app.js` 的 `bootX()` **之后**运行；新页面（没有 legacy boot）也会运行。
- 一个模块抛错不会拖垮其他模块，但错误会以 `notice is-error` 出现在页面顶部——**不许静默失败**。
- 模块的 `name` 是代码标识（`dict` / `playbook` / `assets`）；对外汇报与工单里用会话名\n  （字典库 / 流程库 / 资产视图），两者不要混着叫。

### 3.2 可用的共享设施

`window.VHK` 暴露（见 `app.js` 末尾的 `Object.assign`）：

```
$  el  clear  setStatus  setText  describeList  emptyRow
severityKey  severityBadge  sevLed  positionOf  kvGrid
runtimePairs  fillRuntime  telItem  isoMinute  localClock  hhmmAdd
getJSON  postJSON  writeJSON  patchJSON  deleteJSON  copyText  loadMeta
projectPath  pageHref  apiQuery  queryParam  navigate  inProject  projectsPage
kbShelf  kbShelfLabel  projectId
```

**只用这些**。直接摸 `app.js` 里没暴露的变量，等于把内部结构变成公共 API，下一次重构就会悄悄打断别人。

### 3.3 三条不可协商的纪律

1. **只用 `textContent` 写文本**，任何地方都不许 `innerHTML / outerHTML / insertAdjacentHTML`。
   页面上的每个值都可能来自被扫目标。静态守卫会扫 `module-*.js`。
2. **每个 `fetch` 都在 `try/catch` 里，并先看 `res.ok`**。守卫会扫每个调用点。
3. **不启动自己的服务**。共享环境由 `scripts/dev-env.ps1` 管理，见下。

### 3.4 CSS

- 模块私有规则只写进自己的 `module-*.css`；
- 共享令牌（`--amber`、`--teal`、间距、字体）在 `app.css` 的 `:root`，只读；
- 需要新增共享样式（例如一个新的通用按钮态）→ 找集成者加，不要复制一份到模块 CSS。复制会让两套规则同时命中同一个类名，以后一定是"改了这个那个生效"。

---

## 4. 共享环境（一个端口、一个数据目录、一个进程）

### 4.1 地址与状态

- **URL：http://127.0.0.1:18080**（默认端口；`scripts/dev-env.ps1` 固定使用）
- 数据目录：`.dev-env/data`（git-ignored，和你的 `data/` 真库完全分开）
- 进程：`.dev-env/vhk.exe`，由 WMI 拉起，不随启动它的会话退出
- 日志：`.dev-env/serve.log`

### 4.2 唯一入口

```powershell
pwsh -File scripts/dev-env.ps1 status    # 看端口、进程、数据计数
pwsh -File scripts/dev-env.ps1 start     # 已在跑就复用；没跑就 build + 起 + 铺种子
pwsh -File scripts/dev-env.ps1 restart   # 改了 Go 代码之后用（会重新 build）
pwsh -File scripts/dev-env.ps1 stop
```

`start` 的行为是机械的：

1. 如果 18080 上已经是**我们的** `.dev-env` 实例 → 直接复用，打印 URL，不新起；
2. 如果 18080 被别的进程占着 → 拒绝，**不碰那个进程**；
3. 没占用 → 按需 build，WMI 拉起 `vhk serve -dev-static`，等就绪，跑种子，打印 URL。

**所有会话都用这一条命令**。不要 `go run ./cmd/vhk serve`，不要 `start.ps1`，不要 `demo.ps1 start`——那三个会各自起一个环境，正是要消灭的现象。

### 4.3 为什么改静态文件能实时看到

`-dev-static internal\httpapi\static` 让服务每次请求从磁盘读 CSS/JS/HTML，所以：

- 改 CSS / JS / HTML → **浏览器刷新即可**，不用重启、不用重新 build；
- 改 Go 代码 / 新增静态文件 → `dev-env.ps1 restart`（会重新 build，把新文件嵌进二进制）；
- 新增静态文件**必须重启一次**：`-dev-static` 的可见文件清单仍以内嵌那份为准（这是有意的封闭集合，防止磁盘上多一个文件就多一个端点）。

### 4.4 种子数据（所有页面都有真数据）

`start` 会自动跑 `scripts/dev-seed.mjs`，它铺：

| 数据 | 内容 | 哪个模块会用到 |
|---|---|---|
| 项目 | 默认项目（第一次启动自动建） | 全部项目内页 |
| 请求与发现 | 4 条不同主机/状态的请求，secret 分析器产出发现 | 请求记录 / 漏洞发现 / 概览 / 报告 |
| 知识条目 | 指纹 1、漏洞 1、对抗 2（active + draft）、流程 2（理论 + 编排） | 知识中心五个书架 |
| 字典 | 两份值文件（路径类 + 凭据类），含 `admin` / `123456` / `/admin` 等 | 字典库 |

幂等：重复 start 不会复制请求、不会覆盖已有条目、字典按文件哈希判重。想强制重导请求：`node scripts/dev-seed.mjs --force`。

### 4.5 环境出问题时的顺序

1. `dev-env.ps1 status` 看是不是"不是我们的实例"；
2. `dev-env.ps1 restart`；
3. 还不行 → 看 `.dev-env/serve.log` 最后 30 行；
4. 仍不行 → 告诉集成者，**不要自己换端口另起一个**。

---

## 5. 并行工作的日常流程

### 5.1 开始一个模块任务

1. `git -C <repo> status --short` 看清楚当前工作区（别把别人的改动当成你的）；
2. `pwsh -File scripts/dev-env.ps1 start`，确认 URL 能开；
3. 打开你的页面（字典库：`/kb/dictionary`；流程库：`/kb/playbook`；资产视图：`/p/1/recon`）；
4. 只改你的 `module-*.js` / `module-*.css`（资产另含 `asset-levels.*`）。

### 5.2 提交（每个会话只提交自己的文件）

所有会话共用**同一个工作区、同一个 Git 索引**，所以提交必须带路径限定：

```powershell
# 只提交你自己的两个文件；别的会话已暂存的内容不会被卷进来，也不会被清掉
git commit -F <UTF-8 无 BOM 的提交信息文件> -- internal/httpapi/static/module-dict.js internal/httpapi/static/module-dict.css
```

- **禁止 `git add -A` / `git add .`**：会把别人的半成品一起卷进你的提交；
- **禁止裸 `git commit`**（不带 `-- <paths>`）：共享索引里可能有别人暂存的改动，
  裸提交会把它们一起提交；
- `git commit -- <paths>` 只提交列出的路径，**其他会话的暂存内容原样保留**（已实测：
  别人 staged 的 `b.txt` 在 A 提交 `a.txt` 后仍在暂存区）；
- 提交信息用 `feat(dict-ui): ...` / `feat(playbook-ui): ...` / `feat(assets-ui): ...`；\n  这里的 scope 是代码模块名，叙述里仍用会话名；
- 提交前跑 `go test ./internal/httpapi -count=1`（静态守卫会扫你的模块文件）；
- 两个会话同时提交会撞 `.git/index.lock`——那是**显式失败**（重试即可），不是数据损坏。

### 5.3 合并（模块完成时）

因为每个模块是独立文件，合并是**加文件**，不是改同一个文件：

1. 模块会话说"完成"，集成者看 diff、跑 `go test ./...`、跑 `ui-audit`；
2. 集成者把模块文件合入 `main`；
3. 如果模块要接管 legacy 页面的一整块，集成者再删 `app.js` 里对应的旧分支——**这一步只由集成者做**。

---

## 6. 新增一个模块（模板）

1. 建 `module-<name>.js` + `module-<name>.css`（一对，缺一个静态守卫会红）；
2. 在目标页面 `<head>` 加 `<link rel="stylesheet" href="/static/module-<name>.css">`；
3. 在 `app.js` 之后加 `<script src="/static/module-<name>.js" defer></script>`；
4. 模块 JS 里 `window.VHK.registerModule({ name, page, shelf?, setup })`；
5. `dev-env.ps1 restart`（新文件要重新 embed）；
6. 页面上验证：模块没注册时页面照常，注册后增量出现；模块抛错时页面顶部有红条。

> 页面的 `<script>` 顺序是：`app.js` 先，模块后。模块依赖 `window.VHK` 已经存在。

---

## 7. 现有 app.js 的分段与迁移顺序

`app.js` 仍是单文件，但内部已经按页面分段（行号会漂，按段名找）。**迁移是集成者的活**，
一次搬一个模块，搬完删旧段；模块会话不等迁移，新功能直接写自己的模块文件。

模块可以声明 `ownsPage: true` 表示「这一页整个由我画」，此时 app.js 的 `PAGES` 里不再留
legacy 项。搬一个模块就搬彻底，不留一半在 app.js 里——留一半的结果是同一个页面的逻辑
分散在两个文件，谁都不敢动。

| app.js 段 | 现在的行数量级 | 目标模块 | 状态 |
|---|---|---|---|
| 页面清单 / 项目上下文 / 小工具 / 时间 / 网络 / 共用数据 | ~800 | **不迁**（共享设施，`window.VHK`） | — |
| 顶部框架（左栏、顶栏、状态栏） | ~330 | **不迁**（共享壳） | — |
| 页面：资产视图 + 层级链 + 端点工具（JS） | 235 | `module-assets.js` | ✅ 已搬（`f6aa288`，像素零变化） |
| 资产视图的页面级 CSS（页签 / 层级树 / 卡片墙 / 明细表高危格） | 178 | `module-assets.css` | ✅ 已搬（`97030ba`，27 条规则 / 94 条声明；判据是规则清点不是截图，见 §7.1） |
| 资产：层级图 | 1,078 | `asset-levels.js` | ✅ 早已独立 |
| 页面：知识中心 + 字典的值（第二层） | ~1,750 | `module-dict.js`（字典书架部分）；其余书架留共享 | ⬜ 待搬（最大一块） |
| 字典库的模块页签与工具面板 | ~760 | `module-dict.js` | ⬜ 待搬（可与上一步合并） |
| 流程库列表层 | 692 | `module-playbook.js` | ✅ 已独立。⚠ `bootKb` 里 **仍必须保留** 流程书架的可见性分支——它是 `#kb-playbook-panel` 唯一的 un-hide 来源，删了页面白屏 |
| 页面：请求记录 / 漏洞发现 / 报告导出 / 项目概览 / 操作中枢 / 目标范围 / 项目管理 | ~1,600 | 暂不迁（没有并行会话） | — |
| 插件 / 系统设置 / 资源中心 / 模型管理（诚实页） | ~240 | 暂不迁 | — |

**迁移判据**（`f6aa288` 已按此执行，后面每一刀照做）：
1. 搬之前先 `grep` 整段的外部引用：**所有引用都必须落在段内或待改的那一行**，否则不能连根搬；
2. `node --check` 两个文件；`.js` 必须是 UTF-8 无 BOM + LF（用 `WriteAllLines` 会按 CRLF 重排整个文件）；
3. `go test ./internal/httpapi -count=1` 全绿；
4. **像素对比**：搬前后各截一次（至少覆盖该模块所有视图 + 一个未受影响的对照页），
   字节哈希必须一致；含时间元素的页面要连拍两次确认它自己就不稳定，别把它的抖动当成回归；
5. `scripts/ui-audit.ps1` 真实退出码 0；
6. 单独提交 `refactor(...)`，不要和新功能混。

一次只搬一段，搬完立刻提交。

### 7.1 搬迁记录（含被审计纠正的地方）

| 提交 | 内容 | 审计结论 | 需要知道的事 |
|---|---|---|---|
| `f6aa288` | 资产视图整页搬进 `module-assets.js` + `ownsPage` 机制 | **纯移动成立**：10 个函数里 8 个逐字相同，另 2 个各差 1 行；四视图 PNG 逐字节相同 | ⚠ **两处与提交信息不符，如实记录在此**（见下） |
| `97030ba` | 资产视图的页面级 CSS 搬进 `module-assets.css` | **纯移动成立**：27 条规则 / 94 条声明；四视图 + 对照页 PNG 逐字节相同 | 见 §7.3——**这一刀的验收判据不能是截图** |
| `1aef89a` | 补 `ownsPage` 零认领白屏、`PAGES` 共存守卫、`registerModule` 三校验、删死 `copyText`、两条机械守卫 | 补上了 `f6aa288` 遗留的错误路径回归 | — |

**`f6aa288` 提交信息里两处不准确（审计发现，代码没问题，是描述问题）：**

1. 信息写了「函数体逐字未改」，实际 `assetView` 与 `bootRecon` **各有 1 行**适配：`assetView()` → `assetView(queryParam)`，
   因为 `queryParam` 从全局改为由 `vhk` 注入。不是逻辑改动，但"逐字未改"这个说法不成立。
   正确表述应是「除 2 行 `queryParam` 注入适配外逐字未改」。
2. 信息没提**全局面变化**：`bootRecon` / `assetView` / `renderAsset*` / `assetEndpointLabel` 从经典脚本的
   全局函数变成模块内函数（`typeof window.bootRecon` 由 `function` 变 `undefined`）。仓库内无生产引用，
   页面不受影响，但严格说不是"零行为变化"。

**为什么要记录这种事**：本项目已有过一次"提交信息里的声称与事实不符"（`81011b1` 声称补了门禁而当时没补）。
审计的价值有一半就在于抓这种自述与事实的偏差——**自述不是证据，`git show` 才是**。

### 7.2 一条必须知道的机制弱点

`const { setStatus, getJSON } = vhk` 这种解构**没有运行时强制力**。审计实测：把 `setStatus` 从解构里删掉，
页面照常工作——因为 app.js 是经典脚本，顶层函数仍在全局，裸调用会静默回退。
所以"只依赖 VHK"以前是靠自觉。现在由 `TestModuleFilesDoNotUseBareShellIdentifiers` 兜住：
漏掉解构项后裸调用会立刻让测试变红（审计在 HEAD 上实测过，报 `module-assets.js:45/66/92 裸调用 setStatus()`）。

**搬迁后必跑**：`go test ./internal/httpapi -run 'TestModuleFilesDoNotUseBareShellIdentifiers|TestNoDuplicateTopLevelDeclarations'`

### 7.3 CSS 搬迁：截图只能证明"没搬坏"，证明不了"搬了"

`97030ba` 那一刀得出的教训，**以后所有 CSS 搬迁都适用**。

因为 `app.css` 在 recon 页上也照样加载，所以下面**四种情况截图逐字节完全相同**：

1. 只搬了一半（没搬的仍由 app.css 生效）；
2. 一条都没搬；
3. 复制进模块文件了，但忘了从 app.css 删（两份同值规则并存）；
4. 顺手把通用规则（`.main > section[hidden]`）也搬走了。

也就是说：**像素对比只能证明"没弄坏"，永远证明不了"搬成功了"。**
唯一的判据是**规则清点**：

```powershell
# app.css 里这些必须 0 命中
Select-String internal\httpapi\static\app.css -Pattern '\.asset-|\.view-tab|\.cards\s*\{|is-high'
# 模块文件里必须正好是预期条数（剥注释后数 { 和 ;）
```

还有一个**任何门禁都测不到的**坑：`.view-tab:hover` 与 `.view-tab.is-on` 同特异度、都声明
`color`/`border-color`，靠声明顺序决定谁赢。顺序一翻，鼠标悬停当前页签会从琥珀变灰蓝——
`ui-audit` 不测 hover，截图不拍 hover。**所以搬 CSS 块必须原序整段复制，不许重排、不许"按状态类放最后"归类。**

### 7.4 搬完之后仍然改不了的部分，要如实说

`module-assets.css` 现在有 27 条规则，资产会话能改的是**四个视图各自的细节**（页签、层级树、
卡片墙、明细表高危格）。但"这一页的长相"——外壳、工具条、区块头、面板与四角括号、表格字距、
徽标、链接按钮、状态行、右栏层级链——仍全部在 `app.css`，仍然只有集成者能改。

**不要把这一刀说成"资产会话能独立改外观了"**，那是不成立的。要让共享语汇也能改，只有两条路：

1. 用 `body[data-page="recon"]` 把共享规则收进模块——**会改特异度、必然动像素**，走 AGENTS.md §0 的用户批准流程；
2. 承认"面板 / 表格 / 徽标 / 按钮是共享语汇，谁都不许单独改"，写进契约。

**建议走 2**，它更便宜，也和用户"字典 + 资产不能随便改"的约束一致。

---

## 8. 与门禁的关系

- `go test ./internal/httpapi` 的静态守卫会扫**所有** `module-*.js`：
  - `TestEveryFetchIsGuarded`：每个 fetch 调用点必须在 try/catch；
  - `TestPagesWriteTextNotHTML`：不许 innerHTML/outerHTML/insertAdjacentHTML；
  - `TestModuleAssetsComeInPairsAndRegister`：JS/CSS 成对、必须 `registerModule`、必须写所有者。
- `ui-audit` 仍按页面量对比度/对齐/截断；模块新增的 DOM 会被一起量到。UI 改完至少跑一次 `scripts/ui-audit.ps1`（约 150–200 秒）。
- 门禁红的时候先判断"红的是什么"：源码形状问题改模块；共享样式问题找集成者。

---

## 9. 一页速查

| 我要做的事 | 正确动作 |
|---|---|
| 改字典页的一个按钮 | 改 `module-dict.js` / `.css` |
| 改共享表格行高 | 找集成者改 `app.css` |
| 加一个新的 API 调用 | 用 `VHK.getJSON` / `postJSON`，写在模块里 |
| 起环境 | `scripts/dev-env.ps1 start`（复用已运行的） |
| 改完 CSS 看效果 | 浏览器刷新 |
| 改了 Go | `scripts/dev-env.ps1 restart` |
| 提交 | `git add` 只加自己的模块文件 |
| 发现 18080 被占 | `dev-env.ps1 status`；不是我们的就报告，不要另起 |
