'use strict';
// ===========================================================================
// Vuln-Harvest 界面的全部 JS。全部页面共用这一份，页面里没有一行内联脚本。
//
// 三条规矩（都有一条测试在守）：
//   1. 只用 textContent 写文本，任何地方都不许给 innerHTML / outerHTML /
//      insertAdjacentHTML 赋值：页面上显示的每一个值（主机、路径、标题、报文原文、
//      报告正文）都可能来自被扫目标。
//   2. 每一次网络请求都包在 try/catch 里，并且先看 res.ok：一个没被 catch 的请求会让页面
//      停在上一句话上，"连接断了"与"没有数据"从此同形。
//   3. 时间与状态的**显示形态由服务端给**（*_text 字段）：状态 0 是 "—"，时间是本地时间。
//      页面只负责把它放进格子里，不自己再算一遍。
//
// 视觉上（Tactical HUD）：发光只给"活的东西"（当前导航项、运行中的 LED），
// 静态内容一律平涂。页面本身不滚动，滚动只发生在面板内部。
//
// ---------------------------------------------------------------------------
// 两层信息架构（这一版最重要的一件事）
//
// 全局（不属于任何项目）：/projects /plugins /models /kb
// 项目内（项目在 URL 里）：/p/{id}/overview /scope /recon /requests /findings /report
//
// 左栏按当前地址属于哪一层来画：全局页只有四项，项目页只有六项。工具接入（插件）/ 模型配置 /
// 知识库是**跨项目共享**的能力，只在全局区出现——项目内看不到它们是设计，不是缺陷；反过来，
// 一个在全局的人也没有"当前项目"可言，所以全局页上没有项目名，也没有批次下拉。
// ===========================================================================

// ---------------------------------------------------------------- 页面清单
// 两层导航：全局四页与项目内六页。它是导航的唯一清单（URL 与页面文件在 pages.go 里，
// 两处必须同时改；页面守卫会核对每个路径都有一张页面）。
//
// scope 是这一版的承重字段：左栏按它分组，链接按它拼前缀（项目内页 = /p/{id} + path），
// 而"渲染哪些项"由当前地址属于哪一层决定（见 renderRail）。
//
// label 一律四个汉字（架构决定）；icon 是 04 左栏图标的语义，按 09 重画成 1.5px 直角线稿。
// GLOBAL_PAGES 是全局区的五个页 + 系统设置。**顺序由用户定**（2026-11-24）：
// 项目管理 → 知识中心 → 模型管理 → 插件管理 → 资源中心 → 系统设置。
//
// 顺序不是审美：左栏是这个产品唯一一张"地图"，位置变了，别人的肌肉记忆与截图就都失效。
// 所以它写在这里一次，别处（404 页、ui-audit、守卫）都从这一份读或与它比对。
const GLOBAL_PAGES = [
  { path: '/projects', label: '项目管理', icon: 'projects', count: 'projects', scope: 'global' },
  { path: '/kb', label: '知识中心', icon: 'kb', count: 'kb', scope: 'global' },
  { path: '/models', label: '模型管理', icon: 'models', count: 'models', scope: 'global' },
  { path: '/plugins', label: '插件管理', icon: 'plugins', count: 'plugins', scope: 'global' },
  // 资源中心紧跟在插件管理之后：两者都与"外部软件能不能跑"有关，但分界不同——插件管外部软件
  // 本身，资源中心管平台自己的本地文件（运行环境、图片素材）。
  { path: '/resources', label: '资源中心', icon: 'resources', scope: 'global' },
  // 系统设置垫底：它管的是"这个工作台怎么跑"，不属于上面任何一类的日常动线。
  { path: '/settings', label: '系统设置', icon: 'settings', scope: 'global' }
];
const PROJECT_PAGES = [
  { path: '/overview', label: '项目概览', icon: 'overview', scope: 'project' },
  // 操作中枢放在概览之后：概览回答"现在是什么样"，它回答"接下来能做什么"。
  // 项目里所有能开启、能推进的动作都从这里进去（开关、地址、证书）。
  { path: '/console', label: '操作中枢', icon: 'console', scope: 'project' },
  { path: '/scope', label: '目标范围', icon: 'scope', scope: 'project' },
  // 「资产侦察」改名「资产视图」：这一页只做已有资产的汇总与多视图切换，
  // "侦察"这个词指向主动探测，那是操作中枢里的事。
  { path: '/recon', label: '资产视图', icon: 'recon', count: 'hosts', scope: 'project' },
  { path: '/requests', label: '请求记录', icon: 'requests', count: 'requests', scope: 'project' },
  { path: '/findings', label: '漏洞发现', icon: 'findings', count: 'findings', scope: 'project' },
  { path: '/report', label: '报告导出', icon: 'report', scope: 'project' }
];
// KB_SHELVES 是知识中心的五个书架：id（地址最后一段，也是条目头的 kind）、名字、这个库放什么。
//
// **技能库不在这里**：技能是 Agent 的概念（一段可被加载的指令），它在模型管理下面的 Skills。
// 知识中心只放"这是什么"的参考知识，不放"下一步怎么做"的指令——两件事混在一个库里，
// "只读参考、不执行"那条边界就说不清了。
//
// **工具库也不在这里**（2026-11-25 用户拍板）：它装的是自写 POC / EXP / 脚本，那是**文件本体**，
// 而知识库的一条知识被强制成 `entries/<kind>/<slug>.md`，存不了文件。所以它搬去了
// 资源中心 →「附件资源」（RESOURCE_SECTIONS）。判据是存储形状，不是用途。
//
// 对抗库排在漏洞库之后：它回答"我卡住了、什么在拦我"，紧挨着"这个洞怎么验"才找得到。
// 用数组而不是 { path: ... } 对象：static_pages_test.go 从 app.js 源码里解导航清单
// （六个全局页 + 七个项目页），书架是全局页内部的一层，不该被算成第六个全局页面。
const KB_SHELVES = [
  ['dictionary', '字典库', '路径、账号、目录名这类"要多、要全"的清单。一条知识 = 一份值列表 + 它的来源与编码。'],
  ['fingerprint', '指纹库', '怎么认出一个产品：响应头、标题、favicon、以及从哪个字段里抽版本号。'],
  ['vulnerability', '漏洞库', '某类漏洞怎么验、某个产品哪个版本有洞；PoC / EXP / 脚本只是被引用的资源。'],
  ['evasion', '对抗库', '什么在拦我、它的盲区在哪：WAF 规则、过滤器、语言与数据库的解析差异。常规手段测不动时先看这里。'],
  ['playbook', '流程库', '从授权到报告的路子图：有哪些节点、按什么顺序、在哪一步回头。']
];

// MODEL_SECTIONS 是模型管理下面的四个分区，形状与 KB_SHELVES 完全一样：四个地址共用一个
// models.html，由地址决定"我在哪一段"。
//
// 第四项叫「模型接入」而不是「模型管理」：父级已经叫模型管理，重名会让人分不清"哪一层在说
// 配置"。四个名字都是四个汉字，与左栏的约定一致。
const MODEL_SECTIONS = [
  ['presets', 'Agent 预设', '一个 Agent 由什么组成：提示词、能用的工具子集、绑定的技能。'],
  ['mcp', 'MCP 管理', '本机接了哪些 MCP 服务、各自暴露哪些工具。'],
  ['skills', 'Skills 管理', '可被 Agent 加载的 SKILL.md：名字、说明、什么时候用。'],
  ['providers', '模型接入', 'provider、模型名与凭据。']
];

// RESOURCE_SECTIONS 是资源中心下面的三个分区，形状与 KB_SHELVES / MODEL_SECTIONS 完全一样：
// 三个地址共用一个 resources.html，由地址决定"我在哪一段"。
//
// **它与插件管理的分界**（2026-11-24 用户拍板）：插件管外部软件（把 sqlmap / AWVS / BurpSuite /
// Goby 这些成熟外部工具当插件集合进来、调用、取回结果），资源中心管平台自己的数据。
//
// **三个分区性质不同，页面必须各自声明**（2026-11-25）：运行环境是指针式依赖（只能登记，不拥有
// 内容），附件资源是自有可执行资产（可增删改），图片素材是惰性素材（可增删改）。不写清这三行
// 的差别，资源中心会退化成一个"杂项"页。
const RESOURCE_SECTIONS = [
  ['runtimes', '运行环境', '便携的 Python / Java / C++：解释器、虚拟机、编译器落在本地哪个目录。'],
  // 「附件资源」是从知识中心搬过来的工具库（2026-11-25）。它装的不是"脚本"这一种东西，而是
  // **任何作为附件被引用的文件本体**：自写 POC / EXP / 脚本、字典变型用的脚本、分析脚本。所以
  // 名字取内容的上位词，而不是列举内容——列举的名字每加一种东西就要改一次。
  ['attachments', '附件资源', '我们自己的文件本体：自写 POC / EXP / 脚本，以及字典变型、分析等地方引用的脚本。'],
  ['assets', '图片素材', '报告与文章里的配图：截图、拓扑、证明漏洞存在的画面。']
];

// SECTION_GROUPS 把"全局页 → 它的第二层"收成一张表：左栏画子项、页面决定形态，都读它。
// 上一版只有知识中心，靠一条对 /kb 的 if 特判；加第二个区时那种写法就要再加一条。
const SECTION_GROUPS = [
  { parent: '/kb', list: KB_SHELVES, current: () => kbShelf(), countPrefix: 'kb', aria: '知识中心的书架' },
  { parent: '/models', list: MODEL_SECTIONS, current: () => modelSection(), countPrefix: null, aria: '模型管理的分区' },
  { parent: '/resources', list: RESOURCE_SECTIONS, current: () => resourceSection(), countPrefix: null, aria: '资源中心的分区' }
];

// subSectionOf 回答"我在 parent 下面的哪一个子页里"（不在这一层就返回空串）。
// 知识中心与模型管理共用它：两处的第二层形状完全一样，各写一份只会漂。
function subSectionOf(parent, list) {
  const seg = here().split('/').filter((x) => x !== '');
  if (seg.length !== 2 || seg[0] !== parent) return '';
  const id = seg[1];
  return list.some((entry) => entry[0] === id) ? id : '';
}

// sectionLabel 取子页的中文名；认不出来返回空串，由调用方决定怎么显示。
function sectionLabel(list, id) {
  const entry = list.find((e) => e[0] === id);
  return entry ? entry[1] : '';
}

// kbShelf / kbShelfLabel 解析"当前在哪个书架"。只从地址读——书架是"我在哪"，不是筛选器状态。
function kbShelf() { return subSectionOf('kb', KB_SHELVES); }
function kbShelfLabel(id) { return sectionLabel(KB_SHELVES, id); }

// modelSection 同理，回答"当前在模型管理的哪一段"。
function modelSection() { return subSectionOf('models', MODEL_SECTIONS); }
function modelSectionLabel(id) { return sectionLabel(MODEL_SECTIONS, id); }

// resourceSection 同理，回答"当前在资源中心的哪一段"。
function resourceSection() { return subSectionOf('resources', RESOURCE_SECTIONS); }
function resourceSectionLabel(id) { return sectionLabel(RESOURCE_SECTIONS, id); }

// ICONS 是左栏十个图标的 path 数据：16×16 视口、fill:none、1.5px 描边、方头方角。
// 图形语义照 04（四宫格 / 滑杆 / 层叠 / 书页 / 圆弧 / 准星 / 靶环 / 列表 / 盾牌 / 下载），
// 但 04 的圆润填充风换成 09 的直线语言；颜色由 CSS 控制（青，选中琥珀）。
const ICONS = {
  projects: ['M2.5 2.5h4.6v4.6H2.5z', 'M8.9 2.5h4.6v4.6H8.9z', 'M2.5 8.9h4.6v4.6H2.5z', 'M8.9 8.9h4.6v4.6H8.9z'],
  plugins: ['M2.5 5.1h11', 'M2.5 10.9h11', 'M5.9 3.8h2.2v2.6H5.9z', 'M8.4 9.6h2.2v2.6H8.4z'],
  // 资源中心：一个带抽屉的文件柜（外框 + 两个抽屉 + 把手）。不用"硬盘"是因为它与"库表"太像。
  resources: ['M2.6 2.9h10.8v10.2H2.6z', 'M2.6 7.1h10.8', 'M6.4 5h3.2', 'M6.4 9.2h3.2'],
  // 系统设置：齿轮。齿必须是**轮廓折线**（一个 32 点的闭合多边形 + 中心孔），不能画成
// "圆 + 几根向外的短线"——16px 上 1.5px 描边会把 1.6 单位的短线整根吃掉，只剩两个同心圆，
// 读起来是靶心/准星，与项目内「目标范围」的圆+十字撞车（实测确认过，不是推测）。
  settings: ['M7.22 1.65 L8.78 1.65 L8.85 3.99 L10.23 4.56 L11.94 2.96 L13.04 4.06 '
    + 'L11.44 5.77 L12.01 7.15 L14.35 7.22 L14.35 8.78 L12.01 8.85 L11.44 10.23 '
    + 'L13.04 11.94 L11.94 13.04 L10.23 11.44 L8.85 12.01 L8.78 14.35 L7.22 14.35 '
    + 'L7.15 12.01 L5.77 11.44 L4.06 13.04 L2.96 11.94 L4.56 10.23 L3.99 8.85 '
    + 'L1.65 8.78 L1.65 7.22 L3.99 7.15 L4.56 5.77 L2.96 4.06 L4.06 2.96 '
    + 'L5.77 4.56 L7.15 3.99Z',
    'M6.20 8a1.8 1.8 0 1 0 3.60 0a1.8 1.8 0 1 0 -3.6 0Z'],
  models: ['M8 2.3 13.5 5 8 7.7 2.5 5z', 'M2.8 8 8 10.6 13.2 8', 'M2.8 11 8 13.6 13.2 11'],
  kb: ['M2.5 3.3h4.1L8 4.5v8.3l-1.4-1.2H2.5z', 'M13.5 3.3H9.4L8 4.5v8.3l1.4-1.2h4.1z'],
  overview: ['M2.6 12.4a5.4 5.4 0 0 1 10.8 0', 'M8 11.4 10.6 8.3', 'M7.3 10.7h1.4v1.4H7.3z'],
  // 操作中枢：一个终端窗口（框 + 提示符 + 一行输出）。不用滑块是因为 plugins 已经占了那个意象。
  console: ['M2.5 3.2h11v9.6h-11z', 'M5 6.2 6.8 8 5 9.8', 'M8.4 9.8h3'],
  scope: ['M8 2.8a5.2 5.2 0 1 0 0 10.4A5.2 5.2 0 0 0 8 2.8z', 'M7.2 7.2h1.6v1.6H7.2z', 'M8 1.4v1.6', 'M8 13v1.6', 'M1.4 8h1.6', 'M13 8h1.6'],
  recon: ['M8 2.6a5.4 5.4 0 1 0 0 10.8A5.4 5.4 0 0 0 8 2.6z', 'M8 5.7a2.3 2.3 0 1 0 0 4.6 2.3 2.3 0 0 0 0-4.6z', 'M8 8l3.6-3.6'],
  requests: ['M2.5 4.5h11', 'M2.5 8h11', 'M2.5 11.5h6.4'],
  findings: ['M8 2.2 13 4.2v4.2c0 3-2 5.2-5 6.2-3-1-5-3.2-5-6.2V4.2z', 'M8 5.8v2.6', 'M7.4 10.1h1.2v1.2H7.4z'],
  report: ['M8 2.5v6.9', 'M5.2 6.6 8 9.4l2.8-2.8', 'M2.5 12.6h11']
};

// 项目管理页顶部的四个操作块沿用 04 的 1.5px 直角线稿：新建=加号框、临时=闪电、
// 文件夹=折角夹、导入=向下的箭头落进托盘。
const ACTION_ICONS = {
  new: ['M3 3h10v10H3z', 'M8 5.6v4.8', 'M5.6 8h4.8'],
  temp: ['M8 2.4 13 8l-5 5.6L3 8z', 'M8 5.8v2.8', 'M7.4 9.6h1.2v1.2H7.4z'],
  folder: ['M2.4 4.2h4.2L8 6h5.6v6.8H2.4z'],
  import: ['M8 2.4v6.8', 'M5.4 6.6 8 9.2l2.6-2.6', 'M2.4 12.4h11.2v1.2H2.4z']
};

function actionIcon(name) {
  const s = svg('svg', {
    viewBox: '0 0 16 16',
    width: '18',
    height: '18',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '1.5',
    'stroke-linecap': 'butt',
    'stroke-linejoin': 'miter',
    'aria-hidden': 'true',
    focusable: 'false'
  });
  for (const d of (ACTION_ICONS[name] || [])) s.appendChild(svg('path', { d: d }));
  return s;
}

function railIcon(name) {
  const wrap = el('span', 'ic');
  const s = svg('svg', {
    viewBox: '0 0 16 16',
    width: '16',
    height: '16',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '1.5',
    'stroke-linecap': 'butt',
    'stroke-linejoin': 'miter',
    'aria-hidden': 'true',
    focusable: 'false'
  });
  for (const d of (ICONS[name] || [])) s.appendChild(svg('path', { d: d }));
  wrap.appendChild(s);
  return wrap;
}

// ---------------------------------------------------------------- 项目上下文
// 当前项目**只从地址里读**（/p/7/requests → 7），不从查询串、也不从某个下拉框的选中值读。
// 这是这一版的核心约定：URL 是"我在哪个项目里"的唯一来源，于是书签、刷新、贴给别人的链接
// 指的都是同一个东西；而一个存在 JS 变量里的"当前项目"会在换页、后退、手改地址之后与地址
// 栏说的不一样，而界面上没有任何东西会告诉你它不一致。
//
// 全局页上 PROJECT_ID 是 0（= 不在任何项目里），inProject() 因此为 false。
const PROJECT_ID = (function projectFromPath() {
  const m = /^\/p\/(\d+)(?:\/|$)/.exec(location.pathname);
  return m ? Number(m[1]) : 0;
})();

// projectsPage 判断当前是否项目管理页（/projects 或 /）。这一页的主区已经有一条汇总带，
// 左栏底栏不再重复同一组库总数（见 appendRailFoot 的注释）。
function projectsPage() {
  return !inProject() && (here() === '/projects' || here() === '/');
}

function inProject() {
  return PROJECT_ID > 0;
}

// projectPath 给项目内页加上前缀：'/requests' → '/p/7/requests'。
//
// 页面里每一个指向项目内页的地址都必须经过它——漏一个的后果是那一跳会落到 /requests，
// 而 /requests 现在 302 到项目管理（见 pages.go），于是"点一条发现跳回首页"这种看起来
// 像 bug 的东西其实是漏了前缀。
function projectPath(path) {
  return inProject() ? '/p/' + PROJECT_ID + path : path;
}

// apiQuery 是调 API 时用的查询串：当前项目 + 当前批次。
//
// 页面 URL 用路径表达项目（/p/7/requests），API 用查询参数表达项目（?project=7）：两者是
// 同一个事实的两种写法，而 API 那一侧还有 MCP 与脚本这类没有路径概念的调用方，所以它只能
// 是查询参数。**project 必须出现在这里**：没有它，项目 B 的页面就会去读默认项目的数据。
function apiQuery() {
  const params = new URLSearchParams();
  if (inProject()) params.set('project', String(PROJECT_ID));
  const run = queryParam('run');
  if (run) params.set('run', run);
  const qs = params.toString();
  return qs ? '?' + qs : '';
}

// ---------------------------------------------------------------- 小工具
const $ = (id) => document.getElementById(id);

// el 造一个元素并把文本写进 textContent（永远不拼 HTML）。
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function clear(node) {
  while (node && node.firstChild) node.removeChild(node.firstChild);
}

// here 是当前路径（去掉尾斜杠），用于判断"当前项"。
function here() {
  const p = location.pathname.replace(/\/+$/, '');
  return p === '' ? '/' : p;
}

// pageHref 是"一个导航项/页面链接指向哪里"的唯一拼装点：项目内页加 /p/{id} 前缀，全局页
// 原样；当前批次（?run=）跟着走，于是换一页不会把批次选择丢掉。
//
// keepQuery 为 false 时给的是"这一页的规范地址"，用来判断当前项（地址栏里带不带 ?run=
// 都是同一页）。
function pageHref(page, keepQuery) {
  const base = page.scope === 'project' ? projectPath(page.path) : page.path;
  if (!keepQuery) return base;
  const run = queryParam('run');
  return run ? base + '?run=' + encodeURIComponent(run) : base;
}

function queryParam(name) {
  const v = new URLSearchParams(location.search).get(name);
  return v === null ? '' : v;
}

// navigate 改一个查询参数并重新加载（批次下拉用它：换批次 = 换 ?run=）。
function navigate(key, value) {
  const params = new URLSearchParams(location.search);
  if (value === '') params.delete(key);
  else params.set(key, value);
  const qs = params.toString();
  location.href = location.pathname + (qs ? '?' + qs : '');
}

function pad2(n) {
  return (n < 10 ? '0' : '') + n;
}

function percent(part, whole) {
  if (!whole) return '0%';
  return Math.round((part / whole) * 100) + '%';
}

// setStatus 写状态行；isError 决定它是不是一条失败消息（失败必须与"没有数据"分开配色）。
function setStatus(node, text, isError) {
  if (!node) return;
  node.textContent = text;
  node.className = isError ? 'statusline is-error' : 'statusline';
}

// setText 写一个单元格/标签，并可选地补一句 title（悬停解释"为什么是 —"）。
function setText(id, text, title) {
  const node = $(id);
  if (!node) return;
  node.textContent = text === undefined || text === null ? '—' : String(text);
  if (title) node.title = title;
}

// describeList 是列表页共用的那一句"这一批有多少条、显示了几条"。
//
// 分母来自服务端的 total，不是 items.length：列表被上限截断时页面必须写"显示 N / 共 M"，
// 而不是把显示出来的那 N 条当成整批（那是 LIMIT 200 被当成总数的界面版本）。
function describeList(data, noun) {
  if (data.run_id === 0) {
    return '这个项目里还没有任何批次：导入一条请求之后再刷新（列表按批次统计）。';
  }
  const shown = data.items.length;
  const total = (typeof data.total === 'number') ? data.total : shown;
  let text = '显示 ' + shown + ' / 共 ' + total + ' 条' + noun + '（批次 ' + data.run_id + '）';
  if (data.truncated || total > shown) {
    text += '：列表上限已截断，剩下的 ' + (total - shown) + ' 条没有显示';
  } else if (total === 0) {
    text += '：这个批次里还没有' + noun;
  }
  return text;
}

// 空表占位：一行跨满所有列，写明"确实没有"而不是留一片白。
function emptyRow(tbody, cols, title, body) {
  const tr = el('tr');
  const td = el('td', 'empty-cell');
  td.colSpan = cols;
  td.appendChild(el('div', 'empty-title', title));
  if (body) td.appendChild(el('div', 'empty-body', body));
  tr.appendChild(td);
  tbody.appendChild(tr);
}

// severityKey 把服务端给的严重度折成英文枚举键（颜色映射用，不是文案映射）。
function severityKey(severity) {
  const s = String(severity || '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low' || s === 'info') return s;
  return 'unknown';
}

// severityBadge 画严重度徽章：类名取英文枚举，文字取服务端给的中文标签。
//
// 中文标签（高危 / 中危 / …）由 store.SeverityLabel 在服务端算好，界面三处（发现列表、
// 详情页签、报告预览）用的是同一个字段 severity_label。界面只负责"哪个档配哪个颜色"。
function severityBadge(severity, label) {
  return el('span', 'badge badge-' + severityKey(severity), label || severity || '未知');
}

// sevLed 把严重度折成 LED 的颜色类：高危/严重 = bad，中危 = warn，其余 = ok。
function sevLed(severity) {
  const k = severityKey(severity);
  if (k === 'critical' || k === 'high') return 'bad';
  if (k === 'medium') return 'warn';
  return 'ok';
}

// positionOf 从 detail 里取出"位置：请求体"这一段（规则出处的后半句）。
function positionOf(detail) {
  const s = String(detail || '');
  const i = s.indexOf('位置：');
  return i >= 0 ? s.slice(i + 3) : '';
}

// kvGrid 造一个 <dl class="kv">：dt 是小写英文键，dd 是等宽值。
function kvGrid(pairs) {
  const kv = el('dl', 'kv');
  for (const pair of pairs) {
    kv.appendChild(el('dt', '', pair[0]));
    kv.appendChild(el('dd', '', pair[1] === undefined || pair[1] === null ? '—' : pair[1]));
  }
  return kv;
}

// runtimePairs / fillRuntime：右栏"运行时"面板的同一组真值（schema / 表数 / 构建 / 数据目录）。
function runtimePairs(meta) {
  const tables = metaTables(meta);
  return [
    ['schema', meta && meta.schema_version ? 'v' + meta.schema_version : '—'],
    ['表数', tables ? Object.keys(tables).length : '—'],
    ['构建', meta && meta.version ? meta.version : '—'],
    ['数据目录', meta && meta.data_dir ? meta.data_dir : '—']
  ];
}

function fillRuntime(box, meta, extra) {
  if (!box) return;
  clear(box);
  box.appendChild(kvGrid((extra || []).concat(runtimePairs(meta))));
}

// telItem 是拓扑图底部那一行"节点 5 / 边 4"里的一项。
function telItem(label, value) {
  const span = el('span', '', label + ' ');
  span.appendChild(el('b', '', value));
  return span;
}

// ---------------------------------------------------------------- 时间
// 只有"排序/分桶"用 ISO 字符串；**显示**一律用服务端折好的本地时间（*_text）。
// 这里不构造 Date 对象：时间显示形态属于服务端。
function isoMinute(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(String(iso || ''));
  if (!m) return null;
  return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5]);
}

function localClock(text) {
  const m = /(\d{2}):(\d{2})/.exec(String(text || ''));
  return m ? m[1] + ':' + m[2] : '—';
}

// hhmmAdd 在 "HH:MM" 上加减分钟（只用于时间线的刻度标签，不用于证据时间）。
function hhmmAdd(startText, addMinutes) {
  const m = /(\d{2}):(\d{2})/.exec(String(startText || ''));
  if (!m) return '—';
  let total = (+m[1]) * 60 + (+m[2]) + addMinutes;
  total = ((total % 1440) + 1440) % 1440;
  return pad2(Math.floor(total / 60)) + ':' + pad2(total % 60);
}

// ---------------------------------------------------------------- 网络
// getJSON 发一次 GET，并**区分三种结局**：网络没通（throw）、服务端拒绝（非 2xx）、成功但
// 形状不对（由调用方检查）。三种都会把话说出来，没有任何一种会退化成"空列表"。
async function getJSON(url) {
  let res;
  try {
    // 必须有超时。没有超时的 fetch 在服务已经挂住（进程卡死、SQLite 等锁）时**永远不会
    // 返回**，页面就一直停在"加载中"，而用户无从知道发生了什么。本地接口 8 秒足够。
    res = await fetch(url, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(8000)
    });
  } catch (err) {
    if (err && (err.name === 'TimeoutError' || err.name === 'AbortError')) {
      throw new Error('服务 8 秒没有回应——它可能已经停止或卡住了。确认 vhk 还在运行，然后重试。');
    }
    throw new Error('请求没有发出去：' + err);
  }
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = null;
  }
  if (!res.ok) {
    throw new Error(res.status + ' ' + ((data && data.error) ? data.error : '服务端返回的不是 JSON，没有给出原因'));
  }
  if (!data) {
    throw new Error(res.status + ' 的响应不是 JSON');
  }
  return data;
}

// postJSON 同理：导入与分析都是写动作，失败必须显式。
async function postJSON(url, payload) {
  return writeJSON('POST', url, payload);
}

// writeJSON 是 PATCH / DELETE 的唯一实现：三个写方法共用同一套"失败显式化"。
// 错误消息保留状态码与服务端原话（改名撞车是 409、确认名不对是 400）。
async function writeJSON(method, url, payload) {
  let res;
  try {
    res = await fetch(url, {
      method: method,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload)
    });
  } catch (err) {
    throw new Error('请求没有发出去：' + err);
  }
  let data = null;
  try {
    data = await res.json();
  } catch (err) {
    data = null;
  }
  if (!res.ok) {
    const raw = (data && data.error) ? data.error : '';
    const err = new Error(res.status + ' ' + (raw || '服务端返回的不是 JSON，没有给出原因'));
    err.status = res.status;
    err.serverError = raw;
    throw err;
  }
  return data;
}

async function patchJSON(url, payload) {
  return writeJSON('PATCH', url, payload);
}

async function deleteJSON(url, payload) {
  return writeJSON('DELETE', url, payload);
}

// copyText 给"存储路径"的复制按钮用：优先 Clipboard API；不可用时退回临时 textarea。
// 两条都失败就返回 false，按钮上写"复制失败"——不假装成功。
async function copyText(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      // 落到下面的兜底
    }
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-1000px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch (err) {
    return false;
  }
}

// ---------------------------------------------------------------- 共用数据
// 左栏计数与状态栏要"这一批有多少请求/主机/发现"（项目内）或"有多少项目/插件"（全局），
// 而每个页面都显示这套壳。端点各读一次并缓存：页面自己的 boot 复用同一份，不重复打库。
let navData = null;
let lastScope = null;
let metaData = null;

// loadMeta 取一次运行时事实（数据目录 / schema 版本 / 构建版本 / 真实表行数 / MCP 工具名），
// 左栏底栏与三张空态页共用。失败折成 { error }：某一格写 "—"，而不是让整页停在加载中。
async function loadMeta() {
  if (metaData) return metaData;
  metaData = await safeJSON('/api/meta');
  return metaData;
}

// safeJSON 把一次失败折成 { error }，让 Promise.all 不会因为某一个端点失败而整体失败：
// 一个计数读不到时左栏写 "—"，而不是让整页停在加载中。
async function safeJSON(url) {
  try {
    return await getJSON(url);
  } catch (err) {
    return { error: err.message };
  }
}

// loadNavData 按当前所在的层取数：
//   - 项目内：这一批的请求/主机/发现（带 ?project= 与 ?run=），外加分析器清单；
//   - 全局：项目清单（项目管理页的计数）+ 分析器清单，**不请求**任何项目数据——
//     全局页上没有项目，去读"默认项目的请求数"会是一个悄悄替用户选项目的谎。
async function loadNavData() {
  if (navData) return navData;
  if (!inProject()) {
    navData = {
      projects: await safeJSON('/api/projects'),
      analyzers: await safeJSON('/api/analyzers'),
      kb: await safeJSON('/api/kb/summary'),
      meta: await loadMeta()
    };
    applyNavCounts(navData);
    return navData;
  }
  const q = apiQuery();
  const results = await Promise.all([
    safeJSON('/api/requests' + q),
    safeJSON('/api/hosts' + q),
    safeJSON('/api/findings' + q),
    safeJSON('/api/analyzers'),
    safeJSON('/api/projects'),
    loadMeta()
  ]);
  navData = {
    requests: results[0],
    hosts: results[1],
    findings: results[2],
    analyzers: results[3],
    projects: results[4],
    meta: results[5]
  };
  applyNavCounts(navData);
  return navData;
}

function setCount(key, value, title, hot) {
  const node = $('count-' + key);
  if (!node) return;
  node.textContent = String(value);
  node.className = 'k' + (hot ? ' hot' : '') + (String(value) === '—' ? ' none' : '');
  if (title) node.title = title;
}

// applyNavCounts 只填**当前这一层真的有**的那几格：项目内页没有项目计数项，全局页也没有
// 请求/主机/发现项——对应的 DOM 节点不存在，setCount 会静默跳过（那不是漏了一条数据，
// 而是那一格不属于这一层）。
function applyNavCounts(nav) {
  // 分析器（插件）在两层都存在：全局页有「插件管理」一项，项目内的状态栏也显示工具数。
  if (!nav.analyzers.error && Array.isArray(nav.analyzers.items)) {
    setCount('plugins', nav.analyzers.items.length);
    setText('sb-tools', nav.analyzers.items.length + ' / ' + nav.analyzers.items.length,
      '已注册的分析器数；外部工具适配器本版本未接入');
    setLed('sb-tools-led', nav.analyzers.items.length > 0 ? 'ok' : 'warn');
  } else {
    setCount('plugins', '—', '分析器清单加载失败：' + (nav.analyzers.error || '响应形状不对'));
    setText('sb-tools', '—', '分析器清单加载失败');
    setLed('sb-tools-led', 'bad');
  }

  if (!inProject()) {
    // 全局页：项目数来自 /api/projects，其余（模型、知识库）本版本没有数据表 → "—"。
    if (!nav.projects.error && Array.isArray(nav.projects.items)) {
      setCount('projects', nav.projects.items.length);
    } else {
      setCount('projects', '—', '项目清单加载失败：' + (nav.projects.error || '响应形状不对'));
    }
    // 模型页仍是诚实空态（没有模型配置表）：计数写 "—"（不是 0，0 会读成"有表但是空的"）。
    setCount('models', '—', '没有模型配置表');
    // 知识库不是表，是文件：计数来自 /api/kb/summary，左栏的六行也在这里一起填。
    // 扫描失败时写 "—" 并把原因放进 title，而不是偷偷显示 0 条。
    const kbSum = nav.kb;
    if (!kbSum || kbSum.error) {
      setCount('kb', '—', '知识库扫描失败：' + ((kbSum && kbSum.error) || '响应形状不对'));
    } else {
      setCount('kb', kbSum.total, kbSum.total ? '知识库共 ' + kbSum.total + ' 条（文件为源）' : '知识库还是空的');
      for (const entry of KB_SHELVES) {
        // 字典库数的是**值池**，不是条目（它没有条目，spec §17.5 J）。拿 counts.dictionary
        // 显示会永远写 0，而那个 0 会被读成"字典库是空的"。
        if (entry[0] === 'dictionary') {
          if (kbSum.dictionary_known) {
            setCount('kb-dictionary', kbSum.dictionary_values,
              '字典库：' + kbSum.dictionary_values + ' 个值（存在 dictionary.db 里）');
          } else {
            setCount('kb-dictionary', '—', '字典库打不开或还没建');
          }
          continue;
        }
        const n = (kbSum.counts && kbSum.counts[entry[0]]) || 0;
        setCount('kb-' + entry[0], n, entry[1] + '：' + n + ' 条');
      }
    }
    fillRailFoot(nav);
    return;
  }

  if (!nav.requests.error && typeof nav.requests.total === 'number') {
    setCount('requests', nav.requests.total);
  } else {
    setCount('requests', '—', '请求数加载失败：' + (nav.requests.error || '响应形状不对'));
  }
  if (!nav.hosts.error && typeof nav.hosts.total === 'number') {
    setCount('hosts', nav.hosts.total);
  } else {
    setCount('hosts', '—', '主机数加载失败：' + (nav.hosts.error || '响应形状不对'));
  }
  if (!nav.findings.error && typeof nav.findings.total === 'number') {
    setCount('findings', nav.findings.total, null, true);
  } else {
    setCount('findings', '—', '发现数加载失败：' + (nav.findings.error || '响应形状不对'));
  }
  fillRailFoot(nav);
}

// fillRailFoot 填左栏底部的钉住区。数字只有两个来源：/api/projects（项目的真实行数）与
// /api/meta（数据目录 / schema / 构建版本 / MCP 工具名）。任何一格读不到就写 "—" 并带 title，
// 不写 0——0 是一个"有表但是空的"断言，而"读不到"不是。
function fillRailFoot(nav) {
  const meta = nav.meta && !nav.meta.error ? nav.meta : null;

  if (inProject()) {
    const items = nav.projects && !nav.projects.error && Array.isArray(nav.projects.items)
      ? nav.projects.items : null;
    const current = items ? items.find((p) => p.id === PROJECT_ID) : null;
    if (current) {
      setFootValue('rf-runs', current.run_count, '本项目累计批次数');
      setFootValue('rf-requests', current.request_count, '本项目累计请求数（来自 /api/projects）');
      setFootValue('rf-findings', current.finding_count, '本项目累计发现数（来自 /api/projects）');
    } else {
      const why = items ? '项目清单里没有 #' + PROJECT_ID : '项目清单加载失败：' + (nav.projects && nav.projects.error || '响应形状不对');
      setFootValue('rf-runs', '—', why, true);
      setFootValue('rf-requests', '—', why, true);
      setFootValue('rf-findings', '—', why, true);
    }
  } else if (!projectsPage()) {
    const items = nav.projects && !nav.projects.error && Array.isArray(nav.projects.items)
      ? nav.projects.items : null;
    if (items) {
      let reqs = 0, finds = 0;
      for (const p of items) {
        reqs += p.request_count;
        finds += p.finding_count;
      }
      setFootValue('rf-projects', items.length, '全部项目数（来自 /api/projects）');
      setFootValue('rf-requests', reqs, '全部项目的请求数之和（来自 /api/projects）');
      setFootValue('rf-findings', finds, '全部项目的发现数之和（来自 /api/projects）');
    } else {
      const why = '项目清单加载失败：' + (nav.projects && nav.projects.error || '响应形状不对');
      setFootValue('rf-projects', '—', why, true);
      setFootValue('rf-requests', '—', why, true);
      setFootValue('rf-findings', '—', why, true);
    }
  }

  // 工具就绪：分析器来自 /api/analyzers，MCP 工具名来自 /api/meta。两者都是"真的已注册"的
  // 数量；设计稿里的 4/6 是外部工具适配器（httpx/nuclei/...），本 build 一个都没有接，不能抄。
  const an = nav.analyzers && !nav.analyzers.error && Array.isArray(nav.analyzers.items)
    ? nav.analyzers.items.length : null;
  const mt = meta && Array.isArray(meta.mcp_tools) ? meta.mcp_tools.length : null;
  const mtTotal = meta && typeof meta.mcp_tool_total === 'number' ? meta.mcp_tool_total : mt;
  const anText = an === null ? '— 分析器' : an + '/' + an + ' 分析器';
  const mtText = mt === null ? '— MCP' : mt + '/' + mtTotal + ' MCP';
  const missing = meta && Array.isArray(meta.mcp_tools_missing) && meta.mcp_tools_missing.length
    ? '，未实现 ' + meta.mcp_tools_missing.join('、') : '';
  setFootValue('rf-tools', anText + ' · ' + mtText,
    '已注册的分析器 / MCP 工具数（共 ' + mtTotal + ' 个工具' + missing + '）', an === null || mt === null);

  const dataNode = $('rf-data');
  if (dataNode) {
    if (meta && meta.data_dir) {
      dataNode.textContent = meta.data_dir;
      dataNode.title = meta.data_dir;
      dataNode.className = 'rf-path';
    } else {
      dataNode.textContent = '— 数据目录读不到';
      dataNode.title = meta && meta.error ? '数据目录加载失败：' + meta.error : '数据目录加载失败';
      dataNode.className = 'rf-path is-absent';
    }
  }
  setFootValue('rf-schema', meta && meta.schema_version ? 'v' + meta.schema_version : '—',
    meta && meta.schema_version ? 'meta.schema_version（库自己写的版本）' : 'schema 版本读不到', !(meta && meta.schema_version));
  setFootValue('rf-version', meta && meta.version ? meta.version : '—',
    meta && meta.version ? 'vhk 构建版本' : '构建版本读不到', !(meta && meta.version));
}

function setFootValue(id, value, title, absent) {
  const node = $(id);
  if (!node) return;
  node.textContent = String(value);
  node.className = 'v' + (absent ? ' is-absent' : '');
  if (title) node.title = title;
}

// metaTables/metaCount 只回答"这个库真的有什么"：表名来自 /api/meta 的 sqlite_master
// 清单，行数来自 COUNT(*)。表不在 schema 里时 metaCount 返回 null，页面据此写「未建」，
// 而不是写一个假的 0 行。
function metaTables(meta) {
  return meta && !meta.error && meta.tables && typeof meta.tables === 'object' ? meta.tables : null;
}

function metaCount(meta, name) {
  const tables = metaTables(meta);
  return tables && Object.prototype.hasOwnProperty.call(tables, name) ? tables[name] : null;
}

function metaToolNames(meta) {
  return meta && !meta.error && Array.isArray(meta.mcp_tools) ? meta.mcp_tools : null;
}

// appendMetaRow 画一行"名字 / 读数 / 状态"。缺表时读数是 0 行、状态是「未建」，title 说明
// 0 行是"表不存在"而不是"表存在但没有记录"。
function appendMetaRow(box, name, count, exists) {
  const row = el('div', 'tool');
  row.appendChild(el('span', 'nm', name));
  row.appendChild(el('span', 'vv', (count === null ? 0 : count) + ' 行'));
  const st = el('span', 'st ' + (exists ? 'ok' : 'warn'), exists ? '已建' : '未建');
  if (!exists) st.title = 'schema 没有这张表（未建）';
  row.appendChild(st);
  box.appendChild(row);
}

// fillMcpTools 把 /api/meta 的五个工具名画成清单。工具名来自 internal/capability，不手抄。
function fillMcpTools(box, countNode, meta) {
  if (!box) return;
  clear(box);
  const tools = metaToolNames(meta);
  if (!tools) {
    if (countNode) countNode.textContent = '—';
    box.appendChild(el('div', 'notice is-error', 'MCP 工具清单读不到：'
      + (meta && meta.error ? meta.error : '响应形状不对')));
    return;
  }
  for (const name of tools) {
    const row = el('div', 'tool');
    row.appendChild(el('span', 'led ok'));
    row.appendChild(el('span', 'nm', name));
    row.appendChild(el('span', 'st ok', '已注册'));
    box.appendChild(row);
  }
  if (countNode) countNode.textContent = tools.length + ' / ' + tools.length;
  box.appendChild(el('p', 'msg-note', '来自 /api/meta 的 mcp_tools。'));
}

function setLed(id, cls) {
  const node = $(id);
  if (node) node.className = 'led ' + cls;
}

// ---------------------------------------------------------------- 顶部框架
// renderChrome 画出顶栏、左栏与底部状态栏；中间的正文由各页的 HTML 自带。
//
// 当前项靠 aria-current="page" + .on 两条同时表态（前者给读屏器与测试，后者给人眼）。
function renderChrome() {
  renderTop();
  renderRail();
  renderStatusBar();
}

function renderTop() {
  const top = $('chrome');
  if (!top) return;
  clear(top);

  const brand = el('div', 'brand');
  const brandLed = el('span', 'led');
  brandLed.setAttribute('aria-hidden', 'true');
  brand.appendChild(brandLed);
  const mark = el('span', 'mark', 'VH');
  mark.setAttribute('aria-hidden', 'true');
  brand.appendChild(mark);
  brand.appendChild(el('b', '', 'Vuln-Harvest'));
  brand.appendChild(el('i', '', '0.1.0-m1'));
  top.appendChild(brand);
  top.appendChild(el('div', 'sep'));

  // 顶栏分两种形状，差别就是"在不在一个项目里"：
  //   - 在项目里：项目名（占位，由 /api/scope 填真名）+ 批次下拉 + 返回项目管理；
  //   - 不在项目里：只有品牌。**没有**项目名——一个全局页上没有"当前项目"
  //     这个东西，替用户挑一个来显示就是那个信息架构错误的原始形状。
  if (!inProject()) {
    top.appendChild(el('div', 'grow'));
    top.appendChild(el('div', 'who', 'VH')).title = '本地工作台（没有登录态）';
    return;
  }

  const projectChip = el('div', 'pick');
  projectChip.appendChild(el('span', 'k', '项目'));
  const projectName = el('span', 'v', '项目 #' + PROJECT_ID);
  projectName.id = 'project-name';
  projectChip.appendChild(projectName);
  top.appendChild(projectChip);

  // 批次选择
  const batchPick = el('div', 'pick');
  batchPick.appendChild(el('span', 'k', '批次'));
  const batchSelect = el('select', 'sel');
  batchSelect.id = 'batch-select';
  batchSelect.setAttribute('aria-label', '当前批次');
  batchPick.appendChild(batchSelect);
  batchPick.appendChild(el('span', 'car', '▾'));
  top.appendChild(batchPick);

  top.appendChild(el('div', 'grow'));

  // scope_json 读不动时的 warning 落点（不挡住整页打开）
  const warn = el('div', 'warnbar');
  warn.id = 'scope-warnings';
  top.appendChild(warn);

  // 返回全局区。它是**唯一**一条从项目内回到项目管理的入口，所以它在顶栏、不在左栏：
  // 左栏的六项必须全是项目内的东西（用户要的是"项目内看不到全局配置"，反过来也一样）。
  const back = el('a', 'btn-link back-link', '← 项目管理');
  back.href = '/projects';
  back.id = 'back-to-projects';
  top.appendChild(back);

  const who = el('div', 'who', 'VH');
  who.title = '本地工作台（没有登录态）';
  top.appendChild(who);
}

// renderRail 画左栏，规则只有一条：**当前地址属于哪一层，就只画那一层的项**。
//
// 这条规则就是用户指出的那个信息架构错误的修复：以前两层的十项并排画在一起，于是"目标范围"
// 与"插件管理"看起来是同级的东西，而它们生活在两个不同的容器里。现在全局页只有四项，
// 项目页只有六项；不存在"同一列里混着两层"的中间状态。
function renderRail() {
  const rail = $('rail');
  if (!rail) return;
  clear(rail);

  if (!inProject()) {
    rail.appendChild(el('div', 'grp', '工作区'));
    for (const page of GLOBAL_PAGES) {
      rail.appendChild(railLink(page));
      // 二级目录只在"这一层里"出现：在项目管理页上看不到书架，正如项目内页看不到全局项。
      // 展开状态不靠 JS 记忆，靠地址——/kb 与 /kb/<kind> 都在知识中心这一层里。
      const sub = subListFor(page.path);
      if (sub) rail.appendChild(railSubList(sub));
    }
    appendRailFoot(rail);
    return;
  }
  rail.appendChild(el('div', 'grp', '本项目'));
  for (const page of PROJECT_PAGES) rail.appendChild(railLink(page));
  appendRailFoot(rail);
}

// appendRailFoot 画左栏底部的钉住区。它先画 "—" 占位，真正的数字由 fillRailFoot 在
// /api/projects 与 /api/meta 回来后填；两处用的是同一组 id。
//
// 全局页的"库概况"（项目/请求/发现）在项目管理页上**不画**：那一页的主区已经有汇总带，
// 同一组数字出现两次正是用户报的重复。项目管理页的底栏只留工具就绪与运行时（schema /
// 构建 / 数据目录）；其它全局页仍画库概况，项目内页画"本项目"。
function appendRailFoot(rail) {
  const foot = el('div', 'rail-foot');
  foot.id = 'rail-foot';
  if (!projectsPage()) {
    foot.appendChild(el('div', 'rail-foot-h', inProject() ? '本项目' : '库概况'));

    const rows = inProject()
      ? [['批次', 'rf-runs'], ['请求', 'rf-requests'], ['发现', 'rf-findings']]
      : [['项目', 'rf-projects'], ['请求', 'rf-requests'], ['发现', 'rf-findings']];
    for (const [label, id] of rows) {
      const row = el('div', 'rf-row');
      row.appendChild(el('span', 'k', label));
      const v = el('span', 'v', '—');
      v.id = id;
      v.title = '加载中…';
      row.appendChild(v);
      foot.appendChild(row);
    }
  }

  const tools = el('div', 'rf-row is-wide');
  tools.appendChild(el('span', 'k', '工具就绪'));
  const tv = el('span', 'v', '—');
  tv.id = 'rf-tools';
  tv.title = '加载中…';
  tools.appendChild(tv);
  foot.appendChild(tools);

  const schema = el('div', 'rf-row');
  schema.appendChild(el('span', 'k', 'schema'));
  const sv = el('span', 'v', '—');
  sv.id = 'rf-schema';
  schema.appendChild(sv);
  foot.appendChild(schema);

  const build = el('div', 'rf-row');
  build.appendChild(el('span', 'k', '构建'));
  const bv = el('span', 'v', '—');
  bv.id = 'rf-version';
  build.appendChild(bv);
  foot.appendChild(build);

  const path = el('div', 'rf-path', '— 数据目录');
  path.id = 'rf-data';
  path.title = '加载中…';
  foot.appendChild(path);

  rail.appendChild(foot);
}

function railLink(page) {
  const base = pageHref(page, false);
  const current = here() === base;
  const sectionOn = !current && here().startsWith(base + '/');
  const a = el('a');
  a.href = pageHref(page, true);
  a.appendChild(railIcon(page.icon));
  a.appendChild(el('span', 't', page.label));
  if (page.count) {
    const k = el('span', 'k' + (page.count === 'findings' ? ' hot' : '') + (page.count === 'models' || page.count === 'kb' ? ' none' : ''), '—');
    k.id = 'count-' + page.count;
    a.appendChild(k);
  }
  if (current) {
    a.className = 'on';
    a.setAttribute('aria-current', 'page');
  } else if (sectionOn) {
    // 在这一层里但不在这一页：父项不抢 on（子项才是当前页），但要显得"展开着"。
    a.className = 'is-open';
  }
  return a;
}

// subListFor 回答"这个全局页下面有没有第二层"，有就给出一份画子项所需的描述。
//
// 它取代了上一版那条写死知识中心的判断：那是一个只认一个区名的分支，加第二个区就得再抄
// 一条 if。现在谁有子页就画谁的，清单来自 SECTION_GROUPS。
function subListFor(path) {
  const group = SECTION_GROUPS.find((g) => g.parent === path);
  if (!group) return null;
  const p = here();
  if (p !== group.parent && !p.startsWith(group.parent + '/')) return null;
  return {
    parent: group.parent,
    list: group.list,
    current: group.current(),
    countPrefix: group.countPrefix,
    aria: group.aria
  };
}

// railSubList 画一个全局页下面的子项。
//
// countPrefix 非空时先写 "—" 占位，由对应的 boot 函数从接口填真值：左栏写着"字典库 1"而
// 书架上空着，是这一版别处已经修过一次的那种谎。诚实页没有数字，就一个计数位都不画——
// 画出来等于说"有数字，只是还没加载"。
function railSubList(sub) {
  const box = el('div', 'sub-list');
  box.setAttribute('aria-label', sub.aria);
  for (const entry of sub.list) {
    const [id, label] = entry;
    const a = el('a', 'sub' + (id === sub.current ? ' on' : ''));
    a.href = sub.parent + '/' + id;
    a.appendChild(el('span', 't', label));
    if (sub.countPrefix) {
      const k = el('span', 'k none', '—');
      k.id = 'count-' + sub.countPrefix + '-' + id;
      a.appendChild(k);
    }
    if (id === sub.current) a.setAttribute('aria-current', 'page');
    box.appendChild(a);
  }
  return box;
}

function renderStatusBar() {
  const bar = $('statusbar');
  if (!bar) return;
  clear(bar);

  const tasks = el('span', 'i');
  const tasksLed = el('span', 'led idle');
  tasksLed.id = 'sb-tasks-led';
  tasks.appendChild(tasksLed);
  tasks.appendChild(document.createTextNode('任务 '));
  const tasksV = el('b', '', '0');
  tasksV.id = 'sb-tasks';
  tasksV.title = '没有运行中的后台任务';
  tasks.appendChild(tasksV);
  bar.appendChild(tasks);

  const tools = el('span', 'i');
  const toolsLed = el('span', 'led warn');
  toolsLed.id = 'sb-tools-led';
  tools.appendChild(toolsLed);
  tools.appendChild(document.createTextNode('工具 '));
  const toolsV = el('b', '', '—');
  toolsV.id = 'sb-tools';
  tools.appendChild(toolsV);
  bar.appendChild(tools);

  bar.appendChild(el('span', 'sp'));

  const db = el('span', 'i');
  db.appendChild(document.createTextNode('库 '));
  const dbV = el('b', '', '—');
  dbV.id = 'sb-db';
  dbV.title = '没有库大小 API';
  db.appendChild(dbV);
  bar.appendChild(db);

  const batch = el('span', 'i');
  batch.appendChild(document.createTextNode('批次 '));
  const batchV = el('b', '', '—');
  batchV.id = 'sb-batch';
  batch.appendChild(batchV);
  bar.appendChild(batch);

  const ver = el('span', 'i');
  ver.appendChild(el('b', '', 'v0.1.0-m1'));
  bar.appendChild(ver);
}

// renderScopeBar 把 /api/scope 的答案放进顶栏的批次下拉、项目名与状态栏。
//
// 它只在项目内被调用（全局页没有范围条，见 boot）：所以这里出现的每一项都真的是"这个项目
// 的"，不存在"全局页上显示着默认项目的名字"这种形状。
function renderScopeBar(data) {
  lastScope = data;
  if (!inProject()) return;

  const current = (data.projects || []).find((p) => p.id === data.current_project) || null;
  setText('project-name', current ? current.name : '项目 #' + PROJECT_ID,
    current ? '项目 #' + current.id + '（' + current.status + '）' : '服务端没有返回这个项目的名字');

  const batchSelect = $('batch-select');
  if (batchSelect) {
    clear(batchSelect);
    if (!data.batches || data.batches.length === 0) {
      const option = el('option', '', '（还没有批次）');
      option.value = '';
      batchSelect.appendChild(option);
      batchSelect.disabled = true;
    } else {
      // 最新的那一批排在最前面，默认选中它：范围条默认落在"最近一次采集"。
      for (const b of data.batches.slice().reverse()) {
        const option = el('option', '', b.label + '（' + b.requests + ' 条）');
        option.value = String(b.run_id);
        if (b.run_id === data.current_run) option.selected = true;
        batchSelect.appendChild(option);
      }
      batchSelect.addEventListener('change', () => navigate('run', batchSelect.value));
    }
  }

  // scope_json 读不动时（坏数据），页面照常打开，但要把那句话显示出来。
  const warnings = data.warnings || [];
  const box = $('scope-warnings');
  if (box) {
    clear(box);
    for (const w of warnings) box.appendChild(el('div', 'notice is-warn', w));
  }

  // 状态栏批次。
  const running = (data.batches || []).find((b) => b.run_id === data.current_run);
  if (running) {
    setText('sb-batch', '#' + running.run_id + ' · ' + running.label);
  } else {
    setText('sb-batch', '—', '这个项目还没有批次');
  }
}

// loadScope 是**项目内页**共用的第一步：范围条的数据（项目名、批次）。
//
// 它带 ?project={当前项目}：没有这个参数时服务端会回退到默认项目，于是打开项目 B 的页面会
// 看到项目 A 的名字——这正是这一轮要修的那类错误。全局页不调用它。
async function loadScope() {
  const params = new URLSearchParams();
  if (inProject()) params.set('project', String(PROJECT_ID));
  const run = queryParam('run');
  if (run) params.set('run', run);
  const qs = params.toString();
  const data = await getJSON('/api/scope' + (qs ? '?' + qs : ''));
  renderScopeBar(data);
  return data;
}

// ---------------------------------------------------------------- 共用：报文块
// messageBlock 渲染一段报文原文；值为 null 时写明"没有抓到"，不是留空。
function messageBlock(value, note) {
  const wrap = el('div');
  if (note) wrap.appendChild(el('p', 'msg-note', note));
  if (value === null || value === undefined) {
    wrap.appendChild(el('pre', 'msg is-empty', '（没有抓到：库里这一列是 NULL，不是空字符串）'));
    return wrap;
  }
  if (value === '') {
    wrap.appendChild(el('pre', 'msg is-empty', '（抓到了，内容是空的：0 字节）'));
    return wrap;
  }
  wrap.appendChild(el('pre', 'msg', value));
  return wrap;
}

function bodyNote(label, bytes, isUTF8) {
  if (bytes > 0) return label + '（' + bytes + ' 字节' + (isUTF8 ? '' : '，不是合法 UTF-8，按字节解码显示') + '）';
  return label;
}

// ---------------------------------------------------------------- 共用：SVG
const SVG_NS = 'http://www.w3.org/2000/svg';

function svg(tag, attrs, text) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const key in attrs) {
      if (Object.prototype.hasOwnProperty.call(attrs, key)) node.setAttribute(key, attrs[key]);
    }
  }
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function listOf(page, field) {
  if (!page || page.error) return [];
  const value = page[field || 'items'];
  return Array.isArray(value) ? value : [];
}

function totalOf(page) {
  if (!page || page.error) return null;
  return typeof page.total === 'number' ? page.total : null;
}

// ---------------------------------------------------------------- 页面：项目概览
async function bootOverview() {
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  const nav = await loadNavData();

  const failures = [];
  const reqTotal = totalOf(nav.requests);
  const hostTotal = totalOf(nav.hosts);
  const findTotal = totalOf(nav.findings);
  if (reqTotal === null) failures.push('/api/requests：' + (nav.requests.error || '响应里没有 total'));
  if (hostTotal === null) failures.push('/api/hosts：' + (nav.hosts.error || '响应里没有 total'));
  if (findTotal === null) failures.push('/api/findings：' + (nav.findings.error || '响应里没有 total'));

  const reqs = nav.requests.error ? [] : listOf(nav.requests);
  const hosts = nav.hosts.error ? [] : listOf(nav.hosts);
  const findings = nav.findings.error ? null : listOf(nav.findings);
  const analyzers = (!nav.analyzers.error && Array.isArray(nav.analyzers.items)) ? nav.analyzers.items : null;

  // 严重度分布只从"已经加载出来的行"里数；截断时把这件事说出来。
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;
  let critical = 0;
  for (const f of (findings || [])) {
    const k = severityKey(f.severity);
    if (k === 'critical') critical++;
    else if (k === 'high') high++;
    else if (k === 'medium') medium++;
    else if (k === 'low') low++;
    else info++;
  }
  const highPlus = critical + high;
  const findingsTruncated = !nav.findings.error && nav.findings.truncated === true;

  // 仪表：外环 = 高危占比，内环 = 有响应占比。
  const responseCount = reqs.filter((r) => r.status !== 0).length;
  const responseRatio = reqs.length > 0 ? responseCount / reqs.length : 0;
  renderGauge(findTotal, highPlus, responseRatio, reqs.length, responseCount, findingsTruncated);

  // 四块数据砖。
  setText('tile-requests', reqTotal === null ? '—' : reqTotal,
    reqTotal === null ? '请求数加载失败' : '本批次入库的 HTTP 事务');
  setText('tile-requests-sub',
    reqs.length === 0 ? '这个批次里还没有请求' : responseCount + ' 有响应 · ' + (reqs.length - responseCount) + ' 未捕获',
    nav.requests.truncated ? '按已加载的 ' + reqs.length + ' 条统计；总数来自服务端 total' : null);

  setText('tile-hosts', hostTotal === null ? '—' : hostTotal,
    hostTotal === null ? '主机数加载失败' : '按 host_key 聚合');
  const hostNames = hosts.map((h) => h.host_key);
  const hostSub = hostNames.length === 0
    ? '这个批次里还没有主机'
    : hostNames.slice(0, 4).join(' · ') + (hostNames.length > 4 ? ' … +' + (hostNames.length - 4) : '');
  setText('tile-hosts-sub', hostSub, hostNames.join('\n'));

  setText('tile-findings', findTotal === null ? '—' : findTotal,
    findTotal === null ? '发现数加载失败' : '分析器产出的结论');
  setText('tile-findings-sub', findTotal === null ? '分析器产出的结论' : '高危 ' + high + ' · 中危 ' + medium,
    findingsTruncated ? '按已加载的 ' + findings.length + ' 条统计；总数来自服务端 total' : null);

  setText('tile-critical', findTotal === null ? '—' : highPlus,
    findTotal === null ? '高危数加载失败' : '高危及以上（严重 + 高危）');
  setText('tile-critical-sub', findTotal === null ? '—' : '严重 ' + critical + ' · 高危 ' + high,
    findingsTruncated ? '按已加载的 ' + findings.length + ' 条统计' : null);

  // 批次元信息。
  if (lastScope) {
    const b = (lastScope.batches || []).find((x) => x.run_id === lastScope.current_run);
    if (b) {
      setText('ov-batch-meta', 'BATCH-' + padRun(b.run_id) + ' · ' + (String(b.status).toLowerCase() === 'running' ? 'LIVE' : 'IDLE'));
    }
  }

  renderTimeline(reqs, findings, nav.requests.error);
  renderTopology(hosts, findings, reqTotal, reqs, nav.hosts.error);
  renderMatrix(analyzers, hosts, findings, nav.hosts.error);
  renderOverviewSide(analyzers, findings, findTotal, lastScope);

  if (failures.length > 0) {
    setStatus(status, '概览部分数据加载失败：' + failures.join('；'), true);
  } else {
    let line = '统计口径：批次 #' + nav.requests.run_id + ' · ' + reqTotal + ' 请求 / ' + hostTotal + ' 主机 / ' + findTotal + ' 发现';
    if (findingsTruncated) line += '；发现列表被上限截断，高危数字来自已加载的 ' + findings.length + ' 条';
    setStatus(status, line, false);
  }
}

function padRun(run) {
  return ('000' + String(run)).slice(-3);
}

function renderGauge(findTotal, highPlus, responseRatio, reqCount, responseCount, truncated) {
  const value = $('gauge-value');
  const sub = $('gauge-sub');
  const ring = $('ring-findings');
  if (findTotal === null) {
    if (value) value.textContent = '—';
    if (sub) sub.textContent = '发现数未加载';
    if (ring) ring.setAttribute('stroke-dasharray', '0 502.65');
  } else {
    if (value) value.textContent = String(findTotal);
    if (sub) {
      const p = findTotal > 0 ? Math.round((highPlus / findTotal) * 100) : 0;
      sub.textContent = '高危 ' + highPlus + (findTotal > 0 ? ' · ' + p + '%' : '');
      if (truncated) sub.title = '高危数字来自已加载的行；发现总数 ' + findTotal + ' 条里有被截断的部分';
    }
    if (ring) {
      const circ = 502.65;
      const arc = 376.99 * (findTotal > 0 ? highPlus / findTotal : 0);
      ring.setAttribute('stroke-dasharray', arc.toFixed(2) + ' ' + circ);
    }
  }

  const ring2 = $('ring-response');
  const gap = $('ring-gap');
  if (ring2) {
    const circ2 = 452.39;
    const arc2 = 339.29 * responseRatio;
    ring2.setAttribute('stroke-dasharray', arc2.toFixed(2) + ' ' + circ2);
    if (gap) {
      if (responseRatio > 0 && responseRatio < 1) {
        const rad = (135 + 270 * responseRatio) * Math.PI / 180;
        gap.setAttribute('x1', (100 + 72 * Math.cos(rad)).toFixed(1));
        gap.setAttribute('y1', (100 + 72 * Math.sin(rad)).toFixed(1));
        gap.setAttribute('x2', (100 + 64 * Math.cos(rad)).toFixed(1));
        gap.setAttribute('y2', (100 + 64 * Math.sin(rad)).toFixed(1));
        gap.setAttribute('opacity', '1');
      } else {
        gap.setAttribute('opacity', '0');
      }
    }
  }
  if (ring2) ring2.setAttribute('aria-label', '有响应 ' + responseCount + ' / ' + reqCount);
}

function renderTimeline(reqs, findings, error) {
  const bars = $('tl-bars');
  const foot = $('tl-foot');
  const ruler = $('tl-ruler');
  if (!bars || !foot) return;
  clear(bars);
  clear(foot);
  bars.className = 'tlbars';

  if (error) {
    bars.appendChild(el('div', 'msg-note', '请求列表加载失败：' + error + '——时间线没有坐标，不画空柱。'));
    foot.appendChild(el('span', '', '—'));
    setText('tl-meta', '加载失败');
    return;
  }

  if (!Array.isArray(reqs) || reqs.length === 0) {
    bars.appendChild(el('div', 'msg-note', '这个批次里还没有请求：时间线没有可画的点。'));
    foot.appendChild(el('span', '', '—'));
    setText('tl-meta', '0 个时间点 · 0 条请求');
    return;
  }

  let start = null;
  let startText = '—';
  const stamps = [];
  for (const r of reqs) {
    const m = isoMinute(r.last_seen);
    if (m === null) continue;
    stamps.push(m);
    if (start === null || m < start) {
      start = m;
      startText = localClock(r.last_seen_text);
    }
  }
  if (start === null) {
    bars.appendChild(el('div', 'msg-note', '请求的 last_seen 不是可解析的时间：时间线没有坐标。'));
    foot.appendChild(el('span', '', '—'));
    return;
  }

  let end = start;
  for (const m of stamps) if (m > end) end = m;
  const spanMinutes = Math.floor((end - start) / 60000);
  const slots = spanMinutes + 1;
  const buckets = Math.min(24, slots);
  const size = Math.max(1, Math.ceil(slots / buckets));
  // 少于 4 个桶时不要把柱子 flex:1 拉满整宽——那会看起来像告警横幅，不像图表。
  bars.className = 'tlbars' + (buckets < 4 ? ' sparse' : '');
  setText('tl-meta', buckets + (buckets < 4 ? ' 个时间点' : ' 个时间格') + ' · ' + reqs.length + ' 条请求');
  const counts = new Array(buckets).fill(0);
  const hot = new Array(buckets).fill(false);

  // 一条请求只要产生了高危结论，它就属于"hot 分钟格"：柱子的红来自结论，不是猜的。
  const hotReq = {};
  for (const f of (Array.isArray(findings) ? findings : [])) {
    const k = severityKey(f.severity);
    if (k === 'critical' || k === 'high') hotReq[String(f.request_id)] = true;
  }

  for (const r of reqs) {
    const m = isoMinute(r.last_seen);
    if (m === null) continue;
    let idx = Math.floor((m - start) / 60000 / size);
    if (idx < 0) idx = 0;
    if (idx >= buckets) idx = buckets - 1;
    counts[idx] += 1;
    if (hotReq[String(r.id)]) hot[idx] = true;
  }

  let max = 1;
  for (const c of counts) if (c > max) max = c;
  for (let i = 0; i < buckets; i++) {
    const bar = el('div', 'tlbar' + (hot[i] ? ' hot' : ''));
    bar.style.height = Math.max(3, Math.round((counts[i] / max) * 100)) + '%';
    bar.title = hhmmAdd(startText, i * size) + ' · ' + counts[i] + ' 条请求' + (hot[i] ? ' · 含高危结论' : '');
    bars.appendChild(bar);
  }

  if (ruler) ruler.style.backgroundSize = 'calc(100% / ' + buckets + ') 5px';
  foot.appendChild(el('span', '', startText));
  if (buckets > 2) foot.appendChild(el('span', '', hhmmAdd(startText, Math.floor(buckets / 2) * size)));
  foot.appendChild(el('span', '', (size > 1 ? '每格 ' + size + ' 分钟 · ' : '') + '跨度 ' + spanMinutes + ' 分钟 · ' + reqs.length + ' 条'));
}

function renderTopology(hosts, findings, reqTotal, reqs, error) {
  const node = $('topo');
  const tel = $('topo-tel');
  if (!node || !tel) return;
  clear(node);
  clear(tel);

  if (error) {
    node.setAttribute('viewBox', '0 0 860 128');
    node.appendChild(svg('text', { x: 430, y: 64, 'text-anchor': 'middle', class: 'nsub' }, '主机清单加载失败：' + error));
    tel.appendChild(telItem('节点', '—'));
    tel.appendChild(telItem('边', '—'));
    return;
  }

  const rows = Array.isArray(hosts) ? hosts : [];
  if (rows.length === 0) {
    node.setAttribute('viewBox', '0 0 860 128');
    node.appendChild(svg('text', { x: 430, y: 64, 'text-anchor': 'middle', class: 'nsub' }, '这个批次里还没有主机：主机是从请求记录里推导出来的。'));
    tel.appendChild(telItem('节点', '0'));
    tel.appendChild(telItem('边', '0'));
    return;
  }

  const byHost = {};
  for (const f of (Array.isArray(findings) ? findings : [])) {
    const key = f.host_key;
    if (!byHost[key]) byHost[key] = { total: 0, high: 0 };
    byHost[key].total += 1;
    const s = severityKey(f.severity);
    if (s === 'critical' || s === 'high') byHost[key].high += 1;
  }

  const lineRows = Math.ceil(rows.length / 2);
  const height = Math.max(128, 36 + lineRows * 50);
  node.setAttribute('viewBox', '0 0 860 ' + height);
  const cx = 430;
  const cy = Math.round(height / 2);
  const positions = [];
  for (let i = 0; i < rows.length; i++) {
    const col = i % 2;
    const line = Math.floor(i / 2);
    positions.push({ x: col === 0 ? 210 : 650, y: 24 + line * 50 });
  }

  for (let i = 0; i < rows.length; i++) {
    const p = positions[i];
    const info = byHost[rows[i].host_key] || { total: 0, high: 0 };
    node.appendChild(svg('line', {
      x1: cx, y1: cy, x2: p.x, y2: p.y,
      class: 'link' + (info.high > 0 ? ' hot' : '')
    }));
  }

  node.appendChild(svg('circle', { cx: cx, cy: cy, r: 20, class: 'no mid' }));
  node.appendChild(svg('text', { x: cx, y: cy - 1, 'text-anchor': 'middle', class: 'nn mid' }, reqTotal === null ? '—' : reqTotal));
  node.appendChild(svg('text', { x: cx, y: cy + 11, 'text-anchor': 'middle', class: 'nsub' }, 'REQ'));
  if (lastScope) {
    const b = (lastScope.batches || []).find((x) => x.run_id === lastScope.current_run);
    if (b) node.appendChild(svg('text', { x: cx, y: cy + 32, 'text-anchor': 'middle', class: 'nsub' }, b.label));
  }

  for (let i = 0; i < rows.length; i++) {
    const h = rows[i];
    const p = positions[i];
    const info = byHost[h.host_key] || { total: 0, high: 0 };
    const left = p.x < cx;
    const tx = left ? p.x + 24 : p.x - 24;
    const anchor = left ? 'start' : 'end';
    node.appendChild(svg('circle', { cx: p.x, cy: p.y, r: 15, class: 'no' }));
    node.appendChild(svg('text', { x: p.x, y: p.y + 4, 'text-anchor': 'middle', class: 'nn' }, h.requests));
    node.appendChild(svg('text', { x: tx, y: p.y - 2, 'text-anchor': anchor, class: 'nh' }, h.host_key));
    node.appendChild(svg('text', {
      x: tx, y: p.y + 10, 'text-anchor': anchor,
      class: 'nsub' + (info.high > 0 ? ' bad' : ' ok')
    }, '高危 ' + info.high + ' · 请求 ' + h.requests));
  }

  let latest = '—';
  let latestStamp = null;
  for (const r of (Array.isArray(reqs) ? reqs : [])) {
    const m = isoMinute(r.last_seen);
    if (m === null) continue;
    if (latestStamp === null || m > latestStamp) {
      latestStamp = m;
      latest = r.last_seen_text;
    }
  }
  tel.appendChild(telItem('节点', rows.length + 1));
  tel.appendChild(telItem('边', rows.length));
  tel.appendChild(telItem('最大深度', '2'));
  tel.appendChild(telItem('未覆盖主机', '0'));
  tel.appendChild(telItem('更新', latest));
}

function renderMatrix(analyzers, hosts, findings, hostError) {
  const head = $('matrix-head');
  const body = $('matrix-rows');
  if (!head || !body) return;
  clear(head);
  clear(body);

  const rows = Array.isArray(hosts) ? hosts : [];
  const allFindings = Array.isArray(findings) ? findings : [];
  if (hostError) {
    const tr = el('tr');
    tr.appendChild(el('th', '', '分析器 / 主机'));
    tr.appendChild(el('th', '', '—'));
    head.appendChild(tr);
    const empty = el('tr');
    const td = el('td', 'empty-cell', '主机清单加载失败：' + hostError + '——矩阵没有列可画。');
    td.colSpan = 2;
    empty.appendChild(td);
    body.appendChild(empty);
    return;
  }
  if (rows.length === 0) {
    const tr = el('tr');
    tr.appendChild(el('th', '', '分析器 / 主机'));
    const th = el('th', '', '—');
    th.colSpan = 1;
    tr.appendChild(th);
    head.appendChild(tr);
    const empty = el('tr');
    const td = el('td', 'empty-cell', '这个批次里还没有主机：矩阵没有列可画。');
    td.colSpan = 2;
    empty.appendChild(td);
    body.appendChild(empty);
    return;
  }

  const hr = el('tr');
  hr.appendChild(el('th', '', '分析器 / 主机'));
  for (const h of rows) hr.appendChild(el('th', '', h.host_key));
  const sth = el('th', 'st', '状态');
  hr.appendChild(sth);
  head.appendChild(hr);

  const names = Array.isArray(analyzers) ? analyzers : [];
  if (names.length === 0) {
    const tr = el('tr');
    const first = el('td');
    first.appendChild(document.createTextNode('分析器'));
    first.appendChild(el('span', 'ver', '  未注册或清单加载失败'));
    tr.appendChild(first);
    for (const h of rows) {
      const td = el('td');
      const cell = el('span', 'cellv na', '—');
      cell.title = '不知道有哪些分析器：不能写成"没有发现"';
      td.appendChild(cell);
      tr.appendChild(td);
    }
    const st = el('td');
    st.appendChild(el('span', 'tag bad', '无分析器'));
    tr.appendChild(st);
    body.appendChild(tr);
  }
  for (const name of names) {
    const tr = el('tr');
    const first = el('td');
    first.appendChild(document.createTextNode(name));
    first.appendChild(el('span', 'ver', '  内置'));
    tr.appendChild(first);
    for (const h of rows) {
      const count = allFindings.filter((f) => f.analyzer === name && f.host_key === h.host_key).length;
      const td = el('td');
      td.appendChild(el('span', 'cellv ' + (count > 0 ? 'hi' : 'z'), count > 0 ? String(count) : '—'));
      td.title = count > 0
        ? name + ' 在 ' + h.host_key + ' 留下 ' + count + ' 条结论'
        : name + ' 在 ' + h.host_key + ' 没有留下结论（本版本没有"已扫描"记录，不等于已覆盖）';
      tr.appendChild(td);
    }
    const st = el('td');
    st.appendChild(el('span', 'tag ok', '内置'));
    tr.appendChild(st);
    body.appendChild(tr);
  }

  // 外部工具适配器没有接入：显示"未检查"，绝不显示"没有发现"。
  const ext = el('tr');
  const extFirst = el('td');
  extFirst.appendChild(document.createTextNode('外部工具'));
  extFirst.appendChild(el('span', 'ver', '  未接入'));
  ext.appendChild(extFirst);
  for (const h of rows) {
    const td = el('td');
    const cell = el('span', 'cellv na', '未检查');
    cell.title = '外部工具适配器未接入：不知道这一格有没有东西，不能写成"没有发现"';
    td.appendChild(cell);
    ext.appendChild(td);
  }
  const extSt = el('td');
  extSt.appendChild(el('span', 'tag bad', '未接入'));
  ext.appendChild(extSt);
  body.appendChild(ext);
}

// ---------------------------------------------------------------- 操作中枢
// bootConsole 渲染「操作中枢」页：各功能模块的开关、地址、计数与证书。
//
// 它与项目概览分开是刻意的：概览回答"现在是什么样"（只看结果），这里回答"接下来能做什么"。
// 采集状态读不到时只有这一页失败，概览照常显示——反过来也一样，代理没开不该看起来像
// "概览坏了"。
async function bootConsole() {
  const body = $('mod-collect-body');
  const badge = $('mod-collect-state');
  if (!body || !badge) return;
  const status = $('list-status');
  let st;
  try {
    st = await getJSON('/api/collect/status');
  } catch (err) {
    clear(body);
    body.appendChild(el('p', 'msg-note is-error', '读不到被动收集状态：' + err.message));
    badge.textContent = '未知';
    badge.className = 'badge badge-unknown';
    const note = $('modules-note');
    if (note) note.textContent = '功能模块状态未知';
    if (status) setStatus(status, '被动收集状态读取失败：' + err.message, true);
    return;
  }
  renderCollect(body, badge, st);
  if (status) {
    setStatus(status, st.running === true
      ? '被动收集中：' + (st.listen || '') + ' · 已抓 ' + ((st.stats || {}).seen || 0) + ' 条'
      : '被动收集未开启', false);
  }
}

// currentProjectId 从地址里读项目号。地址是"我在哪个项目"的唯一来源（与导航同一条规矩）。
function currentProjectId() {
  const m = /^\/p\/(\d+)(\/|$)/.exec(here());
  return m ? Number(m[1]) : 0;
}

function renderCollect(body, badge, st) {
  clear(body);
  const running = st.running === true;
  badge.textContent = running ? '运行中' : '已停止';
  badge.className = running ? 'badge badge-low' : 'badge badge-unknown';
  const note = $('modules-note');
  if (note) note.textContent = running ? ('正在抓：' + (st.listen || '')) : '未开启';

  // ① 地址与开关
  const bar = el('div', 'mod-bar');
  if (running) {
    bar.appendChild(el('span', 'mod-k', '代理地址'));
    bar.appendChild(el('code', 'mod-addr', st.listen || '—'));
    bar.appendChild(el('span', 'mod-k', '项目'));
    bar.appendChild(el('span', 'mod-v', st.project_name || ('#' + st.project_id)));
    const stop = el('button', 'btn', '停止');
    stop.type = 'button';
    stop.addEventListener('click', () => collectAction(stop, '/api/collect/stop', {}));
    bar.appendChild(stop);
  } else {
    bar.appendChild(el('span', 'mod-k', '监听'));
    bar.appendChild(el('span', 'mod-v', '未启动（默认 127.0.0.1:8090）'));
    const pid = currentProjectId();
    const start = el('button', 'btn btn-primary', '开启被动收集');
    start.type = 'button';
    // 地址里没有项目号就不让开：代理必须绑一个项目，否则抓到的请求没有归属。
    start.disabled = pid === 0;
    if (pid === 0) start.title = '这段地址里没有项目号，先回到 /p/{id}/overview 再开';
    start.addEventListener('click', () => collectAction(start, '/api/collect/start', {
      project_id: pid, addr: '127.0.0.1:8090', lan: false
    }));
    bar.appendChild(start);
  }
  body.appendChild(bar);

  if (running) {
    body.appendChild(el('p', 'mod-line',
      '把 Yakit / Burp 的「上游代理」或「下游代理」填成上面这个地址；也可以在浏览器或手机上直接把它当 HTTP 代理用。HTTPS 由本机证书接管（目标证书我们不校验——渗透目标的自签与过期是常态）。'));
  }

  // ② 计数
  const s = st.stats || {};
  const parts = ['已抓 ' + (s.seen || 0) + ' 条', '入库 ' + (s.stored || 0) + ' 条'];
  if (s.failed) parts.push('失败 ' + s.failed + ' 次');
  if (s.truncated) parts.push('超长截断 ' + s.truncated + ' 条');
  if (s.last_at) parts.push('最近 ' + String(s.last_at).replace('T', ' ').slice(0, 19));
  body.appendChild(el('p', 'mod-line', parts.join(' · ')));
  if (s.last_error) body.appendChild(el('p', 'msg-note is-error', '最近一次错误：' + s.last_error));

  // ③ 证书
  const ca = st.ca || {};
  const cert = el('div', 'mod-cert');
  cert.appendChild(el('span', 'mod-k', '根证书'));
  cert.appendChild(el('span', 'mod-v',
    ca.install_state === 'installed' ? '已安装'
      : ca.install_state === 'missing' ? '未安装' : '状态未知'));
  if (ca.fingerprint_sha1) cert.appendChild(el('span', 'mod-fp', ca.fingerprint_sha1));
  body.appendChild(cert);
  if (ca.why) body.appendChild(el('p', 'mod-line', ca.why));

  const actions = el('div', 'mod-bar');
  if (ca.present) {
    const dl = el('a', 'btn', '下载证书');
    dl.href = '/api/collect/ca.crt';
    dl.setAttribute('download', 'vhk-ca.crt');
    actions.appendChild(dl);
    if (ca.install_state === 'installed') {
      const del = el('button', 'btn', '一键卸载');
      del.type = 'button';
      del.addEventListener('click', () => collectAction(del, '/api/collect/ca/uninstall', {}));
      actions.appendChild(del);
    } else {
      const ins = el('button', 'btn', '一键安装');
      ins.type = 'button';
      ins.addEventListener('click', () => collectAction(ins, '/api/collect/ca/install', {}));
      actions.appendChild(ins);
    }
  }
  body.appendChild(actions);

  body.appendChild(el('p', 'mod-line',
    '只绑本机回环：这个端口没有鉴权，能连上的人就能看见你抓到的全部流量。安装证书会往 Windows 的「当前用户 → 受信任的根证书颁发机构」写一条；卸载按指纹精确删，只删我们这一张。'));
}

async function collectAction(btn, url, payload) {
  const old = btn.textContent;
  btn.disabled = true;
  btn.textContent = '处理中…';
  try {
    await postJSON(url, payload || {});
    await bootConsole();
  } catch (err) {
    btn.disabled = false;
    btn.textContent = old;
    const body = $('mod-collect-body');
    if (body) body.appendChild(el('p', 'msg-note is-error', err.message));
  }
}

function renderOverviewSide(analyzers, findings, findTotal, scope) {
  // 分析器就绪
  const readyList = $('ready-list');
  const readyCount = $('ready-count');
  if (readyList) {
    clear(readyList);
    if (analyzers === null) {
      readyList.appendChild(el('div', 'notice is-error', '分析器清单加载失败'));
      if (readyCount) readyCount.textContent = '—';
    } else if (analyzers.length === 0) {
      readyList.appendChild(el('div', 'notice is-quiet', '服务端没有注册任何分析器。'));
      if (readyCount) readyCount.textContent = '0 / 0';
    } else {
      for (const name of analyzers) {
        const row = el('div', 'tool');
        row.appendChild(el('span', 'led ok'));
        row.appendChild(el('span', 'nm', name));
        row.appendChild(el('span', 'vv', '内置'));
        row.appendChild(el('span', 'st ok', 'READY'));
        readyList.appendChild(row);
      }
      const ext = el('div', 'tool');
      ext.appendChild(el('span', 'led warn'));
      ext.appendChild(el('span', 'nm', '外部工具'));
      ext.appendChild(el('span', 'vv', '—'));
      ext.appendChild(el('span', 'st warn', '未接入'));
      readyList.appendChild(ext);
      readyList.appendChild(el('p', 'msg-note', '外部适配器 0 个。'));
      if (readyCount) readyCount.textContent = analyzers.length + ' / ' + analyzers.length;
    }
  }

  // 批次状态
  const runBox = $('run-panel');
  if (runBox) {
    clear(runBox);
    const batches = (scope && Array.isArray(scope.batches)) ? scope.batches : [];
    const b = batches.find((x) => x.run_id === scope.current_run);
    if (!b) {
      runBox.appendChild(el('div', 'notice is-quiet', '这个项目还没有批次：导入一条请求之后才会有。'));
    } else {
      const running = String(b.status).toLowerCase() === 'running';
      const task = el('div', 'task');
      const r1 = el('div', 'r1');
      r1.appendChild(el('span', running ? 'led run' : 'led ok'));
      r1.appendChild(el('span', 'nm', b.label));
      r1.appendChild(el('span', 'pct' + (running ? '' : ' done'), running ? '进行中' : '已结束'));
      task.appendChild(r1);
      task.appendChild(el('div', 'sub', b.requests + ' 条请求 · 批次 #' + b.run_id));
      runBox.appendChild(task);
    }
  }

  // 最近结论
  const recent = $('recent-list');
  const recentCount = $('recent-count');
  if (recent) {
    clear(recent);
    if (!Array.isArray(findings)) {
      recent.appendChild(el('div', 'notice is-error', '发现列表加载失败'));
      if (recentCount) recentCount.textContent = '—';
    } else if (findings.length === 0) {
      recent.appendChild(el('div', 'notice is-quiet', '这个批次里还没有结论。'));
      if (recentCount) recentCount.textContent = '0';
    } else {
      for (const f of findings.slice(0, 5)) {
        const task = el('div', 'task');
        const r1 = el('div', 'r1');
        r1.appendChild(el('span', 'led ' + sevLed(f.severity)));
        r1.appendChild(el('span', 'nm', f.title));
        const pct = el('span', 'pct' + (severityKey(f.severity) === 'critical' || severityKey(f.severity) === 'high' ? ' bad' : ''), f.severity_label || f.severity);
        r1.appendChild(pct);
        task.appendChild(r1);
        const pos = positionOf(f.detail);
        const subText = f.host_key + f.path + (pos ? ' · ' + pos : '');
        const sub = el('div', 'sub', subText);
        sub.title = subText;
        task.appendChild(sub);
        recent.appendChild(task);
      }
      if (recentCount) recentCount.textContent = findTotal === null ? findings.length : findTotal;
    }
  }
}

// ---------------------------------------------------------------- 页面：目标范围
// ---------------------------------------------------------------- 页面：目标范围
// 目标范围回答"这个项目被允许碰什么"。白/黑名单逐条编辑，保存后**立刻**生效：代理转发前
// 与入库前各有一处执行点，两处共用同一份策略（internal/scope）。

// scopeDraft 是页面上的草稿。改动先落在这里，按「保存」才写库——
// 边改边存会把"我想试一下这条规则"变成一次立刻作用在真实流量上的操作。
let scopeDraft = null;
let scopeKinds = ['host', 'suffix', 'cidr'];

async function bootScope() {
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  let resp;
  try {
    resp = await getJSON('/api/scope/policy' + apiQuery());
  } catch (err) {
    setStatus(status, '目标范围读取失败：' + err.message, true);
    return;
  }
  scopeKinds = (Array.isArray(resp.kinds) && resp.kinds.length > 0) ? resp.kinds : scopeKinds;
  const p = resp.policy || {};
  const toRule = (r) => ({
    kind: r.kind || 'host',
    value: r.value || '',
    raw: r.raw || r.value || '',
    reason: r.reason || ''
  });
  scopeDraft = {
    allow_all_when_empty: p.allow_all_when_empty !== false,
    objective: p.objective || '',
    allow: (p.allow || []).map(toRule),
    deny: (p.deny || []).map(toRule)
  };
  renderScopeForm(resp);
  setStatus(status, describeScope(resp), false);
}

function describeScope(resp) {
  const p = (resp && resp.policy) || {};
  const allow = (p.allow || []).length;
  const deny = (p.deny || []).length;
  let line = '白名单 ' + allow + ' 条 · 黑名单 ' + deny + ' 条';
  if (allow === 0) line += p.allow_all_when_empty === false ? ' · 空白名单＝全部拒绝' : ' · 空白名单＝全部放行';
  const blocks = (resp && resp.blocks) || {};
  if (blocks.total) line += ' · 已拦截 ' + blocks.total + ' 次';
  if (resp && resp.warnings && resp.warnings.length) line += ' · ' + resp.warnings.length + ' 条提示';
  return line;
}

function renderScopeForm(resp) {
  const objective = $('scope-objective');
  if (objective) {
    objective.value = scopeDraft.objective;
    objective.oninput = () => { scopeDraft.objective = objective.value; };
  }
  const allowAll = $('scope-allow-all');
  if (allowAll) {
    allowAll.checked = scopeDraft.allow_all_when_empty;
    allowAll.onchange = () => {
      scopeDraft.allow_all_when_empty = allowAll.checked;
      updateScopeCounts();
    };
  }
  if ($('scope-allow-add')) $('scope-allow-add').onclick = () => addScopeRule('allow');
  if ($('scope-deny-add')) $('scope-deny-add').onclick = () => addScopeRule('deny');
  if ($('scope-save')) $('scope-save').onclick = () => saveScopePolicy();
  if ($('scope-reload')) $('scope-reload').onclick = () => void bootScope();

  // 原文与被拦记录只在读入时渲染一次（它们不是草稿的一部分）。
  setText('scope-json', (resp && resp.raw) ? resp.raw : '（空）');
  renderScopeBlocks((resp && resp.blocks) || { total: 0, recent: [] });
  renderScopeWarnings((resp && resp.warnings) || []);
  renderScopeRules();
}

function renderScopeWarnings(warnings) {
  const box = $('scope-warnings');
  if (!box) return;
  clear(box);
  if (!warnings.length) return;
  const note = el('p', 'msg-note is-error', '库里的 scope_json 有需要你知道的地方：');
  box.appendChild(note);
  for (const w of warnings) box.appendChild(el('p', 'mod-line', '· ' + w));
}

function renderScopeRules() {
  renderScopeTable('scope-allow-rows', 'allow');
  renderScopeTable('scope-deny-rows', 'deny');
  updateScopeCounts();
}

function updateScopeCounts() {
  const allow = scopeDraft ? scopeDraft.allow.length : 0;
  const deny = scopeDraft ? scopeDraft.deny.length : 0;
  setText('scope-allow-count', allow + ' 条');
  setText('scope-deny-count', deny + ' 条');
  const note = $('scope-allow-mode');
  if (note) {
    const all = scopeDraft && scopeDraft.allow_all_when_empty;
    setText('scope-allow-mode', all
      ? '空白名单时：放行所有目标'
      : '空白名单时：全部拒绝（只允许白名单内的目标）');
    note.className = all ? 'msg-note' : 'msg-note is-error';
  }
}

function renderScopeTable(tbodyID, listName) {
  const tbody = $(tbodyID);
  if (!tbody) return;
  clear(tbody);
  const list = scopeDraft ? scopeDraft[listName] : [];
  if (list.length === 0) {
    const tr = el('tr');
    const td = el('td', 'empty-cell', listName === 'allow' ? '还没有白名单规则' : '还没有黑名单规则');
    td.colSpan = 4;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  list.forEach((rule, i) => tbody.appendChild(scopeRuleRow(listName, rule, i)));
}

function scopeRuleRow(listName, rule, index) {
  const tr = el('tr');

  const tdKind = el('td');
  const sel = el('select', 'input');
  for (const k of scopeKinds) {
    const opt = el('option', '', k);
    opt.value = k;
    if (k === rule.kind) opt.selected = true;
    sel.appendChild(opt);
  }
  sel.addEventListener('change', () => {
    rule.kind = sel.value;
    // 占位符跟着种类走：cidr 的写法与 host 完全不同，给错例子等于让人写错。
    const input = tr.querySelector('input');
    if (input) input.placeholder = scopePlaceholder(rule.kind);
  });
  tdKind.appendChild(sel);
  tr.appendChild(tdKind);

  const tdVal = el('td');
  const input = el('input', 'input mono-cell');
  input.value = rule.raw || rule.value;
  input.placeholder = scopePlaceholder(rule.kind);
  input.addEventListener('input', () => {
    rule.value = input.value;
    rule.raw = input.value;
  });
  tdVal.appendChild(input);
  tr.appendChild(tdVal);

  const tdWhy = el('td');
  const why = el('input', 'input');
  why.value = rule.reason || '';
  why.placeholder = '为什么允许它（可以空）';
  why.addEventListener('input', () => { rule.reason = why.value; });
  tdWhy.appendChild(why);
  tr.appendChild(tdWhy);

  const tdDel = el('td', 'num');
  const del = el('button', 'btn btn-link is-danger', '删除');
  del.type = 'button';
  del.addEventListener('click', () => {
    scopeDraft[listName].splice(index, 1);
    // 索引会变，整表重画；不重画的话下一次删除会删错行。
    renderScopeRules();
  });
  tdDel.appendChild(del);
  tr.appendChild(tdDel);
  return tr;
}

function scopePlaceholder(kind) {
  if (kind === 'cidr') return '10.0.0.0/24 或 2001:db8::/32';
  if (kind === 'suffix') return '.acme.example 或 *.acme.example';
  return 'app.acme.example 或 10.0.0.5';
}

function addScopeRule(listName) {
  scopeDraft[listName].push({ kind: 'host', value: '', raw: '', reason: '' });
  renderScopeRules();
  // 新行落在末尾：把焦点给它，省掉"再去找一下刚加的那一行"。
  const tbody = $(listName === 'allow' ? 'scope-allow-rows' : 'scope-deny-rows');
  if (tbody) {
    const inputs = tbody.querySelectorAll('input.mono-cell');
    if (inputs.length) inputs[inputs.length - 1].focus();
  }
}

function renderScopeBlocks(blocks) {
  setText('scope-block-total', (blocks.total || 0) + ' 次');
  const box = $('scope-blocks');
  if (!box) return;
  clear(box);
  const recent = blocks.recent || [];
  if (recent.length === 0) {
    box.appendChild(el('p', 'msg-note', '还没有请求被拦下来。被拦的请求不发出去，也不进请求记录——它们只在这里出现。'));
    return;
  }
  for (const b of recent) {
    const row = el('div', 'tool');
    row.appendChild(el('span', 'nm', (b.at || '').replace('T', ' ').slice(0, 19)));
    row.appendChild(el('span', 'vv', b.host || '—'));
    row.appendChild(el('span', 'st warn', b.why || ''));
    box.appendChild(row);
  }
}

async function saveScopePolicy() {
  const btn = $('scope-save');
  const status = $('list-status');
  if (!scopeDraft) return;
  // 空白行不提交：用户点了「添加一条」又没填，不该因此整个保存失败。
  const clean = (list) => list
    .filter((r) => String(r.value || '').trim() !== '')
    .map((r) => ({ kind: r.kind, value: String(r.value).trim(), raw: String(r.raw || r.value).trim(), reason: String(r.reason || '').trim() }));
  const payload = {
    project_id: currentProjectId(),
    policy: {
      allow: clean(scopeDraft.allow),
      deny: clean(scopeDraft.deny),
      allow_all_when_empty: scopeDraft.allow_all_when_empty,
      objective: String(scopeDraft.objective || '').trim()
    }
  };
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = '保存中…';
  try {
    await postJSON('/api/scope/policy' + apiQuery(), payload);
    await bootScope();
    setStatus(status, '已保存。新规则对下一条请求生效（包括正在跑的被动收集）。', false);
  } catch (err) {
    setStatus(status, '保存失败：' + err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = old;
  }
}

// ---------------------------------------------------------------- 页面：资产视图
// 资产视图只做汇总：把已经抓到的请求按 主机 → 端点 → 参数 归拢，用三种形式看。
// 三个视图读**同一份** /api/assets（切换只改 ?view=），所以一个视图里的数字与另一个里
// 必然一致——它们不各自去算。
const ASSET_VIEWS = ['graph', 'tree', 'cards', 'table'];

function assetView() {
  const v = queryParam('view');
  return ASSET_VIEWS.indexOf(v) >= 0 ? v : 'graph';
}

async function bootRecon() {
  const status = $('list-status');
  const view = assetView();
  setStatus(status, '加载中…', false);

  // 页签：当前那个标 on；链接带上已选的 view，其它查询参数（run）由 apiQuery 负责。
  for (const tab of document.querySelectorAll('.view-tab')) {
    const on = tab.getAttribute('data-view') === view;
    tab.classList.toggle('is-on', on);
    if (on) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
  for (const name of ASSET_VIEWS) {
    const box = $('view-' + name);
    if (box) box.hidden = name !== view;
  }

  let tree;
  try {
    tree = await getJSON('/api/assets' + apiQuery());
  } catch (err) {
    // 失败必须把**每一块**都改掉。上一版只改了顶部状态栏，左侧大面板与「层级链」还留着
    // HTML 里写死的"加载中…"，于是页面看起来仍在加载、实际早已失败——2026-11-22 用户
    // 看到的正是这个。占位符留在那里，本身就是一次误报。
    setStatus(status, '资产数据加载失败：' + err.message, true);
    setText('assets-summary', '加载失败');
    for (const id of ['graph-body', 'tree-body', 'view-cards', 'view-table']) {
      const box = $(id);
      if (!box) continue;
      clear(box);
      box.appendChild(el('p', 'msg-note is-error', '资产数据加载失败：' + err.message));
    }
    const levels = $('asset-levels');
    if (levels) {
      clear(levels);
      levels.appendChild(el('p', 'msg-note is-error', '没有数据可归纳。'));
    }
    return;
  }

  const hosts = Array.isArray(tree.hosts) ? tree.hosts : [];
  renderAssetLevels(tree);
  setText('assets-summary', '主机 ' + tree.hosts_n + ' · 端点 ' + tree.endpoints_n
    + ' · 参数 ' + tree.params_n + ' · 高危 ' + tree.high_n);

  if (view === 'graph') renderAssetGraph(hosts);
  else if (view === 'tree') renderAssetTree(hosts);
  else if (view === 'cards') renderAssetCards(hosts);
  else renderAssetTable(hosts);

  setStatus(status, hosts.length === 0
    ? '这个项目里还没有任何请求：资产是从请求记录推导出来的，先抓或导入一条。'
    : '共 ' + tree.hosts_n + ' 台主机 / ' + tree.endpoints_n + ' 个端点 / '
      + tree.params_n + ' 个参数 / ' + tree.requests_n + ' 条请求', false);
}

// renderAssetLevels 画右栏的层级链：哪几层是真的、哪几层没有。
//
// 它是这一页的核心说明，不是装饰：用户要弄清"包含与被包含"，就必须知道这条链走到哪一层
// 断了。把没做的层画成空行会让人以为"探过但为空"。
function renderAssetLevels(tree) {
  const box = $('asset-levels');
  if (!box) return;
  clear(box);
  const rows = [
    ['主机', String(tree.hosts_n) + ' 台', 'ok', '由 host_key 聚合'],
    ['端点', String(tree.endpoints_n) + ' 个', 'ok', 'method + 协议 + 路径 + 状态'],
    ['参数', String(tree.params_n) + ' 个', 'ok', '来自 query_keys，只有键名'],
    ['IP / 端口', '未推导', 'warn', '需要主动探测（操作中枢）'],
    ['指纹 / WAF', '未识别', 'warn', '需要主动发包'],
    ['根域名 / 组织', '未配置', 'warn', '还没有归属模型']
  ];
  for (const item of rows) {
    const row = el('div', 'tool');
    row.appendChild(el('span', 'nm', item[0]));
    row.appendChild(el('span', 'vv', item[1]));
    const badge = el('span', 'st ' + item[2], item[2] === 'ok' ? '有' : '缺');
    badge.title = item[3];
    row.appendChild(badge);
    box.appendChild(row);
  }
}

function assetEndpointLabel(ep) {
  return ep.scheme + '://' + ep.path;
}

function assetEndpointMeta(ep) {
  const bits = [ep.method, '状态 ' + (ep.status === 0 ? '—' : ep.status), ep.requests + ' 条'];
  if (ep.high > 0) bits.push('高危 ' + ep.high);
  return bits.join(' · ');
}

function assetRequestLink(hostKey, ep) {
  const run = queryParam('run');
  return projectPath('/requests') + '?host=' + encodeURIComponent(hostKey)
    + (run ? '&run=' + encodeURIComponent(run) : '');
}

// ---------------------------------------------------------------- 资产：网状图
// 手写的力导向布局 + SVG 渲染，不引任何图表库。
//
// # 为什么不引 d3 / vis.js / cytoscape
//
// 这个项目只有两个直接依赖（modernc.org/sqlite 与 golang.org/x/text），整个界面要嵌进单
// 二进制。为几十个节点引入一个几百 KB 的图表库，换来的是更漂亮的边和更慢的启动。力导向的
// 核心不过是三条力：斥力、弹簧、向心，写出来比调库参数还短。
//
// # 为什么布局是确定性的
//
// 初始位置按节点序号均匀铺在一个圆上，**不用 Math.random**。否则同一份数据每次打开都长得
// 不一样：截图没法讨论、回归没法比较、两个人看到的"这张图"不是同一张。
//
// # 力的三个参数是量出来的，不是猜的
//
// 判据是"簇间距 / 紧密度"（主机到它自己端点的平均距离，比上主机之间的距离）。实测 6 台
// 主机 16 个端点：
//
//	hostBoost=1  紧密度 119px  簇间距 493px  比值 4.14
//	hostBoost=8  紧密度  65px  簇间距 563px  比值 8.70   ← 采用
//
// hostBoost 是"主机对主机的斥力倍数"：没有它，所有簇心挤在中心，端点就分不出归属。

const GRAPH_FORCE = {
  iter: 700,
  repel: 20000,
  hostBoost: 3,
  // 弹簧的自然长度按"这台主机挂了多少个端点"自适应：固定长度会让端点多的主机把标签叠成
  // 一团。springBase + perDeg * sqrt(度数)：1 个端点约 84px，6 个端点约 104px。
  springBase: 70,
  perDeg: 14,
  springK: 0.12,
  centerPull: 0.0024,
  // minSep 是渲染上的最小可读间距（px）：主机半径 14 + 端点半径 5 + 一点空隙。
  // 布局收敛之后再做一遍去重叠，保证不会有两个点压在一起看不清。
  minSep: 26,
  // maxEndpoints 是一张图里最多画多少个端点。超过就按请求数取前 N 个——一台主机挂几百个
  // 端点时，力导向会挤成一团黑，而"哪些端点"这个问题明细表能完整回答。
  maxEndpoints: 60
};

function graphClamp(v, lo, hi) { return v < lo ? lo : (v > hi ? hi : v); }

// layoutForce 就地修改 nodes 的 x/y，返回同一个数组。
function layoutForce(nodes, links, W, H) {
  const n = nodes.length;
  const cx = W / 2, cy = H / 2;
  const o = GRAPH_FORCE;

  nodes.forEach((node, i) => {
    const a = (i / n) * Math.PI * 2;
    const r = Math.min(W, H) * 0.32;
    node.x = cx + Math.cos(a) * r;
    node.y = cy + Math.sin(a) * r;
    node.vx = 0;
    node.vy = 0;
  });

  // 每个节点的度数（主机挂了几个端点）：弹簧长度按 sqrt(度数) 自适应，
  // 否则端点多的主机会把自己的端点挤在同一个半径上，标签必然叠在一起。
  const deg = new Array(n).fill(0);
  for (const l of links) { deg[l.a]++; deg[l.b]++; }
  const wantLen = (i) => nodes[i].kind === 'host'
    ? o.springBase + o.perDeg * Math.sqrt(deg[i])
    : o.springBase;

  // 边界留白必须把**标签**算进去：主机标签是居中画在节点上方 20px 的一行字，
  // 宽度约 100px，只给节点留 34px 边距会让最右边那台主机的名字被 viewBox 裁掉
  // （实测：static.acme.example 与 api.acme.example 都被切了尾巴）。
  // 留白要把**标签**算进去，不是把节点算进去：
  //   主机标签画在 y=-(r+8)，r 最大 20，所以文字基线最高到 -28px，字高约 10px，
  //   顶端需要 38px。PAD_TOP=30 时最上面那台主机的名字会被画布上沿切掉（实测：
  //   httpbin.org 只剩半截）。同理底部要留够节点半径 + 光晕。
  // 水平留白按最长的主机名算：标签是 text-anchor:middle 画在节点中心，只给 70px 时
  // static.acme.example 这种长名字会被 viewBox 切掉。7px/字符 是 .ag-label（等宽 11px）
  // 实测宽度，取一半再加余量。运行时的仿真边界用的是同一个公式（见 renderAssetGraph
  // 里的 BX），两处必须一致：不一致会在边界附近出现一道看不见的墙。
  let longestHost = 0;
  for (const node of nodes) {
    if (node.kind === 'host') longestHost = Math.max(longestHost, String(node.label || '').length);
  }
  const PAD_X = Math.max(70, Math.round(longestHost * 7 * 0.5) + 18);
  const PAD_TOP = 46;
  const PAD_BOTTOM = 40;

  for (let step = 0; step < o.iter; step++) {
    const t = 0.9 - 0.75 * (step / o.iter);
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) {
          // 完全重合时给一个确定的偏移（不随机油），否则两个点在整轮迭代里都不动。
          dx = ((i % 2) ? 1 : -1) * 0.7;
          dy = 0.7;
          d2 = dx * dx + dy * dy;
        }
        const d = Math.sqrt(d2);
        const boost = (a.kind === 'host' && b.kind === 'host') ? o.hostBoost : 1;
        const f = (o.repel * boost) / d2;
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy;
        b.vx += fx; b.vy += fy;
      }
    }
    for (const l of links) {
      const a = nodes[l.a], b = nodes[l.b];
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.hypot(dx, dy) || 1;
      const want = Math.max(wantLen(l.a), wantLen(l.b));
      const f = (d - want) * o.springK;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy;
      b.vx -= fx; b.vy -= fy;
    }
    for (const node of nodes) {
      node.vx += (cx - node.x) * o.centerPull;
      node.vy += (cy - node.y) * o.centerPull;
      node.x = graphClamp(node.x + graphClamp(node.vx * t, -24, 24), PAD_X, W - PAD_X);
      node.y = graphClamp(node.y + graphClamp(node.vy * t, -24, 24), PAD_TOP, H - PAD_BOTTOM);
      node.vx *= 0.55;
      node.vy *= 0.55;
    }
  }

  // 去重叠：布局收敛之后仍有两点贴在一起时，沿连线把它们推开。
  for (let pass = 0; pass < 24; pass++) {
    let moved = false;
    for (let i = 0; i < n; i++) {
      for (let j = i + 1; j < n; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d = Math.hypot(dx, dy);
        if (d >= o.minSep) continue;
        if (d < 0.5) { dx = 0.5; dy = 0; d = 0.5; }
        const push = (o.minSep - d) / 2;
        const ux = dx / d, uy = dy / d;
        a.x -= ux * push; a.y -= uy * push;
        b.x += ux * push; b.y += uy * push;
        moved = true;
      }
    }
    for (const node of nodes) {
      node.x = graphClamp(node.x, PAD_X, W - PAD_X);
      node.y = graphClamp(node.y, PAD_TOP, H - PAD_BOTTOM);
    }
    if (!moved) break;
  }
  return nodes;
}

// buildGraph 把 /api/assets 的树摊平成节点与边。
//
// 节点 id 必须**稳定**：它用来在 hover 时找邻居，也用来给不同的端点生成不同的 id。
// 用 host + method + scheme + path + status，因为同一个 path 的 GET 与 POST 是两个端点
// （这正是 V1 的端点主键）。
function buildGraph(hosts) {
  const nodes = [];
  const links = [];
  let dropped = 0;
  for (const h of hosts) {
    const hostID = 'h:' + h.host_key;
    nodes.push({
      id: hostID, kind: 'host', label: h.host_key, host: h.host_key,
      high: h.high, weight: h.requests
    });
    const eps = h.endpoints.slice().sort((a, b) => b.requests - a.requests || b.high - a.high);
    for (const ep of eps) {
      if (nodes.filter((x) => x.kind === 'endpoint').length >= GRAPH_FORCE.maxEndpoints) {
        dropped++;
        continue;
      }
      const id = 'e:' + h.host_key + ':' + ep.method + ':' + ep.scheme + ':' + ep.path + ':' + ep.status;
      nodes.push({
        id, kind: 'endpoint', label: ep.path || '/', host: h.host_key,
        method: ep.method, high: ep.high, weight: ep.requests
      });
      links.push({ from: hostID, to: id });
    }
  }
  return { nodes, links, dropped };
}

function svgEl(name, attrs) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', name);
  if (attrs) {
    for (const k of Object.keys(attrs)) node.setAttribute(k, String(attrs[k]));
  }
  return node;
}

// 正在跑的动画句柄。切换视图或重新渲染之前必须取消，否则 rAF 会一直跑在一棵已经被 clear()
// 掉的 DOM 上——既浪费 CPU，又会往一个不可见的 svg 里写属性。
let graphRAF = 0;
let graphTimer = 0;

function stopGraphAnimation() {
  if (graphRAF) {
    cancelAnimationFrame(graphRAF);
    graphRAF = 0;
  }
  if (graphTimer) {
    clearTimeout(graphTimer);
    graphTimer = 0;
  }
}

function renderAssetGraph(hosts) {
  const box = $('graph-body');
  if (!box) return;
  stopGraphAnimation();
  clear(box);
  // 记住这份数据：「重新布局」要把拖过的位置与固定标记一起丢掉重算。
  box.__hosts = hosts;

  if (hosts.length === 0) {
    box.appendChild(el('p', 'msg-note', '还没有主机。抓或导入一条请求之后，这里会出现主机与它的端点。'));
    return;
  }

  const { nodes, links, dropped } = buildGraph(hosts);
  const W = Math.max(560, box.clientWidth || 900);
  const H = Math.max(360, box.clientHeight || 520);
  const idx = new Map();
  nodes.forEach((node, i) => idx.set(node.id, i));
  for (const l of links) { l.a = idx.get(l.from); l.b = idx.get(l.to); }

  // 先离线把布局算好（700 次迭代，收敛质量有保证），再让节点从中心**缓动**过去——这就是
  // 入场动画。不把力仿真搬到每帧里跑：alpha 随时间衰减会把布局冻结在半路上（实测：6 个簇
  // 会歪在右下角，端点排成一条横线），那是动画好看但图变错。
  layoutForce(nodes, links, W, H);
  const targets = nodes.map((n) => ({ x: n.x, y: n.y }));

  // 起点：全部堆在中心附近（角度按序号均匀分布，**不用 random**）。
  nodes.forEach((node, i) => {
    const a = (i / nodes.length) * Math.PI * 2;
    node.x = W / 2 + Math.cos(a) * 18;
    node.y = H / 2 + Math.sin(a) * 18;
    node.vx = 0;
    node.vy = 0;
    // 半径按"这条东西的分量"分级：主机看请求数，端点看请求数与高危。
    node.r = node.kind === 'host'
      ? 12 + Math.min(8, Math.sqrt(node.weight || 1) * 2.2)
      : 4 + Math.min(3.5, Math.sqrt(node.weight || 1) * 1.1) + (node.high > 0 ? 1.5 : 0);
  });

  const nodeById = new Map();
  for (const node of nodes) nodeById.set(node.id, node);

  const svg = svgEl('svg', {
    class: 'asset-graph', viewBox: '0 0 ' + W + ' ' + H,
    preserveAspectRatio: 'xMidYMid meet', role: 'img'
  });
  svg.appendChild(svgEl('title')).textContent =
    '资产网状图：' + hosts.length + ' 台主机、' + (nodes.length - hosts.length) + ' 个端点';

  // 节点数量大的时候关掉发光：滤镜是逐个元素做高斯模糊，200 个节点上会明显掉帧。
  const useGlow = nodes.length <= 120;
  if (useGlow) {
    const defs = svgEl('defs');
    const filter = svgEl('filter', { id: 'ag-glow', x: '-70%', y: '-70%', width: '240%', height: '240%' });
    const blur = svgEl('feGaussianBlur', { stdDeviation: '3.2', result: 'b' });
    const merge = svgEl('feMerge');
    merge.appendChild(svgEl('feMergeNode', { in: 'b' }));
    merge.appendChild(svgEl('feMergeNode', { in: 'SourceGraphic' }));
    filter.appendChild(blur);
    filter.appendChild(merge);
    defs.appendChild(filter);
    svg.appendChild(defs);
  }

  const viewport = svgEl('g', { class: 'ag-viewport' });
  const gEdges = svgEl('g', { class: 'ag-edges' });
  const gNodes = svgEl('g', { class: 'ag-nodes' });
  viewport.appendChild(gEdges);
  viewport.appendChild(gNodes);
  svg.appendChild(viewport);

  const view = { k: 1, tx: 0, ty: 0 };
  const applyView = () => {
    viewport.setAttribute('transform',
      'translate(' + view.tx.toFixed(2) + ',' + view.ty.toFixed(2) + ') scale(' + view.k.toFixed(3) + ')');
  };

  const toLocal = (evt) => {
    const pt = svg.createSVGPoint();
    pt.x = evt.clientX;
    pt.y = evt.clientY;
    const p = pt.matrixTransform(svg.getScreenCTM().inverse());
    return { x: (p.x - view.tx) / view.k, y: (p.y - view.ty) / view.k };
  };

  const epOfNode = new Map();
  for (const node of nodes) epOfNode.set(node.id, []);

  const edgeEls = [];
  for (const l of links) {
    const line = svgEl('line', { class: 'ag-edge' });
    line.dataset.key = nodes[l.a].id + '|' + nodes[l.b].id;
    gEdges.appendChild(line);
    edgeEls.push(line);
    epOfNode.get(nodes[l.a].id).push(line);
    epOfNode.get(nodes[l.b].id).push(line);
  }

  const nodeEls = [];
  const nodeG = new Map();
  const hostCount = hosts.length;
  const showLabels = (nodes.length - hostCount) <= 30;

  for (const node of nodes) {
    const isHost = node.kind === 'host';
    const g = svgEl('g', {
      class: 'ag-node ' + (isHost ? 'is-host' : 'is-ep') + (node.high > 0 ? ' has-high' : '')
    });
    g.dataset.id = node.id;
    g.dataset.host = node.host;

    const title = svgEl('title');
    title.textContent = isHost
      ? node.label + ' · ' + node.weight + ' 条请求' + (node.high ? ' · 高危 ' + node.high : '')
      : node.method + ' ' + node.label + ' · ' + node.weight + ' 条请求' + (node.high ? ' · 高危 ' + node.high : '');
    g.appendChild(title);

    const circle = svgEl('circle', { r: node.r.toFixed(1) });
    if (useGlow) circle.setAttribute('filter', 'url(#ag-glow)');
    g.appendChild(circle);

    if (isHost || showLabels) {
      const label = isHost ? node.label : (node.path || '/');
      const text = svgEl('text', {
        x: 0, y: -(node.r + 8),
        'text-anchor': 'middle',
        class: 'ag-label' + (isHost ? ' is-host' : '')
      });
      text.textContent = isHost ? label : (node.method + ' ' + label);
      g.appendChild(text);
    }

    nodeG.set(node.id, g);
    nodeEls.push(g);
    gNodes.appendChild(g);
  }

  // render 把当前坐标写回 DOM：每帧所有节点与所有边都要重画，否则只有数据在变、画面是静的。
  // 渲染位置 = 仿真位置 + 呼吸偏移。
  //
  // 呼吸只改 bx/by（渲染偏移），绝不写回 node.x/node.y：那两个是仿真的状态变量，
  // 写进去等于让动画污染物理，下一次求解会把这个偏移当成真实位置继续推。
  // 边也要加同样的偏移，否则呼吸时节点会和连线脱开。
  const render = () => {
    for (const line of edgeEls) {
      const parts = line.dataset.key.split('|');
      const a = nodeById.get(parts[0]);
      const b = nodeById.get(parts[1]);
      if (!a || !b) continue;
      line.setAttribute('x1', (a.x + (a.bx || 0)).toFixed(1));
      line.setAttribute('y1', (a.y + (a.by || 0)).toFixed(1));
      line.setAttribute('x2', (b.x + (b.bx || 0)).toFixed(1));
      line.setAttribute('y2', (b.y + (b.by || 0)).toFixed(1));
    }
    for (const node of nodes) {
      const g = nodeG.get(node.id);
      if (g) {
        g.setAttribute('transform', 'translate('
          + (node.x + (node.bx || 0)).toFixed(1) + ','
          + (node.y + (node.by || 0)).toFixed(1) + ')');
      }
    }
  };

  // 动画分两段：
  //
  //   ① enter   从中心缓动到布局算好的位置（指数缓动 0.09/帧，约 1.5 秒）
  //   ② breathe 到位之后，每个节点绕自己的目标位置做极小的漂移，整张图一直是"活"的
  //
  // 为什么不是"一直跑力仿真"（Kimi 那版的做法）：alpha 随时间衰减会把布局冻结在半路上，
  // 实测 6 个簇歪在右下角、app.acme.example 的端点排成一条横线。布局必须离线算好，动画
  // 只能作用在**已经算好的位置**上——这是"好看"与"对"之间唯一能同时成立的方案。
  //
  // 漂移是确定性的：相位/幅度/速度全部由节点序号推出，不用 Math.random。同一份数据在任意
  // 时刻只有时间 t 不同，所以它可复现、可讨论、可截图对照。
  //
  // 系统设了 prefers-reduced-motion 时，直接落到终点，不入场也不呼吸。
  const reduceMotion = typeof window !== 'undefined'
    && typeof window.matchMedia === 'function'
    && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const originAt = (typeof performance !== 'undefined' ? performance.now() : Date.now());
  let phase = 'enter';

  // 拖动中的节点。这个声明**必须**在交互绑定之前：本文件是 'use strict'，少一个 let
  // 会让 pointerdown 里那句赋值抛 ReferenceError，后面的逻辑全部不执行。
  // （这不是假设：2026-11-22 就这么坏过一次，症状是"画布能拖、节点拖不动"。）
  let dragNode = null;

  // ---- 力仿真：拖的时候整张图在实时重算，松手后力平衡接管 ----
  //
  // 第 4 版。前三版都不对，错法各不相同：
  //   ① 邻居不动      边拉成一条直线，整张图像贴纸
  //   ② 松手弹回      "没有水母那种拖哪放哪，位置还是固定的"
  //   ③ 弹簧单向追随  只有被拖节点周围一圈在动，整体仍像一根橡皮筋
  //
  // 参考物是本机 Obsidian 1.6.7 的关系图谱。把 resources/obsidian.asar 解开，真正的
  // 物理引擎是 /sim.js（17KB，d3-force 的 WASM 移植）。手感的关键不在力模型，而在
  // 两行状态更新：
  //
  //   sim.js   if (alphaTarget !== undefined) alphaTarget = t.alphaTarget
  //            alpha += (alphaTarget - alpha) * alphaDecay
  //   app.js   拖动 -> postMessage({alpha: .3, alphaTarget: .3, run: true})
  //            松手 -> postMessage({alphaTarget: 0})
  //
  // **拖动期间 alphaTarget = 0.3，永不冷却**：整张图以全功率持续求解。别的节点不是被
  // 弹簧"拽"过去，而是在新位置上重新求平衡；松手才冷却，图停在力平衡处。水母感就是这个，
  // 也正是③缺的东西——局部弹簧只能带动一圈邻居，不会让整张网重新成形。
  //
  // 被拖节点用 fx/fy 硬固定（sim.js: null == node.fx ? … : (node.x = node.fx, node.vx = 0)）。
  // 松手清掉 fx/fy，力接管：节点会漂几像素到平衡点，但不弹回原位。
  //
  // 仍然是确定的：初始位置来自离线布局（按序号排布，不用 Math.random），力的一步也是
  // 确定的，所以同一份数据必然得到同一张图、同一张截图。
  const SIM = {
    alpha: 0,            // 0 = 完全静止。首屏的离线布局算完之后就是这个状态。
    alphaTarget: 0,
    alphaMin: 0.001,     // 低于它、且目标也是 0 时，真的停下（交回呼吸动画）
    alphaDecay: 0.08,    // Obsidian 用 0.0228（约 2 秒才起来）；这里快些，否则
                         // "抓起节点"之后要等一下图才肯动，手感是迟滞的。
    gain: 2.0,           // 位移增益：vx * alpha * gain
    decay: 0.55,         // 速度阻尼，与离线布局里的 0.55 是同一个数
  };

  // 画布边界。这里**不能**照抄 layoutForce 里的 PAD_X：那个常数只保证"节点"不被切，
  // 而主机标签是以节点为中心、text-anchor: middle 画的，static.acme.example 这种
  // 长名字大约 120px 宽，节点离右边 40px 时名字就被 viewBox 切掉一半
  // （实测：第 4 版做完力仿真后，static.acme.example 显示成 static.acme.exam）。
  //
  // 所以按**最长的那个主机名**算留白：半个字宽 + 一点余量。字符宽度没有测量，
  // 用等宽字体的经验值 7px/字符（APP 里 .ag-label 是 var(--mono) 11px，实测接近）。
  let longestHost = 0;
  for (const node of nodes) {
    if (node.kind === 'host') longestHost = Math.max(longestHost, node.label.length);
  }
  const BX = Math.max(70, Math.round(longestHost * 7 * 0.5) + 18);  // 下限与 layoutForce 的 PAD_X 一致
  const BY_TOP = 46;
  const BY_BOTTOM = 40;

  // 一条边的自然长度。必须与 layoutForce 里同一套算法，否则"首屏布局"和"拖动后的
  // 平衡位置"是两个不同的图，一抓住节点就会跳一下。改这里必须同时改 layoutForce。
  const deg = new Array(nodes.length).fill(0);
  for (const l of links) { deg[l.a]++; deg[l.b]++; }
  const wantLen = (i) => nodes[i].kind === 'host'
    ? GRAPH_FORCE.springBase + GRAPH_FORCE.perDeg * Math.sqrt(deg[i])
    : GRAPH_FORCE.springBase;
  const CX = W / 2;
  const CY = H / 2;

  // snapToTargets 把渲染位置对齐到离线布局的结果。入场动画与 1.8 秒兜底用它。
  const snapToTargets = () => {
    for (let i = 0; i < nodes.length; i++) {
      nodes[i].x = targets[i].x;
      nodes[i].y = targets[i].y;
      nodes[i].vx = 0;
      nodes[i].vy = 0;
      nodes[i].fx = null;
      nodes[i].fy = null;
    }
  };

  // simStep 推进一帧力仿真。
  //
  // 力模型**刻意与 layoutForce 逐项相同**（同一个 repel / hostBoost / springK /
  // centerPull / minSep）：离线布局等于把同一套力预跑 700 次到收敛，运行时从这里继续。
  // 两处一旦不同步，松手之后图会缓缓漂到另一个形状——那种"说不清哪里不对"的毛病。
  const simStep = () => {
    const m = nodes.length;
    const o = GRAPH_FORCE;
    const ax = new Float64Array(m);
    const ay = new Float64Array(m);

    // 电荷斥力（O(n²)：上限 60 个节点 = 1770 对，60fps 只有 10 万次运算，够用）
    for (let i = 0; i < m; i++) {
      for (let j = i + 1; j < m; j++) {
        const a = nodes[i], b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) {
          // 完全重合时给一个确定方向（不掷骰子），否则这两个点在整轮仿真里都不动。
          dx = ((i % 2) ? 1 : -1) * 0.7;
          dy = 0.7;
          d2 = dx * dx + dy * dy;
        }
        const d = Math.sqrt(d2);
        const boost = (a.kind === 'host' && b.kind === 'host') ? o.hostBoost : 1;
        const f = (o.repel * boost) / d2;
        const ux = (dx / d) * f, uy = (dy / d) * f;
        ax[i] -= ux; ay[i] -= uy;
        ax[j] += ux; ay[j] += uy;
      }
    }

    // 沿边的弹簧
    for (const l of links) {
      const a = nodes[l.a], b = nodes[l.b];
      const dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.hypot(dx, dy) || 1;
      const want = Math.max(wantLen(l.a), wantLen(l.b));
      const f = (d - want) * o.springK;
      const ux = (dx / d) * f, uy = (dy / d) * f;
      ax[l.a] += ux; ay[l.a] += uy;
      ax[l.b] -= ux; ay[l.b] -= uy;
    }

    // 向心：防止整张图被斥力慢慢推散
    for (let i = 0; i < m; i++) {
      ax[i] += (CX - nodes[i].x) * o.centerPull;
      ay[i] += (CY - nodes[i].y) * o.centerPull;
    }

    // 积分。位移乘 alpha：alpha 归零时运动真的停止，这是"静止"和"假动画"的分界线。
    const disp = SIM.alpha * SIM.gain;
    for (let i = 0; i < m; i++) {
      const node = nodes[i];
      if (node.fx != null && node.fy != null) {
        // 被拖的节点由指针硬固定，和 Obsidian 的 fx/fy 一样。
        node.x = node.fx;
        node.y = node.fy;
        node.vx = 0;
        node.vy = 0;
        continue;
      }
      node.vx = (node.vx + ax[i]) * SIM.decay;
      node.vy = (node.vy + ay[i]) * SIM.decay;
      node.x = graphClamp(node.x + graphClamp(node.vx * disp, -20, 20), BX, W - BX);
      node.y = graphClamp(node.y + graphClamp(node.vy * disp, -20, 20), BY_TOP, H - BY_BOTTOM);
    }

    // 去重叠。用直接推开而不是弹力：弹力会让贴在一起的两个点持续抖。
    for (let pass = 0; pass < 2; pass++) {
      for (let i = 0; i < m; i++) {
        for (let j = i + 1; j < m; j++) {
          const a = nodes[i], b = nodes[j];
          let dx = b.x - a.x, dy = b.y - a.y;
          let d = Math.hypot(dx, dy);
          if (d >= o.minSep) continue;
          if (d < 0.5) { dx = 0.5; dy = 0; d = 0.5; }
          const push = (o.minSep - d) / 2;
          const ux = dx / d, uy = dy / d;
          if (!(a.fx != null && a.fy != null)) { a.x -= ux * push; a.y -= uy * push; }
          if (!(b.fx != null && b.fy != null)) { b.x += ux * push; b.y += uy * push; }
        }
      }
    }
  };

  // 呼吸的淡入系数 0..1。用户报的"停下之后整个界面抖了一下"就是它：
  // 原来 resting 一旦成立，bx/by 立刻从 0 跳到 cos()*amp（最大约 4px），22 个节点在同一
  // 帧里一起瞬移——看起来就是整张图抖一下。逐帧逼近目标值就没有这个台阶。
  let breatheOn = 0;

  const tick = (now) => {
    const t = ((now || originAt) - originAt) / 1000;
    if (phase === 'enter') {
      let far = 0;
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        const target = targets[i];
        node.x += (target.x - node.x) * 0.09;
        node.y += (target.y - node.y) * 0.09;
        const left = Math.abs(target.x - node.x) + Math.abs(target.y - node.y);
        if (left > far) far = left;
      }
      if (far <= 0.5) {
        snapToTargets();
        phase = 'breathe';
      }
    } else {
      // alpha 向目标靠拢。拖动期间目标被抬到 0.3，于是**永不冷却**；松手后目标归零，
      // alpha 衰减，图停在力平衡处。这是整套手感的开关。
      SIM.alpha += (SIM.alphaTarget - SIM.alpha) * SIM.alphaDecay;
      const moving = SIM.alpha > SIM.alphaMin;
      if (moving) simStep();

      // 真的静止之后才让呼吸接管：正在求解时再叠加呼吸，"我拖到哪"就不可预测了。
      const resting = !dragNode && !moving;
      // 淡入淡出：0.055/帧 约 0.9 秒到 95%。比"瞬间开"重要得多——瞬时开启是可见的跳动，
      // 而呼吸本身只有 2~3px，本来根本不该被看见。
      breatheOn += ((resting ? 1 : 0) - breatheOn) * 0.055;
      for (let i = 0; i < nodes.length; i++) {
        const node = nodes[i];
        if (dragNode && dragNode.node === node) { node.bx = 0; node.by = 0; continue; }
        if (resting) {
          // 幅度 2.2~3.4px：第一版用 1.1px，实测 300ms 只走 0.7px，肉眼几乎看不出在动；
          // 4px 以上会盖住相邻节点的间距（最小 26px），标签开始互相压。
          // 呼吸是**渲染偏移**（bx/by），不写回 node.x/y——写回去就污染了仿真状态。
          const ph = i * 1.37;
          const amp = (2.2 + (i % 4) * 0.4) * breatheOn;
          const speed = 0.7 + (i % 5) * 0.08;
          node.bx = Math.cos(ph + t * speed) * amp;
          node.by = Math.sin(ph * 1.7 + t * speed * 0.85) * amp * 0.8;
        } else {
          node.bx = 0;
          node.by = 0;
        }
      }
    }
    render();
    graphRAF = requestAnimationFrame(tick);
  };

  // ---- 交互：hover 高亮、单击锁定高亮、双击跳转、拖节点、拖画布、滚轮缩放
  for (const node of nodes) {
    const g = nodeG.get(node.id);
    g.addEventListener('mouseenter', () => {
      if (lockedId()) return;
      highlightNeighbours(node.id);
    });
    g.addEventListener('mouseleave', () => {
      if (lockedId()) return;
      clearHighlight();
    });

    let suppressClick = false;
    let pointerId = 0;
    g.addEventListener('pointerdown', (evt) => {
      if (evt.button !== 0) return;
      evt.stopPropagation();
      evt.preventDefault();
      try { g.setPointerCapture(evt.pointerId); } catch (e) { /* 合成事件没有活跃指针 */ }
      pointerId = evt.pointerId;
      // 取消 1.8 秒兜底。它本来是给 headless 截图用的（rAF 不按 60fps 派发时把节点
      // 直接对齐到布局位置），但如果用户加载后 1.8 秒内就开拖，它会在拖动中途把
      // 整张图拍回初始布局——一次彻底的跳动。有人动手了就用不着它了。
      if (graphTimer) {
        clearTimeout(graphTimer);
        graphTimer = 0;
      }
      // 碰一下就跳过入场动画：用户已经要动手了，不该还等着它自己散开。
      if (phase === 'enter') {
        snapToTargets();
        phase = 'breathe';
      }
      const p = toLocal(evt);
      // 把当前的呼吸偏移折进真实位置，再清掉。否则抓取瞬间会跳最多 4px：
      // 指针在渲染位置（x + bx）上，而 node.x 不含 bx，抓取偏移就错了。
      node.x += node.bx || 0;
      node.y += node.by || 0;
      node.bx = 0;
      node.by = 0;
      breatheOn = 0;
      dragNode = { node, g, dx: node.x - p.x, dy: node.y - p.y, sx: evt.clientX, sy: evt.clientY };
      g.classList.add('is-dragging');
      suppressClick = false;
    });
    g.addEventListener('pointermove', (evt) => {
      if (!dragNode || dragNode.g !== g) return;
      if (Math.abs(evt.clientX - dragNode.sx) + Math.abs(evt.clientY - dragNode.sy) > 3) {
        suppressClick = true;
      }
      const p = toLocal(evt);
      // fx/fy = 硬固定，和 Obsidian 的 sim.js 一样（它也是 setAttribute fx/fy 然后
      // 在求解时 x = fx, vx = 0）。不写 vx：被拖的节点不该积累动量。
      node.fx = graphClamp(p.x + dragNode.dx, BX, W - BX);
      node.fy = graphClamp(p.y + dragNode.dy, BY_TOP, H - BY_BOTTOM);
      // 拖动期间把 alpha 抬到和目标同一个量级，图立刻开始重新求解——这就是
      // "抓起来整张网都活了"的那一下。只置 alphaTarget 不够：alpha 从 0 爬上去
      // 需要几十帧，手感是迟滞的。
      SIM.alphaTarget = 0.3;
      SIM.alpha = Math.max(SIM.alpha, 0.3);
      render();
    });
    const endDrag = (evt) => {
      if (!dragNode || dragNode.g !== g) return;
      try { g.releasePointerCapture(evt.pointerId); } catch (e) { /* 已释放 */ }
      // 松手：清掉 fx/fy，让力接管。alphaTarget 归零 -> alpha 衰减 -> 图在力平衡处
      // 停下。节点会漂几像素到新的平衡点，但不会弹回原布局位置（那正是上一版被否掉的行为）。
      node.fx = null;
      node.fy = null;
      dragNode = null;
      SIM.alphaTarget = 0;
      g.classList.remove('is-dragging');
      g.classList.add('is-placed');
    };
    g.addEventListener('pointerup', endDrag);
    g.addEventListener('pointercancel', endDrag);

    // 单击 = 锁定高亮（像 Kimi 那版，用来"沿着这一串看下去"），双击 = 跳到请求记录。
    // 拖动之后的那一次 click 必须吞掉，否则每拖一下就被导航走一次。
    g.addEventListener('click', (evt) => {
      if (suppressClick) { suppressClick = false; return; }
      evt.stopPropagation();
      toggleLock(node.id);
    });
    g.addEventListener('dblclick', (evt) => {
      evt.stopPropagation();
      window.location.href = assetRequestLink(node.host, null);
    });
  }

  let lockedNode = null;
  const lockedId = () => lockedNode;
  function highlightNeighbours(id) {
    const lit = new Set([id]);
    for (const line of epOfNode.get(id) || []) {
      const parts = line.dataset.key.split('|');
      lit.add(parts[0]);
      lit.add(parts[1]);
    }
    for (const g of nodeEls) {
      g.classList.toggle('is-lit', lit.has(g.dataset.id));
      g.classList.toggle('is-dim', !lit.has(g.dataset.id));
    }
    const mine = epOfNode.get(id) || [];
    for (const line of edgeEls) {
      const on = mine.indexOf(line) >= 0;
      line.classList.toggle('is-lit', on);
      line.classList.toggle('is-dim', !on);
    }
  }
  function clearHighlight() {
    for (const g of nodeEls) g.classList.remove('is-lit', 'is-dim');
    for (const line of edgeEls) line.classList.remove('is-lit', 'is-dim');
  }
  function toggleLock(id) {
    if (lockedNode === id) {
      lockedNode = null;
      clearHighlight();
      return;
    }
    lockedNode = id;
    highlightNeighbours(id);
  }
  // 点击空白处解除锁定。
  svg.addEventListener('click', () => {
    if (lockedNode) {
      lockedNode = null;
      clearHighlight();
    }
  });

  // 画布平移
  let pan = null;
  svg.addEventListener('pointerdown', (evt) => {
    if (evt.button !== 0) return;
    const ctm = svg.getScreenCTM();
    const scale = ctm && ctm.a ? ctm.a : 1;
    try { svg.setPointerCapture(evt.pointerId); } catch (e) { /* 同上 */ }
    pan = { id: evt.pointerId, sx: evt.clientX, sy: evt.clientY, tx0: view.tx, ty0: view.ty, scale };
    svg.classList.add('is-panning');
  });
  svg.addEventListener('pointermove', (evt) => {
    if (!pan || pan.id !== evt.pointerId) return;
    view.tx = pan.tx0 + (evt.clientX - pan.sx) / pan.scale;
    view.ty = pan.ty0 + (evt.clientY - pan.sy) / pan.scale;
    applyView();
  });
  const endPan = (evt) => {
    if (!pan || pan.id !== evt.pointerId) return;
    try { svg.releasePointerCapture(evt.pointerId); } catch (e) { /* 已释放 */ }
    pan = null;
    svg.classList.remove('is-panning');
  };
  svg.addEventListener('pointerup', endPan);
  svg.addEventListener('pointercancel', endPan);

  svg.addEventListener('wheel', (evt) => {
    evt.preventDefault();
    const factor = evt.deltaY < 0 ? 1.12 : 1 / 1.12;
    const nextK = graphClamp(view.k * factor, 0.45, 3);
    if (Math.abs(nextK - view.k) < 0.0001) return;
    const pt = svg.createSVGPoint();
    pt.x = evt.clientX;
    pt.y = evt.clientY;
    const p = pt.matrixTransform(svg.getScreenCTM().inverse());
    const lx = (p.x - view.tx) / view.k;
    const ly = (p.y - view.ty) / view.k;
    view.k = nextK;
    view.tx = p.x - lx * view.k;
    view.ty = p.y - ly * view.k;
    applyView();
  }, { passive: false });

  box.appendChild(svg);

  const tools = el('div', 'graph-tools');
  const resetView = el('button', 'btn', '重置视图');
  resetView.type = 'button';
  resetView.addEventListener('click', () => {
    view.k = 1;
    view.tx = 0;
    view.ty = 0;
    applyView();
  });
  const relayout = el('button', 'btn', '重新布局');
  relayout.type = 'button';
  relayout.addEventListener('click', () => {
    renderAssetGraph(box.__hosts || []);
  });
  tools.appendChild(resetView);
  tools.appendChild(relayout);
  box.appendChild(tools);

  if (dropped > 0) {
    box.appendChild(el('p', 'foot-note',
      '端点太多：图上画了前 ' + GRAPH_FORCE.maxEndpoints + ' 个（按请求数排序），另有 '
      + dropped + ' 个未画。完整列表看明细表。'));
  }

  if (reduceMotion) {
    snapToTargets();
    render();
    return;
  }

  render();
  graphRAF = requestAnimationFrame(tick);

  // 兜底：不管 rAF 有没有真的跑够帧数，1.8 秒后一律对齐到目标位置。
  //
  // 为什么需要这个：headless 的 --virtual-time-budget 会把时间快进，但**不会**按 60fps
  // 真的派发那么多次 requestAnimationFrame，于是截图工具（以及 ui-audit 的门禁截图）
  // 拿到的是"缓动跑到第 3 帧"的画面——所有节点挤在中心、标签叠成一团。真实浏览器里
  // 这件事不会发生，但一个只有真机才正确的界面，等于在回归里永远看不出来它坏了。
  //
  // 注意这里**不**取消 rAF：呼吸还要继续跑。真实浏览器里下一帧就用 targets 重算回去了。
  graphTimer = setTimeout(() => {
    graphTimer = 0;
    snapToTargets();
    render();
  }, 1800);
}

// ---- 视图 1：层级树（<details> 原生折叠，不写一套展开逻辑）
function renderAssetTree(hosts) {
  const box = $('tree-body');
  if (!box) return;
  clear(box);
  if (hosts.length === 0) {
    box.appendChild(el('p', 'msg-note', '还没有主机。抓或导入一条请求之后，这里会出现主机 → 端点 → 参数。'));
    return;
  }
  for (const h of hosts) {
    const det = el('details', 'asset-host');
    const sum = el('summary', 'asset-host-sum');
    sum.appendChild(el('span', 'asset-h', h.host_key));
    sum.appendChild(el('span', 'asset-meta', h.endpoints.length + ' 端点 · '
      + h.requests + ' 条 · ' + h.schemes.join(' / ')
      + (h.high > 0 ? ' · 高危 ' + h.high : '')));
    det.appendChild(sum);
    for (const ep of h.endpoints) {
      const row = el('div', 'asset-ep');
      row.appendChild(el('span', 'asset-ep-key mono-cell', assetEndpointLabel(ep)));
      row.appendChild(el('span', 'asset-ep-meta', assetEndpointMeta(ep)));
      if (ep.param_keys.length) {
        row.appendChild(el('span', 'asset-params', '参数 ' + ep.param_keys.join(', ')));
      }
      const link = el('a', 'btn-link', '看请求');
      link.href = assetRequestLink(h.host_key, ep);
      row.appendChild(link);
      det.appendChild(row);
    }
    box.appendChild(det);
  }
}

// ---- 视图 2：站点卡片（一台主机一张卡，像书签栏）
function renderAssetCards(hosts) {
  const box = $('cards-body');
  if (!box) return;
  clear(box);
  if (hosts.length === 0) {
    box.appendChild(el('p', 'msg-note', '还没有主机。'));
    return;
  }
  for (const h of hosts) {
    const card = el('article', 'asset-card corner');
    const head = el('div', 'asset-card-head');
    head.appendChild(el('span', 'asset-h', h.host_key));
    if (h.high > 0) head.appendChild(el('span', 'badge badge-high', '高危 ' + h.high));
    card.appendChild(head);
    const meta = el('p', 'asset-card-meta',
      h.schemes.join(' / ') + ' · 状态 ' + (h.statuses.length ? h.statuses.join(', ') : '—'));
    card.appendChild(meta);
    const list = el('div', 'asset-card-eps');
    // 卡片上只放前 5 个端点：一台上百个端点的机器会把卡片撑成一整屏，
    // 而"有哪些端点"这个问题明细表与树都能完整回答。
    for (const ep of h.endpoints.slice(0, 5)) {
      const row = el('div', 'asset-card-ep');
      row.appendChild(el('span', 'asset-card-method', ep.method));
      row.appendChild(el('span', 'asset-card-path mono-cell', ep.path));
      row.appendChild(el('span', 'asset-card-status', ep.status === 0 ? '—' : String(ep.status)));
      list.appendChild(row);
    }
    if (h.endpoints.length > 5) {
      list.appendChild(el('p', 'msg-note', '还有 ' + (h.endpoints.length - 5) + ' 个端点，看明细表或层级树。'));
    }
    card.appendChild(list);
    const foot = el('div', 'asset-card-foot');
    foot.appendChild(el('span', 'mod-k', h.requests + ' 条请求'));
    const link = el('a', 'btn-link', '看这台的请求');
    link.href = assetRequestLink(h.host_key, null);
    foot.appendChild(link);
    card.appendChild(foot);
    box.appendChild(card);
  }
}

// ---- 视图 3：明细表（一个端点一行，可排序靠列头是将来时，这里先给全量）
function renderAssetTable(hosts) {
  const tbody = $('table-body');
  if (!tbody) return;
  clear(tbody);
  const rows = [];
  for (const h of hosts) {
    for (const ep of h.endpoints) rows.push({ host: h.host_key, ep });
  }
  if (rows.length === 0) {
    emptyRow(tbody, 9, '还没有端点', '端点是从请求记录推导出来的：先抓或导入一条请求。');
    return;
  }
  for (const item of rows) {
    const h = item.host;
    const ep = item.ep;
    const tr = el('tr');
    tr.appendChild(el('td', 'host', h));
    tr.appendChild(el('td', 'nowrap', ep.method));
    tr.appendChild(el('td', 'nowrap', ep.scheme));
    const pathCell = el('td', 'mono-cell nowrap', ep.path);
    tr.appendChild(pathCell);
    tr.appendChild(el('td', 'num', ep.status === 0 ? '—' : String(ep.status)));
    tr.appendChild(el('td', 'num', String(ep.requests)));
    const highCell = el('td', 'num', ep.high > 0 ? String(ep.high) : '');
    if (ep.high > 0) highCell.className = 'num is-high';
    tr.appendChild(highCell);
    tr.appendChild(el('td', 'nowrap', ep.param_keys.length ? ep.param_keys.join(', ') : '—'));
    const actions = el('td', 'num');
    const link = el('a', 'btn-link', '看请求');
    link.href = assetRequestLink(h, ep);
    actions.appendChild(link);
    tr.appendChild(actions);
    tbody.appendChild(tr);
  }
}

// ---------------------------------------------------------------- 页面：请求记录
async function bootRequests() {
  const rows = $('rows');
  const status = $('list-status');
  const analyzerSelect = $('analyzer');
  const filterHost = $('filter-host');
  const filterMethod = $('filter-method');
  const filterStatus = $('filter-status');
  const filterText = $('filter-text');
  let all = [];
  let meta = null;
  let selectedId = 0;
  let host = queryParam('host');

  // 窄屏详情是右侧抽屉：≤1180 时 `.side.detail-drawer` 用 fixed + transform 藏/现，
  // 遮罩/关闭按钮/Esc 都能关；≥1181 时这些规则不生效，右栏仍是常驻面板。
  const drawer = $('detail-drawer');
  const scrim = $('drawer-scrim');
  const closeBtn = $('drawer-close');
  const narrowQuery = (typeof window !== 'undefined' && typeof window.matchMedia === 'function')
    ? window.matchMedia('(max-width: 1180px)')
    : null;
  let lastDetailTrigger = null;

  function isNarrow() {
    if (narrowQuery) return narrowQuery.matches;
    if (typeof window !== 'undefined' && typeof window.innerWidth === 'number') return window.innerWidth <= 1180;
    return false;
  }

  function openDrawer(trigger) {
    lastDetailTrigger = trigger || null;
    if (!isNarrow() || !drawer) return;
    drawer.classList.add('open');
    if (scrim) scrim.classList.add('on');
    // 打开后把焦点送进抽屉，键盘用户下一次 Tab 从关闭按钮开始。
    if (closeBtn) closeBtn.focus();
  }

  function closeDrawer() {
    if (!drawer) return;
    drawer.classList.remove('open');
    if (scrim) scrim.classList.remove('on');
    // 关闭后焦点回到触发的那一行/那个「详情」按钮，键盘不会掉到 body。
    const back = lastDetailTrigger;
    lastDetailTrigger = null;
    if (back && typeof back.focus === 'function') back.focus();
  }

  if (closeBtn) closeBtn.addEventListener('click', closeDrawer);
  if (scrim) scrim.addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && drawer && drawer.classList.contains('open')) {
      ev.preventDefault();
      closeDrawer();
    }
  });
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('resize', () => {
      if (!isNarrow() && drawer && drawer.classList.contains('open')) closeDrawer();
    });
  }

  for (const btn of document.querySelectorAll('#detail-tabs .tab')) {
    btn.addEventListener('click', () => selectTab(btn.getAttribute('data-tab')));
  }

  // 分析器清单自己失败时要写在它自己那一行：列表加载紧接着会覆盖状态行。
  try {
    const data = await getJSON('/api/analyzers');
    if (!Array.isArray(data.items)) throw new Error('响应里没有 items 数组');
    clear(analyzerSelect);
    for (const name of data.items) {
      const option = el('option', '', name);
      option.value = name;
      analyzerSelect.appendChild(option);
    }
    if (data.items.length === 0) {
      analyzerSelect.disabled = true;
      $('analyzer-note').textContent = '服务端没有注册任何分析器：按「分析」会被服务端以 400 拒绝。';
    }
  } catch (err) {
    $('analyzer-note').textContent = '分析器列表加载失败：' + err.message;
    analyzerSelect.disabled = true;
  }

  // 主机筛选的选项来自 /api/hosts（真实出现过的 host_key，不是硬编码）。
  const nav = await loadNavData();
  if (!nav.hosts.error && Array.isArray(nav.hosts.items)) {
    for (const h of nav.hosts.items) {
      const option = el('option', '', h.host_key + '（' + h.requests + '）');
      option.value = h.host_key;
      filterHost.appendChild(option);
    }
  }
  if (host) filterHost.value = host;

  function selectTab(name) {
    for (const btn of document.querySelectorAll('#detail-tabs .tab')) {
      btn.setAttribute('aria-selected', btn.getAttribute('data-tab') === name ? 'true' : 'false');
    }
    for (const panel of document.querySelectorAll('#detail-body .tabpanel')) {
      if (panel.getAttribute('data-panel') === name) panel.classList.add('on');
      else panel.classList.remove('on');
    }
  }

  function renderDetail(req, findings) {
    const body = $('detail-body');
    clear(body);
    const head = $('detail-head');
    clear(head);
    head.appendChild(el('div', 'detail-title', req.method + ' ' + req.host_key + req.path));
    head.appendChild(el('div', 'detail-sub', '#' + req.id + ' · ' + req.source + ' · 命中 ' + req.hit_count + ' · 最近 ' + req.last_seen_text));

    const raw = el('div', 'tabpanel on');
    raw.setAttribute('data-panel', 'raw');
    raw.appendChild(messageBlock(req.request_line, '请求行（原样）'));
    raw.appendChild(messageBlock(req.url_raw, 'url_raw = request-target 原文（不是重新拼出来的绝对 URL）'));
    body.appendChild(raw);

    const reqh = el('div', 'tabpanel');
    reqh.setAttribute('data-panel', 'reqh');
    reqh.appendChild(messageBlock(req.req_headers, '请求头（原样）'));
    body.appendChild(reqh);

    const reqb = el('div', 'tabpanel');
    reqb.setAttribute('data-panel', 'reqb');
    reqb.appendChild(messageBlock(req.req_body, bodyNote('请求体', req.req_body_bytes, req.req_body_is_utf8)));
    body.appendChild(reqb);

    const resph = el('div', 'tabpanel');
    resph.setAttribute('data-panel', 'resph');
    resph.appendChild(el('p', 'msg-note', req.resp_status === 0
      ? '没有抓到响应（resp_status = 0 是"没抓到"的哨兵，不是状态码 0）'
      : '状态 ' + req.resp_status_text));
    resph.appendChild(messageBlock(req.resp_headers, '响应头（原样）'));
    body.appendChild(resph);

    const respb = el('div', 'tabpanel');
    respb.setAttribute('data-panel', 'respb');
    respb.appendChild(el('p', 'msg-note', req.resp_status === 0
      ? '没有抓到响应（resp_status = 0 是"没抓到"的哨兵，不是状态码 0）'
      : '状态 ' + req.resp_status_text));
    respb.appendChild(messageBlock(req.resp_body, bodyNote('响应体', req.resp_body_bytes, req.resp_body_is_utf8)));
    body.appendChild(respb);

    const find = el('div', 'tabpanel');
    find.setAttribute('data-panel', 'find');
    const list = Array.isArray(findings) ? findings : [];
    if (list.length === 0) {
      find.appendChild(el('div', 'notice is-quiet',
        '这条请求还没有任何结论：选一个分析器，点下面的「分析这条」。'));
    } else {
      const table = el('table', 'grid');
      const thead = el('thead');
      const hr = el('tr');
      for (const h of ['ID', '严重度', '标题', '判定', '来源', '规则出处']) hr.appendChild(el('th', '', h));
      thead.appendChild(hr);
      table.appendChild(thead);
      const tbody = el('tbody');
      for (const f of list) {
        const tr = el('tr');
        tr.appendChild(el('td', 'num', '#' + f.id));
        const sevCell = el('td');
        sevCell.appendChild(severityBadge(f.severity, f.severity_label));
        tr.appendChild(sevCell);
        tr.appendChild(el('td', '', f.title));
        // 判定这里是**真值**（库里 finding.verdict，本 build 恒为 suspected），照实显示成"疑似"。
        // 发现列表里那一列换成了「来源」，原因写在那一处：一列恒定的值不该占着会变的位置。
        tr.appendChild(el('td', '', f.verdict_label));
        tr.appendChild(el('td', 'mono-cell', f.analyzer + ' · ' + f.confidence));
        tr.appendChild(el('td', 'mono-cell', f.detail));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      find.appendChild(table);
    }
    const analyzeRow = el('div', 'toolbar plain');
    const analyzeBtn = el('button', 'btn btn-primary', '分析这条');
    analyzeBtn.type = 'button';
    analyzeBtn.addEventListener('click', () => analyzeRequest(req.id));
    analyzeRow.appendChild(analyzeBtn);
    analyzeRow.appendChild(el('span', 'msg-note', '分析器取上方工具条里的选择。'));
    find.appendChild(analyzeRow);
    body.appendChild(find);

    const current = document.querySelector('#detail-tabs .tab[aria-selected="true"]');
    selectTab(current ? current.getAttribute('data-tab') : 'raw');
    const foot = $('detail-foot');
    if (foot) {
      foot.textContent = 'request #' + req.id + ' · raw_ref=' + req.raw_ref + '（本 build 不归档原始报文）';
    }
  }

  async function loadRequestDetail(id) {
    const body = $('detail-body');
    const detailId = $('detail-id');
    if (detailId) detailId.textContent = '#' + id;
    if (body) {
      clear(body);
      body.appendChild(el('div', 'detail-empty', '加载中…'));
    }
    let data;
    try {
      // 详情也必须带项目：一个 id 属于另一个项目时服务端回答 404，而不是把别的项目的证据
      // 显示在当前的抽屉里。
      data = await getJSON('/api/requests/' + encodeURIComponent(id) + apiQuery());
    } catch (err) {
      if (body) {
        clear(body);
        body.appendChild(el('div', 'notice is-error', '请求详情加载失败：' + err.message));
      }
      return;
    }
    const req = data.request;
    if (!req) {
      if (body) {
        clear(body);
        body.appendChild(el('div', 'notice is-error', '服务端没有返回 request 对象'));
      }
      return;
    }
    renderDetail(req, data.findings);
  }

  async function openDetail(id, trigger) {
    selectedId = Number(id) || 0;
    openDrawer(trigger || null);
    for (const tr of rows.querySelectorAll('tr')) {
      if (tr.getAttribute('data-id') === String(selectedId)) tr.classList.add('is-selected');
      else tr.classList.remove('is-selected');
    }
    await loadRequestDetail(selectedId);
  }

  // analyzeRequest 跑一个分析器，并把结果写在状态行上（load 之后再拼，免得被覆盖）。
  async function analyzeRequest(id) {
    const analyzer = analyzerSelect.value;
    if (!analyzer) {
      setStatus(status, '无法分析请求 ' + id + '：没有可用的分析器（见上方提示）。', true);
      return;
    }
    setStatus(status, '分析请求 ' + id + ' 中…', false);
    let data;
    try {
      // 分析的 body 是 pipeline.AnalyzeRequest（与 MCP 的 analyze.run 同一个结构），所以项目
      // 走查询串：它只用来断言"这条请求属于这个项目"，不属于就是 404。
      data = await postJSON('/api/analyze' + apiQuery(), { request_id: id, analyzer: analyzer });
    } catch (err) {
      setStatus(status, '分析失败：' + err.message, true);
      return;
    }
    const count = (data && typeof data.count === 'number') ? data.count : null;
    if (count === null) {
      setStatus(status, '分析结束，但响应里没有 count，无法判断产生了几条结论', true);
      return;
    }
    await load();
    setStatus(status, '分析完成：请求 #' + id + ' 产出 ' + count + ' 条结论；' + status.textContent, false);
    if (selectedId === id) await loadRequestDetail(id);
  }


  function renderRows() {
    clear(rows);
    const method = filterMethod.value;
    const st = filterStatus.value;
    const text = filterText.value.trim().toLowerCase();
    const shown = [];
    for (const it of all) {
      if (method && String(it.method).toUpperCase() !== method) continue;
      if (st === 'none' && it.status !== 0) continue;
      if (st && st !== 'none') {
        if (String(Math.floor(it.status / 100)) + 'xx' !== st) continue;
      }
      if (text && (String(it.host) + ' ' + String(it.path)).toLowerCase().indexOf(text) < 0) continue;
      shown.push(it);
    }
    if (all.length === 0) {
      emptyRow(rows, 8, '这个批次里还没有请求',
        '把 Burp / Yakit 复制出来的原始请求，或一条 curl 命令，粘进上面的导入框。');
    } else if (shown.length === 0) {
      emptyRow(rows, 8, '当前筛选没有匹配的请求', '放宽主机 / 方法 / 状态 / 关键词，或点「重置」。');
    }
    for (const it of shown) {
      const tr = el('tr', 'is-clickable' + (it.id === selectedId ? ' is-selected' : ''));
      tr.setAttribute('data-id', String(it.id));
      tr.tabIndex = -1; // 抽屉关闭后可以把焦点还回这一行
      tr.appendChild(el('td', 'num', it.id));
      tr.appendChild(el('td', 'mono-cell', it.method));
      // 主机可以省略，但必须带 title；路径是证据的一部分，完整显示，表格宁可横向滚动。
      const hostCell = el('td', 'mono-cell');
      const hostText = el('span', 'ellipsis', it.host);
      hostText.title = it.host;
      hostCell.appendChild(hostText);
      tr.appendChild(hostCell);
      tr.appendChild(el('td', 'mono-cell nowrap', it.path));
      // 状态列用服务端给的显示形态：没抓到响应是 "—"，不是 0。
      // "缺席"靠点状下划线 + 一句说明表达（见 app.css .status-absent），不靠把字压暗：
      // 压暗到 2.17:1 的写法等于对低视力用户说"这格没有东西可读"。
      const statusCell = el('td', 'num');
      const statusNode = el('span', it.status === 0 ? 'status-absent' : '', it.status_text);
      if (it.status === 0) {
        statusNode.title = '没有抓到响应状态码：这是"未捕获"，不是 0';
        statusNode.setAttribute('aria-label', '未捕获响应状态码');
      }
      statusCell.appendChild(statusNode);
      tr.appendChild(statusCell);
      tr.appendChild(el('td', 'num', it.hits));
      // 窄屏会整列隐藏「最近」；宽屏也让它单行，避免 2026- / 11-17 / 17:22 折成三行。
      tr.appendChild(el('td', 'mono-cell nowrap', it.last_seen_text));
      const actions = el('td');
      const detail = el('button', 'btn-link', '详情');
      detail.type = 'button';
      detail.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openDetail(it.id, detail);
      });
      actions.appendChild(detail);
      tr.appendChild(actions);
      tr.addEventListener('click', () => openDetail(it.id, tr));
      rows.appendChild(tr);
    }
    setText('req-meta', 'BATCH-' + padRun(meta ? meta.run_id : 0) + ' · ' + (meta ? meta.total : all.length) + ' REQUESTS');
    if (meta) {
      let line = describeList(meta, '请求');
      if (shown.length !== all.length) line += ' · 当前筛选显示 ' + shown.length + ' 条';
      setStatus(status, line, false);
    }
  }

  async function load() {
    setStatus(status, '加载中…', false);
    const params = [];
    if (inProject()) params.push('project=' + encodeURIComponent(PROJECT_ID));
    if (queryParam('run')) params.push('run=' + encodeURIComponent(queryParam('run')));
    if (host) params.push('host=' + encodeURIComponent(host));
    let data;
    try {
      data = await getJSON('/api/requests' + (params.length ? '?' + params.join('&') : ''));
    } catch (err) {
      clear(rows);
      emptyRow(rows, 8, '请求列表加载失败', err.message);
      setStatus(status, '请求列表加载失败：' + err.message, true);
      return;
    }
    if (!Array.isArray(data.items)) {
      clear(rows);
      setStatus(status, '请求列表加载失败：响应里没有 items 数组', true);
      return;
    }
    meta = data;
    all = data.items;
    renderRows();
  }

  filterHost.addEventListener('change', () => {
    host = filterHost.value;
    load();
  });
  filterMethod.addEventListener('change', renderRows);
  filterStatus.addEventListener('change', renderRows);
  filterText.addEventListener('input', renderRows);
  $('filter-reset').addEventListener('click', () => {
    filterMethod.value = '';
    filterStatus.value = '';
    filterText.value = '';
    if (host) {
      host = '';
      filterHost.value = '';
      load();
    } else {
      renderRows();
    }
  });
  $('reload').addEventListener('click', load);

  $('import-go').addEventListener('click', async () => {
    const raw = $('import-raw').value;
    const out = $('import-out');
    if (raw.trim() === '') {
      out.textContent = '导入失败：导入框是空的';
      return;
    }
    const payload = { raw: raw };
    // 导入的项目：查询串上点名（服务端解析并校验存在），body 里不再重复 project_id——
    // 两个都给且不同时服务端会 400，而这里没有必要冒那个风险。
    const respStatus = $('import-status').value.trim();
    if (respStatus !== '') payload.resp_status = Number(respStatus);
    const respBody = $('import-body').value;
    if (respBody !== '') payload.resp_body = respBody;
    out.textContent = '导入中…';
    let data;
    try {
      data = await postJSON('/api/import' + apiQuery(), payload);
    } catch (err) {
      out.textContent = '导入失败：' + err.message;
      return;
    }
    if (!data || typeof data.request_id !== 'number') {
      out.textContent = '导入失败：响应里没有 request_id，无法判断这条记录是否落库';
      return;
    }
    out.textContent = '已导入 request ' + data.request_id + '（' + data.parser + ' 解析器，项目 '
      + data.project_id + ' · run ' + data.run_id
      + (data.merged ? '，合并到已有请求' : '，新建一行') + '）';
    await load();
  });

  await load();
  const initial = queryParam('request');
  if (initial) await openDetail(initial);
}

// ---------------------------------------------------------------- 页面：漏洞发现
async function bootFindings() {
  const rows = $('rows');
  const status = $('list-status');
  const sevFilter = $('filter-severity');
  const anaFilter = $('filter-analyzer');
  const textFilter = $('filter-text');
  let all = [];
  let meta = null;

  function renderRows() {
    clear(rows);
    const sev = sevFilter.value;
    const ana = anaFilter.value;
    const text = textFilter.value.trim().toLowerCase();
    const shown = [];
    for (const it of all) {
      if (sev && severityKey(it.severity) !== sev) continue;
      if (ana && it.analyzer !== ana) continue;
      if (text) {
        const hay = (String(it.title) + ' ' + String(it.host_key) + String(it.path) + ' ' + String(it.detail)).toLowerCase();
        if (hay.indexOf(text) < 0) continue;
      }
      shown.push(it);
    }
    if (all.length === 0) {
      emptyRow(rows, 6, '这个批次里还没有结论',
        '结论是分析器产出的：在「请求记录」页选一条请求、选一个分析器，点「分析」。');
    } else if (shown.length === 0) {
      emptyRow(rows, 6, '当前筛选没有匹配的结论', '放宽严重度 / 分析器 / 关键词，或点「重置」。');
    }
    for (const it of shown) {
      const tr = el('tr');
      const sevCell = el('td');
      sevCell.appendChild(severityBadge(it.severity, it.severity_label));
      tr.appendChild(sevCell);
      tr.appendChild(el('td', 'nowrap', it.title));
      // 来源：分析器 + 置信度合成一列。每一行都真的不同：谁报的、多确定。
      const srcCell = el('td', 'mono-cell');
      srcCell.appendChild(el('span', '', it.analyzer));
      srcCell.appendChild(el('span', 'src-sep', ' · '));
      srcCell.appendChild(el('span', 'num', it.confidence));
      srcCell.title = '分析器 ' + it.analyzer + '，置信度 ' + it.confidence + '（0–100）';
      tr.appendChild(srcCell);
      // 规则出处：Detail 里的规则名与位置。规则本身写在 Go 代码里（还没有 YAML 规则库），
      // 所以这一格是"能翻到哪段代码"的线索，不是一条点得开的链接。
      tr.appendChild(el('td', 'mono-cell nowrap', it.detail));
      tr.appendChild(el('td', 'mono-cell nowrap', it.host_key + it.path));
      const reqCell = el('td');
      const link = el('a', 'btn-link', '#' + it.request_id);
      const runID = meta ? meta.run_id : 0;
      // 同上：发现页 → 请求记录也是项目内的一跳，前缀不能漏。
      link.href = projectPath('/requests') + '?run=' + encodeURIComponent(String(runID))
        + '&request=' + encodeURIComponent(String(it.request_id));
      link.title = '打开这条请求的证据面板';
      reqCell.appendChild(link);
      tr.appendChild(reqCell);
      rows.appendChild(tr);
    }
    if (meta) {
      let line = describeList(meta, '发现');
      if (shown.length !== all.length) line += ' · 当前筛选显示 ' + shown.length + ' 条';
      setStatus(status, line, false);
    }
  }

  function fillAnalyzerFilter() {
    const seen = {};
    for (const it of all) seen[it.analyzer] = true;
    clear(anaFilter);
    const allOpt = el('option', '', '全部');
    allOpt.value = '';
    anaFilter.appendChild(allOpt);
    for (const name of Object.keys(seen).sort()) {
      const opt = el('option', '', name);
      opt.value = name;
      anaFilter.appendChild(opt);
    }
  }

  async function load() {
    setStatus(status, '加载中…', false);
    let data;
    try {
      data = await getJSON('/api/findings' + apiQuery());
    } catch (err) {
      clear(rows);
      emptyRow(rows, 6, '发现列表加载失败', err.message);
      setStatus(status, '发现列表加载失败：' + err.message, true);
      return;
    }
    if (!Array.isArray(data.items)) {
      clear(rows);
      setStatus(status, '发现列表加载失败：响应里没有 items 数组', true);
      return;
    }
    meta = data;
    all = data.items;
    fillAnalyzerFilter();
    setText('find-meta', 'BATCH-' + padRun(data.run_id) + ' · ' + data.total + ' FINDINGS');
    renderRows();
    renderFindingsSide(all, data);
  }

  sevFilter.addEventListener('change', renderRows);
  anaFilter.addEventListener('change', renderRows);
  textFilter.addEventListener('input', renderRows);
  $('filter-reset').addEventListener('click', () => {
    sevFilter.value = '';
    anaFilter.value = '';
    textFilter.value = '';
    renderRows();
  });
  $('reload').addEventListener('click', load);

  await load();
  fillRuntime($('find-side-meta'), await loadMeta());
}

function renderFindingsSide(items, data) {
  const sevBox = $('sev-stats');
  if (sevBox) {
    clear(sevBox);
    const order = ['critical', 'high', 'medium', 'low', 'info', 'unknown'];
    const labels = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息', unknown: '未知' };
    const counts = {};
    for (const it of items) {
      const k = severityKey(it.severity);
      counts[k] = (counts[k] || 0) + 1;
    }
    let any = false;
    for (const k of order) {
      if (!counts[k]) continue;
      any = true;
      const row = el('div', 'tool');
      row.appendChild(el('span', 'led ' + sevLed(k)));
      row.appendChild(el('span', 'nm', labels[k]));
      row.appendChild(el('span', 'vv', k));
      row.appendChild(el('span', 'num', counts[k]));
      sevBox.appendChild(row);
    }
    if (!any) sevBox.appendChild(el('div', 'notice is-quiet', '这个批次里还没有结论。'));
    if (data && data.truncated) {
      sevBox.appendChild(el('p', 'msg-note', '按已加载的 ' + items.length + ' 条统计；本批共 ' + data.total + ' 条，列表被上限截断。'));
    }
  }
  const anaBox = $('ana-stats');
  if (anaBox) {
    clear(anaBox);
    const counts = {};
    for (const it of items) counts[it.analyzer] = (counts[it.analyzer] || 0) + 1;
    const names = Object.keys(counts).sort();
    if (names.length === 0) {
      anaBox.appendChild(el('div', 'notice is-quiet', '没有分析器留下结论。'));
    } else {
      for (const name of names) {
        const row = el('div', 'tool');
        row.appendChild(el('span', 'nm', name));
        row.appendChild(el('span', 'vv', '内置'));
        row.appendChild(el('span', 'num', counts[name] + ' 条'));
        anaBox.appendChild(row);
      }
    }
  }
}

// ---------------------------------------------------------------- 页面：报告导出
async function bootReport() {
  const frame = $('preview');
  const status = $('report-status');
  const download = $('download');
  const note = $('time-note');
  if (download) download.href = '/api/report.md' + apiQuery();
  let data;
  try {
    data = await getJSON('/api/report' + apiQuery());
  } catch (err) {
    setStatus(status, '报告渲染失败：' + err.message, true);
    return;
  }
  // 预览是一份完整的 HTML 文档（带自己的样式），塞进 sandbox="" 的 iframe：报告正文里每一个字
  // 都可能来自被扫目标，所以它既不能拼进本页 DOM，也不能在 iframe 里执行脚本。
  if (frame) {
    if (typeof data.html === 'string' && data.html !== '') {
      frame.srcdoc = data.html;
    } else {
      setStatus(status, '报告渲染结果为空：/api/report 没有返回 html 字段', true);
      return;
    }
  }
  setStatus(status, '已渲染批次 ' + data.run_id + ' 的报告（Markdown ' + data.markdown.length + ' 字符）', false);
  if (note) note.textContent = data.time_note;
  setText('report-run', '#' + data.run_id);
  setText('report-md', data.markdown.length + ' 字符');
  setText('report-range', lastScope ? '项目 #' + lastScope.current_project : '—');

  const mcpBox = $('mcp');
  if (mcpBox) {
    clear(mcpBox);
    const kv = el('dl', 'kv');
    kv.appendChild(el('dt', '', '启动命令'));
    const cmd = el('dd');
    cmd.appendChild(el('code', '', data.mcp.command));
    kv.appendChild(cmd);
    kv.appendChild(el('dt', '', '传输'));
    kv.appendChild(el('dd', '', data.mcp.transport + '（标准输入/输出，不开端口）'));
    kv.appendChild(el('dt', '', '工具'));
    kv.appendChild(el('dd', '', data.mcp.tools.join(' · ')));
    mcpBox.appendChild(kv);
    mcpBox.appendChild(el('p', 'msg-note',
      '客户端里把 ' + data.mcp.command + ' 配成 stdio 服务即可；协议帧走 stdout，诊断走 stderr。'));
  }
}

// ---------------------------------------------------------------- 页面：项目管理
// 这是应用的首页（/ 302 到这里）。它是**全局页**：左栏四项、顶栏没有项目名。
// 页面照 Yakit 组织：抬头（标题 + 共 N 个 + 搜索）→ 四个操作块（只有「新建项目」可用，
// 其余三个明确未实现）→ 一行一项目的表格（项目 / 项目背景 / 存储路径 / 占用大小 /
// 最近活动 / 编辑·删除·进入）。三个写操作（新建、编辑、删除）都走同一个居中模态壳。
//
// 每个项目是一个独立的 SQLite 文件：db_path 与 size_bytes 都是后端实测值，界面只负责
// 格式化与展开/复制，不自己拼路径、不估算大小。编辑走 PATCH、删除走 DELETE（confirm 是
// 项目名），两个动作都只改本地这一行，不整页刷新。
// createModal 是新建/删除/编辑共用的模态壳：遮罩、居中、aria、body 锁滚动、焦点循环、
// Esc/遮罩/取消关闭、提交中锁关闭。业务只提供标题、正文和主按钮回调，避免多套行为分叉。
function createModal(opts) {
  const scrim = el('div', 'modal-scrim');
  scrim.id = opts.scrimId;
  const dialog = el('div', 'modal');
  dialog.id = opts.dialogId;
  dialog.setAttribute('role', 'dialog');
  dialog.setAttribute('aria-modal', 'true');
  dialog.setAttribute('aria-labelledby', opts.titleId);
  if (opts.describedBy) dialog.setAttribute('aria-describedby', opts.describedBy);

  const title = el('h2', 'modal-title', opts.title);
  title.id = opts.titleId;
  dialog.appendChild(title);

  const body = el('div', 'modal-body');
  opts.renderBody(body);
  dialog.appendChild(body);

  const actions = el('div', 'modal-actions');
  const cancel = el('button', 'btn-link', '取消');
  cancel.id = opts.cancelId;
  cancel.type = 'button';
  const primary = el('button', 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary'), opts.primaryLabel);
  primary.id = opts.primaryId;
  primary.type = 'button';
  actions.appendChild(cancel);
  actions.appendChild(primary);
  dialog.appendChild(actions);

  const err = el('p', 'modal-err');
  err.id = opts.errorId;
  err.hidden = true;
  err.setAttribute('role', 'alert');
  dialog.appendChild(err);

  let submitting = false;
  let closed = false;

  const refreshPrimary = () => {
    if (submitting) {
      primary.disabled = true;
      return;
    }
    primary.disabled = !!(opts.primaryDisabled && opts.primaryDisabled());
  };
  const setBusy = (v) => {
    submitting = !!v;
    dialog.querySelectorAll('input, textarea, select').forEach((n) => { n.disabled = submitting; });
    cancel.disabled = submitting;
    primary.disabled = submitting || !!(opts.primaryDisabled && opts.primaryDisabled());
    primary.textContent = submitting ? opts.busyLabel : opts.primaryLabel;
  };
  const setError = (text) => {
    err.textContent = text || '';
    err.hidden = !text;
  };
  const teardown = (focusEl) => {
    if (closed) return;
    closed = true;
    document.removeEventListener('keydown', onKey, true);
    scrim.remove();
    document.body.classList.remove('modal-open');
    const target = focusEl && focusEl.isConnected ? focusEl
      : (opts.returnFocus && opts.returnFocus.isConnected ? opts.returnFocus
        : document.getElementById('act-new'));
    if (target) target.focus();
  };
  const close = () => { if (!submitting) teardown(); };
  const finish = (focusEl) => teardown(focusEl);
  const onKey = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      close();
      return;
    }
    if (e.key !== 'Tab') return;
    const list = [...dialog.querySelectorAll('input:not([disabled]), textarea:not([disabled]), button:not([disabled]), select:not([disabled])')];
    if (!list.length) return;
    const first = list[0];
    const last = list[list.length - 1];
    if (e.shiftKey && (document.activeElement === first || !dialog.contains(document.activeElement))) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault();
      first.focus();
    }
  };

  dialog.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && e.target && e.target.matches('input') && !primary.disabled) {
      e.preventDefault();
      primary.click();
    }
  });
  cancel.addEventListener('click', close);
  scrim.addEventListener('click', (e) => {
    if (e.target === scrim) close();
  });

  const api = { scrim, dialog, cancel, primary, error: err, setBusy, setError, refreshPrimary, close, finish };
  primary.addEventListener('click', () => {
    if (primary.disabled || submitting) return;
    const ret = opts.onPrimary(api);
    if (ret && typeof ret.catch === 'function') {
      ret.catch((e) => {
        setBusy(false);
        setError((e && (e.serverError || e.message)) || '操作失败');
      });
    }
  });

  refreshPrimary();
  scrim.appendChild(dialog);
  document.body.appendChild(scrim);
  document.body.classList.add('modal-open');
  document.addEventListener('keydown', onKey, true);
  if (opts.initialFocus) opts.initialFocus.focus();
  return api;
}

async function bootProjects() {
  const status = $('list-status');
  const rowsBox = $('project-rows');
  const actNew = $('act-new');
  const search = $('project-search');

  let items = [];
  let query = '';
  let sortDir = 'desc';
  // 四个操作块的图标由同一套 04 线稿补上；未实现的块没有事件，disabled 的 click 也不会触发。
  for (const btn of document.querySelectorAll('.act[data-icon]')) {
    const box = btn.querySelector('.act-ic');
    if (box) box.appendChild(actionIcon(btn.dataset.icon));
  }

  // formatBytes 只做"人读的显示"：B / KB / MB，一位小数；0 与读不到都是 "—"（读不到不是 0）。
  function formatBytes(n) {
    if (!Number.isFinite(n) || n <= 0) return '—';
    if (n < 1024) return n + ' B';
    const kb = n / 1024;
    if (kb < 1024) return kb.toFixed(1) + ' KB';
    return (kb / 1024).toFixed(1) + ' MB';
  }

  // 存储路径列**不做任何中间省略**：用户要的是"绝对路径"，省略中间正好抹掉位置信息。
  // 完整 db_path 原样写进单元格，放不下时单元格内换行；title 仍是完整值。

  // recentText 把"没有活动"归一成空串：后端在 last_activity_text 里可能直接给 "—"，
// 它是给人看的占位，不是一条 1900 年的时间。排序必须把它当"没有"，并且永远排最后。
  function recentText(p) {
    const v = p && p.last_activity_text;
    if (!v || v === '—' || v === '-') return '';
    return v;
  }

  function sortedItems() {
    const q = query.trim().toLowerCase();
    const visible = items.filter((p) => {
      if (!q) return true;
      return (String(p.name || '') + ' ' + String(p.notes || '')).toLowerCase().indexOf(q) >= 0;
    });
    visible.sort((a, b) => {
      const at = recentText(a), bt = recentText(b);
      if (!at || !bt) {
        if (!at && !bt) return 0;
        return at ? -1 : 1; // "没有活动"永远排最后
      }
      const r = at.localeCompare(bt);
      return sortDir === 'asc' ? r : -r;
    });
    return visible;
  }

  function sortHeader() {
    for (const th of document.querySelectorAll('.proj-grid th[data-sort]')) {
      const on = th.dataset.sort === 'recent';
      th.setAttribute('aria-sort', on ? (sortDir === 'asc' ? 'ascending' : 'descending') : 'none');
      const ar = th.querySelector('.ar');
      if (ar) ar.textContent = on ? (sortDir === 'asc' ? '▲' : '▼') : '';
    }
  }

  function actionButton(label, act, danger) {
    const b = el('button', 'btn-link' + (danger ? ' is-danger' : ''), label);
    b.type = 'button';
    b.dataset.act = act;
    return b;
  }



  // 新建模态：与编辑/删除同一个壳。字段只有名称（必填）与备注；名称空时主按钮不可用。
  // 成功后只用 201 返回的那一行更新本地列表——与编辑/删除一样不整页刷新，所以刚建出来的
  // 行立刻可见，也不会把搜索/排序状态冲掉。
  function openCreateModal(trigger) {
    if (document.getElementById('create-modal')) return;

    const name = el('input', 'input');
    name.id = 'new-name';
    name.type = 'text';
    name.maxLength = 80;
    name.required = true;
    name.autocomplete = 'off';
    name.placeholder = '例：客户 A · 生产环境';
    const notes = el('input', 'input');
    notes.id = 'new-notes';
    notes.type = 'text';
    notes.maxLength = 200;
    notes.autocomplete = 'off';
    notes.placeholder = '例：复测范围见附件 2';

    const field = (labelText, control) => {
      const wrap = el('label', 'modal-field');
      wrap.appendChild(el('span', 'modal-field-label', labelText));
      wrap.appendChild(control);
      return wrap;
    };

    const modal = createModal({
      scrimId: 'create-scrim', dialogId: 'create-modal', titleId: 'create-title',
      title: '新建项目',
      cancelId: 'create-cancel', primaryId: 'create-do', errorId: 'create-note',
      primaryLabel: '创建', busyLabel: '创建中…',
      primaryDisabled: () => name.value.trim() === '',
      initialFocus: name, returnFocus: trigger,
      renderBody(body) {
        body.appendChild(field('名称', name));
        body.appendChild(field('备注', notes));
        body.appendChild(el('p', 'msg-note', '名称必填；备注可选。'));
      },
      onPrimary: async ({ setBusy, setError, finish }) => {
        const trimmed = name.value.trim();
        if (trimmed === '') {
          setError('名称不能为空');
          name.focus();
          return;
        }
        const payload = { name: trimmed };
        const note = notes.value.trim();
        if (note) payload.notes = note;
        setBusy(true);
        setError('');
        let created;
        try {
          created = await postJSON('/api/projects', payload);
        } catch (e) {
          setBusy(false);
          const msg = e.status === 409 ? '项目名已被占用'
            : e.status === 400 ? '名称不能为空'
              : (e.serverError || e.message);
          setError(msg);
          name.focus();
          return;
        }
        items = items.concat([created]);
        renderRows();
        renderActivity(items);
        setStatus(status, '已新建项目「' + created.name + '」（#' + created.id + '）。', false);
        finish();
      }
    });
    name.addEventListener('input', () => {
      modal.setError('');
      modal.refreshPrimary();
    });
    notes.addEventListener('input', () => modal.setError(''));
  }

  // 删除模态：警告写清会连带删掉多少批次/请求/发现与磁盘上的库文件；输入必须逐字一致。
  function openDeleteModal(p, trigger) {
    if (document.getElementById('delete-modal')) return;

    const input = el('input', 'input');
    input.id = 'del-confirm';
    input.type = 'text';
    input.autocomplete = 'off';
    input.placeholder = p.name;
    input.setAttribute('aria-label', '输入项目名确认');
    const label = el('label', 'modal-label', '输入项目名确认');
    label.htmlFor = 'del-confirm';
    const warn = el('p', 'modal-warn',
      p.error
        ? '该项目库当前不可用：' + p.error + '。库文件：' + (p.db_path || '路径读不到')
        : '会连同该项目的 ' + p.run_count + ' 个批次 / ' + p.request_count + ' 条请求 / '
          + p.finding_count + ' 条发现一起删除，不可撤销。该项目的库文件也会从磁盘删除：'
          + (p.db_path || '路径读不到'));
    warn.id = 'delete-warn';
    warn.title = warn.textContent;

    const modal = createModal({
      scrimId: 'delete-scrim', dialogId: 'delete-modal', titleId: 'delete-title',
      title: '删除项目「' + p.name + '」', describedBy: 'delete-warn',
      cancelId: 'del-cancel', primaryId: 'del-do', errorId: 'del-note',
      primaryLabel: '确定删除', busyLabel: '删除中…', danger: true,
      primaryDisabled: () => input.value !== p.name,
      initialFocus: input, returnFocus: trigger,
      renderBody(body) {
        body.appendChild(warn);
        body.appendChild(label);
        body.appendChild(input);
      },
      onPrimary: async ({ setBusy, setError, finish }) => {
        if (input.value !== p.name) return;
        setBusy(true);
        setError('');
        try {
          await deleteJSON('/api/projects/' + p.id, { confirm: input.value });
        } catch (e) {
          setBusy(false);
          setError('删除失败：' + (e.serverError || e.message));
          input.focus();
          return;
        }
        items = items.filter((it) => it.id !== p.id);
        renderRows();
        renderActivity(items);
        setStatus(status, '已删除项目「' + p.name + '」。', false);
        finish();
      }
    });
    input.addEventListener('input', modal.refreshPrimary);
  }

  function openEditModal(p, trigger) {
    if (document.getElementById('edit-modal')) return;

    const name = el('input', 'input');
    name.id = 'edit-name';
    name.type = 'text';
    name.value = p.name;
    name.maxLength = 80;
    name.required = true;
    name.autocomplete = 'off';
    const notes = el('input', 'input');
    notes.id = 'edit-notes';
    notes.type = 'text';
    notes.value = p.notes || '';
    notes.maxLength = 200;
    notes.autocomplete = 'off';

    const field = (labelText, control) => {
      const wrap = el('label', 'modal-field');
      wrap.appendChild(el('span', 'modal-field-label', labelText));
      wrap.appendChild(control);
      return wrap;
    };

    const modal = createModal({
      scrimId: 'edit-scrim', dialogId: 'edit-modal', titleId: 'edit-title',
      title: '编辑项目「' + p.name + '」',
      cancelId: 'edit-cancel', primaryId: 'edit-save', errorId: 'edit-note',
      primaryLabel: '保存', busyLabel: '保存中…',
      initialFocus: name, returnFocus: trigger,
      renderBody(body) {
        body.appendChild(field('名称', name));
        body.appendChild(field('备注', notes));
      },
      onPrimary: async ({ setBusy, setError, finish }) => {
        if (!name.value.trim()) {
          setError('名称不能为空');
          name.focus();
          return;
        }
        setBusy(true);
        setError('');
        let updated;
        try {
          updated = await patchJSON('/api/projects/' + p.id, {
            name: name.value,
            notes: notes.value
          });
        } catch (e) {
          setBusy(false);
          const msg = e.status === 409 ? '项目名已被占用'
            : e.status === 400 ? '名称不能为空'
              : (e.serverError || e.message);
          setError(msg);
          name.focus();
          return;
        }
        items = items.map((it) => (it.id === updated.id ? updated : it));
        renderRows();
        renderActivity(items);
        setStatus(status, '已保存项目「' + updated.name + '」。', false);
        const fresh = rowsBox ? rowsBox.querySelector('[data-act="edit"][data-id="' + p.id + '"]') : null;
        finish(fresh);
      }
    });
    name.addEventListener('input', () => modal.setError(''));
    notes.addEventListener('input', () => modal.setError(''));
  }

  // middlePath 只负责"可见文本"：保留盘符 + 从末尾往前尽量多的目录/文件名，中间用 … 代替。
// 完整路径不在这里丢：title、悬停浮层、复制、reveal 全都用 p.db_path 原串。
  function middlePath(full, maxChars) {
    if (!full) return '—';
    const max = maxChars || 38;
    if (full.length <= max) return full;
    const m = /^([A-Za-z]:)[\\/]/.exec(full);
    if (!m) return '…' + full.slice(-(max - 1));
    const drive = m[1];
    const parts = full.split(/[\\/]/);
    let tail = parts[parts.length - 1];
    for (let i = parts.length - 2; i >= 1; i--) {
      const next = parts[i] + '\\' + tail;
      if (drive.length + 3 + next.length > max) break;
      tail = next;
    }
    if (tail.length > max - 5) tail = tail.slice(-(max - 5));
    const out = drive + '\\…\\' + tail;
    return out.length < full.length ? out : full;
  }

  // 实际能放多少字符取决于当前列宽（2560 下可能整串放得下，1440 下才需要中间省略）。
  // 首帧先按保守值渲染，布局完成后再按 path-open 的真实宽度调一次。
  function fitPaths() {
    if (!rowsBox) return;
    const opens = rowsBox.querySelectorAll('td.path-cell .path-open');
    for (const open of opens) {
      const full = open.title;
      const code = open.querySelector('.p');
      if (!full || !code) continue;
      const max = Math.max(12, Math.floor((open.clientWidth - 2) / 6.6));
      code.textContent = full.length <= max ? full : middlePath(full, max);
    }
  }

  // 自定义路径浮层：挂在 body 下、position:fixed，避免被表格的 overflow 容器裁掉。
  // 鼠标从路径移到浮层上时留 180ms 宽限，保证浮层里的完整路径可以被选中复制。
  let pathPop = null;
  let pathPopHideTimer = 0;

  function ensurePathPop() {
    if (pathPop) return pathPop;
    pathPop = el('div', 'path-pop');
    pathPop.id = 'path-pop';
    pathPop.setAttribute('role', 'tooltip');
    pathPop.hidden = true;
    pathPop.addEventListener('mouseenter', () => {
      if (pathPopHideTimer) {
        clearTimeout(pathPopHideTimer);
        pathPopHideTimer = 0;
      }
    });
    pathPop.addEventListener('mouseleave', schedulePathPopHide);
    document.body.appendChild(pathPop);
    window.addEventListener('scroll', hidePathPop, true);
    window.addEventListener('resize', hidePathPop);
    return pathPop;
  }

  function hidePathPop() {
    if (pathPopHideTimer) {
      clearTimeout(pathPopHideTimer);
      pathPopHideTimer = 0;
    }
    if (pathPop) {
      pathPop.hidden = true;
      pathPop.textContent = '';
    }
  }

  function schedulePathPopHide() {
    if (pathPopHideTimer) clearTimeout(pathPopHideTimer);
    pathPopHideTimer = setTimeout(hidePathPop, 180);
  }

  function showPathPop(anchor, full) {
    if (!full) return;
    // 取消上一次鼠标离开的延迟隐藏：否则快速从 hover 切到 focus 时，旧计时器会把刚显示的
    // 浮层又藏起来（键盘用户尤其容易撞上）。
    if (pathPopHideTimer) {
      clearTimeout(pathPopHideTimer);
      pathPopHideTimer = 0;
    }
    const pop = ensurePathPop();
    pop.textContent = full;
    pop.hidden = false;
    const r = anchor.getBoundingClientRect();
    const margin = 8;
    const pw = pop.offsetWidth;
    const ph = pop.offsetHeight;
    const left = Math.min(Math.max(margin, r.left), Math.max(margin, window.innerWidth - pw - margin));
    let top = r.bottom + 7;
    if (top + ph > window.innerHeight - margin) top = Math.max(margin, r.top - ph - 7);
    pop.style.left = left + 'px';
    pop.style.top = top + 'px';
  }

  function pathCell(p) {
    const td = el('td', 'path-cell');
    const wrap = el('div', 'path-wrap');
    const full = p.db_path || '';
    const open = el('button', 'path-open');
    open.type = 'button';
    open.dataset.act = 'reveal';
    open.title = full || 'db_path 读不到';
    open.setAttribute('aria-label', '打开' + p.name + '的存储目录');
    const code = el('span', 'p', middlePath(full));
    code.title = full || 'db_path 读不到';
    open.appendChild(code);
    open.disabled = !full;
    open.addEventListener('mouseenter', () => { if (full) showPathPop(open, full); });
    open.addEventListener('mouseleave', schedulePathPopHide);
    open.addEventListener('focus', () => { if (full) showPathPop(open, full); });
    open.addEventListener('blur', schedulePathPopHide);

    const busy = el('span', 'path-busy', '正在打开…');
    busy.hidden = true;
    const err = el('div', 'path-err');
    err.hidden = true;
    err.setAttribute('role', 'alert');

    open.addEventListener('click', async () => {
      if (!full || open.disabled) return;
      open.disabled = true;
      wrap.classList.add('is-busy');
      busy.hidden = false;
      err.hidden = true;
      err.textContent = '';
      try {
        // 打开资源管理器是本机进程操作，必须等后端真的回 2xx；成功后安静，不弹 toast。
        const work = writeJSON('POST', '/api/projects/' + p.id + '/reveal', {});
        await Promise.all([work, new Promise((r) => setTimeout(r, 300))]);
      } catch (e) {
        let msg;
        if (e.status === 404) {
          msg = '项目已不存在，刷新后重试';
        } else if (e.status === 501) {
          msg = '当前系统不支持打开文件管理器';
        } else {
          msg = e.serverError || e.message;
        }
        err.textContent = '打开目录失败：' + msg;
        err.hidden = false;
      } finally {
        open.disabled = false;
        wrap.classList.remove('is-busy');
        busy.hidden = true;
      }
    });

    wrap.appendChild(open);
    if (full) {
      const copy = el('button', 'btn-link copy-btn', '复制');
      copy.type = 'button';
      copy.dataset.act = 'copy';
      copy.title = '复制完整路径：' + full;
      copy.setAttribute('aria-label', '复制' + p.name + '的存储路径');
      copy.addEventListener('click', async () => {
        copy.disabled = true;
        const ok = await copyText(full);
        copy.textContent = ok ? '✓' : '×';
        copy.title = ok ? '已复制完整路径' : '复制失败';
        copy.setAttribute('aria-label', ok ? '已复制完整路径' : '复制失败');
        setTimeout(() => {
          if (copy.isConnected) {
            copy.textContent = '复制';
            copy.title = '复制完整路径：' + full;
            copy.setAttribute('aria-label', '复制' + p.name + '的存储路径');
            copy.disabled = false;
          }
        }, 1200);
      });
      wrap.appendChild(copy);
    }
    wrap.appendChild(busy);
    wrap.appendChild(err);
    td.appendChild(wrap);
    return td;
  }

  // 占用大小用后端实测的 size_bytes 做显示：B / KB / MB，一位小数；0/读不到写 "—"，
  // title 里保留原始字节数，便于核对"显示的是不是同一个数"。
  function sizeCell(value) {
    const td = el('td', 'num');
    td.textContent = formatBytes(value);
    if (value === null || value === undefined) {
      td.title = '读不到';
    } else if (value <= 0) {
      td.title = '0 字节';
    } else {
      td.title = value + ' 字节';
    }
    return td;
  }

  // renderRows 画一行一项目：项目 / 项目背景 / 存储路径 / 占用大小 / 最近活动 / 操作。
  // 打开编辑或删除时，在该项目行下面插一行面板；其余行不动。
  function renderRows() {
    if (!rowsBox) return;
    hidePathPop();
    setCount('projects', items.length);
    setText('project-count', '共 ' + items.length + ' 个');
    const visible = sortedItems();
    sortHeader();
    clear(rowsBox);
    if (items.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-cell', '还没有项目，点上方「新建项目」开始。');
      td.colSpan = 6;
      tr.appendChild(td);
      rowsBox.appendChild(tr);
    } else if (visible.length === 0) {
      const tr = el('tr');
      const td = el('td', 'empty-cell', '没有匹配的项目。');
      td.colSpan = 6;
      tr.appendChild(td);
      rowsBox.appendChild(tr);
    } else {
      for (const p of visible) {
        const tr = el('tr');
        tr.appendChild(projectCell(p));

        const bgCell = el('td');
        // 项目背景至少给 150px；最多两行，再长才用省略号（title 里始终是全文）。
        const bg = el('span', 'bg-note', p.notes || '—');
        bg.title = p.notes || '没有项目背景';
        bgCell.appendChild(bg);
        tr.appendChild(bgCell);

        tr.appendChild(pathCell(p));
        tr.appendChild(sizeCell(p.size_bytes));
        // 最近活动在窄列里只显示 MM-DD HH:MM（title 保留完整时间）；排序仍用完整串。
        const recent = recentText(p);
        const recentCell = el('td', 'mono-cell nowrap', recent ? recent.replace(/^\d{4}-/, '') : '—');
        recentCell.title = recent || '没有活动记录';
        tr.appendChild(recentCell);

        const act = el('td');
        const acts = el('div', 'row-acts');
        const edit = actionButton('编辑', 'edit');
        edit.dataset.id = String(p.id);
        edit.addEventListener('click', () => openEditModal(p, edit));
        const del = actionButton('删除', 'del', true);
        del.addEventListener('click', () => openDeleteModal(p, del));
        const enter = el('a', 'btn-link is-enter', '进入');
        enter.href = '/p/' + p.id + '/overview';
        enter.title = '进入「' + p.name + '」的项目概览（地址是 /p/' + p.id + '/overview）';
        acts.appendChild(edit);
        acts.appendChild(del);
        acts.appendChild(enter);
        act.appendChild(acts);
        tr.appendChild(act);
        rowsBox.appendChild(tr);

      }
    }
    if (items.length === 0) {
      setStatus(status, '库里一个项目都没有。', false);
    } else if (query) {
      setStatus(status, '匹配 ' + visible.length + ' / ' + items.length + ' 个项目。', false);
    } else {
      setStatus(status, '点「编辑」「删除」就地操作；最近活动表头可排序。', false);
    }
    // 布局完成后再按真实列宽决定：2560 能整串显示就不加省略号。
    requestAnimationFrame(fitPaths);
  }

  function projectCell(p) {
    const td = el('td');
    const wrap = el('span', 'proj-name');
    const nm = el('span', 'pn', p.name);
    nm.title = p.name;
    wrap.appendChild(nm);
    wrap.appendChild(el('span', 'pid', '#' + p.id));
    if (p.error) {
      // 项目库在旧位置（数据目录被搬走）时，卡片本身仍在，但明确说"路径不可用"，
      // 不让下面几列看起来像"这个项目没有数据"。
      const bad = el('span', 'pid err', '路径不可用');
      bad.title = p.error;
      wrap.appendChild(bad);
    }
    td.appendChild(wrap);
    return td;
  }

  function renderActivity(items) {
    const act = $('recent-activity');
    if (!act) return;
    clear(act);
    if (items.length === 0) {
      act.appendChild(el('div', 'notice is-quiet', '还没有项目。'));
      return;
    }
    const sorted = items.slice().sort((a, b) => recentText(b).localeCompare(recentText(a)));
    for (const p of sorted) {
      const task = el('div', 'task');
      const r1 = el('div', 'r1');
      r1.appendChild(el('span', 'led ok'));
      const nm = el('span', 'nm', p.name);
      nm.title = p.name;
      r1.appendChild(nm);
      r1.appendChild(el('span', 'req', p.error ? '数据库路径不可用' : (p.request_count + ' 请求')));
      task.appendChild(r1);
      const sub = el('div', 'sub', recentText(p) || '—');
      sub.title = recentText(p) || '没有活动记录';
      task.appendChild(sub);
      act.appendChild(task);
    }
  }

  async function load() {
    setStatus(status, '加载中…', false);
    let data;
    try {
      data = await getJSON('/api/projects');
    } catch (err) {
      items = [];
      if (rowsBox) {
        clear(rowsBox);
        const tr = el('tr');
        const td = el('td', 'empty-cell is-error', '项目清单加载失败：' + err.message);
        td.colSpan = 6;
        tr.appendChild(td);
        rowsBox.appendChild(tr);
      }
      setText('project-count', '共 — 个');
      setStatus(status, '项目清单加载失败：' + err.message, true);
      return;
    }
    if (!Array.isArray(data.items)) {
      items = [];
      if (rowsBox) {
        clear(rowsBox);
        const tr = el('tr');
        const td = el('td', 'empty-cell is-error', '项目清单加载失败：响应里没有 items 数组');
        td.colSpan = 6;
        tr.appendChild(td);
        rowsBox.appendChild(tr);
      }
      setText('project-count', '共 — 个');
      setStatus(status, '项目清单加载失败：响应里没有 items 数组', true);
      return;
    }
    items = data.items;
    renderRows();
    renderActivity(items);
  }

  if (actNew) {
    actNew.addEventListener('click', () => openCreateModal(actNew));
  }
  if (search) {
    search.addEventListener('input', () => {
      query = search.value;
      renderRows();
    });
  }
  for (const th of document.querySelectorAll('.proj-grid th[data-sort]')) {
    th.addEventListener('click', () => {
      sortDir = sortDir === 'asc' ? 'desc' : 'asc';
      renderRows();
    });
    th.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') {
        ev.preventDefault();
        sortDir = sortDir === 'asc' ? 'desc' : 'asc';
        renderRows();
      }
    });
  }

  await load();
}
// ---------------------------------------------------------------- 页面：插件管理
async function bootPlugins() {
  const box = $('analyzer-list');
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  try {
    const data = await getJSON('/api/analyzers');
    clear(box);
    if (!Array.isArray(data.items) || data.items.length === 0) {
      box.appendChild(el('div', 'notice', '服务端现在没有注册任何分析器。'));
      setStatus(status, '已注册 0 个分析器', false);
      setText('plugin-count', '0 个');
    } else {
      for (const name of data.items) {
        const row = el('div', 'tool');
        row.appendChild(el('span', 'led ok'));
        row.appendChild(el('span', 'nm', name));
        row.appendChild(el('span', 'vv', '内置 · Go 代码实现'));
        row.appendChild(el('span', 'st ok', 'READY'));
        box.appendChild(row);
      }
      setStatus(status, '已注册 ' + data.items.length + ' 个分析器（全部内置）', false);
      setText('plugin-count', data.items.length + ' 个');
    }
    const ext = $('adapter-list');
    if (ext) {
      clear(ext);
      const row = el('div', 'tool');
      row.appendChild(el('span', 'led warn'));
      row.appendChild(el('span', 'nm', '外部工具'));
      row.appendChild(el('span', 'vv', '0 个'));
      row.appendChild(el('span', 'st warn', '未接入'));
      ext.appendChild(row);
    }
    const stats = $('plugin-stats');
    if (stats) {
      clear(stats);
      stats.appendChild(kvGrid([
        ['内置', data.items.length + ' 个'],
        ['未接入', '0 个'],
        ['格式', 'Go 代码（不是 YAML）'],
        ['写入通道', '无']
      ]));
    }
  } catch (err) {
    clear(box);
    box.appendChild(el('div', 'notice is-error', '分析器清单加载失败：' + err.message));
    setStatus(status, '分析器清单加载失败：' + err.message, true);
  }

  // 右侧"库里有什么"与库表清单：全部来自 /api/meta，不手抄。
  //
  // **这里原先还画了一份 MCP 工具清单，已删**（2026-11-25）：插件管外部软件，MCP 是模型管理
  // 那边的一个方向。同一份 /api/meta 的五个工具名曾同时出现在插件页、模型管理的 MCP 段、以及
  // 左栏底部——三处一样的东西正是"感觉重复了"的来源。工具清单只在它自己的模块里画一次。
  const meta = await loadMeta();
  const tables = metaTables(meta);
  const pbox = $('plugin-tables');
  if (pbox) {
    clear(pbox);
    if (!tables) {
      setText('plugin-schema', '—');
      pbox.appendChild(el('div', 'notice is-error', '库表清单读不到：'
        + (meta && meta.error ? meta.error : '响应形状不对')));
    } else {
      appendMetaRow(pbox, 'finding', metaCount(meta, 'finding'), metaCount(meta, 'finding') !== null);
      appendMetaRow(pbox, 'request', metaCount(meta, 'request'), metaCount(meta, 'request') !== null);
      appendMetaRow(pbox, 'finding_event', metaCount(meta, 'finding_event'), metaCount(meta, 'finding_event') !== null);
      pbox.appendChild(el('div', 'sub-h', '上游'));
      appendMetaRow(pbox, 'upstream', metaCount(meta, 'upstream'), metaCount(meta, 'upstream') !== null);
      const schema = meta.schema_version ? 'v' + meta.schema_version : '—';
      setText('plugin-schema', schema);
    }
  }
  fillRuntime($('plugin-meta'), meta);
}

// ---------------------------------------------------------------- 页面：系统设置（诚实空态 + 真数据）
//
// 这一页只有一件事要说清：**所有设置都在启动时定死，界面上改不了**。所以它不画任何输入框、
// 开关或"保存"按钮——画了就是在承诺能改，而这正是我们在别处一直在修的那种谎。
//
// 中间栏的"当前生效的值"全部来自 /api/meta，是服务端**现在真的在用**的那些；右栏是同一份
// 事实的另一种排布（运行时 + 表）。两处都不手抄数字。
async function bootSettings() {
  const meta = await loadMeta();
  const schema = meta && meta.schema_version ? 'v' + meta.schema_version : '—';
  setText('settings-schema', schema);

  const facts = $('settings-facts');
  if (facts) {
    clear(facts);
    if (!meta || meta.error) {
      facts.appendChild(el('div', 'notice is-error', '运行时事实读不到：'
        + (meta && meta.error ? meta.error : '响应形状不对')));
    } else {
      facts.appendChild(kvGrid([
        ['数据目录', meta.data_dir || '—'],
        ['构建版本', meta.version || '—'],
        ['schema', schema],
        ['表数', metaTables(meta) ? Object.keys(metaTables(meta)).length : '—']
      ]));
      setText('settings-count', '—');
      const note = el('p', 'msg-note',
        '这些值只能通过启动参数或环境变量改（例如 VHK_DATA_DIR），改完要重启。');
      facts.appendChild(note);
    }
  }

  // 右栏表清单与插件页读的是同一份 /api/meta：这里不是"再抄一遍"，是同一份事实的第二个入口
  // （左栏底部也读它）。三处都读一份，才不会出现三个不一样的 schema 版本。
  const tbox = $('settings-tables');
  if (tbox) {
    clear(tbox);
    const tables = metaTables(meta);
    if (!tables) {
      tbox.appendChild(el('div', 'notice is-error', '库表清单读不到：'
        + (meta && meta.error ? meta.error : '响应形状不对')));
    } else {
      for (const [name, rows] of Object.entries(tables)) {
        appendMetaRow(tbox, name, rows, true);
      }
    }
  }
  fillRuntime($('settings-meta'), meta);
}

// ---------------------------------------------------------------- 页面：资源中心（两段，诚实空态）
//
// 与模型管理、知识中心同一个形状：/resources 是总览（两段都画），/resources/<段> 只看一段，
// 形态由地址决定而不是一个 JS 变量——刷新、后退、贴链接得到的都是同一页。
//
// 两段的清单在 RESOURCE_SECTIONS（与左栏子项同一份），内容全部写在 HTML 里，这里只负责显隐、
// 标题与两处**真数据**（数据目录、构建版本）。**一处都不假装**：没有登记表、没有探测结果，
// 所以不画任何"扫描中"或"共 N 个"——那种东西与真实的 0 长得一样。
async function bootResources() {
  const section = resourceSection();
  for (const [id] of RESOURCE_SECTIONS) {
    const box = $('res-sec-' + id);
    if (box) box.hidden = section !== '' && section !== id;
  }
  const label = section ? resourceSectionLabel(section) : '资源中心';
  setText('res-title', label);
  setText('res-count', section ? '' : '共 ' + RESOURCE_SECTIONS.length + ' 段');
  document.title = label + ' · Vuln-Harvest';

  const meta = await loadMeta();
  // 右栏第一个面板画两个分区各自的状态。**不写计数**：登记表与探测都还没有，一个
  // "共 0 个"会和"真的一个都没有"长得一模一样，而这两句话在这里是同一句废话。
  const box = $('res-sections');
  if (box) {
    clear(box);
    for (const [id, name] of RESOURCE_SECTIONS) {
      const row = el('div', 'tool');
      row.appendChild(el('span', 'nm', name));
      const st = el('span', 'st warn', '未实现');
      st.title = '这一分区还没有登记表、没有探测、也没有取用方。';
      row.appendChild(st);
      // 当前页所在的分区标出来：右栏是"我在哪"的第二处佐证（第一处是左栏的 aria-current）。
      if (id === section) row.appendChild(el('span', 'vv', '当前'));
      box.appendChild(row);
    }
  }
  fillRuntime($('res-meta'), meta);
}

// ---------------------------------------------------------------- 页面：模型管理（四段，诚实空态 + 真数据）
//
// 这一层有**两种形态**，与知识中心同一个规则：/models 是总览（四段都画），/models/<段> 只看
// 一段。地址而不是一个 JS 变量决定形态——刷新、后退、把链接贴给别人，得到的都是同一页。
//
// 四段的清单在 MODEL_SECTIONS（与左栏子项同一份）。每段自己写清"放什么 / 为什么是空的 /
// 缺什么才有"；这里只补两处**真数据**：我们对外暴露的 MCP 工具（/api/meta 的 capability
// 清单）与 model_config / model_audit 的真实状态（不在 schema v2 里，所以是 0 行 + 未建）。
async function bootModels() {
  const section = modelSection();
  for (const [id] of MODEL_SECTIONS) {
    const box = $('model-sec-' + id);
    if (box) box.hidden = section !== '' && section !== id;
  }
  const label = section ? modelSectionLabel(section) : '模型管理';
  setText('model-title', label);
  setText('model-count', section ? '' : '共 ' + MODEL_SECTIONS.length + ' 段');
  document.title = label + ' · Vuln-Harvest';

  const meta = await loadMeta();
  fillMcpTools($('model-tools'), $('model-tools-count'), meta);

  const box = $('model-tables');
  if (!box) return;
  clear(box);
  const tables = metaTables(meta);
  if (!tables) {
    setText('model-schema', '—');
    box.appendChild(el('div', 'notice is-error', '库表清单读不到：'
      + (meta && meta.error ? meta.error : '响应形状不对')));
    return;
  }
  for (const name of ['model_config', 'model_audit']) {
    appendMetaRow(box, name, metaCount(meta, name), metaCount(meta, name) !== null);
  }
  const schema = meta.schema_version ? 'v' + meta.schema_version : '—';
  box.appendChild(kvGrid([['schema', schema], ['真实表数', Object.keys(tables).length]]));
  setText('model-schema', schema);

  const side = $('model-side-tables');
  if (side) {
    clear(side);
    for (const name of ['model_config', 'model_audit']) {
      appendMetaRow(side, name, metaCount(meta, name), metaCount(meta, name) !== null);
    }
  }
}

// ---------------------------------------------------------------- 页面：知识中心
//
// 这一层有**两种形态**，由地址决定：/kb 是总览（六个书架各一张卡），/kb/<kind> 是某一个书架
// 的列表。地址而不是一个 JS 变量决定形态——刷新、后退、把链接贴给别人，得到的都是同一页。
//
// 数据来自三条只读端点：/api/kb/summary（计数、根目录、坏文件）、/api/kb/entries（列表）、
// /api/kb/entry（详情）。知识以文件为准：服务端每次请求都重新扫目录，所以这里不做索引缓存，
// 页面显示的就是磁盘上现在有什么。
//
// 两件不同的事分开显示：**没有知识**（说明怎么放第一条）与**有文件但读不动**（列出路径与原因）。
// 把后者做成"加载失败"会让一条写坏的知识看起来像整个功能坏了。
async function bootKb() {
  const shelf = kbShelf();
  const isShelf = shelf !== '';
  // isDict 在 bootKb 的第一段就要用（决定值表区块显示与否），所以声明放在这里；
  // 放在后半段会让它落进 TDZ：const 声明之前引用是 ReferenceError，整页 boot 当场中断。
  const isDict = shelf === 'dictionary';

  const status = $('kb-statusline');
  const rows = $('kb-rows');
  const search = $('kb-search');
  if (isDict) {
    // 字典书架没有条目，所以两件属于条目的事都要收起来：
    //   - 搜索框搜的是"值"，不是"名称/摘要"；
    //   - 状态筛选（草稿/已过时）是条目字段，字典库没有它——留着会让人以为值有状态。
    if (search) search.placeholder = '搜值 / 备注';
    const statusSel = $('kb-status');
    if (statusSel) {
      const label = statusSel.previousElementSibling;
      if (label && label.tagName === 'LABEL') label.hidden = true;
      statusSel.hidden = true;
    }
    const rootNote = $('kb-root');
    if (rootNote) rootNote.textContent = '知识目录：' + '(加载中…)';
  }
  const statusSel = $('kb-status');
  const problems = $('kb-problems');
  const problemsOverview = $('kb-problems-overview');
  const cards = $('kb-cards');
  const drawer = $('kb-drawer');
  const scrim = $('kb-drawer-scrim');
  const closeBtn = $('kb-drawer-close');
  // 字典库的详情是主栏右侧的一列，不是全局抽屉：抽屉会盖住值表，而点一个词条时最想
  // 同时看到的正是它周围那几条。其余书架仍然用抽屉（那里详情很长，需要整栏）。
  // 只换"落点"，渲染代码一行不改——它在两个容器里长得一样。
  // 字典库的详情是**弹窗**：它原先常驻在主栏右侧，占 ~330px 只为了偶尔一看，而值表现在
  // 有 9 列。改成点「查看」才出来的覆盖层之后，表格拿回全部宽度，内容一点没少。
  // 其余书架仍然走全局抽屉（那里详情很长、需要整栏，而且本来就是"点条目看全文"）。
  //
  // 只换"落点"，下面的渲染代码一行不改——它在抽屉和弹窗里长得一样。
  const wordDlg = $('kb-word-dlg');
  const wordDlgBody = $('kb-word-dlg-body');
  const useWordDlg = isDict && !!wordDlgBody;
  const detailBody = useWordDlg ? wordDlgBody : $('kb-detail-body');
  const detailHead = useWordDlg ? $('kb-word-dlg-head') : $('kb-detail-head');
  const detailId = useWordDlg ? $('kb-word-dlg-id') : $('kb-detail-id');
  const detailFoot = useWordDlg ? $('kb-word-dlg-foot') : $('kb-detail-foot');

  // 'view' = 只看；'edit' = 连编辑表单一起出。查看与编辑共用一个弹窗，因为内容是同一份，
  // 分两套只会让字段名、格式、关联列表各写一遍然后慢慢跑偏。
  let wordDlgMode = 'view';
  // 排序回执：只在"回到默认"这一步出现，下一次用户主动选排序时清掉。
  let sortNotice = '';
  const titleNode = $('kb-title');
  const countNode = $('kb-count');

  let query = '';
  let statusMode = '';
  let items = [];
  let summary = null;
  let selected = '';

  const STATUS_TEXT = { active: '在用', draft: '草稿', deprecated: '已过时' };
  const RISK_TEXT = { safe: '安全', caution: '小心', destructive: '破坏性' };

  // 两个形态的区块显示/隐藏写在一处：漏掉一处就会在总览页上留下一个空表格或一条空抽屉。
  if (titleNode) titleNode.textContent = isShelf ? kbShelfLabel(shelf) : '知识中心';
  document.title = (isShelf ? kbShelfLabel(shelf) : '知识中心') + ' · Vuln-Harvest';
  // 右栏两种形态都留着：书架页是条目详情，总览页是"知识库状态"。把它在总览页藏掉会让这一页
  // 从三栏塌成两栏，与其它页对不齐，也丢掉了"库在哪、什么时候扫的"这两条最该看见的信息。
  for (const [node, show] of [
    [$('kb-overview'), !isShelf],
    [$('kb-shelf-tools'), isShelf],
    // 条目表只属于那五个"一条知识一个文件"的书架。字典库有值表，没有条目表。
    [$('kb-list'), isShelf && !isDict],
    // 值表只属于字典书架：别的书架上它没有内容，留着会占掉半屏。
    [$('kb-dict-bar'), isDict],
    [$('kb-values-panel'), isDict],
    // 六个模块的页签也只属于字典书架（手册「Fuzz Armory 程序功能」）。
    [$('kb-dict-tabs'), isDict],
    // 字典库的详情在主栏里，全局抽屉要收起——否则右边缘留一条空栏，还会和词条详情
    // 同时出现两个"详情"。
    [$('kb-drawer'), !isDict]
  ]) {
    if (node) node.hidden = !show;
  }
  // 页签要在上面的循环**之后**装配：它要纠正工具栏与值表的显隐——切到"导出"时那两块必须
  // 藏起来，否则页面上同时出现导出面板和值表，人会以为两个都在工作。
  const dictTools = isDict ? bootDictTools() : null;
  if (dictTools) dictTools.applyTab();
  // 抽屉收起之后要**连那一列一起收**：光 display:none 只让元素不画，grid 的列轨道还在，
  // 右边缘会留一条 360px 的空白。
  const bodyCols = document.querySelector('.body');
  if (bodyCols) bodyCols.classList.toggle('kb-no-side', isDict);
  // 内联样式是最后一道保险：.side.detail-drawer 自己的 display 会盖掉 [hidden]，
  // CSS 选择器还可能被更高优先级的东西压住。这一行让它无条件不画。
  const drawerAside = document.getElementById('kb-drawer');
  if (drawerAside) drawerAside.style.display = isDict ? 'none' : '';

  const importTop = $('kb-value-import-top');
  if (importTop) importTop.hidden = !isDict;
  // 字典页的标题行是 mockup 的形状（标题/页签/齿轮/导入），没有搜索框也没有"共 N 条"；
  // 其余书架照旧。这里只改"显不显示"，不动它们的标记。
  if (search) search.hidden = !isShelf || isDict;
  // countNode 已在上面声明过，这里直接复用（重复 const 会让整页 boot 抛 SyntaxError，
  // 而 Go 的 embed 不会检查 JS 语法——构建照样绿）。
  if (countNode) countNode.hidden = isDict;
  const shelfTools = $('kb-shelf-tools');
  if (shelfTools && isDict) shelfTools.hidden = true;
  // 字典书架把"风险"表头换成"值数"（内容列在 renderRows 里同步换）。
  const riskHead = $('kb-th-risk');
  if (riskHead) riskHead.textContent = isDict ? '值数' : '风险';
  // 总览页没有列表状态行（它属于书架页）。HTML 里那句「加载中…」是给书架页首屏用的，
  // 在总览页上它永远不会被改写成结果——留着就是一句永久挂着的谎（也会让"页面加载完了吗"
  // 这类等待条件永远等不到）。所以进总览时把它清空。
  // 字典书架也一样：它没有条目表，那条状态行永远不会被填，留着就是一句永久挂着的
  // 「加载中…」。真实后果是"页面加载完了吗"这类等待条件永远等不到（门禁实测卡在这里）。
  if ((!isShelf || isDict) && status) status.textContent = '';

// ---------------------------------------------------------------- 字典的值（第二层）
  //
  // 字典与别的书架不是同一个形状：书架页先列"有哪些字典"，选中一份之后才是"这份字典里有哪些值"。
  // 值不在文件里（spec §3、D12），它有独立的表、搜索、排序、分页与导入入口。
  //
  // 状态分开管：selectEntry（左表选中哪个条目）与 selectedValue（值表里选中哪个值）。
  // 两者都从地址读一次（#<entry> 与 #<entry>/<valueID>），于是链接可以指到具体一个值。
  const valueBar = $('kb-dict-bar');
  const valuePanel = $('kb-values-panel');
  const valueRows = $('kb-value-rows');
  const valueStatus = $('kb-value-statusline');
  const valueState = $('kb-value-state');
  const valueSearch = $('kb-value-search');
  const valueSort = $('kb-value-sort');
  // 分类/标签的筛选入口在表头的漏斗上（见 openVocabFilter），不在这里。

  // dictEntry 在这个版本里**不再表示"选中的字典"**——字典库没有条目了（spec §17.5 J）。
  // 它是"按哪个导入批次筛"，空字符串 = 看整个值池（默认就是这个）。
  // 传空串给 /api/kb/values 会返回全池，所以它不再是一个"必须选点什么"的前置条件。
  let dictEntry = '';
  let valueOffset = 0;
  let valueQuery = '';
  let valueSortKey = 'weight';
  // null = 交给服务端按排序键决定（权重类倒序、值/原始顺序正序）；true/false = 用户明确反过来了。
  let valueDesc = null;
  // 表头漏斗的筛选状态：**多选**，空数组 = 不限。
  // 数据层一直支持多选（kb.DictFilter.Categories / Tags，导出在用），此前只是没有入口。
  const valueFilter = { category: [], tag: [] };
  let valuePage = null;
  let valueRule = null;

  // vWeightText 把权重写成人能读的一位小数：整数会让"1 次命中"和"0 次"看起来一样。
  function vWeightText(w) {
    const n = Number(w);
    if (!Number.isFinite(n)) return '—';
    return Number.isInteger(n) ? String(n) : n.toFixed(1);
  }

  // ---------------------------------------------------------------- 表头排序
  //
  // 三态循环：**第一下正序 → 第二下逆序 → 第三下回到默认排序**。
  //
  // "默认排序"指页面打开时那个顺序（权重、方向由服务端决定），不是"我点它之前那一个"。
  // 后者听起来更聪明，但它要求人记住一段只有自己知道的点击历史，点错三下也说不清回到了哪。
  //
  // 四种状态要分清，写成一个链式 if 很容易漏掉其中一条：
  //   (别的列)      → 换到这一列，正序
  //   (这一列, 默认) → 正序
  //   (这一列, 正序) → 逆序
  //   (这一列, 逆序) → 回默认
  // 少了第二条，在默认状态下点权重会什么都不发生——而"点了没反应"是最难自己发现的那类 bug。
  function effectiveDesc(key, desc) {
    if (desc !== null && desc !== undefined) return !!desc;
    // 与服务端 descByDefault 一致：计数类从多到少，文本类从少到多。
    // 两处不一致的后果是"默认状态下箭头朝上、数据却是倒序的"——箭头撒谎比没有箭头更糟。
    return key === 'weight' || key === 'hint' || key === 'success' || key === 'index';
  }

  const SORT_LABEL = { weight: '权重', hint: '重复', success: '命中', value: '词条', index: '入库顺序' };

  // 一条规则：**▲▼ = 你选了这个排序，⇅ = 你没选**。默认态一律是 ⇅。
  //
  // 这条规则改过三次，三次的理由都留着：
  //
  //   ① 最初：默认态画实心 ▼（因为数据确实是按权重倒序的）。问题是三列在初始状态
  //      长得不一样，用户直接问"为什么权重那个和别的不一样"。
  //   ② 然后：默认态画空心 ▽ 并把颜色压暗。空心在 9px 下是个小点，压暗之后
  //      "正在排序的列"比"没排序的列"(ink-3) 还淡，看起来像禁用。
  //   ③ 现在：默认态就是 ⇅。
  //
  // 为什么 ③ 才对：默认顺序**不是**"用户按权重排了序"，它只是列表的静止状态。
  // ⇅ 说的是"这一列上没有你的排序意图"——这是关于**交互**的事实，不是关于数据顺序的
  // 断言，所以即使此刻列表恰好按权重倒序，⇅ 也没撒谎。"当前是什么顺序"由状态行说明。
  //
  // 顺带的好处：第三下从 ▼ 变回 ⇅，字形与颜色一起变，第三下终于天然可见，
  // 不再需要靠颜色差异去补救。
  const ARROW_GLYPH = { up: '▲', down: '▼', off: '⇅' };

  function renderSortHeaders() {
    const ths = document.querySelectorAll('#kb-values-panel thead th.sortable');
    for (const th of ths) {
      const btn = th.querySelector('.th-sort');
      if (!btn) continue;
      const key = btn.dataset.sort;
      const active = valueSortKey === key;
      const desc = effectiveDesc(key, valueDesc);
      // 默认 = 用户没在这个键上做过选择（valueDesc 还是 null）。
      const isDefault = active && (valueDesc === null || valueDesc === undefined);
      const arrow = btn.querySelector('.th-arrow');
      // 只有"用户选的排序"才画三角；默认态与未排序列一样是 ⇅。
      const chosen = active && !isDefault;
      if (arrow) {
        arrow.textContent = chosen
          ? (desc ? ARROW_GLYPH.down : ARROW_GLYPH.up)
          : ARROW_GLYPH.off;
      }
      btn.title = chosen
        ? '当前按这一列' + (desc ? '倒序' : '正序') + '；再点一次' + (desc ? '回到默认顺序' : '改为倒序')
        : (isDefault ? '当前是默认顺序；点一下按这一列正序' : '点一下正序、两下逆序、三下回到默认顺序');
      // aria-sort 在默认态仍报真实方向（列表确实按它倒序排），只是视觉上不给三角。
      // 屏幕阅读器与视觉在这里有意不一致——见上面那段：⇅ 描述交互意图，不描述数据顺序。
      th.setAttribute('aria-sort', active ? (desc ? 'descending' : 'ascending') : 'none');
      th.classList.toggle('is-sorted', chosen);
      th.classList.toggle('is-default', isDefault);
    }
    // 下拉框只表示"按哪一列"，方向交给箭头和「反序」。表头改列时同步过去，
    // 否则同一个状态被两个控件各说一套，迟早互相矛盾。
    if (valueSort && valueSort.value !== valueSortKey) {
      const has = Array.prototype.some.call(valueSort.options, (o) => o.value === valueSortKey);
      if (has) valueSort.value = valueSortKey;
    }
  }

  function cycleHeaderSort(key) {
    if (valueSortKey !== key) {
      valueSortKey = key;
      valueDesc = false;                       // 第一下：正序
    } else if (valueDesc === null || valueDesc === undefined) {
      valueDesc = false;                       // 默认 → 正序
    } else if (valueDesc === false) {
      valueDesc = true;                        // 第二下：逆序
    } else {
      // 第三下：回默认。键与方向**一起**复位——只复位方向会把你看的那一列留在别的键上，
      // 看起来像"没恢复"。
      valueSortKey = 'weight';
      valueDesc = null;
      // 回执要写在状态行里而不是只改箭头：默认就是权重倒序时，行序与前一步完全相同，
      // 光靠表格是看不出"刚发生了什么"的。
      sortNotice = '刚回到默认顺序';
    }
    if (valueDesc !== null) sortNotice = '';
    valueOffset = 0;
    renderSortHeaders();
    loadValues();
  }

  // renderValueState 写"这份字典的入库状态"。三种话必须分得清，否则作者不知道该干什么：
  //   never_imported → 还没导入，给导入按钮；
  //   in_sync        → 已入库，显示条数；
  //   都不是         → 库里是旧的（文件变了），提示重新导入。
  function renderValueState() {
    if (!valueState) return;
    clear(valueState);
    const st = valuePage && valuePage.state;
    if (valuePage && valuePage.problem) {
      valueState.appendChild(el('div', 'notice is-error', '字典库打不开：' + valuePage.problem));
      return;
    }
    if (!st) return;
    if (st.note) {
      valueState.appendChild(el('div', 'notice is-warn', st.note));
      return;
    }
    if (st.never_imported) {
      valueState.appendChild(el('div', 'notice is-warn',
        '这份字典的值还没入库（库里有 0 条，文件里有 ' + st.file_values + ' 条）。点右下角「导入值文件」。'));
      return;
    }
    if (st.in_sync) {
      valueState.appendChild(el('div', 'msg-note',
        '库里 ' + st.db_values + ' 条值，与文件一致（' + String(st.db_hash).slice(0, 12) + '…）。'));
      return;
    }
    valueState.appendChild(el('div', 'notice is-warn',
      '库里的 ' + st.db_values + ' 条与文件里的 ' + st.file_values + ' 条不一致（文件改过了），需要重新导入。'));
  }

  // opButton 画操作列里的一个小按钮。
  //
  // 三个动作都 stopPropagation：点"删除"绝不该顺带打开详情弹窗——一个会删数据的按钮，
  // 它的点击只应该做一件事。
  function opButton(label, kind, it) {
    const b = el('button', 'op-btn' + (kind === 'del' ? ' op-del' : ''), label);
    b.type = 'button';
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (kind === 'del') openDeleteValue(it);
      else loadValueDetail(it.id, kind);
    });
    return b;
  }

  function openWordDlg() {
    if (wordDlg) wordDlg.hidden = false;
    const sc = $('kb-word-scrim');
    if (sc) sc.hidden = false;
  }

  function closeWordDlg() {
    if (wordDlg) wordDlg.hidden = true;
    const sc = $('kb-word-scrim');
    if (sc) sc.hidden = true;
  }

  // 弹窗的关闭方式：按钮 / 点遮罩 / Esc。三种都要有——只给一种，人会以为它卡住了。
  {
    const wc = document.getElementById('kb-word-dlg-close');
    if (wc) wc.addEventListener('click', closeWordDlg);
    const ws = document.getElementById('kb-word-scrim');
    if (ws) ws.addEventListener('click', closeWordDlg);
    const dc = document.getElementById('kb-del-cancel');
    if (dc) dc.addEventListener('click', closeDeleteValue);
    const ds = document.getElementById('kb-del-scrim');
    if (ds) ds.addEventListener('click', closeDeleteValue);
    const dk = document.getElementById('kb-del-confirm');
    if (dk) dk.addEventListener('click', confirmDeleteValue);
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      const del = document.getElementById('kb-del-dlg');
      if (del && !del.hidden) { closeDeleteValue(); return; }
      const word = document.getElementById('kb-word-dlg');
      if (word && !word.hidden) closeWordDlg();
    });
  }


  // ------------------------------------------------ 删除一个值
  //
  // 单独一个确认弹窗，不用 window.confirm：原生 confirm 会阻塞浏览器，在门禁的 CDP 会话里
  // 直接把整轮跑挂住；而且它没法说清"下次导入会把它带回来"这种后果。
  let pendingDelete = null;

  function openDeleteValue(it) {
    pendingDelete = it;
    const dlg = $('kb-del-dlg');
    const sc = $('kb-del-scrim');
    const name = $('kb-del-name');
    const note = $('kb-del-note');
    if (!dlg || !note) return;
    if (name) name.textContent = String(it.value);

    const files = Number(it.hint_count) || 0;
    const bits = [];
    if (files > 0) {
      // 这句话必须说：值池是从文件导进来的，删库里的行不等于删文件里的行。
      bits.push('它被 ' + files + ' 个值文件收录。删掉的是**库里的这一行**，'
        + '下次导入这些文件它会重新出现——要它彻底消失，得去改值文件。');
    } else {
      bits.push('它不属于任何值文件（孤儿值），删掉就是彻底删掉。');
    }
    const rels = Array.isArray(it.associations) ? it.associations.length : 0;
    if (rels > 0) bits.push(rels + ' 条关联会一起解除。');
    bits.push('这个动作不能撤销。');
    note.textContent = bits.join('');

    dlg.hidden = false;
    if (sc) sc.hidden = false;
  }

  function closeDeleteValue() {
    pendingDelete = null;
    const dlg = $('kb-del-dlg');
    const sc = $('kb-del-scrim');
    if (dlg) dlg.hidden = true;
    if (sc) sc.hidden = true;
  }

  async function confirmDeleteValue() {
    if (!pendingDelete) return;
    const target = pendingDelete;
    const btn = $('kb-del-confirm');
    const note = $('kb-del-note');
    if (btn) btn.disabled = true;
    if (note) note.textContent = '删除中…';
    try {
      await postJSON('/api/kb/dict/value', { value_id: target.id, remove: true });
      closeDeleteValue();
      // 弹窗里正在看的如果正是这一条，要一起关掉，否则关着一个已经不存在的东西。
      closeWordDlg();
      await loadValues();
      setStatus(valueStatus, '已删除「' + target.value + '」');
    } catch (err) {
      if (note) note.textContent = '删除失败：' + err.message;
      if (btn) btn.disabled = false;
    }
  }

  // renderValues 画值表。列的顺序回答"先试哪个"，所以权重在最前。
  function renderValues() {
    if (!valueRows) return;
    clear(valueRows);
    const items = (valuePage && Array.isArray(valuePage.items)) ? valuePage.items : [];
    if (!items.length) {
      if (hasValueFilter()) {
        emptyRow(valueRows, 9, '当前筛选没有匹配的值', '放宽关键词，或点表头的漏斗清掉分类 / 标签筛选。');
      } else if (valuePage && valuePage.all_values === 0) {
        emptyRow(valueRows, 9, '还没有任何值',
          '点上方「导入值文件」，选一个值文件导进来（会先给你看一遍再写）。');
      } else {
        emptyRow(valueRows, 9, '没有可显示的值', '刷新一次再试。');
      }
    }
    for (const it of items) {
      const tr = el('tr', 'is-clickable');
      tr.setAttribute('data-value-id', String(it.id));
      tr.tabIndex = 0;
      tr.setAttribute('role', 'button');
      const vCell = el('td', 'mono-cell');
      const vText = el('span', 'ellipsis', String(it.value));
      vText.title = String(it.value);
      vCell.appendChild(vText);
      // 关联值：跟在词条后面的小元素。**有关联才画**——一个恒定的占位符会让"没关联"
      // 和"关联是空的"看起来一样，那比不显示更糟。
      //
      // 多个关联只平铺第一个，其余折成 +N（和标签列同一个套路）。这不是省事：一个密码值
      // 可能同时配 admin/root/whoami，全铺开会把"词条"这一列撑得没法扫视。想看全部的人
      // 点一下就有——而"只显示一个且不告诉你有几个"才是真的丢信息。
      const rels = Array.isArray(it.associations) ? it.associations
        : (it.top_association ? [it.top_association] : []);
      if (rels.length) {
        const rel = el('span', 'assoc', String(rels[0]));
        rel.title = rels.length > 1
          ? '关联值：' + rels.join('、') + '（共 ' + rels.length + ' 个）'
          : '关联值：' + rels[0];
        vCell.appendChild(rel);
        const rest = rels.length - 1;
        if (rest > 0) {
          const more = el('button', 'assoc-more', '+' + rest);
          more.type = 'button';
          more.title = '还有 ' + rest + ' 个关联值，点击查看全部';
          // 不要冒泡：点这个按钮不该顺带打开右侧详情。
          more.addEventListener('click', (ev) => {
            ev.stopPropagation();
            openAssocPopover(more, rels);
          });
          vCell.appendChild(more);
        }
      }
      tr.dataset.valueId = String(it.id);
      const ckCell = el('td', 'ck');
      const ck = el('input', '');
      ck.type = 'checkbox';
      ck.checked = selectedValueIDs.has(it.id);
      // 勾选不该顺带打开详情：点这一格的人是在选"要导出哪几条"。
      ck.addEventListener('click', (ev) => ev.stopPropagation());
      ck.addEventListener('change', () => {
        if (ck.checked) selectedValueIDs.add(it.id);
        else selectedValueIDs.delete(it.id);
        syncSelectAll();
      });
      ckCell.appendChild(ck);
      tr.appendChild(ckCell);
      tr.appendChild(vCell);
      tr.appendChild(el('td', 'num mono-cell', vWeightText(it.weight)));
      // 重复 = **被几个值文件收录**（同一文件里写多遍只算一次）。
      // 2026-11-21 起它取代了原来的"收录"列：两个数含义重叠，摆两列只会让人问"到底差在哪"。
      tr.appendChild(el('td', 'num mono-cell', String(it.hint_count)));
      tr.appendChild(el('td', 'num mono-cell', String(it.success_count)));
      // 分类与标签**分两列**。它们是两种东西：分类是 8 个词的封闭词表，回答"这是什么"；
      // 标签是开放词表，回答"它有什么特点"。挤在一格里，读者分不清哪个是哪个，
      // 也没法各算各的（筛选与统计都是分开的，展示却混着）。
      tr.appendChild(chipCell(it.categories, 'cat'));
      tr.appendChild(chipCell(it.tags, 'tag'));
      // 备注用裁剪器而不是裸文本：这张表是 table-layout:fixed，长备注不裁就会画到
      // 操作列上（实测那条"最常用的后台入口（原版作者分 80）"比列宽多 50px）。
      // title 同时是门禁的要求——被截掉的部分必须能靠悬停看到，否则等于丢了。
      const cmCell = el('td', '');
      const cmText = String(it.comment || '');
      if (cmText) {
        const cm = el('span', 'ellipsis cell-clip', cmText);
        cm.title = cmText;
        cmCell.appendChild(cm);
      } else {
        cmCell.appendChild(el('span', 'dull', '—'));
      }
      tr.appendChild(cmCell);
      // 操作列。三个动作各自 stopPropagation：点"删除"不该顺带打开详情弹窗。
      //
      // 行的整体点击仍然保留（点空白处 = 查看），因为"点一行看它是什么"是最自然的动作；
      // 但删除**绝不能**藏在这种大范围命中里——它只出现在一个明确的按钮上。
      const opsCell = el('td', 'ops');
      opsCell.appendChild(opButton('查看', 'view', it, pick));
      opsCell.appendChild(opButton('编辑', 'edit', it, pick));
      opsCell.appendChild(opButton('删除', 'del', it, pick));
      tr.appendChild(opsCell);
      function pick() { loadValueDetail(it.id, 'view'); }
      tr.addEventListener('click', pick);
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(); }
      });
      valueRows.appendChild(tr);
    }

    if (valueStatus) {
      const total = (valuePage && typeof valuePage.total === 'number') ? valuePage.total : items.length;
      const all = (valuePage && typeof valuePage.all_values === 'number') ? valuePage.all_values : items.length;
      const tabCount = document.getElementById('kb-tab-count');
      if (tabCount) tabCount.textContent = String(all);
      const limit = (valuePage && valuePage.limit) || items.length;
      const offset = (valuePage && valuePage.offset) || 0;
      const parts = ['显示 ' + items.length + ' 条（第 ' + (offset + 1) + '–' + (offset + items.length) + '）'];
      parts.push(hasValueFilter()
        ? '筛选后 ' + total + ' / 全份 ' + all
        : '全份 ' + all);
      if (valuePage && valuePage.orphans > 0) {
        parts.push('另有 ' + valuePage.orphans + ' 条值不属于任何值文件');
      }
      // 顺序写进状态行。表头在默认态一律是 ⇅，所以"列表当前是什么顺序"这件事
      // **只有**状态行知道——它必须说清楚，否则读者看到一张按权重倒序、却没有任何
      // 箭头标记的表，会以为顺序是随机的。
      const sortDefault = valueDesc === null || valueDesc === undefined;
      const sortName = SORT_LABEL[valueSortKey] || valueSortKey;
      const sortDir = effectiveDesc(valueSortKey, valueDesc) ? '从高到低' : '从低到高';
      parts.push((sortDefault ? '默认顺序：' : '排序：') + sortName + sortDir);
      // 回执只用一次就清掉。不清的话，它会在之后每一次刷新（换分类、翻页、记命中）
      // 都挂在状态行里——那时早就不是"刚"了。
      if (sortNotice) {
        parts.push(sortNotice);
        sortNotice = '';
      }
      if (valueRule) {
        // 公式是「两项各有预算，n/(n+半程) 逐次递减」（2026-11-22 起）。旧版读的是
        // hit_per / hit_cap / success_per / success_cap，那四个键已经不存在——不改这几行，
        // 页面上会印出「权重规则 vundefined：重复 ×undefined 上限 undefined」。
        parts.push('权重规则 v' + valueRule.rule_version +
          '：收录封顶 10 分（半程 ' + (valueRule.hint_half || 20) + ' 份）' +
          ' · 命中 90 分（半程 ' + (valueRule.success_half || 20) + ' 次）' +
          ' · 命中项半衰期 ' + (valueRule.decay_half_life_days || 180) + ' 天');
      }
      valueStatus.textContent = parts.join(' · ');
    }
    // 表头是"当前排序 / 当前筛选"的唯一显示处，所以它必须跟着每次渲染刷新：
    // 排序箭头、漏斗的选中态与 aria-expanded 都在这里。
    renderSortHeaders();
    renderFilterHeaders();
  }

  // loadValues 拉一页值。dictEntry 为空时就是"看整个池"——这正是字典书架的默认视图。
  // hitAgeText 把 last_hit_at 说成人话，并算出衰减系数。
  //
  // 两件事分开给：天数解释"多久"，系数解释"掉了多少分"。只给天数，用户得自己心算 180 天
  // 半衰；只给系数，又看不出这是昨天还是去年。
  //
  // 按 UTC 解析（库里存的是 UTC），用本地时区显示。
  function hitAgeText(lastHitAt, rule) {
    if (!lastHitAt) return '从未记录命中（衰减不参与）';
    const t = Date.parse(lastHitAt);
    if (Number.isNaN(t)) return lastHitAt + '（时间格式无法解析，按未命中处理）';
    const days = Math.max(0, (Date.now() - t) / 86400000);
    const half = (rule && rule.decay_half_life_days) || 180;
    const decay = Math.pow(0.5, days / half);
    const when = days < 1
      ? Math.round(days * 24) + ' 小时前'
      : (days < 60 ? Math.round(days) + ' 天前' : (days / 30).toFixed(1) + ' 个月前');
    return when + '（衰减系数 ' + decay.toFixed(3) + '）';
  }

  async function loadValues() {
    const p = new URLSearchParams();
    if (dictEntry) p.set('file', dictEntry);
    p.set('sort', valueSortKey);
    p.set('limit', '50');
    p.set('offset', String(valueOffset));
    if (valueQuery) p.set('query', valueQuery);
    // 多选各用逗号拼一个参数。空数组不发参数（发了 `categories=` 会得到一个空条件）。
    if (valueFilter.category.length) p.set('categories', valueFilter.category.join(','));
    if (valueFilter.tag.length) p.set('tags', valueFilter.tag.join(','));
    if (valueDesc !== null) p.set('desc', valueDesc ? '1' : '0');
    let data;
    try {
      data = await getJSON('/api/kb/values?' + p.toString());
    } catch (err) {
      if (valueStatus) valueStatus.textContent = '值列表加载失败：' + err.message;
      if (valueRows) {
        clear(valueRows);
        emptyRow(valueRows, 9, '值列表加载失败', err.message);
      }
      return;
    }
    valuePage = data;
    valueRule = data.weight_rule || null;
    const rev = $('kb-value-reverse');
    if (rev) {
      rev.textContent = data.desc ? '从高到低' : '从低到高';
      rev.setAttribute('aria-pressed', data.desc ? 'true' : 'false');
    }
    renderValues();
    renderValueState();
  }

  // categoryPicker 渲染"从封闭词表里勾"的分类选择器。
  //
  // 为什么不是输入框：分类是封闭词表（8 个），自由输入只会产生两种结果——拼错被后端拒绝，
  // 或者拼出一个近义词（`凭据·账号` 少个空格）被当成新词。前者是白跑一趟，后者正是封闭词表
  // 要防的事。勾选让"可选项"和"合法项"变成同一件事。
  //
  // 标签不这样做：标签是开放的，输入即创建才对。
  function categoryPicker(selected) {
    const chosen = new Set(selected || []);
    const wrap = el('div', 'cat-picker');
    wrap.setAttribute('role', 'group');
    wrap.setAttribute('aria-label', '分类（可多选）');
    const boxes = [];
    for (const name of (valuePage && valuePage.category_options) || []) {
      const row = el('label', 'cat-pick');
      const box = el('input', '');
      box.type = 'checkbox';
      box.value = name;
      box.checked = chosen.has(name);
      row.appendChild(box);
      row.appendChild(el('span', '', name));
      wrap.appendChild(row);
      boxes.push(box);
    }
    return {
      root: wrap,
      values: () => boxes.filter((b) => b.checked).map((b) => b.value),
      set: (list) => {
        const want = new Set(list || []);
        for (const b of boxes) b.checked = want.has(b.value);
      },
    };
  }

  // ------------------------------------------------ 表头漏斗：分类 / 标签筛选
  //
  // 一个漏斗只管**它所在的那一列**。此前这两个筛选是工具栏上的两个下拉，现在挪到表头上：
  // 筛的是哪一列，入口就在哪一列旁边。同一个状态摆两个控件，迟早一个说着另一个的状态。
  //
  // **单选改多选**：数据层一直支持多选（kb.DictFilter.Categories / Tags，导出在用），
  // 只是此前没有入口。勾两个分类 = "任一个是"，这正是漏斗该有的行为。
  const FILTER_KIND = {
    category: { label: '分类', vocab: 'category_options', empty: '库里还没有分类。' },
    tag: { label: '标签', vocab: 'tag_options', empty: '库里还没有标签（标签由编辑词条时输入产生）。' }
  };

  function hasValueFilter() {
    return !!valueQuery || valueFilter.category.length > 0 || valueFilter.tag.length > 0;
  }

  // 选项来自**服务端的全池词表**，不是这一页的值：一页 50 行只带得到它们自己的分类，
  // 用户想筛的分类大概率不在这一页，于是面板看起来"永远只有三个选项"，而库里其实有二十个。
  function filterVocab(kind) {
    const spec = FILTER_KIND[kind];
    const list = valuePage && valuePage[spec.vocab];
    return Array.isArray(list) ? list : [];
  }

  function renderFilterHeaders() {
    for (const btn of document.querySelectorAll('#kb-values-panel .th-filter')) {
      const kind = btn.dataset.filter;
      if (!FILTER_KIND[kind]) continue;
      const chosen = valueFilter[kind] || [];
      const active = chosen.length > 0;
      const th = btn.closest('th');
      if (th) th.classList.toggle('is-filtered', active);
      btn.setAttribute('aria-expanded', active ? 'true' : 'false');
      // 漏斗本身不显示"选了什么"，所以 title 必须写清楚——否则挂了筛选的人只能靠
      // 状态行的"筛选后 N / 全份 M"猜是哪一列在筛。
      btn.title = active
        ? FILTER_KIND[kind].label + '筛选：' + chosen.join('、') + '（点一下修改）'
        : '按' + FILTER_KIND[kind].label + '筛选（可多选）';
    }
  }

  let vocabPopover = null;

  function closeVocabFilter() {
    if (vocabPopover) {
      vocabPopover.remove();
      vocabPopover = null;
    }
    document.removeEventListener('click', onVocabDocClick);
    document.removeEventListener('keydown', onVocabFilterKey);
    renderFilterHeaders();
  }

  // 点面板**里面**不该关闭面板：勾选是连续的，关一次就要重开一次。
  function onVocabDocClick(ev) {
    if (vocabPopover && vocabPopover.contains(ev.target)) return;
    closeVocabFilter();
  }

  function onVocabFilterKey(ev) {
    if (ev.key === 'Escape') closeVocabFilter();
  }

  // renderVocabBody 画（或重画）面板的标题栏与选项列表。
  //
  // **每次状态变了都要重画**，不能只在打开时画一次：
  //   - 「不限」按钮的存在与否取决于"这一列当前有没有筛选"，勾第一个之后它必须出现；
  //   - 勾选态与 valueFilter 必须是同一份真相，一处变了另一处不跟，面板就会显示错的勾。
  // 只重建 head/body 两段，不整块重建面板——整块重建会丢滚动位置。
  function renderVocabBody(box, kind) {
    const spec = FILTER_KIND[kind];
    const vocab = filterVocab(kind);
    const chosen = valueFilter[kind] || [];

    for (const old of box.querySelectorAll('.chip-pop-h, .vocab-pop-body')) old.remove();

    const head = el('div', 'chip-pop-h');
    head.appendChild(el('span', '', spec.label + '筛选'));
    if (chosen.length) {
      const clear = el('button', 'vocab-clear', '不限');
      clear.type = 'button';
      clear.addEventListener('click', (ev) => {
        ev.stopPropagation();
        valueFilter[kind] = [];
        valueOffset = 0;
        renderVocabBody(box, kind);
        renderFilterHeaders();
        loadValues();
      });
      head.appendChild(clear);
    }
    box.appendChild(head);

    const body = el('div', 'chip-pop-body vocab-pop-body');
    if (!vocab.length) {
      body.appendChild(el('div', 'msg-note', spec.empty));
    }
    for (const name of vocab) {
      const row = el('label', 'vocab-row');
      const cb = el('input', '');
      cb.type = 'checkbox';
      cb.value = name;
      cb.checked = chosen.includes(name);
      cb.addEventListener('change', (ev) => {
        // 勾选不该冒泡到"点外面关闭"的监听上：连勾几个是常态，
        // 每勾一次面板就关掉的话这个功能没法用。
        ev.stopPropagation();
        const cur = new Set(valueFilter[kind] || []);
        if (cb.checked) cur.add(name);
        else cur.delete(name);
        valueFilter[kind] = [...cur];
        valueOffset = 0;
        // 立即生效，面板不关。
        renderVocabBody(box, kind);
        renderFilterHeaders();
        loadValues();
      });
      row.appendChild(cb);
      row.appendChild(el('span', 'vocab-name', name));
      body.appendChild(row);
    }
    box.appendChild(body);
  }

  function openVocabFilter(kind, anchor) {
    // 再点同一个漏斗 = 收起。
    const wasOpen = !!vocabPopover && vocabPopover.dataset.kind === kind;
    closeVocabFilter();
    if (wasOpen) return;

    const box = el('div', 'chip-pop vocab-pop');
    box.dataset.kind = kind;

    renderVocabBody(box, kind);
    document.body.appendChild(box);
    vocabPopover = box;
    if (!placePopover(box, anchor)) {
      closeVocabFilter();
      return;
    }
    renderFilterHeaders();
    // 延到下一轮再挂"点外面关闭"，否则这次点击自己就把它关掉了。
    setTimeout(() => document.addEventListener('click', onVocabDocClick), 0);
    document.addEventListener('keydown', onVocabFilterKey);
  }


  // loadValueDetail 画右栏：这一行值的全部事实 + 双向关联。
  //
  // 右栏与"条目详情"共用同一个抽屉：两者的形状一样（标题 + 字段 + 一段说明），分成两套
  // 只会让打开/关闭、焦点回归、Esc 这些行为各写一遍。
  // mode: 'view' 只看，'edit' 连编辑表单一起出。**不传就沿用当前模式**——记完命中、存完
  // 备注之后要重画同一个弹窗，那时候再传一次模式只会把"编辑中"悄悄变回"只看"。
  async function loadValueDetail(id, mode) {
    if (mode) wordDlgMode = mode;
    if (detailId) detailId.textContent = '值 #' + id;
    if (detailBody) {
      clear(detailBody);
      detailBody.appendChild(el('div', 'detail-empty', '加载中…'));
    }
    let data;
    try {
      data = await getJSON('/api/kb/value?id=' + encodeURIComponent(id));
    } catch (err) {
      if (detailBody) {
        clear(detailBody);
        detailBody.appendChild(el('div', 'notice is-error', '这个值读不动：' + err.message));
      }
      return;
    }
    if (detailHead) {
      clear(detailHead);
      detailHead.appendChild(el('div', 'detail-title', String(data.value)));
      const bits = ['权重 ' + vWeightText(data.weight)];
      bits.push(data.hint_count > 0 ? '被 ' + data.hint_count + ' 个值文件收录' : '不属于任何值文件');
      detailHead.appendChild(el('div', 'detail-sub', bits.join(' · ')));
    }
    clear(detailBody);

    const rule = data.weight_rule || {};
    detailBody.appendChild(el('div', 'sub-h', '这个值'));
    detailBody.appendChild(kvGrid([
      ['值', String(data.value)],
      ['算出来的权重', vWeightText(data.weight)],
      ['字典里重复', String(data.hint_count) + ' 次'],
      ['实战命中', String(data.success_count) + ' 次'],
      // 衰减必须是可见的：只显示次数，用户会以为"打中过就永远是那个分"。
      ['最后命中', hitAgeText(data.last_hit_at, rule)],
      ['被几个值文件收录', String(data.hint_count)],
      ['分类', (data.categories || []).length ? data.categories.join('、') : '—'],
      ['标签', (data.tags || []).length ? data.tags.join('、') : '—'],
      ['备注', data.comment || '—'],
      ['权重规则', 'v' + (rule.rule_version || 3) +
        '：收录 10 分封顶（半程 ' + (rule.hint_half || 20) + ' 份）' +
        '，命中 90 分（半程 ' + (rule.success_half || 20) + ' 次）' +
        '，命中项半衰期 ' + (rule.decay_half_life_days || 180) + ' 天']
    ]));

    // 记录一次实战命中。这是权重里那 90 分**唯一的来源**：在它之前 success_count 在产品里
    // 没有任何写入点，所以权重实际只由"被几份文件收录"决定、最高不到 10 分（100 分里的 10）。
    //
    // 每次点都 +1，不做"已命中过就不能再点"的限制：同一个值在两个目标上打中两次是两件事。
    // 复用 kb-edit-row 的样式，不为一个按钮新增一条 CSS。
    detailBody.appendChild(el('div', 'sub-h', '实战战绩'));
    const hitRow = el('div', 'kb-edit-row');
    const hitBtn = el('button', 'btn btn-primary', '记一次命中');
    hitBtn.type = 'button';
    const hitNote = el('span', 'msg-note', '');
    hitRow.appendChild(hitBtn);
    hitRow.appendChild(hitNote);
    detailBody.appendChild(hitRow);
    hitBtn.addEventListener('click', async () => {
      hitBtn.disabled = true;
      hitNote.textContent = '记录中…';
      try {
        await postJSON('/api/kb/dict/hit', { value_id: data.id, delta: 1 });
        // 两个都要重拉：列表里的"命中"列与权重列都变了，只刷抽屉会让人以为没生效。
        await loadValues();
        await loadValueDetail(data.id);
      } catch (err) {
        hitNote.textContent = '记录失败：' + err.message;
        hitBtn.disabled = false;
      }
    });

    // 编辑表单只在「编辑」模式出现。查看模式下这几个字段已经在上面那个 kvGrid 里
    // 以只读的形式给过了——两种模式看到的值必须一致，所以它们共用同一个 data。
    if (wordDlgMode === 'edit') {
    // 编辑区：这三个字段原先只有表、没有写入口，页面上永远是空。现在能改。
    detailBody.appendChild(el('div', 'sub-h', '编辑这个值'));
    const form = el('div', 'kb-edit');

    const commentRow = el('label', 'kb-edit-row');
    commentRow.appendChild(el('span', 'kb-edit-label', '备注'));
    const commentInput = el('input', 'input');
    commentInput.type = 'text';
    commentInput.maxLength = 500;
    commentInput.value = data.comment || '';
    commentInput.placeholder = '这个值从哪来 / 什么时候用';
    commentRow.appendChild(commentInput);
    form.appendChild(commentRow);

    const catRow = el('div', 'kb-edit-row');
    catRow.appendChild(el('span', 'kb-edit-label', '分类'));
    const catInput = categoryPicker(data.categories);
    catRow.appendChild(catInput.root);
    form.appendChild(catRow);

    const tagRow = el('label', 'kb-edit-row');
    tagRow.appendChild(el('span', 'kb-edit-label', '标签'));
    const tagInput = el('input', 'input');
    tagInput.type = 'text';
    tagInput.value = (data.tags || []).join('、');
    tagInput.placeholder = '用顿号或逗号分隔，如：后台路径、敏感信息';
    tagRow.appendChild(tagInput);
    form.appendChild(tagRow);

    const saveRow = el('div', 'kb-edit-row');
    const saveBtn = el('button', 'btn btn-primary', '保存');
    saveBtn.type = 'button';
    const editNote = el('span', 'msg-note', '');
    saveRow.appendChild(saveBtn);
    saveRow.appendChild(editNote);
    form.appendChild(saveRow);
    detailBody.appendChild(form);

    // splitVocab 按顿号/逗号/换行切，去掉空项。中文输入法打出来的都是顿号，只认逗号等于
    // 让一半人写的分类被当成一个长名字。
    const splitVocab = (raw) => String(raw).split(/[、,，\n]/).map((x) => x.trim()).filter(Boolean);

    saveBtn.addEventListener('click', async () => {
      const body = {
        value_id: data.id,
        comment: commentInput.value,
        categories: catInput.values(),
        tags: splitVocab(tagInput.value)
      };
      saveBtn.disabled = true;
      editNote.textContent = '保存中…';
      try {
        await postJSON('/api/kb/dict/value', body);
        editNote.textContent = '已保存';
        await loadValues();
        await loadValueDetail(data.id);
      } catch (err) {
        editNote.textContent = '保存失败：' + err.message;
        saveBtn.disabled = false;
      }
    });

    }

    const assoc = Array.isArray(data.associations) ? data.associations : [];
    // 来源：这个值从哪几份字典进来、在那份字典第几行、出现几次。
    // 单池之下这是解释 hint_count 的唯一线索（跨字典累加），不显示读者会看不懂那个数。
    const srcList = Array.isArray(data.sources) ? data.sources : [];
    detailBody.appendChild(el('div', 'sub-h', '来自哪些文件'));
    if (!srcList.length) {
      detailBody.appendChild(el('div', 'msg-note',
        '这个值不属于任何导入批次（孤儿值）。它可能是手工加的，也可能是某份值文件被删掉了。'));
    } else {
      const ul = el('ul', 'kb-assoc');
      for (const src of srcList) {
        ul.appendChild(el('li', '', src.import_path + ' · 第 ' + (src.sort_index + 1) +
            ' 行' + (src.occurrences > 1 ? '，出现 ' + src.occurrences + ' 次' : '')));
      }
      detailBody.appendChild(ul);
    }

    detailBody.appendChild(el('div', 'sub-h', '关联值（配套值）'));
    if (!assoc.length) {
      detailBody.appendChild(el('div', 'msg-note',
        '这个值还没有配关联。典型用法：admin 配上 123456，扫描时一组一组地试。'));
    } else {
      const ul = el('ul', 'kb-assoc');
      for (const a of assoc) {
        const other = a.value_id === data.id ? a.associated_value : a.value;
        const otherId = a.value_id === data.id ? a.associated_id : a.value_id;
        const dir = a.value_id === data.id ? '→' : '←';
        const li = el('li', 'kb-assoc-row');
        li.appendChild(el('span', '', dir + ' ' + other + (a.comment ? '（' + a.comment + '）' : '')));
        const del = el('button', 'btn btn-quiet kb-assoc-del', '解除');
        del.type = 'button';
        del.addEventListener('click', async () => {
          del.disabled = true;
          try {
            await postJSON('/api/kb/dict/association', {
              value_id: data.id, associated_id: otherId, remove: true
            });
            await loadValueDetail(data.id);
          } catch (err) {
            del.disabled = false;
            setStatus(valueStatus, '解除关联失败：' + err.message, true);
          }
        });
        li.appendChild(del);
        ul.appendChild(li);
      }
      detailBody.appendChild(ul);
    }

    // 连一个新关联：填**另一个值的 id**。用 id 而不是名字，是因为值可能重复出现在不同字典里，
    // 而"和哪个值配对"必须是确定的某一个。
    // 新增关联：填**值本身**，不填 id。
    //
    // id 是存储细节——页面上只有一处看得到，而且重新导入之后会变。人记住的是 admin。
    // 值不存在时后端会新建一条，而新建的值没有来源文件（统计里算孤儿值），
    // 所以结果要说明白，不能让它悄悄多出一条。
    const linkRow = el('div', 'kb-edit-row');
    linkRow.appendChild(el('span', 'kb-edit-label', '关联一个值'));
    const linkInput = el('input', 'input');
    linkInput.type = 'text';
    linkInput.placeholder = '填值，例如 admin（没有就新建）';
    linkRow.appendChild(linkInput);
    const linkBtn = el('button', 'btn', '建立关联');
    linkBtn.type = 'button';
    linkBtn.addEventListener('click', async () => {
      const other = String(linkInput.value || '').trim();
      if (!other) {
        setStatus(valueStatus, '填一个要关联的值，例如 admin', true);
        return;
      }
      if (other === String(data.value)) {
        setStatus(valueStatus, '不能和一个值自己关联', true);
        return;
      }
      linkBtn.disabled = true;
      try {
        const res = await postJSON('/api/kb/dict/association', {
          value_id: data.id, associated_value: other
        });
        await loadValueDetail(data.id);
        setStatus(valueStatus, res && res.created
          ? '已新建「' + other + '」并关联。注意：新建的值没有来源文件，统计里会算作孤儿值。'
          : '已关联到已有的「' + other + '」');
      } catch (err) {
        linkBtn.disabled = false;
        setStatus(valueStatus, '建立关联失败：' + err.message, true);
      }
    });
    linkRow.appendChild(linkBtn);
    detailBody.appendChild(linkRow);

    if (detailFoot) {
      detailFoot.textContent = '值以数据库为源（kb.db），一份 KB 只有一个值池：'
        + '在这里改的备注 / 分类 / 标签是**全局**的，所有收录这个值的文件都会看到。'
        + '（id ' + data.id + '）';
    }
    // 弹窗的标题与脚注：查看/编辑两种模式要让人一眼知道自己在哪一种里。
    const dlgTitle = $('kb-word-dlg-title');
    if (dlgTitle) dlgTitle.textContent = wordDlgMode === 'edit' ? '编辑词条' : '词条详情';
    const sideTitle = $('kb-side-title');
    if (sideTitle) sideTitle.textContent = '值详情';
    if (useWordDlg) openWordDlg();
    else openDrawer();
  }

  // importValues 走"填表 → 先看一遍 → 确认导入"。
  //
  // 为什么是一张表而不是一步到位：归一化会改变字节（GBK→UTF-8、CRLF→LF），还可能把 2000 条
  // 读成 40 条。"先看一遍"让作者在写库之前看到真实条数与前几个值。写库那一步带
  // expected_values_sha256，预览与写盘之间文件被改过会被拒（不是"写最新的"）。
  //
  // 分类/标签在同一张表里：字典库没有条目，"这批值什么时候用"只能靠它们表达。导完再逐个值
  // 手工打，几千个值是不可能的。
  function openImportModal(trigger) {
    if (document.getElementById('kb-import-modal')) return;
    const file = el('input', 'input');
    file.id = 'kb-import-file';
    file.type = 'text';
    file.autocomplete = 'off';
    file.placeholder = 'dictionaries/top-common/values.txt';

    // 分类用勾选（封闭词表 8 个），不再自由输入——见 categoryPicker 的注释。
    const cats = categoryPicker(null);
    cats.root.id = 'kb-import-category';

    const tags = el('input', 'input');
    tags.id = 'kb-import-tag';
    tags.type = 'text';
    tags.autocomplete = 'off';
    tags.placeholder = '可爆破, 常见（逗号分隔，可留空）';

    const previewBox = el('div', 'msg-note');
    previewBox.id = 'kb-import-preview';

    const field = (labelText, control) => {
      const wrap = el('label', 'modal-field');
      wrap.appendChild(el('span', 'modal-field-label', labelText));
      wrap.appendChild(control);
      return wrap;
    };

    // splitList 把"a, b，c"切成 ['a','b','c']。中文逗号也认：用户会按输入法给的样子写。
    const splitList = (raw) => String(raw || '')
      .split(/[,，、]/)
      .map((x) => x.trim())
      .filter((x) => x !== '');

    let previewedHash = '';
    let previewedFile = '';

    const modal = createModal({
      scrimId: 'kb-import-scrim', dialogId: 'kb-import-modal', titleId: 'kb-import-title',
      title: '导入值文件',
      cancelId: 'kb-import-cancel', primaryId: 'kb-import-do', errorId: 'kb-import-note',
      primaryLabel: '确认导入', busyLabel: '导入中…',
      primaryDisabled: () => file.value.trim() === '' || previewedHash === '',
      initialFocus: file, returnFocus: trigger,
      renderBody(body) {
        body.appendChild(field('值文件（相对知识库目录）*', file));
        body.appendChild(el('p', 'msg-note',
          '例：dictionaries/top-common/values.txt。路径必须落在知识库目录里面。'));
        const catField = el('div', 'modal-field');
        catField.appendChild(el('span', 'modal-field-label', '分类（可多选，可留空）'));
        catField.appendChild(cats.root);
        body.appendChild(catField);
        body.appendChild(el('p', 'msg-note',
          '这批值「属于什么」：只能从这 8 个里选。分类是封闭词表——它回答"这是什么"，像类型系统；'
          + '要表达"怎么用 / 有什么特别"，用标签。'));
        body.appendChild(field('标签（逗号分隔，可留空）', tags));
        body.appendChild(el('p', 'msg-note',
          '这批值「怎么用」：可爆破 / 常见 / 敏感。分类回答它是什么，标签回答什么时候拿它出来。'));
        body.appendChild(previewBox);
      },
      onPrimary: async ({ setBusy, setError, finish }) => {
        const rel = file.value.trim();
        if (rel === '') {
          setError('先填值文件路径');
          return;
        }
        if (previewedHash === '' || previewedFile !== rel) {
          setError('先点「看一遍」（文件路径改过之后要重新看）');
          return;
        }
        setBusy(true);
        setError('');
        let result;
        try {
          result = await postJSON('/api/kb/dict/import', {
            file: rel,
            expected_values_sha256: previewedHash,
            categories: cats.values(),
            tags: splitList(tags.value)
          });
        } catch (err) {
          setBusy(false);
          setError(err.status === 409
            ? '文件在预览之后被改过了，请重新「看一遍」'
            : (err.serverError || err.message));
          return;
        }
        const o = result.outcome || {};
        valueOffset = 0;
        await loadValues();
        setStatus(valueStatus,
          '导入完成：新增 ' + (o.inserted || 0) + '，删除 ' + (o.removed || 0) +
          '，保留 ' + (o.kept || 0) + (o.no_op ? '（与库里一致，没有改动）' : '') + '。', false);
        renderValueState();
        finish();
      },
    });

    // "看一遍"：纯读，不写库。它把预览结果写进弹窗，并把哈希记下来给"确认导入"用。
    const check = el('button', 'btn', '先看一遍');
    check.id = 'kb-import-check';
    check.type = 'button';
    const actions = modal.dialog.querySelector('.modal-actions');
    if (actions) actions.insertBefore(check, actions.lastChild);

    const setPreview = (text, isErr) => {
      previewBox.textContent = text;
      previewBox.classList.toggle('is-error', !!isErr);
    };

    check.addEventListener('click', async () => {
      const rel = file.value.trim();
      setPreview('读取中…', false);
      previewedHash = '';
      previewedFile = '';
      let preview;
      try {
        // 分类要一起发：归到路径类的那批值会被去掉前导斜杠，而**值本身变了**。
        // 不带分类的预览会显示一批不会被入库的样子，作者核对的就是错的东西。
        preview = await postJSON('/api/kb/dict/preview',
          { file: rel, categories: cats.values() });
      } catch (err) {
        setPreview('预览失败：' + (err.serverError || err.message), true);
        modal.refreshPrimary();
        return;
      }
      if (preview.problem) {
        setPreview('这个文件不能导入：' + preview.problem, true);
        modal.refreshPrimary();
        return;
      }
      previewedHash = preview.values_sha256;
      previewedFile = rel;
      const lines = [
        '文件：' + preview.path,
        '编码：' + preview.encoding + '　换行：' + preview.line_terminator +
          (preview.bom_removed ? '（有 BOM，已去掉）' : ''),
        '值：' + preview.values + ' 条　空行：' + preview.blank_lines +
          '　重复值：' + preview.duplicate_lines,
      ];
      if (preview.warning) lines.unshift('⚠ ' + preview.warning, '');
      // 规则改值这件事必须显眼：它是本项目唯一会改值的地方。
      const slash = preview.path_slash || {};
      if (slash.applied && slash.changed > 0) {
        lines.push('', '路径规则：' + slash.changed + ' 个值去掉了前导斜杠'
          + (slash.merged > 0 ? '，另有 ' + slash.merged + ' 组撞成同一个值' : '')
          + '（斜杠属于 URL 模板，不属于词）');
        for (const c of (slash.changes || []).slice(0, 5)) {
          lines.push('  ' + c.from + ' → ' + c.to);
        }
        if ((slash.changes || []).length > 5) {
          lines.push('  …还有 ' + (slash.changed - 5) + ' 条');
        }
      } else if (slash.applied && slash.changed === 0) {
        lines.push('', '路径规则：这批值已经是规范形状（没有前导斜杠）。');
      }
      if (preview.sample && preview.sample.length) {
        lines.push('', '前几个值：');
        for (const v of preview.sample.slice(0, 8)) lines.push('  ' + v);
      }
      setPreview(lines.join('\n'), false);
      modal.refreshPrimary();
    });
    return modal;
  }

  if (isDict) {
    let vTimer = null;
    if (valueSearch) {
      valueSearch.addEventListener('input', () => {
        valueQuery = valueSearch.value.trim();
        valueOffset = 0;
        if (vTimer) clearTimeout(vTimer);
        vTimer = setTimeout(loadValues, 180);
      });
    }
    if (valueSort) {
      valueSort.addEventListener('change', () => {
        valueSortKey = valueSort.value;
        // 换排序键时把方向交回给服务端的默认值（权重类倒序、值/原始顺序正序）。
        // 不清掉的话，用户上一次点过"反序"会让新排序键也用反向，看起来像默认方向错了。
        valueDesc = null;
        valueOffset = 0;
        loadValues();
      });
    }
    // 表头按钮。用事件委托而不是逐个 addEventListener：表头是静态的，但委托让"以后再加
    // 一个可排序列"变成只改 HTML 的一件事，不必再回来补一行 JS。
    const valueThead = document.querySelector('#kb-values-panel thead');
    if (valueThead) {
      valueThead.addEventListener('click', (ev) => {
        const btn = ev.target.closest ? ev.target.closest('.th-sort') : null;
        if (!btn || !btn.dataset.sort) return;
        cycleHeaderSort(btn.dataset.sort);
      });
    }

    const reverse = $('kb-value-reverse');
    if (reverse) {
      reverse.addEventListener('click', () => {
        valueDesc = !(valuePage && valuePage.desc);
        valueOffset = 0;
        loadValues();
      });
    }
    // 表头漏斗：用事件委托，以后再加一个可筛列只改 HTML，不必回来补 JS。
    const valueTheadF = document.querySelector('#kb-values-panel thead');
    if (valueTheadF) {
      valueTheadF.addEventListener('click', (ev) => {
        const btn = ev.target.closest ? ev.target.closest('.th-filter') : null;
        if (!btn || !btn.dataset.filter) return;
        ev.stopPropagation();
        openVocabFilter(btn.dataset.filter, btn);
      });
    }
    const prev = $('kb-value-prev');
    const next = $('kb-value-next');
    if (prev) {
      prev.addEventListener('click', () => {
        valueOffset = Math.max(0, valueOffset - 50);
        loadValues();
      });
    }
    if (next) {
      next.addEventListener('click', () => {
        const total = (valuePage && typeof valuePage.total === 'number') ? valuePage.total : 0;
        if (valueOffset + 50 < total) {
          valueOffset += 50;
          loadValues();
        }
      });
    }
    const imp = ($('kb-value-import') || $('kb-value-import-top'));
    if (imp) imp.addEventListener('click', () => openImportModal(imp));
  }
  const narrow = () => (typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(max-width: 1180px)').matches
    : false);

  function openDrawer() {
    if (!narrow() || !drawer) return;
    drawer.classList.add('open');
    if (scrim) scrim.classList.add('on');
  }

  function closeDrawer() {
    if (!drawer) return;
    drawer.classList.remove('open');
    if (scrim) scrim.classList.remove('on');
  }

  if (closeBtn) {
    closeBtn.addEventListener('click', () => {
      closeDrawer();
      const tr = rows.querySelector('tr.is-selected');
      if (tr) tr.focus();
    });
  }
  if (scrim) scrim.addEventListener('click', closeDrawer);
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && drawer && drawer.classList.contains('open')) {
      ev.preventDefault();
      closeDrawer();
      const tr = rows.querySelector('tr.is-selected');
      if (tr) tr.focus();
    }
  });

  // 筛选条件拼成查询串。三个状态模式各自要说清"排不排除"：
  //   ''（默认）      → 不含草稿、不含已过时
  //   all            → 全含
  //   draft / deprecated → 全含，再用 status 收窄到那一种
  // 服务端两个开关（include_draft / include_old）本来就独立，这里不合并它们。
  function listQuery(kind) {
    const p = new URLSearchParams();
    if (kind) p.set('kind', kind);
    if (query) p.set('query', query);
    if (statusMode === 'all' || statusMode === 'draft' || statusMode === 'deprecated') {
      p.set('include_draft', '1');
      p.set('include_old', '1');
      if (statusMode !== 'all') p.set('status', statusMode);
    }
    return p.toString();
  }

  // renderProblems 只在有坏文件时出现：路径 + 原因，一个文件一行。不折叠、不汇总成一句
  // "有 N 个文件读不动"——作者需要知道是哪一个。
  function renderProblems(target) {
    if (!target) return;
    clear(target);
    const errs = (summary && Array.isArray(summary.errors)) ? summary.errors : [];
    if (errs.length) {
      const box = el('div', 'notice is-error kb-problem');
      box.appendChild(el('div', '', '有 ' + errs.length + ' 个条目文件读不动（不会显示在列表里）：'));
      const ul = el('ul', 'kb-problem-list');
      for (const e of errs.slice(0, 8)) {
        ul.appendChild(el('li', '', String(e.path || '?') + ' —— ' + String(e.error || '没有给出原因')));
      }
      if (errs.length > 8) ul.appendChild(el('li', '', '另有 ' + (errs.length - 8) + ' 个未显示'));
      box.appendChild(ul);
      target.appendChild(box);
    }
  }

  // renderCards 是总览：六个书架各一张卡（名字、条数、这个库放什么、最近三条、进库）。
  // 卡片是 <a>：整张可点，键盘也能进——总览页上"进某个库"是主要动作，不该只有一个 12px 的链接。
  function renderCards(all) {
    if (!cards) return;
    clear(cards);
    const byKind = {};
    for (const it of all) (byKind[it.kind] || (byKind[it.kind] = [])).push(it);

    for (const entry of KB_SHELVES) {
      const id = entry[0];
      const label = entry[1];
      const blurb = entry[2];
      const list = byKind[id] || [];

      const card = el('a', 'kb-card');
      card.href = '/kb/' + id;
      card.setAttribute('data-shelf', id);

      const head = el('div', 'kb-card-h');
      head.appendChild(el('span', 'kb-card-name', label));
      head.appendChild(el('span', 'kb-card-n', list.length ? list.length + ' 条' : '空'));
      card.appendChild(head);
      card.appendChild(el('p', 'kb-card-blurb', blurb));

      const ul = el('ul', 'kb-card-list');
      if (list.length) {
        for (const it of list.slice(0, 3)) {
          const li = el('li');
          li.appendChild(el('div', 'kb-card-item', it.title));
          if (it.summary) li.appendChild(el('div', 'kb-card-item-sum', it.summary));
          ul.appendChild(li);
        }
        if (list.length > 3) ul.appendChild(el('li', 'kb-card-more', '还有 ' + (list.length - 3) + ' 条'));
      } else {
        ul.appendChild(el('li', 'kb-card-empty', '还没有条目：放入 entries/' + id + '/<编号>.md 就会出现在这里'));
      }
      card.appendChild(ul);
      cards.appendChild(card);
    }
  }

  // renderRecent 画总览底部的"最近更新"。它按**更新时间**重排，而不是沿用列表顺序：
  // 服务端把置顶项排在最前（那是书架页的顺序），"最近"要的是时间，两者不是一回事。
  function renderRecent(all) {
    const host = $('kb-recent-table');
    if (!host) return;
    clear(host);
    const wrap = el('div', 'tablewrap');
    const table = el('table', 'grid kb-recent-grid');
    const thead = el('thead');
    const htr = el('tr');
    for (const label of ['名称', '类别', '更新时间']) htr.appendChild(el('th', '', label));
    thead.appendChild(htr);
    table.appendChild(thead);
    const box = el('tbody');
    box.id = 'kb-recent-rows';
    table.appendChild(box);
    wrap.appendChild(table);
    host.appendChild(wrap);
    const sorted = all.slice().sort((a, b) => String(b.updated_at).localeCompare(String(a.updated_at)));
    if (!sorted.length) {
      emptyRow(box, 3, '还没有条目', '任何一个书架里有条目之后，这里会列出最近更新的六条。');
      return;
    }
    for (const it of sorted.slice(0, 6)) {
      const tr = el('tr');
      const nameCell = el('td');
      const link = el('a', 'kb-recent-link', it.title);
      // 深链接到那一条：地址里带 #<编号>，打开书架页时自动展开它的详情。
      link.href = '/kb/' + it.kind + '#' + it.id;
      nameCell.appendChild(link);
      tr.appendChild(nameCell);
      tr.appendChild(el('td', '', it.kind_label));
      tr.appendChild(el('td', 'mono-cell nowrap', it.updated_at));
      box.appendChild(tr);
    }
  }

  // renderSideSummary 画总览页的右栏：知识库在哪、什么时候扫的、五类各多少、有没有坏文件。
  // 这几条在书架页上分散在工具条与状态行里，总览页把它们收在一处。
  // fillEmptyDrawer 按书架写右栏空态的那句话。首屏还没选中任何东西时就要正确：
  // 字典书架上"选一条知识查看字段与正文"是一句错话（它没有条目）。
  function fillEmptyDrawer() {
    if (!detailBody) return;
    clear(detailBody);
    const empty = el('div', 'detail-empty');
    const inner = el('div');
    inner.appendChild(el('div', 'big', '◫'));
    inner.appendChild(el('span', '', isDict
      ? '点一个值，看它的权重、分类、来源与配套值。'
      : '选一条知识查看字段与正文。'));
    empty.appendChild(inner);
    detailBody.appendChild(empty);
    if (detailFoot) {
      detailFoot.textContent = isDict
        ? '值以 dictionary.db 为准（不是文件）。索引与条目文件都不影响它。'
        : '知识以文件为准；这里显示的是文件里写了什么。';
    }
  }

  function renderSideSummary(sum) {
    const sideTitle = $('kb-side-title');
    if (sideTitle) sideTitle.textContent = '知识库状态';
    if (detailId) detailId.textContent = '';
    if (detailHead) clear(detailHead);
    if (!detailBody) return;
    clear(detailBody);

    const pairs = [];
    pairs.push(['知识根目录', sum.root || '未配置']);
    pairs.push(['扫描时刻', sum.scanned_at || '—']);
    pairs.push(['条目总数', String(sum.total)]);
    const counts = sum.counts || {};
    for (const entry of KB_SHELVES) {
      pairs.push([entry[1], String(counts[entry[0]] || 0)]);
    }
    const errs = Array.isArray(sum.errors) ? sum.errors.length : 0;
    pairs.push(['读不动的文件', errs ? String(errs) : '0']);
    if (sum.truncated) pairs.push(['扫描上限', String(sum.max) + '（已截断）']);
    detailBody.appendChild(kvGrid(pairs));

    if (detailFoot) {
      detailFoot.textContent = sum.exists
        ? '知识以文件为准：每次打开页面都重新扫一遍目录，没有需要维护的索引。'
        : '还没有知识库目录：建好 ' + (sum.root || '数据目录/kb') + ' 之后它会被自动识别。';
    }
  }

  function renderRows() {
    if (!rows) return;
    // 字典书架没有条目表了（spec §17.5 J）：它的主视图是值表，由 renderValues 负责。
    // 这里直接返回而不是画一张空表——一张空表会被读成"加载失败"。
    if (isDict) return;
    clear(rows);
    const errs = (summary && Array.isArray(summary.errors)) ? summary.errors : [];
    const total = (summary && summary.counts && typeof summary.counts[shelf] === 'number')
      ? summary.counts[shelf]
      : null;

    if (summary && !summary.exists) {
      emptyRow(rows, 5, '还没有知识库目录',
        '知识以文件为准：在 ' + (summary.root || '数据目录/kb') + '/entries/' + shelf + '/<编号>.md 放一个条目，刷新就能看到。');
    } else if (total === 0 && !errs.length) {
      emptyRow(rows, 5, '这个书架还是空的',
        '目录已经有了，但 entries/' + shelf + '/ 下没有合法的 .md 条目。第一条放进去后它会出现在这里。');
    } else if (!items.length && errs.length) {
      emptyRow(rows, 5, '没有可显示的条目（有文件读不动）', '见上方提示：那些文件需要先修好。');
    } else if (!items.length) {
      emptyRow(rows, 5, '当前筛选没有匹配的知识', '放宽关键词，或把状态切到「全部状态」。');
    }

    for (const it of items) {
      const tr = el('tr', 'is-clickable' + (it.id === selected ? ' is-selected' : ''));
      tr.setAttribute('data-id', it.id);
      tr.tabIndex = 0;
      tr.setAttribute('role', 'button');
      tr.setAttribute('aria-label', it.title + ' · ' + it.kind_label);

      const nameCell = el('td', 'kb-name-cell');
      nameCell.appendChild(el('div', 'kb-title', it.pinned ? '★ ' + it.title : it.title));
      if (it.summary) nameCell.appendChild(el('div', 'kb-summary', it.summary));
      tr.appendChild(nameCell);

      tr.appendChild(el('td', '', STATUS_TEXT[it.status] || it.status));
      // 第三列在字典书架上换成"值数"：字典没有风险等级，而有几个值才是挑字典时要看的数。
      // 表头由 setRiskColumn 一起改，两处分开改会出现"表头写风险、内容写值数"。
      if (isDict) {
        const vCell = el('td', 'num mono-cell');
        if (it.values_known) {
          vCell.textContent = String(it.values_count);
          if (it.values_count === 0) {
            vCell.classList.add('status-absent');
            vCell.title = '这份字典还没有值入库';
          }
        } else {
          vCell.textContent = '—';
          vCell.title = '字典库打不开，值数未知';
        }
        tr.appendChild(vCell);
      } else {
        tr.appendChild(el('td', 'mono-cell', it.risk ? (RISK_TEXT[it.risk] || it.risk) : '—'));
      }
      tr.appendChild(el('td', 'mono-cell nowrap', it.updated_at));
      const idCell = el('td', 'mono-cell');
      idCell.appendChild(el('span', 'ellipsis', it.id));
      idCell.title = it.id;
      tr.appendChild(idCell);

      const pick = () => selectEntry(it.id);
      tr.addEventListener('click', pick);
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') {
          ev.preventDefault();
          pick();
        }
      });
      rows.appendChild(tr);
    }
  }

  function selectEntry(id) {
    selected = id;
    for (const row of rows.querySelectorAll('tr[data-id]')) {
      row.classList.toggle('is-selected', row.getAttribute('data-id') === id);
    }
    openDrawer();
    loadDetail(id).catch(() => {});
  }

  // loadDetail 渲染右栏：名称/类别/状态 → 摘要 → 头里的全部字段 → 正文。
  // 正文用 <pre> 原样显示：它是 Markdown 源文本，本 build 不渲染成 HTML（渲染等于给自己的
  // 页面加一条注入面，而知识正文是导入来的、不受信）。
  async function loadDetail(id) {
    if (detailId) detailId.textContent = id;
    if (detailBody) {
      clear(detailBody);
      detailBody.appendChild(el('div', 'detail-empty', '加载中…'));
    }
    let data;
    try {
      data = await getJSON('/api/kb/entry?id=' + encodeURIComponent(id));
    } catch (err) {
      if (detailBody) {
        clear(detailBody);
        detailBody.appendChild(el('div', 'notice is-error', '这条知识读不动：' + err.message));
      }
      if (detailHead) clear(detailHead);
      return;
    }

    if (detailHead) {
      clear(detailHead);
      detailHead.appendChild(el('div', 'detail-title', data.title));
      const bits = [data.kind_label || data.kind];
      if (data.status) bits.push(STATUS_TEXT[data.status] || data.status);
      if (data.risk) bits.push(RISK_TEXT[data.risk] || data.risk);
      if (data.updated_at) bits.push('更新于 ' + data.updated_at);
      detailHead.appendChild(el('div', 'detail-sub', bits.join(' · ')));
    }

    clear(detailBody);
    if (data.summary) detailBody.appendChild(el('p', 'kb-detail-summary', data.summary));

    const rowsKV = [];
    for (const f of (data.header_kv || [])) {
      if (f.key === 'title' || f.key === 'summary') continue;
      if (f.key === 'id' || f.key === 'kind' || f.key === 'status') continue;
      if (f.value === '') continue;
      rowsKV.push([f.label || f.key, f.value]);
    }
    if (rowsKV.length) {
      detailBody.appendChild(el('div', 'sub-h', '字段'));
      detailBody.appendChild(kvGrid(rowsKV));
    }

    if (data.body && data.body.trim()) {
      const pre = el('pre', 'msg kb-body');
      pre.textContent = data.body;
      detailBody.appendChild(el('div', 'sub-h', '正文'));
      detailBody.appendChild(pre);
    } else {
      detailBody.appendChild(el('div', 'sub-h', '正文'));
      detailBody.appendChild(el('div', 'msg-note', '这条知识没有正文。'));
    }

    if (detailFoot) {
      detailFoot.textContent = '文件：' + data.path + ' · ' + data.size + ' 字节 · sha256 ' +
        String(data.sha256).slice(0, 12) + '…';
    }
  }

  async function load() {
    let sum;
    try {
      sum = await getJSON('/api/kb/summary');
    } catch (err) {
      if (status) setStatus(status, '知识库摘要读取失败：' + err.message, true);
      if (rows && isShelf) {
        clear(rows);
        emptyRow(rows, 5, '知识库读不到', err.message);
      }
      return;
    }
    summary = sum;

    const rootNode = $('kb-root');
    if (rootNode) rootNode.textContent = sum.root ? '知识目录：' + sum.root : '知识目录：未配置';

    // 总览要一次拿到全部条目（分组在页面上做：六个库的请求不该变成六个 HTTP 请求）；
    // 书架只要自己那一类，并且把状态筛选交给服务端。
    const url = isShelf ? '/api/kb/entries?' + listQuery(shelf) : '/api/kb/entries?include_draft=1&include_old=1';
    let list;
    try {
      list = await getJSON(url);
    } catch (err) {
      if (status) setStatus(status, '知识列表读取失败：' + err.message, true);
      if (rows && isShelf) {
        clear(rows);
        emptyRow(rows, 5, '知识列表读不到', err.message);
      }
      return;
    }
    items = Array.isArray(list.items) ? list.items : [];

    if (countNode) {
      countNode.textContent = sum.total ? '共 ' + sum.total + ' 条' : '共 0 条';
    }

    if (!isShelf) {
      renderCards(items);
      renderRecent(items);
      renderProblems(problemsOverview);
      renderSideSummary(sum);
      const note = $('kb-overview-note');
      if (note) {
        const parts = [];
        parts.push(sum.exists ? '知识以文件为准，放在 ' + sum.root + '/entries/<类别>/<编号>.md' : '还没有知识库目录：' + (sum.root || '数据目录/kb'));
        if (sum.scanned_at) parts.push('扫描于 ' + sum.scanned_at);
        if (sum.truncated) parts.push('已达到扫描上限 ' + sum.max + ' 条');
        note.textContent = parts.join(' · ');
      }
      return;
    }

    const sideTitleBack = $('kb-side-title');
    if (sideTitleBack) sideTitleBack.textContent = '知识详情';
    renderProblems(problems);
    renderRows();

    // 字典书架没有条目（spec §17.5 J）：它的"共几条"是值池的大小，由 loadValues 的
    // all_values 回答。这里不留条目数——一个恒为 0 的"共 0 条"会被读成"字典库是空的"。
    if (status && !isDict) {
      const shelfTotal = (sum.counts && typeof sum.counts[shelf] === 'number') ? sum.counts[shelf] : 0;
      const parts = [];
      parts.push('显示 ' + items.length + ' / 共 ' + shelfTotal + ' 条（本库）');
      if (sum.total !== shelfTotal) parts.push('全库 ' + sum.total + ' 条');
      if (sum.scanned_at) parts.push('扫描于 ' + sum.scanned_at);
      if (sum.truncated) parts.push('已达到扫描上限 ' + sum.max + ' 条，列表被截断');
      if (Array.isArray(sum.errors) && sum.errors.length) parts.push(sum.errors.length + ' 个文件读不动');
      setStatus(status, parts.join(' · '),
        Boolean(sum.truncated) || (Array.isArray(sum.errors) && sum.errors.length > 0));
    }

    // 深链接：#<编号> 指到某一条知识。总览的"最近更新"用它直接落到那一条的详情，
    // 而不是把人丢在一个书架列表里自己找。编号不在本库（或已不存在）就静默不选——
    // 地址是别人给的，选不中不是这一页的错误。
    if (!selected && location.hash.length > 1) {
      const wanted = decodeURIComponent(location.hash.slice(1));
      if (items.some((it) => it.id === wanted)) selectEntry(wanted);
    }

    // 字典书架一进来就是**值池**（不是"先选一份字典"）：直接拉第一页值。
    if (isDict) {
      fillEmptyDrawer();
      await loadValues();
    }

    // 刷新后保持选中：还在就把详情重读一遍；不在了就清掉右栏，而不是显示一条已经不存在的知识。
    if (selected) {
      if (items.some((it) => it.id === selected)) {
        await loadDetail(selected).catch(() => {});
      } else {
        selected = '';
        if (detailId) detailId.textContent = '未选择';
        if (detailHead) clear(detailHead);
        if (detailBody) {
          clear(detailBody);
          const empty = el('div', 'detail-empty');
          const inner = el('div');
          inner.appendChild(el('div', 'big', '◫'));
          inner.appendChild(el('span', '', isDict
            ? '点一个值，看它的权重、分类、来源与配套值。'
            : '选一条知识查看字段与正文。'));
          empty.appendChild(inner);
          detailBody.appendChild(empty);
        }
        if (detailFoot) {
          detailFoot.textContent = isDict
            ? '值以 dictionary.db 为准（不是文件）。索引与条目文件都不影响它。'
            : '知识以文件为准；这里显示的是文件里写了什么。';
        }
      }
    }
  }

  let searchTimer = null;
  if (search) {
    search.addEventListener('input', () => {
      query = search.value.trim();
      if (searchTimer) clearTimeout(searchTimer);
      searchTimer = setTimeout(load, 180);
    });
  }
  if (statusSel) {
    statusSel.addEventListener('change', () => {
      statusMode = statusSel.value;
      load();
    });
  }
  const reload = $('kb-reload');
  if (reload) reload.addEventListener('click', load);

  await load();
}
// ---------------------------------------------------------------- 页面：为什么文本框不是逐字节保真
function bootWhy() {
  // 说明页，无数据。
}

// ---------------------------------------------------------------- 页面：404
// 页面 404 由 Go 返回套壳 HTML；这里把走错的路径、以及工作台仍然真实的计数与运行时
// 事实填进正文。404 不等于"整个应用坏了"——能点回去，也能看见库里还有什么。
async function bootNotFound() {
  const p = $('nf-path');
  if (p) p.textContent = location.pathname;

  const meta = await loadMeta();
  if ($('nf-meta')) setText('nf-meta', meta && meta.schema_version ? 'v' + meta.schema_version : '—');
  const box = $('nf-status');
  if (!box) return;
  clear(box);

  const items = navData && navData.projects && !navData.projects.error
    && Array.isArray(navData.projects.items) ? navData.projects.items : null;
  if (!items) {
    box.appendChild(el('div', 'notice is-error', '项目清单读不到：'
      + (navData && navData.projects && navData.projects.error || '响应形状不对')));
    return;
  }
  let reqs = 0, finds = 0;
  for (const item of items) {
    reqs += item.request_count;
    finds += item.finding_count;
  }
  const schema = meta && meta.schema_version ? 'v' + meta.schema_version : '—';
  box.appendChild(kvGrid([
    ['项目', items.length],
    ['请求', reqs],
    ['发现', finds],
    ['schema', schema],
    ['构建', meta && meta.version ? meta.version : '—']
  ]));
  box.appendChild(el('p', 'msg-note',
    '数据目录：' + (meta && meta.data_dir ? meta.data_dir : '—')));
  fillRuntime($('nf-side'), meta);
}

// ---------------------------------------------------------------- 启动
// boot 按 data-page 派发。页面自己不带一行脚本：所有逻辑在这里，按页面名分派。
const PAGES = {
  requests: bootRequests,
  findings: bootFindings,
  recon: bootRecon,
  overview: bootOverview,
  console: bootConsole,
  report: bootReport,
  projects: bootProjects,
  plugins: bootPlugins,
  resources: bootResources,
  settings: bootSettings,
  scope: bootScope,
  models: bootModels,
  kb: bootKb,
  why: bootWhy,
  notfound: bootNotFound
};

async function boot() {
  renderChrome();
  // 范围条（项目名 / 批次）只属于项目内页：全局页上根本没有"当前项目"，所以那几格
  // 不渲染，也就不去问服务端要（问一次会得到一个默认项目的名字，然后它就会出现在一个不属于
  // 任何项目的页面上）。范围条先失败也不算致命：页面内容照样能加载，但要把这句话说出来。
  if (inProject()) {
    try {
      await loadScope();
    } catch (err) {
      const box = $('scope-warnings');
      if (box) {
        clear(box);
        box.appendChild(el('div', 'notice is-warn', '范围条加载失败：' + err.message));
      }
    }
  }
  // 左栏计数 / 状态栏工具数：每个端点各自失败都只影响自己的那一格；两层取的不是同一批数
  // （见 loadNavData）。
  await loadNavData();
  const page = document.body.getAttribute('data-page');
  const run = PAGES[page];
  if (!run) return;
  try {
    await run();
  } catch (err) {
    // 这一页的初始化炸了必须看得见。原来这里只认 #list-status，于是像知识中心这种把状态行
    // 叫 #kb-statusline 的页面，出错时会得到"页面全空但一句话没有"——那正是最难排查的形状。
    const line = $('list-status') || $('kb-statusline');
    // 状态行存在还不够：它可能在被 hidden 包住的区块里（知识中心总览页的 #kb-list 就是），
    // 写进去等于写进黑洞。offsetParent 为 null 说明它现在不可见，那就退到主区顶部。
    const visible = line && line.offsetParent !== null;
    if (visible) {
      setStatus(line, '页面初始化失败：' + err.message, true);
    } else {
      // 连状态行都没有的页面：把错误条插到主区顶部，宁可丑，也不静默。
      const main = document.querySelector('main');
      if (main) main.insertBefore(el('div', 'notice is-error', '页面初始化失败：' + err.message), main.firstChild);
    }
  }
}

document.addEventListener('DOMContentLoaded', boot);

// ---------------------------------------------------------------- 字典库的模块页签与工具面板
//
// 手册里字典管理工具是六件事：导入 / 管理 / 导出 / 变型 / 生成 / 收集；另有大纲里的"统计"。
// 前两件是主界面（值表 + 导入对话框），其余几件在这里。
//
// # 为什么页签要自己管显隐
//
// `#kb-dict-bar` 与 `#kb-values-panel` 是"值"这一个模块的工具栏和表格。它们在 bootKb 的
// 可见性循环里按 `isDict` 显示；但页签切到"导出"时必须把它们藏起来——否则页面上会同时
// 出现导出面板和值表，人以为两个都在工作。所以页签在循环之后再纠正一次显隐。
// selectedValueIDs 是词条页当前勾选的值。放在模块级而不是 bootKb 的闭包里：bootKb 每次
// 进知识中心都会重跑，放在里面等于"换个页签勾选就没了"。
const selectedValueIDs = new Set();

// exportCollected 把勾选拼成 `ids=1,2,3`；没勾就是空串（= 导出当前筛选的全部）。
function exportCollected() {
  return Array.from(selectedValueIDs).join(',');
}

// syncSelectAll 让两个"全选"盒子反映当前页的真实状态（全勾 / 半勾 / 全不勾）。
// 两个盒子（表头里一个、工具栏里一个）必须同步：它们控制同一件事。
function syncSelectAll() {
  const rows = document.querySelectorAll('#kb-value-rows input[type="checkbox"]');
  let checked = 0;
  for (const b of rows) if (b.checked) checked++;
  for (const id of ['kb-value-all', 'kb-value-all-bar']) {
    const box = document.getElementById(id);
    if (!box) continue;
    box.checked = rows.length > 0 && checked === rows.length;
    box.indeterminate = checked > 0 && checked < rows.length;
  }
  // 导出按钮自己说清范围：勾了几条就写几条。否则人点开对话框才知道导的是哪一批。
  const expBtn = document.getElementById('kb-value-export');
  if (expBtn) {
    expBtn.textContent = selectedValueIDs.size > 0
      ? '导出 ' + selectedValueIDs.size + ' 条（已选）'
      : '导出';
  }
}

// chipVariant 由**名字**决定样式，不按出现顺序。
//
// 按顺序分配的话，同一个标签会因为这一页里别的标签多少而换颜色——颜色就不再是
// "这是哪一类"的线索，只是噪声。用 FNV-1a 取模：同名永远同值，跨次刷新也一致。
function chipVariant(name) {
  let h = 2166136261;
  const s = String(name);
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return h % 6;
}

// MAX_CHIPS 是一格里最多平铺几个标签。
//
// 超出的折成 `+N`：一行里塞满标签会把「词条」「权重」挤得没法扫视，而标签本来就是
// 次要信息——想看全部的人点一下就有。
const MAX_CHIPS = 2;

function makeChip(name, kind) {
  const chip = el('span', 'vchip ' + kind + ' v' + chipVariant(name), String(name));
  chip.title = (kind === 'cat' ? '分类：' : '标签：') + name;
  return chip;
}

// 标签弹层。整个页面只允许存在一个，所以状态放在模块级。
let chipPopover = null;

function closeChipPopover() {
  if (chipPopover) {
    chipPopover.remove();
    chipPopover = null;
  }
  document.removeEventListener('click', closeChipPopover);
  document.removeEventListener('keydown', onChipPopoverKey);
}

function onChipPopoverKey(ev) {
  if (ev.key === 'Escape') closeChipPopover();
}

// placePopover 把弹层放到锚点下方（放不下就翻到上方），左右夹在视口内。
//
// 用 fixed + 视口坐标：表格在可滚动容器里，absolute 会被裁掉。
// 锚点没有布局盒（所在面板 hidden）时返回 false —— rect 全 0 会让弹层被夹到视口
// 左上角，看起来像"凭空冒出来一个框"。截图脚本踩过这个。
//
// 三个弹层（标签全展开、关联值、筛选）共用它：同一段定位逻辑抄三份，改一次要记得三处，
// 而"忘了改其中一处"的表现是那个弹层跑到屏幕角落。
function placePopover(box, anchor) {
  const a = anchor.getBoundingClientRect();
  if (a.width === 0 && a.height === 0) return false;
  const b = box.getBoundingClientRect();
  let left = a.left + a.width / 2 - b.width / 2;
  left = Math.max(8, Math.min(left, window.innerWidth - b.width - 8));
  let top = a.bottom + 6;
  if (top + b.height > window.innerHeight - 8) top = a.top - b.height - 6;
  box.style.left = Math.round(left) + 'px';
  box.style.top = Math.round(Math.max(8, top)) + 'px';
  return true;
}

// openChipPopover 在锚点旁边弹出全部标签。
//
// 定位用 fixed + 视口坐标：表格在可滚动容器里，absolute 会被裁掉。下方放不下就翻到上方，
// 左右各自夹住，保证不被窗口边缘截断。
function openChipPopover(anchor, names, kind) {
  closeChipPopover();
  const box = el('div', 'chip-pop');
  box.appendChild(el('div', 'chip-pop-h',
    (kind === 'cat' ? '分类' : '标签') + ' · 全部 ' + names.length + ' 个'));
  const body = el('div', 'chip-pop-body');
  for (const n of names) body.appendChild(makeChip(n, kind));
  box.appendChild(body);
  document.body.appendChild(box);
  chipPopover = box;

  if (!placePopover(box, anchor)) {
    closeChipPopover();
    return;
  }

  // 延到下一轮再挂"点外面关闭"，否则这次点击自己就把它关掉了。
  setTimeout(() => document.addEventListener('click', closeChipPopover), 0);
  document.addEventListener('keydown', onChipPopoverKey);
}

// openAssocPopover 列出这个值的全部关联值。
//
// 与 openChipPopover 共用定位逻辑，但内容不同：关联值是**词条**，不是标签，所以不用
// .vchip 那套彩色框——那是给分类/标签的分组识别用的，套在值上会让人误读成标签。
let assocPopover = null;

function closeAssocPopover() {
  if (assocPopover) {
    assocPopover.remove();
    assocPopover = null;
  }
  document.removeEventListener('click', closeAssocPopover);
  document.removeEventListener('keydown', onAssocPopoverKey);
}

function onAssocPopoverKey(ev) {
  if (ev.key === 'Escape') closeAssocPopover();
}

function openAssocPopover(anchor, names) {
  closeAssocPopover();
  const box = el('div', 'chip-pop assoc-pop');
  box.appendChild(el('div', 'chip-pop-h', '关联值 · 全部 ' + names.length + ' 个'));
  const body = el('div', 'assoc-pop-body');
  for (const n of names) body.appendChild(el('div', 'assoc-pop-item', String(n)));
  box.appendChild(body);
  document.body.appendChild(box);
  assocPopover = box;

  if (!placePopover(box, anchor)) {
    closeAssocPopover();
    return;
  }

  setTimeout(() => document.addEventListener('click', closeAssocPopover), 0);
  document.addEventListener('keydown', onAssocPopoverKey);
}

// chipCell 把一组分类或标签渲染成一格；空就给破折号，不留空格子。
function chipCell(names, kind) {
  const td = el('td', 'chip-cell');
  const list = Array.isArray(names) ? names : [];
  if (!list.length) {
    td.appendChild(el('span', 'dull', '—'));
    return td;
  }
  for (const n of list.slice(0, MAX_CHIPS)) td.appendChild(makeChip(n, kind));
  const rest = list.length - MAX_CHIPS;
  if (rest > 0) {
    const more = el('button', 'vchip more', '+' + rest);
    more.type = 'button';
    more.title = '还有 ' + rest + ' 个' + (kind === 'cat' ? '分类' : '标签') + '，点击查看全部';
    // 不要冒泡：点这一格不该顺带打开右侧详情。
    more.addEventListener('click', (ev) => {
      ev.stopPropagation();
      openChipPopover(more, list, kind);
    });
    td.appendChild(more);
  }
  return td;
}

function bootDictTools() {
  const tabs = document.getElementById('kb-dict-tabs');
  const bar = document.getElementById('kb-dict-bar');
  const valuePanel = document.getElementById('kb-values-panel');
  const panels = {
    variant: document.getElementById('kb-panel-variant'),
    generate: document.getElementById('kb-panel-generate'),
    collect: document.getElementById('kb-panel-collect'),
    stats: document.getElementById('kb-panel-stats'),
  };
  // 首屏给概览：它是唯一回答"这个库现在什么样"的一屏。
  let current = 'stats';
  if (!tabs) return { applyTab() {} };
  // 这个外壳的 HTML 是静态的，bootKb 每次进知识中心都会重跑一遍。没有这道缓存，
  // 每进一次就给每个按钮多挂一个监听——导出会被点一次下载两份。
  if (dictToolsCache) return dictToolsCache;

  const buttons = Array.from(tabs.querySelectorAll('[data-dict-tab]'));

  // applyTab 是**唯一**决定"哪一块可见"的地方。
  function applyTab() {
    for (const b of buttons) b.classList.toggle('is-on', b.dataset.dictTab === current);
    if (bar) bar.hidden = current !== 'values';
    if (valuePanel) valuePanel.hidden = current !== 'values';
    for (const name of Object.keys(panels)) {
      if (panels[name]) panels[name].hidden = name !== current;
    }
  }

  // ---------------------------------------------------------------- 导出
  //
  // 导出产出的是一份**值文件**：一行一个值，能再被本产品导入回来。所以这里不提供
  // CSV/表头/备注列——那些都会被 import 当成值的一部分，导出一份、导回来两份。
  const exportState = { cats: [], tags: [], text: '', eol: 'lf' };

  function fillExportPickers(options) {
    const catBox = document.getElementById('kb-export-cats');
    const tagBox = document.getElementById('kb-export-tags');
    if (catBox && !catBox.dataset.filled) {
      for (const name of options.categories || []) {
        catBox.appendChild(checkRow('export-cat', name, false));
      }
      catBox.dataset.filled = '1';
    }
    if (tagBox && !tagBox.dataset.filled) {
      const names = options.tags || [];
      if (names.length === 0) {
        tagBox.appendChild(el('span', 'msg-note', '池里还没有标签'));
      }
      for (const name of names) tagBox.appendChild(checkRow('export-tag', name, false));
      tagBox.dataset.filled = '1';
    }
  }

  function checkRow(kind, name, checked) {
    const row = el('label', 'cat-pick');
    const box = el('input', '');
    box.type = 'checkbox';
    box.checked = !!checked;
    box.dataset.kind = kind;
    box.value = name;
    row.appendChild(box);
    row.appendChild(el('span', '', name));
    return row;
  }

  function checkedValues(kind) {
    const out = [];
    for (const b of document.querySelectorAll('input[data-kind="' + kind + '"]')) {
      if (b.checked) out.push(b.value);
    }
    return out;
  }

  function exportQuery(preview) {
    const q = new URLSearchParams();
    const cats = checkedValues('export-cat');
    const tags = checkedValues('export-tag');
    if (cats.length) q.set('categories', cats.join(','));
    if (tags.length) q.set('tags', tags.join(','));
    // 勾了就只导勾的；没勾导当前筛选的全部。两者都受同一套分类/标签/搜索约束——
    // "我只勾了三条"不该绕开用户眼前的筛选，导出一批他在列表上看不见的值。
    const picked = exportCollected();
    if (picked) q.set('ids', picked);
    q.set('line_ending', exportState.eol);
    if (preview) q.set('preview', '1');
    return q.toString();
  }

  async function runExportPreview() {
    const summary = document.getElementById('kb-export-summary');
    const body = document.getElementById('kb-export-body');
    if (summary) summary.textContent = '正在算…';
    let res;
    try {
      res = await getJSON('/api/kb/dict/export?' + exportQuery(true));
    } catch (err) {
      if (summary) summary.textContent = '导出失败：' + (err.serverError || err.message);
      return;
    }
    exportState.text = res.text || '';
    const lines = [];
    lines.push(res.count + ' 条值');
    if (res.bytes) lines.push(bytesLabel(res.bytes));
    lines.push(res.line_ending === 'crlf' ? 'CRLF' : 'LF');
    if (res.truncated) lines.push('还有更多（预览只取前 200 条）');
    if (summary) summary.textContent = lines.join(' · ');
    if (body) body.textContent = res.text || '（没有符合条件的值）';
  }

  async function runExportDownload() {
    const a = document.createElement('a');
    a.href = '/api/kb/dict/export/file?' + exportQuery(false);
    a.rel = 'noopener';
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // ---------------------------------------------------------------- 生成
  //
  // 生成只算值（后端不写库）。真正的入库仍走导入：所以这里给"复制内容"，让作者把结果交给
  // 导入对话框，或者自己落成值文件。**故意**没有"直接入库"按钮：那会生成出一条没有来源的
  // 值，而"重复"的口径立刻失效。
  const genState = { meta: null, text: '' };

  async function ensureGenMeta() {
    if (genState.meta) return genState.meta;
    genState.meta = await getJSON('/api/kb/dict/generate/meta');
    return genState.meta;
  }

  function genField(labelText, control) {
    const row = el('div', 'kb-panel-row');
    row.appendChild(el('span', 'kb-panel-label', labelText));
    row.appendChild(control);
    return row;
  }

  function textInput(id, value, placeholder, width) {
    const i = el('input', 'input w-narrow');
    i.id = id;
    i.type = 'text';
    i.value = value || '';
    i.placeholder = placeholder || '';
    i.autocomplete = 'off';
    if (width) i.style.width = width;
    return i;
  }

  async function renderGenForm() {
    const box = document.getElementById('kb-gen-form');
    const kind = document.getElementById('kb-gen-kind');
    if (!box || !kind) return;
    const meta = await ensureGenMeta();
    box.textContent = '';
    if (kind.value === 'brute') {
      const sel = el('select', 'input w-narrow');
      sel.id = 'kb-gen-charset';
      // 显示中文名，值是英文短名：短名会出现在 URL 与建议文件名里，中文名只给人看。
      const labels = {
        lower: '小写字母 a–z',
        upper: '大写字母 A–Z',
        digits: '数字 0–9',
        lower_digits: '小写字母 + 数字',
        alnum: '大小写字母 + 数字',
        symbols: '常见符号',
      };
      for (const name of meta.charsets || []) {
        const o = el('option', '', labels[name] || name);
        o.value = name;
        sel.appendChild(o);
      }
      sel.value = 'digits';
      const min = textInput('kb-gen-min', '1', '1', '60px');
      const max = textInput('kb-gen-max', '3', '3', '60px');
      box.appendChild(genField('字符集', sel));
      box.appendChild(genField('最短', min));
      box.appendChild(genField('最长', max));
      box.appendChild(genField('前缀', textInput('kb-gen-prefix', '', '可留空')));
      box.appendChild(genField('后缀', textInput('kb-gen-suffix', '', '可留空')));
      const note = el('p', 'msg-note', '上限 ' + meta.max_values + ' 条；到顶会写明"还有没生成的"。');
      box.appendChild(note);
    } else if (kind.value === 'idcard') {
      box.appendChild(genField('行政区划', textInput('kb-gen-regions', '110101', '6 位，逗号分隔')));
      box.appendChild(genField('出生起', textInput('kb-gen-bfrom', '19900101', 'YYYYMMDD')));
      box.appendChild(genField('出生止', textInput('kb-gen-bto', '19900103', 'YYYYMMDD')));
      box.appendChild(genField('顺序码', textInput('kb-gen-seq', '1-5', '如 1-5')));
      const note = el('p', 'msg-note',
        '校验位按 GB 11643 算出，所以产出的号码是能通过校验的；不通过校验的号会被任何校验环节挡掉。');
      box.appendChild(note);
    } else {
      const bases = el('textarea', 'input');
      bases.id = 'kb-gen-bases';
      bases.rows = 3;
      bases.value = 'zhangsan\nzhang.san';
      bases.style.width = '320px';
      box.appendChild(genField('基础词', bases));
      const rules = el('div', 'cat-picker');
      rules.id = 'kb-gen-rules';
      for (const name of meta.rules || []) rules.appendChild(checkRow('gen-rule', name, name === 'digit'));
      const rr = el('div', 'kb-panel-row');
      rr.appendChild(el('span', 'kb-panel-label', '规则'));
      rr.appendChild(rules);
      box.appendChild(rr);
      box.appendChild(el('p', 'msg-note',
        '规则会叠加（乘法）：4 条规则 ≈ 上千条。产出去重会写明丢了几条，绝不静默。'));
    }
  }

  function buildGenRequest() {
    const kind = document.getElementById('kb-gen-kind').value;
    const val = (id) => {
      const n = document.getElementById(id);
      return n ? n.value.trim() : '';
    };
    if (kind === 'brute') {
      return {
        kind: 'brute',
        brute: {
          charset: val('kb-gen-charset'),
          min_len: parseInt(val('kb-gen-min'), 10) || 1,
          max_len: parseInt(val('kb-gen-max'), 10) || 1,
          prefix: val('kb-gen-prefix'),
          suffix: val('kb-gen-suffix'),
        },
      };
    }
    if (kind === 'idcard') {
      const seq = val('kb-gen-seq').split('-');
      return {
        kind: 'idcard',
        idcard: {
          regions: val('kb-gen-regions').split(/[,，]/).map((x) => x.trim()).filter(Boolean),
          birth_from: val('kb-gen-bfrom'),
          birth_to: val('kb-gen-bto'),
          seq_from: parseInt(seq[0], 10) || 0,
          seq_to: parseInt(seq[1] !== undefined ? seq[1] : seq[0], 10) || 0,
        },
      };
    }
    const rules = [];
    for (const b of document.querySelectorAll('input[data-kind="gen-rule"]')) {
      if (b.checked) rules.push(b.value);
    }
    const basesNode = document.getElementById('kb-gen-bases');
    return {
      kind: 'social',
      social: {
        bases: (basesNode ? basesNode.value : '').split('\n').map((x) => x.trim()).filter(Boolean),
        rules,
      },
    };
  }

  async function runGenerate() {
    const summary = document.getElementById('kb-gen-summary');
    const body = document.getElementById('kb-gen-body');
    if (summary) summary.textContent = '正在生成…';
    let res;
    try {
      res = await postJSON('/api/kb/dict/generate', buildGenRequest());
    } catch (err) {
      if (summary) summary.textContent = '生成失败：' + (err.serverError || err.message);
      return;
    }
    genState.text = (res.values || []).join('\n');
    const parts = [res.count + ' 条'];
    if (res.note) parts.push(res.note);
    if (res.dropped > 0) parts.push('去重丢掉 ' + res.dropped + ' 条');
    if (summary) summary.textContent = parts.join(' · ');
    const shown = (res.values || []).slice(0, 300);
    const more = (res.values || []).length - shown.length;
    if (body) {
      body.textContent = shown.length
        ? shown.join('\n') + (more > 0 ? '\n…（还有 ' + more + ' 条，复制会复制全部）' : '')
        : '（没有生成任何值）';
    }
  }

  // ---------------------------------------------------------------- 统计

  async function renderStats() {
    const kpis = document.getElementById('kb-kpis');
    if (!kpis) return;
    let st;
    try {
      st = await getJSON('/api/kb/dict/stats');
    } catch (err) {
      kpis.textContent = '统计失败：' + (err.serverError || err.message);
      return;
    }

    const total = st.values || 0;
    // 未分类 = 总数 − 已归类。**不能**拿 8 个分类之和去减：一条词条可以归两个分类，
    // 那会让差值算成负数。这两个数都是"多少条词条"，相减才成立。
    const uncat = Math.max(0, total - (st.categorized || 0));
    const untagged = Math.max(0, total - (st.tagged || 0));

    // 小工具都定义在这一个闭包里：跨闭包取会抛 ReferenceError，而它发生在渲染途中，
    // 症状不是报错，是"某张卡凭空消失"（我在统计页踩过一次，靠截图才发现）。
    const kpiCard = (name, big, sub, cls) => {
      const box = el('div', 'kpi' + (cls ? ' ' + cls : ''));
      box.appendChild(el('div', 'k', name));
      box.appendChild(el('div', 'v' + (cls === 'alert' ? ' amber' : ''), big));
      box.appendChild(el('div', 'sub', sub || ''));
      return box;
    };
    const distRow = (name, n, ratio, opts) => {
      const o = opts || {};
      const row = el('div', 'drow' + (n === 0 ? ' zero' : '') + (o.uncat ? ' uncat' : ''));
      const nm = el('span', 'nm');
      nm.appendChild(document.createTextNode(name));
      if (n === 0 && o.showEmpty) nm.appendChild(el('span', 'tag-empty', '空'));
      row.appendChild(nm);
      const bar = el('span', 'bar');
      const fill = el('i', '');
      fill.style.width = Math.round(Math.max(0, Math.min(1, ratio)) * 100) + '%';
      bar.appendChild(fill);
      row.appendChild(bar);
      row.appendChild(el('span', 'num', String(n)));
      return row;
    };
    // 对账行：柱子加起来不等于总数时，这一行负责解释差值去了哪里。没有它，读者会以为
    // 有数丢了；有了它，"未分类"就不是一句附带说明，而是图的一部分。
    const reconLine = (parts) => {
      const line = el('div', 'recon');
      for (const part of parts) {
        if (typeof part === 'string') line.appendChild(document.createTextNode(part));
        else line.appendChild(el('b', '', String(part)));
      }
      return line;
    };

    // ---- 四块 KPI
    kpis.textContent = '';
    kpis.appendChild(kpiCard('词条总数', String(total), '单池 · 全局唯一'));
    kpis.appendChild(kpiCard('收录关系', String(st.sources || 0),
      '来自 ' + (st.files || 0) + ' 份值文件 / ' + (st.batches || 0) + ' 个批次'));
    kpis.appendChild(kpiCard('被多份收录', String(st.hinted || 0), '同一文件里写两遍不算'));
    // 未分类是**自己的一个数**，不是"已归类"的补集：把它写成"已归类 7/17"会把"还没归"
    // 说成"进度没走完"，而归类是作者的一个决定，不是一个完成度。
    kpis.appendChild(kpiCard('未分类', String(uncat), '归不归类是决定，不是完成度', 'alert'));

    // ---- 分类分布
    const catBox = document.getElementById('kb-dist-cat');
    if (catBox) {
      catBox.textContent = '';
      const cats = st.by_category || [];
      const maxCat = Math.max(1, ...cats.map((c) => c.count));
      const list = el('div', 'dist');
      for (const c of cats) list.appendChild(distRow(c.name, c.count, c.count / maxCat, { showEmpty: true }));
      catBox.appendChild(list);
      catBox.appendChild(el('div', 'dist-gap'));
      const unc = el('div', 'dist');
      unc.appendChild(distRow('未分类', uncat, uncat / maxCat, { uncat: true }));
      catBox.appendChild(unc);
      const sum = cats.reduce((a, c) => a + c.count, 0);
      catBox.appendChild(reconLine(['8 个分类合计 ', sum, ' · 未分类 ', uncat, ' · 合计 ', total]));
    }

    // ---- 权重分布
    const wBox = document.getElementById('kb-dist-weight');
    if (wBox) {
      wBox.textContent = '';
      const buckets = st.weight_buckets || [];
      const maxB = Math.max(1, ...buckets.map((b) => b.count));
      const list = el('div', 'dist');
      for (const b of buckets) list.appendChild(distRow(b.label, b.count, b.count / maxB, { showEmpty: true }));
      wBox.appendChild(list);
      wBox.appendChild(reconLine(['权重 = 10·重复/(重复+20) + 90·命中/(命中+20)　合计 ', total]));
      wBox.appendChild(el('div', 'note',
        '还没有任何词条有实战命中：所有命中都是 0，所以现在的权重只由「重复」决定，'
        + '最高不到 10 分（100 分里的 10）。命中项空着不是算法坏了，是还没人往库里记战果。'));
    }

    // ---- 标签
    const tagBox = document.getElementById('kb-tags-card');
    if (tagBox) {
      tagBox.textContent = '';
      const tags = st.top_tags || [];
      if (tags.length) {
        const chips = el('div', 'chips');
        for (const t of tags) {
          const chip = el('span', 'chip');
          chip.appendChild(document.createTextNode(t.name));
          chip.appendChild(el('b', '', String(t.count)));
          chips.appendChild(chip);
        }
        tagBox.appendChild(chips);
        tagBox.appendChild(el('div', 'dist-gap'));
      } else {
        tagBox.appendChild(el('div', 'note', '池里还没有标签。'));
      }
      const list = el('div', 'dist');
      list.appendChild(distRow('没有标签', untagged, total ? untagged / total : 0, { uncat: true }));
      tagBox.appendChild(list);
      const tagTotal = tags.reduce((a, t) => a + t.count, 0);
      tagBox.appendChild(reconLine(['标签合计 ', tagTotal, ' 次，分属 ', st.tagged || 0,
        ' 条词条　·　没有标签 ', untagged, ' 条']));
    }
  }

  function statRow(label, n, ratio) {
    const row = el('div', 'kb-stat-row');
    row.appendChild(el('span', '', String(label)));
    row.appendChild(el('span', 'n', String(n)));
    if (typeof ratio === 'number') {
      const barWrap = el('div', 'kb-stat-bar');
      const fill = el('i', '');
      fill.style.width = Math.round(Math.max(0, Math.min(1, ratio)) * 100) + '%';
      barWrap.appendChild(fill);
      row.appendChild(barWrap);
    }
    return row;
  }

  function bytesLabel(n) {
    const units = ['B', 'KB', 'MB'];
    let v = n;
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return (i === 0 ? String(v) : v.toFixed(1)) + ' ' + units[i];
  }

  // ---------------------------------------------------------------- 装配
  const inited = {};
  async function activate(name) {
    if (name === 'export' && !inited.export) {
      inited.export = true;
      // 分类/标签选项从值接口拿：那是唯一知道"池里有哪些标签"的地方。
      try {
        const page = await getJSON('/api/kb/values?limit=1');
        fillExportPickers({ categories: page.category_options, tags: page.tag_options });
      } catch { /* 拿不到就留空，预览按钮仍可用 */ }
    }
    if (name === 'generate' && !inited.generate) {
      inited.generate = true;
      await renderGenForm();
    }
    if (name === 'stats' && !inited.stats) {
      inited.stats = true;
      await renderStats();
    }
  }

  for (const b of buttons) {
    b.addEventListener('click', () => {
      current = b.dataset.dictTab;
      applyTab();
      activate(current);
    });
  }

  // ---------------------------------------------------------------- 导出对话框
  //
  // 导出不是第六个页签，而是词条页上的一个动作：导出的永远是"眼前这批"。所以它是一层
  // 覆盖而不是一个页面——开着它的时候底下的表格还在，人能看到自己在导出什么。
  function openExport() {
    const dlg = document.getElementById('kb-export-dlg');
    const scrim = document.getElementById('kb-export-scrim');
    if (!dlg) return;
    const scope = document.getElementById('kb-export-scope');
    const picked = selectedValueIDs.size;
    if (scope) {
      scope.textContent = picked > 0
        ? '范围：已勾选的 ' + picked + ' 条'
        : '范围：当前筛选的全部';
    }
    dlg.hidden = false;
    if (scrim) scrim.hidden = false;
    runExportPreview();
  }

  function closeExport() {
    const dlg = document.getElementById('kb-export-dlg');
    const scrim = document.getElementById('kb-export-scrim');
    if (dlg) dlg.hidden = true;
    if (scrim) scrim.hidden = true;
  }

  const eol = document.getElementById('kb-export-eol');
  if (eol) eol.addEventListener('change', () => { exportState.eol = eol.value; });
  const ep = document.getElementById('kb-export-preview');
  if (ep) ep.addEventListener('click', runExportPreview);
  const ed = document.getElementById('kb-export-download');
  if (ed) ed.addEventListener('click', runExportDownload);
  const ec = document.getElementById('kb-export-copy');
  if (ec) {
    ec.addEventListener('click', () => copyText(exportState.text).then((ok) => {
      const s = document.getElementById('kb-export-summary');
      if (s && ok) s.textContent = '已复制到剪贴板';
    }));
  }

  const genKind = document.getElementById('kb-gen-kind');
  if (genKind) genKind.addEventListener('change', () => { renderGenForm(); });
  const genRun = document.getElementById('kb-gen-run');
  if (genRun) genRun.addEventListener('click', runGenerate);
  const genCopy = document.getElementById('kb-gen-copy');
  if (genCopy) {
    genCopy.addEventListener('click', () => copyText(genState.text).then((ok) => {
      const s = document.getElementById('kb-gen-summary');
      if (s && ok) s.textContent = '已复制到剪贴板';
    }));
  }

  const exportOpenBtn = document.getElementById('kb-value-export');
  if (exportOpenBtn) exportOpenBtn.addEventListener('click', openExport);
  // 生成页也走同一个对话框：导出是一个动作，范围不同而已。
  const genExportBtn = document.getElementById('kb-gen-export');
  if (genExportBtn) genExportBtn.addEventListener('click', openExport);
  const exportCloseBtn = document.getElementById('kb-export-close');
  if (exportCloseBtn) exportCloseBtn.addEventListener('click', closeExport);
  const exportScrim = document.getElementById('kb-export-scrim');
  if (exportScrim) exportScrim.addEventListener('click', closeExport);

  // 两个全选盒子控制同一件事：**这一页**的勾选。全库导出走"一个都不勾"那条路。
  for (const id of ['kb-value-all', 'kb-value-all-bar']) {
    const box = document.getElementById(id);
    if (!box) continue;
    box.addEventListener('change', () => {
      if (!box.checked) selectedValueIDs.clear();
      for (const b of document.querySelectorAll('#kb-value-rows input[type="checkbox"]')) {
        b.checked = box.checked;
        const tr = b.closest('tr');
        if (box.checked && tr && tr.dataset.valueId) selectedValueIDs.add(Number(tr.dataset.valueId));
      }
      syncSelectAll();
    });
  }

  const statsReload = document.getElementById('kb-stats-reload');
  if (statsReload) statsReload.addEventListener('click', () => { renderStats(); });

  applyTab();
  activate(current);
  dictToolsCache = { applyTab, openExport };
  return dictToolsCache;
}

// dictToolsCache 见 bootDictTools 里的说明（防止重复挂监听）。
let dictToolsCache = null;

// copyText 复制到剪贴板，失败时退回"选中文本框"的老办法。
//
// 为什么不直接 navigator.clipboard.writeText：它只在安全上下文（https / localhost）可用，
// 而这个工具常常是被人在内网 IP 上打开的。退回的办法是选中页面上的一个临时 textarea 再
// document.execCommand('copy')——老但可用。
async function copyText(text) {
  if (!text) return false;
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch { /* 落到下面的退路 */ }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch { ok = false; }
  ta.remove();
  return ok;
}
