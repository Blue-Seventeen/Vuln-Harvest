#!/usr/bin/env node
/* ============================================================================
   scripts/ui-audit.mjs —— Vuln-Harvest 界面门禁（CDP 驱动真浏览器；1440×900 + 窄屏抽屉 + 大屏填充）
   ----------------------------------------------------------------------------
   跑法（推荐走同一目录下的包装脚本，它会先检查 node 在不在）：

       node scripts/ui-audit.mjs
       node scripts/ui-audit.mjs --out ui-audit.json
       powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1

   这份脚本自己起服务、自己起浏览器、自己收尾，不依赖任何外部状态：

     1. go build -o <tmp>/vhk ./cmd/vhk（内嵌的 static/ 是编进二进制的，必须重编）
     2. 用全新的 VHK_DATA_DIR 起 `vhk serve`，通过 HTTP API 导入一批假数据
        （含一条没有响应状态码的请求，让"缺席"那套样式真的渲染出来）
     3. 起 Edge（headless=new）→ CDP 设 1440×900 → 逐页逐状态测量
     4. 切 1024/768/960/390 验详情抽屉；切 2560×1528 / 1920×1080 验三列纵向填充；
        再验空态页与左栏底栏的真数据
     5. 把 JSON 打到 stdout，人读的摘要打到 stderr；有违规 exit 1

   退出码（scripts/README.md 里也写了一份）：
     0  通过：0 违规
     1  有违规：对比度 / 截断 / 左边缘对齐 / 横向滚动 / 动效降级 / 字号 /
        窄屏抽屉 / 大屏填充 / 空态真数据
     2  前置条件不满足：没有 go、构建失败、找不到浏览器、服务起不来
     3  超时或内部错误（测量没跑完 —— 不能当成通过）

   为什么是 Node 而不是纯 PowerShell：CDP 是一套 WebSocket JSON-RPC，
   Node 24 自带 WebSocket 与 fetch，客户端三十行就写完；PowerShell 5.1 要手搓
   ClientWebSocket 分帧。仓库本来就有 `node --check internal/httpapi/static/app.js`
   这类前端检查，Node 不是新引入的依赖。

   这个脚本**不修改任何东西**，只测量。测量逻辑在 scripts/ui-audit-probe.js。
   ========================================================================== */

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const PROBE_PATH = path.join(HERE, 'ui-audit-probe.js');

const THRESHOLDS = {
  minContrast: 4.5,
  largeTextContrast: 3.0,
  minFontSize: 11,
  alignEpsilon: 0.5,
  panelFillGap: 60
};

const VIEWPORT = { width: 1440, height: 900 };

/* 逐页测量的目标。多状态页面（请求记录：右栏的六个页签是懒渲染的）各占一条。 */
const ACT_OPEN_DETAIL = `(async () => {
  const d = document.querySelector('details.panel');
  if (d) { d.open = true; }
  await new Promise(r => setTimeout(r, 300));
  const row = document.querySelector('tbody tr.is-clickable');
  if (row) { row.click(); await new Promise(r => setTimeout(r, 900)); }
  return 'ok';
})()`;

const ACT_DETAIL_TAB = (label) => `(async () => {
  const tab = Array.from(document.querySelectorAll('[role="tab"]'))
    .find(t => ${label}.test(t.textContent));
  if (tab) { tab.click(); await new Promise(r => setTimeout(r, 700)); }
  return 'ok';
})()`;

/* 两层：全局四页（不属于任何项目）+ 项目内六页（项目在 URL 里，/p/{id}/…）+ 说明页与两种
 * 404（一个不存在的页面、一个不存在的项目）。项目 id 运行时才知道（服务端建的默认项目），
 * 所以这份清单由 buildPages(projectId) 生成，而不是一个静态数组。
 *
 * 多状态页面（请求记录：右栏的六个页签是懒渲染的）各占一条。 */
// 全局区六项，顺序与 app.js 的 GLOBAL_PAGES 一致（用户 2026-11-24 定序）。
// nav-layer 会按这个顺序逐项比对左栏的 textContent（各标签首次出现的位置必须单调递增），
// 顺序错就是一条违规。上一版这个常量只声明、从不使用——一条"看起来在守顺序"的死代码。
const GLOBAL_LABELS = ['项目管理', '知识中心', '模型管理', '插件管理', '资源中心', '系统设置'];
/* 知识中心五个书架的名字与 id（与 app.js 的 KB_SHELVES、pages.go 的 sectionPages 一致）。
 * 技能库不在这里：技能是 Agent 的概念，它在模型管理下面的 /models/skills。 */
const KB_SHELVES = [
  ['dictionary', '字典库'], ['fingerprint', '指纹库'], ['vulnerability', '漏洞库'],
  ['evasion', '对抗库'],
  ['playbook', '流程库']
];
/* 模型管理四个分区的名字与 id（与 app.js 的 MODEL_SECTIONS 一致）。 */
const MODEL_SECTIONS = [
  ['presets', 'Agent 预设'], ['mcp', 'MCP 管理'], ['skills', 'Skills 管理'], ['providers', '模型接入']
];
const kbShelfLabel = (id) => (KB_SHELVES.find((e) => e[0] === id) || ['', id])[1];
/* 对抗库两条种子条目的 id：/kb/evasion 的检查要按 id 认人，而不是"有一行就行"。 */
const EVASION_ACTIVE_ID = 'evasion/ui-audit-waf-comment';
const EVASION_DRAFT_ID = 'evasion/ui-audit-waf-draft';
const PROJECT_LABELS = ['项目概览', '操作中枢', '目标范围', '资产视图', '请求记录', '漏洞发现', '报告导出'];
/* 协议里的五个工具名，来自 internal/capability（spec §9 的顺序）。空态页的"我们实际有什么"
 * 必须显示这五个真名字；写错一个（例如把点写成下划线）就是一条 real-data 违规。 */
const MCP_TOOL_NAMES = ['ingest.request', 'analyze.run', 'query.assets', 'query.findings', 'report.export'];
/* 项目内**不可达**的全局能力（用户要的是"项目里看不到工具接入/模型配置/对抗库"）。
 * 页面名与功能名都列进来：一个只改了 label 的实现也应该被抓住。 */
const GLOBAL_ONLY_WORDS = ['插件管理', '资源中心', '模型管理', '知识中心', '系统设置', '工具接入', '模型配置', '对抗库', '运行环境'];

function buildPages(projectId) {
  const p = (leaf) => '/p/' + projectId + '/' + leaf;
  return [
    // ---- 项目内七页：项目是 URL 的一部分
    {
      key: 'requests',
      path: p('requests'),
      states: [
        { name: 'list+detail+findings', actions: [ACT_OPEN_DETAIL, ACT_DETAIL_TAB('/^结论$/')] },
        { name: 'list+detail+raw', actions: [ACT_OPEN_DETAIL, ACT_DETAIL_TAB('/^原文$/')] }
      ]
    },
    { key: 'findings', path: p('findings') },
    { key: 'overview', path: p('overview') },
    // 操作中枢：功能模块的开关都在这。它量的是"卡片里的按钮与说明是否对齐、对比度够不够"，
    // 而不是"代理能不能抓包"（那是 Go 测试与手工验收的事）。
    { key: 'console', path: p('console') },
    // 资产视图有四个形态，共用一份 /api/assets：网状图、树、卡片墙、明细表各有不同的对齐
    // 与填充要求（SVG / details / grid / table），所以四种都要量。
    { key: 'recon-graph', path: p('recon') + '?view=graph' },
    { key: 'recon-tree', path: p('recon') + '?view=tree' },
    { key: 'recon-cards', path: p('recon') + '?view=cards' },
    { key: 'recon-table', path: p('recon') + '?view=table' },
    { key: 'scope', path: p('scope') },
    { key: 'report', path: p('report') },
    // ---- 全局六页：不属于任何项目（这里的次序只是量测顺序，左栏次序由 GLOBAL_LABELS 钉）
    { key: 'projects', path: '/projects' },
    { key: 'plugins', path: '/plugins' },
    { key: 'settings', path: '/settings' },
    // 资源中心有三个分区（/resources/runtimes、/resources/attachments、/resources/assets），三段都是诚实页。
    // 总览把两段都画出来，所以它同时是"两个分区都在"的检查点。
    { key: 'resources', path: '/resources' },
    { key: 'models', path: '/models' },
    // 知识中心有两层：/kb 是总览（五张书架卡片 + 最近更新），/kb/<kind> 是某一个书架的列表。
    // 两种形状（网格 vs 表格 + 抽屉）都要量，所以书架单独占一条。
    // ready：这一页的内容是异步渲染的，量布局前必须等它画完。只给需要它的页面加，
  // 不是所有页面都异步——给每一页都加一个"总是立刻为真"的 ready 只会增加噪音。
  // ready：这一页的内容是异步渲染的，量布局前必须等它画完。只给需要它的页面加——
  // 给每一页都塞一个恒真的 ready 只会增加噪音，而恒假的 ready 会直接把整轮门禁挂死。
  // 写成普通函数而不是内联表达式串：之前写成模板串时正则里的反斜杠被吃了一层，
  // 条件永远为假、15 秒超时、门禁以 exit=3 整体崩掉。
  {
    key: 'kb', path: '/kb',
    ready: () => {
      const grid = document.querySelector('#kb-cards');
      const cnt = document.querySelector('#kb-count');
      if (!grid || !cnt) return false;
      return grid.querySelectorAll('.kb-card').length === 5
        && /^共 \d+ 条$/.test((cnt.textContent || '').trim());
    }
  },
    { key: 'kb-shelf', path: '/kb/vulnerability' },
    // 指纹库与流程库此前**没有任何页面级覆盖**：PAGES 里只有 /kb（总览）、/kb/vulnerability、
    // /kb/dictionary，/kb/evasion 由专项检查单独访问。于是这两个书架上"布局塌了/文字截断/
    // 对比度不足"全都不会红 —— 2026-11-26 审核发现。要拆 kb.html 的模块区归属，
    // 拆错了必须有门禁能看见，所以补上。
    { key: 'kb-shelf-fingerprint', path: '/kb/fingerprint' },
    // 流程库：内容由模块异步画的（module-playbook.js 往 #kb-playbook-panel 里建页签）。
    //
    // ⚠ 关于 ready 的**真实作用范围**（别信更早的写法，2026-11-26 审核纠正）：
    //  `page.ready` 只在 runVerticalFill（纵向填充那一轮）被等待，**主测量轮不看它**
    //  （主轮是 settle() 后直接 runProbe）。所以它防的是"纵向填充量到空面板"，
    //  不防"主轮量到还没画完的页面"。
    //  实测主轮两次都稳定拿到 10 条 font-size 违规——因为 buildPanel() 在 `await refresh()`
    //  之前就同步建好了页签与统计卡，settle() 回来时它们已在 DOM 里。但这仍是竞态：
    //  慢机器上若 settle 早于 buildPanel，主轮会量到 0 条，于是清单对不上 → 假红（不是假绿）。
    //
    // 这页目前有 12 条**既有**违规（10 条 font-size=10px、2 条 vertical-fill），
    // 都在 module-playbook.css 里，属流程库模块的文件，已建单 FIX-0002 / FIX-0003。
    // 那 12 条由下面 KNOWN_BAD 按**精确签名（页面×状态×类型×选择器）**放行；
    // 换元素、换位置、条数变化、gap 恶化都会红。
    {
      key: 'kb-playbook', path: '/kb/playbook',
      ready: () => {
        const panel = document.querySelector('#kb-playbook-panel');
        if (!panel || panel.hidden) return false;
        return !!panel.querySelector('[data-pb-tab]');
      }
    },
    { key: 'kb-dict', path: '/kb/dictionary' },
    // ---- 两层之外的说明页与两种 404
    { key: 'why-utf8', path: '/why/utf8' },
    { key: 'not-found', path: '/no-such-page' },
    { key: 'project-not-found', path: '/p/999999/overview' }
  ];
}

/* 注入的假数据：三种状态码 + 一条**没有**响应状态码的请求（status=0 → "—"），
   外加三条 secret 规则都能命中的响应体，好让"结论"页签、徽章、"命中"列都有内容。 */
const SEED_IMPORTS = [
  {
    raw: 'GET /api/users/1 HTTP/1.1\r\nHost: app.example.test\r\nAccept: application/json\r\n\r\n',
    source: 'seed',
    resp_status: 200,
    resp_headers: 'Content-Type: application/json\r\nSet-Cookie: session=abc123def456\r\n',
    resp_body: '{"id":1,"email":"ada@example.test","password":"hunter2secret","aws_access_key_id":"AKIAIOSFODNN7EXAMPLE"}'
  },
  {
    raw: 'POST /legacy/report.jsp HTTP/1.1\r\nHost: legacy.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&password=hunter2secret',
    source: 'seed',
    resp_status: 500,
    resp_headers: 'Content-Type: text/html\r\n',
    resp_body: '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----\n'
  },
  {
    raw: 'GET /static/app.css HTTP/1.1\r\nHost: legacy.example.test\r\n\r\n',
    source: 'seed'
  },
  {
    raw: 'DELETE /api/sessions/42 HTTP/1.1\r\nHost: app.example.test\r\n\r\n',
    source: 'seed',
    resp_status: 204,
    resp_headers: ''
  }
];

/* --------------------------------------------------------------- 小工具 */

const log = (...a) => process.stderr.write(a.join(' ') + '\n');

function usage() {
  return [
    'usage: node scripts/ui-audit.mjs [options]',
    '',
    '  --out <path>      also write the JSON report to <path>',
    '  --no-build        reuse an existing binary (--bin <path> or <tmp>/vhk) instead of go build',
    '  --bin <path>      binary to serve (implies --no-build)',
    '  --browser <path>  browser executable (default: Edge, then Chrome)',
    '  --keep            keep the temp dir (server db, browser profile, logs)',
    '  --shots <dir>     also save a PNG screenshot per page/state into <dir>',
    '  --verbose         echo per-page progress to stderr',
    '  --quiet           no human summary on stderr (JSON on stdout is unaffected)',
    '  --timeout-ms <n>  whole-run watchdog, default 240000',
    '  --port <n>        fixed port for vhk serve (default: any free port)',
    '  --cdp-port <n>    fixed CDP port (default: any free port)',
    '  --help            this text',
    '',
    'exit: 0 = clean, 1 = violations, 2 = precondition failed, 3 = timeout/internal error'
  ].join('\n');
}

function parseArgs(argv) {
  const out = { timeoutMs: 240000 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(a + ' needs a value');
      return v;
    };
    switch (a) {
      case '--out': out.out = next(); break;
      case '--no-build': out.noBuild = true; break;
      case '--bin': out.bin = next(); out.noBuild = true; break;
      case '--browser': out.browser = next(); break;
      case '--keep': out.keep = true; break;
      case '--shots': out.shots = next(); break;
      case '--verbose': out.verbose = true; break;
      case '--quiet': out.quiet = true; break;
      case '--timeout-ms': out.timeoutMs = Number(next()); break;
      case '--port': out.port = Number(next()); break;
      case '--cdp-port': out.cdpPort = Number(next()); break;
      case '--help': case '-h': out.help = true; break;
      default: throw new Error('unknown option: ' + a);
    }
  }
  return out;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const p = srv.address().port;
      srv.close(() => resolve(p));
    });
  });
}

function which(cmd) {
  const probe = process.platform === 'win32' ? ['where', [cmd]] : ['which', [cmd]];
  const r = spawnSync(probe[0], probe[1], { encoding: 'utf8' });
  if (r.status !== 0) return null;
  const first = String(r.stdout || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean)[0];
  return first || null;
}

function findBrowser(explicit) {
  if (explicit) return fs.existsSync(explicit) ? explicit : null;
  const candidates = process.platform === 'win32'
    ? [
        process.env.EDGE_PATH,
        'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
        'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
        process.env.CHROME_PATH,
        'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
        'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe'
      ]
    : [
        process.env.EDGE_PATH,
        '/usr/bin/microsoft-edge',
        '/usr/bin/microsoft-edge-stable',
        process.env.CHROME_PATH,
        '/usr/bin/google-chrome',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser'
      ];
  for (const c of candidates) {
    if (c && fs.existsSync(c)) return c;
  }
  return null;
}

/* 杀掉整棵进程树：Windows 上 go 二进制/浏览器都会派生子进程，child.kill() 漏得掉。 */
function killTree(pid) {
  if (!pid) return;
  try {
    if (process.platform === 'win32') {
      spawnSync('taskkill', ['/PID', String(pid), '/T', '/F'], { stdio: 'ignore' });
    } else {
      try { process.kill(-pid, 'SIGKILL'); } catch { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
    }
  } catch { /* 已经退出 */ }
}

async function waitFor(fn, { timeoutMs = 20000, intervalMs = 150, label = 'condition' } = {}) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const v = await fn();
      if (v) return v;
      lastErr = null;
    } catch (e) {
      lastErr = e;
    }
    await sleep(intervalMs);
  }
  throw new Error('timed out waiting for ' + label + (lastErr ? ' (' + lastErr.message + ')' : ''));
}

/* --------------------------------------------------------------- CDP 客户端 */

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.events = [];
  }

  static async connect(wsUrl) {
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('CDP websocket connect timed out: ' + wsUrl)), 15000);
      ws.addEventListener('open', () => { clearTimeout(t); resolve(); }, { once: true });
      ws.addEventListener('error', (e) => { clearTimeout(t); reject(new Error('CDP websocket error: ' + (e && e.message ? e.message : 'unknown'))); }, { once: true });
    });
    const cdp = new Cdp(ws);
    ws.addEventListener('message', (ev) => {
      let msg;
      try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : String(ev.data)); } catch { return; }
      if (msg.id && cdp.pending.has(msg.id)) {
        const { resolve, reject } = cdp.pending.get(msg.id);
        cdp.pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.method + ' failed: ' + JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        cdp.events.push(msg);
        if (cdp.events.length > 200) cdp.events.shift();
      }
    });
    return cdp;
  }

  send(method, params) {
    const id = ++this.nextId;
    const p = new Promise((resolve, reject) => this.pending.set(id, { resolve, reject }));
    this.ws.send(JSON.stringify({ id, method, params: params || {} }));
    return p;
  }

  async evaluate(expression) {
    const r = await this.send('Runtime.evaluate', {
      expression,
      returnByValue: true,
      awaitPromise: true,
      userGesture: false
    });
    if (r && r.exceptionDetails) {
      const d = r.exceptionDetails;
      const msg = (d.exception && (d.exception.description || d.exception.value)) || d.text || 'evaluate failed';
      throw new Error(String(msg).split('\n')[0]);
    }
    return r && r.result ? r.result.value : undefined;
  }

  close() {
    try { this.ws.close(); } catch { /* already closed */ }
  }
}

/* --------------------------------------------------------------- 主流程 */

async function main(argv) {
  const args = parseArgs(argv);
  if (args.help) {
    process.stdout.write(usage() + '\n');
    return 0;
  }

  /* auditDictSpecs 是 seedDictionary 铺好的那几份值文件，后面 real-data 检查要用。
     它必须**在调用之前**声明：let 在声明前引用是 ReferenceError（与 app.js 里 isDict
     那次同一个坑），整段 setup 会当场中断。 */
  let auditDictSpecs = [];
  const auditSlashFile = 'dictionaries/ui-audit-slash/values.txt';

  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'vhk-ui-audit-'));
  const dataDir = path.join(tmpDir, 'data');
  const profileDir = path.join(tmpDir, 'edge-profile');
  await fsp.mkdir(dataDir, { recursive: true });
  await fsp.mkdir(profileDir, { recursive: true });
  auditDictSpecs = await seedDictionary(dataDir);
    await seedKbEntries(dataDir);

  /* seedDictionary 往临时数据目录里铺一份字典（条目文件 + 值文件），返回条目的 id。
   *
   * 为什么要铺：值以 kb.db 为源（spec §3、D12），而"值显示出来了"是这一页唯一值得验的事。
   * 空库上只能验空状态，那验不出"读了文件却只显示了一个文件名"这个真实故障。
   *
   * 值文件里第 3 行重复一次（/admin），于是它的 hint_count=2、权重最高——排序检查因此有
   * 一个确定的期望值可看，而不是"随便什么顺序都算对"。 */
  async function seedKbEntries(dir) {
    /* 铺四条真条目：指纹库一条、漏洞库一条、对抗库**两条**（一条 active、一条 draft）。
     *
     * 为什么必须铺：字典库在 v4 之后**没有条目文件**（spec §17.5 J），如果其它几类也一条
     * 都没有，总览页的"各类计数 / 最近更新"就全是 0——那种页面上一个写错的数字和正确的
     * 0 长得一模一样，"总览有真实内容"这条检查等于没检查。
     *
     * 对抗库铺两条而不是一条，是因为这一类最要紧的性质**只在两条时才看得见**：草稿默认
     * 不进检索。只铺一条 draft，默认视图是空的，检查只能验"空页渲染正常"；有一条 active
     * 垫底，才能同时验"active 出现、draft 不出现"——那才是"未验证的手法不冒充已验证"。 */
    const entries = [
      {
        kind: 'fingerprint', slug: 'ui-audit-weblogic',
        header: {
          schema: 1, id: 'fingerprint/ui-audit-weblogic', kind: 'fingerprint',
          title: 'Oracle WebLogic Server', summary: '用 Server 响应头与 Console 标题识别 WebLogic。',
          product_id: 'oracle/weblogic', match: { headers: { Server: 'WebLogic' } },
          created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-20T10:00:00+08:00'
        },
        body: '# Oracle WebLogic Server\n'
      },
      {
        kind: 'vulnerability', slug: 'ui-audit-upload',
        header: {
          schema: 1, id: 'vulnerability/ui-audit-upload', kind: 'vulnerability',
          title: '任意文件上传（手法）', summary: '上传只读测试文件并访问它，用可回读的内容证明写入。',
          vuln_class: 'upload', created_at: '2026-11-20T10:00:00+08:00',
          updated_at: '2026-11-20T10:00:00+08:00'
        },
        body: '# 任意文件上传\n'
      },
      {
        kind: 'evasion', slug: 'ui-audit-waf-comment',
        header: {
          schema: 1, id: EVASION_ACTIVE_ID, kind: 'evasion',
          title: 'MySQL 版本注释吞 SQL 关键字',
          summary: '关键字被拦时，把它塞进版本条件注释里，而 WAF 的正则不解析注释语法。',
          status: 'active',
          applies_to: 'MySQL 5.7 词法',
          why_it_works: 'MySQL 会把 /*!50000x*/ 里的内容按版本条件执行，而过滤器的正则不解析注释语法。',
          created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-20T10:00:00+08:00'
        },
        body: '# 版本注释\n\n只在真实目标上确认过一次，写成 active。\n'
      },
      {
        kind: 'evasion', slug: 'ui-audit-waf-draft',
        header: {
          schema: 1, id: EVASION_DRAFT_ID, kind: 'evasion',
          title: '宝塔 WAF 用大小写混写绕关键字',
          summary: '从资料里抄的手法，还没在真实目标上试过。',
          status: 'draft',
          applies_to: '宝塔 WAF 3.x',
          why_it_works: 'WAF 的匹配是大小写敏感的，而 MySQL 的关键字不区分大小写。',
          created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-20T10:00:00+08:00'
        },
        body: '# 大小写混写\n\n草稿：还没验证。\n'
      }
    ];
    for (const e of entries) {
      const abs = path.join(dir, 'kb', 'entries', e.kind, e.slug + '.md');
      await fsp.mkdir(path.dirname(abs), { recursive: true });
      await fsp.writeFile(abs,
        '---json\n' + JSON.stringify(e.header, null, 2) + '\n---\n' + e.body, 'utf8');
    }
  }

async function seedDictionary(dir) {
    /* 铺**两份值文件**，而且让它们有共同的值。
     *
     * 为什么必须两份：单池（spec D13）唯一看得见的证据就是"同一个值被两份文件收录 → 重复=2"。
     * 第一份文件里 /admin 写了两遍，用来证明**文件内的重复不计数**（spec §17.5 N）；否则这个数
     * 会被旧实现算成 3。曾经只铺一份，于是"值表渲染对了"这条检查对单池/多池完全不敏感——
     * 数据模型改了、界面看不出任何区别，用户看到的就是"你说改了，我没看出变"。
     *
     * v4 起**不再铺字典条目**：字典库没有条目这一层（spec §17.5 J），值文件就是导入的输入。 */
    const specs = [
      {
        file: 'dictionaries/ui-audit-paths/values.txt',
        // 分类是封闭词表（spec §17.5 R），只能用那 8 个名字。
        // 这份带前导斜杠：导入时「接口路径」规则会把它们去掉，于是页面显示的是 admin 而不是
        // /admin —— 门禁因此同时验到了"规则在导入时生效"。
        categories: ['接口路径'],
        tags: ['可爆破'],
        // /admin 在这里写**两遍**：它只该被算作"本文件收录了它"一次。
        values: ['/admin', '/login', '/admin', '/backup', '/manage']
      },
      {
        file: 'dictionaries/ui-audit-shared/values.txt',
        // 与上一份共享 admin：单池之下它只有一行，收录 = 2。
        categories: ['凭据 · 密码'],
        tags: ['常见'],
        values: ['admin', '123456']
      }
    ];
    for (const spec of specs) {
      const abs = path.join(dir, 'kb', ...spec.file.split('/'));
      await fsp.mkdir(path.dirname(abs), { recursive: true });
      await fsp.writeFile(abs, spec.values.join('\n') + '\n', 'utf8');
    }
    // 专门给「路径类值去掉前导斜杠」这条规则用的一份：两条带斜杠、一条不带。
    // 不带分类导入它会让 /admin 留在池里，干扰上面那条「池里有几个值」的对账，
    // 所以它**只用于预览**，不导入。
    const slashAbs = path.join(dir, 'kb', 'dictionaries', 'ui-audit-slash', 'values.txt');
    await fsp.mkdir(path.dirname(slashAbs), { recursive: true });
    await fsp.writeFile(slashAbs, '/admin\n/api/users\nplain\n', 'utf8');
    return specs;
  }

  let server = null;
  let browser = null;
  let cdp = null;

  const cleanup = async () => {
    try { if (cdp) cdp.close(); } catch { /* ignore */ }
    if (browser) killTree(browser.pid);
    if (server) killTree(server.pid);
    await sleep(300);
    if (!args.keep) {
      try { await fsp.rm(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
    } else if (!args.quiet) {
      log('[ui-audit] temp dir kept: ' + tmpDir);
    }
  };

  try {
    /* ---- 1. 二进制 ---- */
    let binPath = args.bin ? path.resolve(args.bin) : path.join(tmpDir, process.platform === 'win32' ? 'vhk.exe' : 'vhk');
    if (!args.noBuild) {
      if (!which('go')) {
        log('[ui-audit] FAIL: `go` is not on PATH; cannot build the binary under test.');
        return 2;
      }
      if (args.verbose) log('[ui-audit] building ./cmd/vhk ...');
      const build = spawnSync('go', ['build', '-o', binPath, './cmd/vhk'], { cwd: ROOT, encoding: 'utf8' });
      if (build.status !== 0) {
        log('[ui-audit] FAIL: go build ./cmd/vhk');
        log(build.stdout || '');
        log(build.stderr || '');
        return 2;
      }
    } else if (!fs.existsSync(binPath)) {
      log('[ui-audit] FAIL: --no-build given but no binary at ' + binPath);
      return 2;
    }

    /* ---- 2. 服务 ---- */
    const port = args.port || (await freePort());
    const base = 'http://127.0.0.1:' + port;
    if (args.verbose) log('[ui-audit] starting ' + binPath + ' serve -addr 127.0.0.1:' + port);
    server = spawn(binPath, ['serve', '-addr', '127.0.0.1:' + port], {
      cwd: ROOT,
      env: { ...process.env, VHK_DATA_DIR: dataDir },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    const serverLog = [];
    server.stdout.on('data', (d) => { serverLog.push(String(d)); if (serverLog.length > 200) serverLog.shift(); });
    server.stderr.on('data', (d) => { serverLog.push(String(d)); if (serverLog.length > 200) serverLog.shift(); });

    try {
      await waitFor(async () => {
        const r = await fetch(base + '/', { signal: AbortSignal.timeout(1500) });
        return r.ok;
      }, { timeoutMs: 30000, label: 'vhk serve to answer on ' + base });
    } catch (e) {
      log('[ui-audit] FAIL: ' + e.message);
      log(serverLog.join(''));
      return 2;
    }

    /* ---- 3. 假数据 ---- */
    /* getJson 是 post 的读版：同样把"服务端拒绝"抛出，而不是悄悄返回 null——
     * 一个被吞掉的 500 会让上面的断言读成"没数据"，于是失败信息指向错误的层。 */
    const getJson = async (p) => {
      const r = await fetch(base + p);
      const text = await r.text();
      if (!r.ok) throw new Error(p + ' -> ' + r.status + ': ' + text.slice(0, 300));
      return text ? JSON.parse(text) : null;
    };
    const post = async (p, body) => {
      const r = await fetch(base + p, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body)
      });
      const text = await r.text();
      if (!r.ok) throw new Error(p + ' -> ' + r.status + ': ' + text.slice(0, 300));
      return text ? JSON.parse(text) : null;
    };
    const imported = [];
    for (const seed of SEED_IMPORTS) {
      imported.push(await post('/api/import', seed));
    }
    for (const rec of imported) {
      if (rec && rec.request_id) {
        await post('/api/analyze', { request_id: rec.request_id, analyzer: 'secret' });
      }
    }
    if (args.verbose) log('[ui-audit] seeded ' + imported.length + ' requests');

    /* 字典：条目文件与值文件是 seedDictionary 铺在磁盘上的，这里**真的导入一次**，于是
       kb.db 里有值。不导入的话 /kb/dictionary 的值表只能是空的，而"值显示了没有"正是
       这一页唯一值得验的事。导入失败是前置条件失败（不是可以跳过的警告）：那说明
       /api/kb/dict/* 这条链坏了，而这一页的检查会因此静默退化成"验空状态"。 */
    for (const spec of auditDictSpecs) {
      const preview = await post('/api/kb/dict/preview', { file: spec.file });
      if (!preview || preview.problem) {
        log('[ui-audit] FAIL: 字典预览失败（' + spec.file + '）：' + ((preview && preview.problem) || '无响应'));
        return 2;
      }
      const res = await post('/api/kb/dict/import', {
        file: spec.file,
        expected_values_sha256: preview.values_sha256,
        categories: spec.categories,
        tags: spec.tags
      });
      if (!res || !res.outcome || res.outcome.inserted !== preview.values) {
        log('[ui-audit] FAIL: 字典导入失败（' + spec.file + '）：' + JSON.stringify(res && res.outcome));
        return 2;
      }
      if (args.verbose) log('[ui-audit] seeded ' + spec.file + ' (' + res.outcome.inserted + ' values)');
    }

    /* 项目：种子数据落在默认项目里（不传 project 就是那条回退），项目内六页要按它的 id
       拼 URL。拿不到项目 id 是前置条件失败——没有项目就没有项目内六页可测。 */
    let projectId = 0;
    try {
      const r = await fetch(base + '/api/projects', { signal: AbortSignal.timeout(3000) });
      const body = await r.json();
      const items = (body && body.items) || [];
      const first = items.find((p) => p.request_count > 0) || items[0];
      projectId = first ? first.id : 0;
    } catch (e) {
      log('[ui-audit] FAIL: could not read /api/projects: ' + e.message);
      return 2;
    }
    if (!projectId) {
      log('[ui-audit] FAIL: /api/projects returned no project; the project pages cannot be measured');
      return 2;
    }
    const PAGES = buildPages(projectId);
    const projectRequests = '/p/' + projectId + '/requests';
    if (args.verbose) log('[ui-audit] project ' + projectId + ' measured at ' + projectRequests);

    /* 第二个项目（空的）：用来证明"另一个项目是空态"。
     *
     * 没有它，"项目隔离"这件事在界面上只被证明了一半——我们知道 A 的页面有数据，但不知道
     * B 的页面不会显示 A 的数据。这里建一个空项目，后面在同一台浏览器里打开它的请求记录页，
     * 断言表格里是空态那一行、且没有任何可点开的请求行。 */
    let emptyProjectId = 0;
    try {
      const created = await post('/api/projects', { name: '空项目 · ui-audit' });
      emptyProjectId = created && created.id ? created.id : 0;
    } catch {
      // 已经存在（同一个数据目录被复用时）：从列表里找一个没有请求的项目。
      try {
        const r = await fetch(base + '/api/projects');
        const body = await r.json();
        const empty = ((body && body.items) || []).find((p) => p.request_count === 0 && p.id !== projectId);
        emptyProjectId = empty ? empty.id : 0;
      } catch { emptyProjectId = 0; }
    }
    if (!emptyProjectId) {
      log('[ui-audit] FAIL: could not create or find a second (empty) project');
      return 2;
    }
    if (args.verbose) log('[ui-audit] empty project ' + emptyProjectId + ' for the isolation check');

    /* 背景列的门禁需要一个真的非空 notes：建一个带背景文字的种子项目（临时数据目录，
       审计结束随目录删除）。重复运行拿到 409 就复用已有那一行。 */
    let bgProjectId = 0;
    try {
      const created = await post('/api/projects', {
        name: '背景基准 · ui-audit',
        notes: '客户 A 的第二轮复测'
      });
      bgProjectId = created && created.id ? created.id : 0;
    } catch {
      try {
        const r = await fetch(base + '/api/projects');
        const body = await r.json();
        const found = ((body && body.items) || []).find((p) => p.name === '背景基准 · ui-audit');
        bgProjectId = found ? found.id : 0;
      } catch { bgProjectId = 0; }
    }
    if (args.verbose) log('[ui-audit] background project ' + bgProjectId + ' for the background-width check');

    /* ---- 4. 浏览器 ---- */
    const browserPath = findBrowser(args.browser);
    if (!browserPath) {
      log('[ui-audit] FAIL: no Edge/Chrome found. Pass --browser <path> or set EDGE_PATH.');
      return 2;
    }
    const cdpPort = args.cdpPort || (await freePort());
    browser = spawn(browserPath, [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-extensions',
      '--disable-background-networking',
      '--remote-debugging-port=' + cdpPort,
      '--user-data-dir=' + profileDir,
      '--window-size=' + VIEWPORT.width + ',' + VIEWPORT.height,
      'about:blank'
    ], { stdio: ['ignore', 'pipe', 'pipe'] });
    browser.stderr.on('data', () => { /* 浏览器日志对结论没用，吞掉 */ });

    let version = null;
    try {
      version = await waitFor(async () => {
        const r = await fetch('http://127.0.0.1:' + cdpPort + '/json/version', { signal: AbortSignal.timeout(1500) });
        return r.ok ? await r.json() : null;
      }, { timeoutMs: 30000, label: 'CDP endpoint on port ' + cdpPort });
    } catch (e) {
      log('[ui-audit] FAIL: ' + e.message);
      return 2;
    }

    let target = null;
    try {
      const r = await fetch('http://127.0.0.1:' + cdpPort + '/json/new?about%3Ablank', { method: 'PUT' });
      if (r.ok) target = await r.json();
    } catch { /* 退回到 /json/list */ }
    if (!target || !target.webSocketDebuggerUrl) {
      const list = await (await fetch('http://127.0.0.1:' + cdpPort + '/json/list')).json();
      target = (list || []).find((t) => t.type === 'page');
    }
    if (!target || !target.webSocketDebuggerUrl) {
      log('[ui-audit] FAIL: could not create a page target over CDP');
      return 2;
    }

    cdp = await Cdp.connect(target.webSocketDebuggerUrl);
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: VIEWPORT.width, height: VIEWPORT.height, deviceScaleFactor: 1, mobile: false
    });

    const probeSource = await fsp.readFile(PROBE_PATH, 'utf8');

    const runProbe = async (opts) => {
      const expr = probeSource + '\n;__vhkAudit(' + JSON.stringify(opts) + ')';
      return cdp.evaluate(expr);
    };

    const settle = async () => {
      await waitFor(async () => {
        const state = await cdp.evaluate('document.readyState');
        if (state !== 'complete') return false;
        const busy = await cdp.evaluate(
          '(() => { const s = document.querySelector(".statusline"); return !!(s && /加载中/.test(s.textContent)); })()'
        );
        return !busy;
      }, { timeoutMs: 20000, intervalMs: 200, label: 'page to finish loading' });
      await sleep(400); // 给过渡与布局一点收尾时间（不测动画，只是别在帧里量）
    };

    /* 窄屏详情抽屉：≤1180 藏掉右栏之后，点「详情」必须真的出现一个抽屉，
       遮罩/Esc 都能关，焦点回到触发行；1440 必须还是常驻右栏、无遮罩。
       这条检查直接量 getBoundingClientRect().width 与 computed visibility，
       不是看 CSS 里有没有那一行规则。 */
    const runNarrowDrawer = async () => {
      const widths = [
        { width: 1024, height: 900 },
        { width: 768, height: 900 },
        { width: 960, height: 900 },
        { width: 390, height: 844 }
      ];
      const results = [];
      const violations = [];
      for (const vp of widths) {
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: vp.width, height: vp.height, deviceScaleFactor: 1, mobile: false
        });
        await cdp.send('Page.navigate', { url: base + projectRequests });
        await settle();
        const r = await cdp.evaluate(`(async () => {
          const side = document.querySelector('.side.detail-drawer') || document.querySelector('.side');
          const row = document.querySelector('tbody tr.is-clickable');
          const btn = row && row.querySelector('button');
          if (!side || !row || !btn) return { ok: false, reason: 'missing side/row/detail button' };
          const before = {
            width: side.getBoundingClientRect().width,
            visibility: getComputedStyle(side).visibility,
            display: getComputedStyle(side).display
          };
          btn.click();
          await new Promise(r => setTimeout(r, 500));
          const scrim = document.querySelector('#drawer-scrim');
          const scs = scrim ? getComputedStyle(scrim) : null;
          const close = document.querySelector('#drawer-close');
          const after = {
            width: side.getBoundingClientRect().width,
            left: side.getBoundingClientRect().left,
            right: side.getBoundingClientRect().right,
            visibility: getComputedStyle(side).visibility,
            display: getComputedStyle(side).display,
            open: side.classList.contains('open'),
            viewport: innerWidth,
            scrimVisible: !!scrim && scs.display !== 'none' && scs.visibility !== 'hidden' && parseFloat(scs.opacity) > 0.5,
            closeVisible: !!close && getComputedStyle(close).display !== 'none'
          };
          const scrimEl = document.querySelector('#drawer-scrim');
          if (scrimEl) scrimEl.click();
          await new Promise(r => setTimeout(r, 350));
          const closedByScrim = !side.classList.contains('open') && getComputedStyle(side).visibility === 'hidden';
          const focusByScrim = document.activeElement === btn || row.contains(document.activeElement);
          btn.click();
          await new Promise(r => setTimeout(r, 350));
          document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
          await new Promise(r => setTimeout(r, 350));
          const closedByEsc = !side.classList.contains('open') && getComputedStyle(side).visibility === 'hidden';
          const focusByEsc = document.activeElement === btn || row.contains(document.activeElement);
          btn.click();
          await new Promise(r => setTimeout(r, 350));
          const closeEl = document.querySelector('#drawer-close');
          if (closeEl) closeEl.click();
          await new Promise(r => setTimeout(r, 350));
          const closedByButton = !side.classList.contains('open') && getComputedStyle(side).visibility === 'hidden';
          const focusByButton = document.activeElement === btn || row.contains(document.activeElement);
          return { before, after, closedByScrim, focusByScrim, closedByEsc, focusByEsc, closedByButton, focusByButton };
        })()`);
        const want = Math.min(420, Math.floor(vp.width * 0.92));
        const ok = !!r && !!r.after &&
          r.after.width > 0 && r.after.visibility !== 'hidden' &&
          r.after.open && r.after.scrimVisible && r.after.closeVisible &&
          r.closedByScrim && r.focusByScrim && r.closedByEsc && r.focusByEsc &&
          r.closedByButton && r.focusByButton &&
          Math.abs(r.after.width - want) <= 2;
        results.push({ viewportWidth: vp.width, height: vp.height, want, ok, ...r });
        if (!ok) {
          violations.push({
            type: 'narrow-drawer',
            page: 'requests',
            state: 'narrow-' + vp.width,
            selector: '.side.detail-drawer',
            text: JSON.stringify(r)
          });
        }
      }

      // 1440：必须回到常驻右栏、无遮罩、无关闭按钮
      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width: VIEWPORT.width, height: VIEWPORT.height, deviceScaleFactor: 1, mobile: false
      });
      await cdp.send('Page.navigate', { url: base + projectRequests });
      await settle();
      const wide = await cdp.evaluate(`(() => {
        const side = document.querySelector('.side.detail-drawer') || document.querySelector('.side');
        const scrim = document.querySelector('#drawer-scrim');
        const close = document.querySelector('#drawer-close');
        if (!side) return { ok: false, reason: 'missing side' };
        const cs = getComputedStyle(side);
        const scs = scrim ? getComputedStyle(scrim) : null;
        return {
          width: side.getBoundingClientRect().width,
          visibility: cs.visibility,
          position: cs.position,
          display: cs.display,
          open: side.classList.contains('open'),
          scrimVisible: !!scrim && scs.display !== 'none' && scs.visibility !== 'hidden' && parseFloat(scs.opacity) > 0.5,
          closeVisible: !!close && getComputedStyle(close).display !== 'none'
        };
      })()`);
      const wideOk = !!wide && wide.width > 0 && wide.visibility !== 'hidden' &&
        wide.position !== 'fixed' && !wide.open && !wide.scrimVisible && !wide.closeVisible;
      results.push({ viewportWidth: VIEWPORT.width, height: VIEWPORT.height, wide: true, ok: wideOk, ...wide });
      if (!wideOk) {
        violations.push({
          type: 'narrow-drawer',
          page: 'requests',
          state: 'wide-1440',
          selector: '.side',
          text: JSON.stringify(wide)
        });
      }
      return { results, violations };
    };

    /* ---- 5.55 大屏纵向填充：2560×1528 / 1920×1080，量两样 ----
     *
     * 上一版只量"最后一个子元素"，那会自欺：一个被 flex 拉高的包裹层当然贴到底，但里面
     * 的文字仍然全在顶部。这里同时量：
     *   - lastTextGap：最后一处**直接带文字**的可见元素到视口底的距离（报告项，不硬断言；
     *     数据页和空页天然不同）；
     *   - lowestPanelGap：最低的**有边框或非页面底色**的面板到视口底的距离（硬断言 ≤60）。
     * 三列（rail / main / side）分别量；任意一列的 lowestPanelGap 超过 60 就是 vertical-fill。
     *
     * 只测 2560×1528 与 1920×1080；1440×900 的密度已经过。页面清单复用 PAGES（含两种 404）。 */
    const runVerticalFill = async () => {
      const viewports = [
        { width: 2560, height: 1528 },
        { width: 1920, height: 1080 }
      ];
      const results = [];
      const violations = [];
      const measure = `(() => {
        const vis = (el) => {
          const cs = getComputedStyle(el);
          const r = el.getBoundingClientRect();
          return cs.display !== 'none' && cs.visibility !== 'hidden' && r.width > 0 && r.height > 0;
        };
        const hasDirectText = (el) => {
          for (const n of el.childNodes) {
            if (n.nodeType === 3 && n.nodeValue && n.nodeValue.trim() !== '') return true;
          }
          return false;
        };
        const hasPanelLook = (el) => {
          const cs = getComputedStyle(el);
          const border = ['borderTopWidth', 'borderRightWidth', 'borderBottomWidth', 'borderLeftWidth']
            .map((k) => parseFloat(cs[k]) || 0).some((w) => w > 0);
          const m = /rgba?\\(([^)]+)\\)/.exec(cs.backgroundColor || '');
          let alpha = 0;
          if (m) {
            const parts = m[1].split(',').map((s) => parseFloat(s));
            alpha = parts.length > 3 ? parts[3] : 1;
          }
          return border || alpha > 0.01;
        };
        const column = (root) => {
          if (!root) return { lastText: null, panel: null };
          let lastText = null;
          let panel = null;
          for (const el of root.querySelectorAll('*')) {
            if (el.tagName === 'SCRIPT' || el.tagName === 'STYLE') continue;
            if (!vis(el)) continue;
            const r = el.getBoundingClientRect();
            if (hasDirectText(el)) {
              const item = {
                bottom: Math.round(r.bottom * 10) / 10,
                tag: el.tagName.toLowerCase(),
                cls: String(el.className || '').slice(0, 80),
                text: el.textContent.replace(/\\s+/g, ' ').trim().slice(0, 40)
              };
              if (!lastText || item.bottom > lastText.bottom) lastText = item;
            }
            if (hasPanelLook(el)) {
              const item = {
                bottom: Math.round(r.bottom * 10) / 10,
                tag: el.tagName.toLowerCase(),
                cls: String(el.className || '').slice(0, 80),
                bg: getComputedStyle(el).backgroundColor
              };
              if (!panel || item.bottom > panel.bottom) panel = item;
            }
          }
          return { lastText, panel };
        };
        const main = document.querySelector('.main');
        const rail = document.querySelector('.rail');
        const side = document.querySelector('.side');
        // 隐藏的列不参与度量（字典库把全局抽屉收起来了，那一列就不存在）。
        // 量一个 display:none 的列只会得到"整屏空白"，然后在正确的页面上报红。
        const visible = (n) => !!n && n.offsetWidth > 0 && getComputedStyle(n).display !== 'none';
        return {
          innerHeight: window.innerHeight,
          main: visible(main) ? column(main) : null,
          rail: visible(rail) ? column(rail) : null,
          side: visible(side) ? column(side) : null
        };
      })()`;

      for (const vp of viewports) {
        await cdp.send('Emulation.setDeviceMetricsOverride', {
          width: vp.width, height: vp.height, deviceScaleFactor: 1, mobile: false
        });
        for (const page of PAGES) {
          const state = page.states ? page.states[0] : { name: 'default' };
          if (args.verbose) log('[ui-audit] vertical ' + vp.width + ' ' + page.key);
          await cdp.send('Page.navigate', { url: base + page.path });
          await settle();
          // 量之前等**页面把内容画完**，而不是量第一次落到的画面。
          //
          // kb 总览的卡片/最近更新由 bootKb 异步渲染（先 fetch summary、再 fetch entries）。
          // settle 只等到网络闲与一帧，期间数据可能刚好还没画上去——那一瞬间主栏只有标题，
          // 面板底边停在 86px，于是被量成「空了 1442px」。**这是量具的竞态，不是布局缺陷**：
          // 实测同一份数据 5 次里 1 次偶发，且失败与通过两次的 realData 完全一致（共 2 条、6 张卡）。
          // 门禁若因此报红，只会训练人忽略红灯。
          if (page.ready) {
            await waitFor(async () => {
              const v = await cdp.evaluate('(' + page.ready.toString() + ')()');
              return v === true ? v : null;
            }, { label: 'vertical: ' + page.key + ' ready', timeoutMs: 15000 });
          }
          // 再等两帧，让上一步触发的重排落到最终位置（量的是最终布局，不是中间帧）。
          await cdp.evaluate(`new Promise((r) => requestAnimationFrame(
            () => requestAnimationFrame(r)))`);
          const got = await cdp.evaluate(measure);
          if (!got) throw new Error('vertical-fill measurement returned nothing on ' + page.key);
          // 隐藏的列（measure 里返回 null）不参与度量：字典库把全局抽屉收起来了，
          // 那一列不存在，量它只会得到"整屏空白"然后在一个正确的页面上报红。
          const cols = ['main', 'rail', 'side'].filter((key) => got[key]).map((key) => {
            const col = got[key] || {};
            const lastTextBottom = col.lastText ? col.lastText.bottom : 0;
            const panelBottom = col.panel ? col.panel.bottom : 0;
            return {
              key,
              lastTextGap: Math.round((got.innerHeight - lastTextBottom) * 10) / 10,
              lowestPanelGap: Math.round((got.innerHeight - panelBottom) * 10) / 10,
              lastText: col.lastText,
              panel: col.panel
            };
          });
          const worstPanel = cols.reduce((a, b) => (a.lowestPanelGap >= b.lowestPanelGap ? a : b), cols[0]);
          const worstText = cols.reduce((a, b) => (a.lastTextGap >= b.lastTextGap ? a : b), cols[0]);
          const ok = worstPanel.lowestPanelGap <= THRESHOLDS.panelFillGap;
          results.push({
            viewport: vp.width + 'x' + vp.height,
            page: page.key,
            state: state.name,
            innerHeight: got.innerHeight,
            columns: cols,
            lowestPanelGap: worstPanel.lowestPanelGap,
            lowestPanelColumn: worstPanel.key,
            lastTextGap: worstText.lastTextGap,
            lastTextColumn: worstText.key,
            ok
          });
          if (!ok) {
            violations.push({
              type: 'vertical-fill',
              page: page.key,
              state: 'vertical-' + vp.width,
              selector: '.' + worstPanel.key,
              gap: worstPanel.lowestPanelGap,
              need: THRESHOLDS.panelFillGap,
              text: JSON.stringify({
                viewport: vp.width + 'x' + vp.height,
                lowestPanelGap: worstPanel.lowestPanelGap,
                lowestPanelColumn: worstPanel.key,
                lastTextGap: worstText.lastTextGap,
                lastTextColumn: worstText.key,
                columns: cols
              })
            });
          }
        }
      }

      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width: VIEWPORT.width, height: VIEWPORT.height, deviceScaleFactor: 1, mobile: false
      });
      return { results, violations };
    };

    /* ---- 5.6 空态页的"真数据"：不是看页面有没有字，而是看那几栏里是不是协议/库里的真值 ----
     *
     * 模型页中间栏必须是 capability.Tools() 的五个工具名；右边必须是 schema 里真实的
     * model_config / model_audit 状态（不在 schema → 0 行 + 未建）；KB/插件各查各的真实表；
     * 左栏底栏的 schema / 构建 / 数据目录 / 计数必须真的填上。写错一个工具名（例如把点写成
     * 下划线）或把 0 行写成"0 条记录"的假数据，这里会红。 */
    const runRealData = async () => {
      const violations = [];
      const results = [];
      const visit = async (path) => {
        await cdp.send('Page.navigate', { url: base + path });
        await settle();
      };
      const add = (page, ok, got) => {
        results.push({ page, ok, ...got });
        if (!ok) {
          violations.push({ type: 'real-data', page, state: 'default', selector: 'textContent', text: JSON.stringify(got) });
        }
      };
      const text = (sel) => `(() => { const n = document.querySelector(${JSON.stringify(sel)}); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; })()`;

      await visit('/models');
      const models = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          tools: [...document.querySelectorAll('#model-tools .tool .nm')].map((n) => n.textContent.trim()),
          tables: t('#model-tables'),
          schema: t('#model-schema'),
          footer: { schema: t('#rf-schema'), version: t('#rf-version'), data: t('#rf-data'), tools: t('#rf-tools'), projects: t('#rf-projects') }
        };
      })()`);
      const modelsToolsOk = !!models && models.tools.length === MCP_TOOL_NAMES.length
        && MCP_TOOL_NAMES.every((n) => models.tools.includes(n));
      add('models', !!(modelsToolsOk && /model_config/.test(models.tables) && /model_audit/.test(models.tables)
        && /未建/.test(models.tables) && /^v2$/.test(models.schema)),
      models ? { tools: models.tools, tables: models.tables, schema: models.schema } : {});
      add('models-rail-foot', !!(models && /^v2$/.test(models.footer.schema)
        && models.footer.version === '0.1.0-m1' && models.footer.data !== '' && models.footer.data.indexOf('—') !== 0
        && /MCP/.test(models.footer.tools) && /^[0-9]+$/.test(models.footer.projects)),
      models ? models.footer : {});

      /* 模型管理是**四个分区**：/models 总览四段都画，/models/<段> 只看一段。
       *
       * 判据是三件事，全都能被"少一段/多一段/名字改了"打破：
       *   - 总览上四段都可见，且左栏二级目录四项的 href 与名字与表一致；
       *   - 进到某一分区时，只有那一段可见，其余三段 hidden；
       *   - 每一段都有一条 foot-note（"缺什么"），而不是一句空话。 */
      const MODEL_SECTION_IDS = MODEL_SECTIONS.map(([id]) => id);
      const sectionState = async () => cdp.evaluate(`(() => {
        const subs = [...document.querySelectorAll('.rail .sub-list a')].map((a) => ({
          href: a.getAttribute('href'), text: a.textContent.replace(/\\s+/g, ' ').trim()
        }));
        const secs = {};
        for (const id of ${JSON.stringify(MODEL_SECTION_IDS)}) {
          const n = document.querySelector('#model-sec-' + id);
          secs[id] = n ? n.hidden : null;
        }
        const notes = {};
        for (const id of ${JSON.stringify(MODEL_SECTION_IDS)}) {
          const n = document.querySelector('#model-sec-' + id + ' .foot-note');
          notes[id] = n ? n.textContent.replace(/\\s+/g, ' ').trim() : '';
        }
        const title = document.querySelector('#model-title');
        return { subs, secs, notes, title: title ? title.textContent.trim() : '' };
      })()`);
      const modelOverview = await sectionState();
      const modelSubsOk = !!modelOverview && modelOverview.subs.length === MODEL_SECTIONS.length
        && MODEL_SECTIONS.every(([id, label], i) => modelOverview.subs[i].href === '/models/' + id
          && modelOverview.subs[i].text === label);
      const modelAllShownOk = !!modelOverview
        && MODEL_SECTION_IDS.every((id) => modelOverview.secs[id] === false);
      await visit('/models/skills');
      const modelOne = await sectionState();
      const modelOneShownOk = !!modelOne
        && MODEL_SECTION_IDS.every((id) => modelOne.secs[id] === (id !== 'skills'))
        && modelOne.title === 'Skills 管理';
      const modelNotesOk = !!modelOverview
        && MODEL_SECTION_IDS.every((id) => (modelOverview.notes[id] || '').length >= 8);
      add('models-sections', !!(modelSubsOk && modelAllShownOk && modelOneShownOk && modelNotesOk),
        modelOverview ? { subs: modelOverview.subs.map((x) => x.text), secs: modelOverview.secs, title: modelOne ? modelOne.title : '' } : {});

      /* 知识中心已从"诚实空态"变成真页面：这里查的是**五类书架与真数据**。
       * 判据全部来自接口/bootKb 的真实行为：
       *   - 六个页签（全部 + 五类）都在，且计数来自 summary.counts；
       *   - 列表行数 = 接口 matched，且每行都有 kind_label 与 id；
       *   - 状态行是"显示 N / 共 M"，不是把 len(items) 当总数；
       *   - 坏文件块与知识目录来自接口，不是写死的文案。 */
      /* 知识中心 /kb 是总览：六个书架各一张卡 + 最近更新一条。判据全部来自接口：
       *   - 左栏二级目录有五项，计数与 /api/kb/summary 的 counts 一致；
       *   - 五张卡按 KB_SHELVES 的顺序、每张既有名字也有条数，href 指向各自的库；
       *   - 最近更新 6 行（或全库不足 6 条时等于条数），按更新时间倒序；
       *   - 总览页上没有列表、没有搜索框、没有详情抽屉（那是书架页的东西）。 */
      await visit('/kb');
      // bootKb 是 async：先拉 /api/kb/summary 与 /api/kb/entries，再渲染。visit 只等到页面
      // settle，于是偶尔读到初始的「共 — 条」与 0 张卡——**这是门禁自己的竞态，不是产品
      // 缺陷**（实测连跑 7 次里 2 次；页面上就是数据没回来）。等它画出真数字再量，
      // 否则这种红会训练人忽略红灯。
      await waitFor(async () => {
        const v = await cdp.evaluate(`(() => {
          const n = document.querySelector('#kb-count');
          return n ? n.textContent : '';
        })()`);
        const t = String(v || '').replace(/\s+/g, ' ').trim();
        return /^共 \d+ 条$/.test(t) ? t : null;
      }, { label: 'kb overview renders a real count', timeoutMs: 15000 });
      const kb = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        const subs = [...document.querySelectorAll('.rail .sub-list a')].map((a) => ({
          href: a.getAttribute('href'), text: a.textContent.replace(/\\s+/g, ' ').trim()
        }));
        const cards = [...document.querySelectorAll('#kb-cards .kb-card')].map((a) => ({
          href: a.getAttribute('href'),
          name: (a.querySelector('.kb-card-name') || {}).textContent || '',
          n: (a.querySelector('.kb-card-n') || {}).textContent || ''
        }));
        // 只数**数据行**（有链接的那些）：库里一条都没有时，表格里是一行空态说明，
        // 它不是"第 1 条最近更新"。
        const recent = [...document.querySelectorAll('#kb-recent-rows a')].map((a) => {
          const tr = a.closest('tr');
          return { when: tr && tr.children[2] ? tr.children[2].textContent.trim() : '', href: a.getAttribute('href') };
        });
        return {
          subs, cards, recent,
          count: t('#kb-count'),
          note: t('#kb-overview-note'),
          problems: t('#kb-problems-overview'),
          sideTitle: t('#kb-side-title'),
          sideKV: document.querySelectorAll('#kb-detail-body dt').length,
          listHidden: document.querySelector('#kb-list') ? document.querySelector('#kb-list').hidden : null,
          searchHidden: document.querySelector('#kb-search') ? document.querySelector('#kb-search').hidden : null
        };
      })()`);
      const kbApi = await (await fetch(base + '/api/kb/entries?include_draft=1&include_old=1', { headers: { accept: 'application/json' } })).json();
      const kbSummary = await (await fetch(base + '/api/kb/summary', { headers: { accept: 'application/json' } })).json();
      const kbKinds = ['dictionary', 'fingerprint', 'vulnerability', 'evasion', 'playbook'];
      /* 左栏六个数：五个书架数**条目**，字典库数**值池**。
       *
       * 字典库没有条目（spec §17.5 J），拿 counts.dictionary 去比会永远得到 "字典库0"，
       * 而用户看到的那一项其实是池里有多少个值。 */
      const kbShelfNavCount = (k) => (k === 'dictionary'
        ? String(kbSummary.dictionary_values || 0)
        : String((kbSummary.counts && kbSummary.counts[k]) || 0));
      const kbSubsOk = !!kb && kb.subs.length === 5
        && kbKinds.every((k, i) => kb.subs[i].href === '/kb/' + k
          && kb.subs[i].text === kbShelfLabel(k) + kbShelfNavCount(k));
      // 总览不能是"全 0 也算过"：至少有一条真实条目、池里至少有一个值。
      const kbHasDataOk = (kbSummary.total || 0) > 0 && (kbSummary.dictionary_values || 0) > 0;
      const kbCardsOk = !!kb && kb.cards.length === 5
        && kbKinds.every((k, i) => kb.cards[i].href === '/kb/' + k
          && kb.cards[i].name === kbShelfLabel(k) && kb.cards[i].n !== '');
      const kbRecentOk = !!kb && kb.recent.length === Math.min(kbApi.items.length, 6)
        && kb.recent.every((r, i) => i === 0 || r.when <= kb.recent[i - 1].when)
        && kb.recent.every((r) => /^\/kb\//.test(r.href));
      // 总览页没有列表与搜索框（那是书架页的东西），但右栏**要在**：它显示"知识库状态"
      // （根目录、扫描时刻、五类计数、坏文件数）。把它藏掉会让三栏塌成两栏。
      const kbOverviewOk = !!kb && kb.listHidden === true && kb.searchHidden === true
        && kb.sideTitle === '知识库状态' && kb.sideKV >= 9;
      const kbCountOk = !!kb && kb.count === ('共 ' + kbSummary.total + ' 条');
      add('kb', !!(kbSubsOk && kbCardsOk && kbRecentOk && kbOverviewOk && kbCountOk && kbHasDataOk),
        kb ? { subs: kb.subs.map((x) => x.text), cards: kb.cards.length, recent: kb.recent.length, count: kb.count } : {});

      /* 书架页 /kb/vulnerability：表格行必须与接口逐行一致，状态行写"本库"的条数，
       * 左栏那一项是当前项。 */
      await visit('/kb/vulnerability');
      const kbShelf = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          title: t('#kb-title'),
          rows: [...document.querySelectorAll('#kb-rows tr[data-id]')].map((tr) => tr.getAttribute('data-id')),
          statusline: t('#kb-statusline'),
          current: [...document.querySelectorAll('.rail .sub-list a[aria-current="page"]')].map((a) => a.getAttribute('href')),
          listHidden: document.querySelector('#kb-list').hidden,
          drawer: document.querySelectorAll('#kb-drawer .detail-empty').length
        };
      })()`);
      const kbShelfApi = await (await fetch(base + '/api/kb/entries?kind=vulnerability', { headers: { accept: 'application/json' } })).json();
      const kbShelfRowsOk = !!kbShelf && kbShelf.rows.length === kbShelfApi.items.length
        && kbShelf.rows.every((id, i) => id === kbShelfApi.items[i].id);
      const kbShelfTotal = (kbSummary.counts && kbSummary.counts.vulnerability) || 0;
      const kbShelfStatusOk = !!kbShelf && kbShelf.statusline.indexOf('显示 ' + kbShelfApi.items.length + ' / 共 ' + kbShelfTotal + ' 条') === 0;
      const kbShelfNavOk = !!kbShelf && kbShelf.current.length === 1 && kbShelf.current[0] === '/kb/vulnerability';
      const kbShelfModeOk = !!kbShelf && kbShelf.listHidden === false && kbShelf.title === '漏洞库';
      add('kb-shelf', !!(kbShelfRowsOk && kbShelfStatusOk && kbShelfNavOk && kbShelfModeOk),
        kbShelf ? { rows: kbShelf.rows.length, api: kbShelfApi.items.length, statusline: kbShelf.statusline, current: kbShelf.current } : {});

      /* 对抗库 /kb/evasion：它是**第一个靠必填字段成立的书架**，验的是两条东西——
       *
       *   ① 两个必填字段真的被当成中文标签显示（`applies_to` 这种英文 key 摆在抽屉里，
       *      等于这一页只是个空壳）；
       *   ② **草稿默认不进检索**。这是这一类最要紧的安全性质：一条没在真实目标上验证过的
       *      对抗手法，不能长得像已验证的。所以先看默认视图（只该有 active），再把状态
       *      切到"全部状态"看 draft 出场且带「草稿」。两步都要，只验一半等于没验。
       *
       * 数据来自 seedKbEntries 铺的两条（一条 active、一条 draft）。 */
      await visit('/kb/evasion');
      const kbEvasionDefault = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          title: t('#kb-title'),
          rows: [...document.querySelectorAll('#kb-rows tr[data-id]')].map((tr) => tr.getAttribute('data-id'))
        };
      })()`);
      const kbEvasionDefaultOk = !!kbEvasionDefault
        && kbEvasionDefault.title === '对抗库'
        && kbEvasionDefault.rows.indexOf(EVASION_ACTIVE_ID) >= 0
        && kbEvasionDefault.rows.indexOf(EVASION_DRAFT_ID) < 0;

      await cdp.evaluate(`(async () => {
        const sel = document.querySelector('#kb-status');
        if (sel) { sel.value = 'all'; sel.dispatchEvent(new Event('change', { bubbles: true })); }
        for (let i = 0; i < 60; i++) {
          if (document.querySelectorAll('#kb-rows tr[data-id]').length >= 2) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        return true;
      })()`);
      const kbEvasionAll = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          rows: [...document.querySelectorAll('#kb-rows tr[data-id]')].map((tr) => tr.getAttribute('data-id')),
          table: t('#kb-rows')
        };
      })()`);
      const kbEvasionDraftOk = !!kbEvasionAll && kbEvasionAll.rows.indexOf(EVASION_DRAFT_ID) >= 0;

      // 抽屉里两个字段的中文标签（在"全部状态"下点开那条 active 的）。
      await cdp.evaluate(`(async () => {
        const tr = document.querySelector('#kb-rows tr[data-id="' + ${JSON.stringify(EVASION_ACTIVE_ID)} + '"]');
        if (tr && tr.click) tr.click();
        for (let i = 0; i < 60; i++) {
          if (document.querySelectorAll('#kb-detail-body dt').length > 0) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        return true;
      })()`);
      const kbEvasionDrawer = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          labels: [...document.querySelectorAll('#kb-detail-body dt')].map((d) => d.textContent.replace(/\\s+/g, ' ').trim()),
          body: t('#kb-detail-body')
        };
      })()`);
      const kbEvasionLabelsOk = !!kbEvasionDrawer
        && kbEvasionDrawer.labels.indexOf('什么在拦我') >= 0
        && kbEvasionDrawer.labels.indexOf('为什么能过去') >= 0
        && kbEvasionDrawer.labels.indexOf('applies_to') < 0
        && kbEvasionDrawer.body.indexOf('why_it_works') < 0;

      add('kb-evasion', !!(kbEvasionDefaultOk && kbEvasionDraftOk && kbEvasionLabelsOk),
        { default: kbEvasionDefault, all: kbEvasionAll, labels: kbEvasionDrawer && kbEvasionDrawer.labels });

      /* 字典书架 /kb/dictionary：它是唯一有第二层的书架——上面是"有哪些字典"，
       * 下面是"这份字典里有哪些值"。值不在文件里（kb.db 是值的源），所以这一页必须验
       * "值真的显示出来了"，而不只是"框架渲染了"。
       *
       * 这里能抓到的典型故障：值表是空的（只显示了一份文件指针）、排序与接口不一致、
       * 默认没选中任何字典（值面板永远空着）。 */
      await visit('/kb/dictionary');
      // 首屏是「概览」（2026-11-22 合并布局），而下面这些探针量的是词条表。
      // 先把它切出来并等渲染完，否则 rows=0 / mode=false / pool=false 全是假红。
      await cdp.evaluate(`(async () => {
        const b = document.querySelector('[data-dict-tab="values"]');
        if (b && b.click) b.click();
        for (let i = 0; i < 60; i++) {
          if (document.querySelectorAll('#kb-value-rows tr[data-value-id]').length > 0) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        return true;
      })()`);

      // 等值表的工具栏与表格都真的可见。页签装配里那次显隐纠正（normalizeMode）是异步链
      // 的最后一环；只等「行出现」会偶尔读到它还没跑的那一帧——实测 5 次里 1 次，
      // 表现为 mode=false（#kb-dict-bar 还是初始的 hidden=true），页面本身完全正确。
      // 这种红属于量具竞态，会训练人忽略红灯。
      await waitFor(async () => {
        const v = await cdp.evaluate(`(() => {
          const bar = document.querySelector('#kb-dict-bar');
          const panel = document.querySelector('#kb-values-panel');
          if (!bar || !panel) return false;
          return !bar.hidden && !panel.hidden;
        })()`);
        return v === true ? v : null;
      }, { label: 'kb dictionary toolbar visible', timeoutMs: 10000 });

      const kbDict = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        const q = (sel) => document.querySelector(sel);
        return {
          dictBarHidden: q('#kb-dict-bar').hidden,
          valuesPanelHidden: q('#kb-values-panel').hidden,
          // 字典库**没有条目表**（spec §17.5 J）：这张表必须藏着，否则页面上会多一张空表。
          listHidden: q('#kb-list').hidden,
          // 状态筛选是条目字段，字典库没有它，所以它也必须藏着。
          statusHidden: q('#kb-status').hidden,
          searchPlaceholder: q('#kb-search') ? q('#kb-search').placeholder : '',
          // 分类必须是**勾选**而不是输入框（封闭词表，spec §17.5 R）。
          // 一个自由输入的框会让拼错的分类名在下一次导入时才被拒绝，而"可选项"与"合法项"
          // 是同一件事才是封闭词表的意义。这里直接把对话框打开数勾选框。
          importCatBoxes: (function () {
            // 导入按钮 2026-11-22 搬到了标题行（id 改成 kb-value-import-top）。
            // 不跟着改，这里会拿到 null、对话框没打开，然后返回 -1（"还允许自由输入"）——
            // 一个看起来像"分类词表退化了"的假红。
            const open = q('#kb-value-import-top') || q('#kb-value-import');
            if (!open) return -1;
            open.click();                      // 先点，对话框此刻才被创建
            const dlg = q('#kb-import-modal'); // 点完之后再取，否则永远是 null
            if (!dlg) return -2;
            const boxes = dlg.querySelectorAll('#kb-import-category input[type=checkbox]').length;
            const text = dlg.querySelectorAll('#kb-import-category input[type=text]').length;
            const cancel = dlg.querySelector('.modal-cancel') || dlg.querySelector('button');
            if (cancel) cancel.click();
            // 有文本框 = 还允许自由输入，直接判失败（-1），不管勾选框有几个。
            return text > 0 ? -1 : boxes;
          })(),
          valueRows: [...document.querySelectorAll('#kb-value-rows tr[data-value-id]')].map((tr) => ({
            id: Number(tr.getAttribute('data-value-id')),
            // 2026-11-22 起第 0 格是勾选框（数值多选列），所以值从第 1 格开始。
            // 不留这条注释的话，下一个人看到"值全是空的"会去改产品。
            value: tr.children[1].textContent,
            weight: tr.children[2].textContent,
            // 第三列是"重复" = 被几个值文件收录。单池唯一看得见的证据就在这一列上。
            // （2026-11-21 起原来单独的"收录"列已并入这一列，spec §17.5 N。）
            sources: tr.children[3].textContent
          })),
          headers: [...document.querySelectorAll('#kb-values-panel thead th')].map((th) => th.textContent.trim()),
          valueStatus: t('#kb-value-statusline'),
          state: t('#kb-value-state'),
           // 2026-11-22 起字典库的详情是**弹窗**（原右栏已删）：表格拿回全部宽度，
           // 详情由操作列的「查看」打开。开/关行为由下面的 kbDictDetailDlg 交互探针验。
          drawerEmpty: t('#kb-drawer .detail-empty')
        };
      })()`);

      // 首屏就是整个池（不再有"选中某份字典"这一步），所以按**全池**对账。
      const kbDictApi = await (await fetch(base + '/api/kb/values?sort=weight&limit=50',
        { headers: { accept: 'application/json' } })).json();
      // 值表的行必须与接口给的值逐行一致（顺序也要一致：排序是这一页的核心功能之一）。
      // 种子数据保证了这里一定有值，所以"行数为 0"是失败而不是"空库的合理结果"。
      const kbDictRowsOk = Array.isArray(kbDictApi.items) && kbDictApi.items.length > 0
        && kbDict.valueRows.length === kbDictApi.items.length
        && kbDict.valueRows.every((r, i) => r.id === kbDictApi.items[i].id
          && r.value === String(kbDictApi.items[i].value));
      const kbDictCountOk = kbDict.valueStatus.indexOf('全份 ' + kbDictApi.all_values) >= 0;
      // 值条显示、值面板显示、条目表藏起来、状态筛选藏起来、搜索框搜的是"值"。
      const kbDictModeOk = !!kbDict && kbDict.dictBarHidden === false
        && kbDict.valuesPanelHidden === false && kbDict.listHidden === true
        && kbDict.statusHidden === true;
      const kbDictSearchOk = !!kbDict && kbDict.searchPlaceholder.indexOf('搜值') >= 0;
      /* 单池必须**看得出来**：两份值文件共享 /admin，所以 /admin 的"收录"必须是 2。
       *
       * 这条守的是"数据模型改对了、界面看不出变化"——一个真实发生过的事故：模型换成单池、
       * 页面也加了收录列，但浏览器缓存着旧 JS，用户看到的就是"你说改了，我没看出变"。
       * 只比对"行数与接口一致"抓不到它：那一条在多池模型下同样成立。 */
      /* 共享值现在是 `admin` 而不是 `/admin`：接口路径类的值在导入时被去掉了前导斜杠。
       *
       * 这条顺带守住一个复合事实：规则真的在**导入路径**上生效了（否则行里还是 /admin），
       * 且单池真的把两份文件里的同一个词合成了一行（收录 = 2）。用 `/admin` 找会让这条检查
       * 在规则失效时依然"找不到"而变红——但红的原因说不清是规则还是单池。所以两件事分开：
       * 下面 kbSlashApiOk 单独验规则，这里只验单池。 */
      const kbDictShared = kbDict && kbDict.valueRows.find((r) => r.value === 'admin');
      const kbDictPoolOk = !!kbDictShared && kbDictShared.sources === '2';
      /* 右栏空态在字典书架上必须说"点一个值"，不能说"选一条知识"——后者对字典库是错话
       * （它没有条目）。这句话在首屏就会显示，所以它会出现在每一张截图里。 */
      /* 详情弹窗：**点「查看」必须真的打开，Esc 必须真的关**。
       *
       * 只断言 #kb-word-dlg 存在是不够的——一个永远打不开的弹窗同样"存在"。
       * 上一版右栏就是这么守的（量 #kb-word-detail 在不在），它只能说明元素没被删，
       * 无法发现"点了没反应"。改成真点一次之后，这条断言才是一个可以被打破的检查。 */
      const kbDictDetailDlg = await cdp.evaluate(`(async () => {
        const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
        const dlg = document.getElementById('kb-word-dlg');
        const row = document.querySelector('#kb-value-rows tr[data-value-id]');
        const btn = row ? row.querySelector('td.ops .op-btn') : null;
        if (!dlg || !btn) return { dlg: !!dlg, btn: !!btn };
        if (!dlg.hidden) document.getElementById('kb-word-dlg-close').click();
        btn.click();
        let opened = false;
        for (let i = 0; i < 40; i++) {
          const body = document.getElementById('kb-word-dlg-body');
          if (!dlg.hidden && body && (body.textContent || '').trim().length > 0) { opened = true; break; }
          await sleep(50);
        }
        const bodyLen = ((document.getElementById('kb-word-dlg-body') || {}).textContent || '').trim().length;
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
        await sleep(80);
        return { dlg: true, btn: true, opened, closedByEsc: dlg.hidden, bodyLen };
      })()`);
      const kbDictDetailDlgOk = !!kbDictDetailDlg
        && kbDictDetailDlg.dlg === true && kbDictDetailDlg.btn === true
        && kbDictDetailDlg.opened === true && kbDictDetailDlg.closedByEsc === true;

      /* 表头排序的三态循环：正序 → 逆序 → 回到默认。
       *
       * 这条必须**真的点三下并读三次列表**。只断言"表头有按钮"什么都证明不了；而只断言
       * 数值有序也不够——逆序同样"有序"。所以要同时看：数值方向、箭头朝哪、aria-sort，
       * 以及第三下之后状态行是否说明已回默认。默认顺序与逆序在数值上可能一模一样（权重
       * 的默认就是倒序），那是**语义**差别，只能靠状态行分辨。 */
       /* 表头排序的三态循环。**必须在别的列上验，不能只在权重列上验**。
        *
        * 第一版只在权重列上点三下——权重恰好是默认排序列，于是"第三下把列也复位"这个行为
        * 在它身上永远看不出差别，注入它的删除照样 PASS。换到「命中」列才暴露。
        *
        * 判据也不是"值严格有序"：种子里 5 条值的命中数全是 0，升序降序排出来一样，
        * 正确的实现会被判红。改成比对三态之间的 id 序列。
        *
        * 颜色也要验，而且必须**同一列两态相比**。曾经拿 base 与 two 比，而 two 点的是
        * 命中列、那时权重仍是默认态——等于自己跟自己比，"默认态改成与选中态同色"的注入
        * 因此抓不到。
        */
       const kbDictSortCycle = await cdp.evaluate(`(async () => {
         const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
         const cell = (k) => document.querySelector('.th-sort[data-sort="' + k + '"]');
         const nums = () => [...document.querySelectorAll('#kb-value-rows tr[data-value-id]')]
           .map((tr) => Number(tr.children[2].textContent.trim()));
         const ids = () => [...document.querySelectorAll('#kb-value-rows tr[data-value-id]')]
           .map((tr) => tr.getAttribute('data-value-id')).join(',');
         const arrow = (k) => { const b = cell(k); const a = b && b.querySelector('.th-arrow'); return a ? a.textContent : ''; };
         const aria = (k) => { const th = cell(k) && cell(k).closest('th'); return th ? th.getAttribute('aria-sort') : ''; };
         const sortKey = () => (document.getElementById('kb-value-sort') || {}).value || '';
         const status = () => (document.getElementById('kb-value-statusline') || {}).textContent || '';
         const wInfo = () => {
           const th = cell('weight') && cell('weight').closest('th');
           const b = th && th.querySelector('.th-sort');
           return {
             isDefault: !!(th && th.classList.contains('is-default')),
             isSorted: !!(th && th.classList.contains('is-sorted')),
             color: b ? getComputedStyle(b).color : ''
           };
         };
         const step = async (k) => {
           const b = cell(k);
           if (!b) return null;
           const before = status();
           b.click();
           for (let i = 0; i < 60; i++) {
             await sleep(60);
             if (status() !== before && nums().length > 1) break;
           }
           await sleep(80);
           return { arrow: arrow(k), aria: aria(k), key: sortKey(),
                    weightArrow: arrow('weight'), weight: wInfo(),
                    ids: ids(), status: status() };
         };
         // 归位：不在默认状态就点回默认（最多三轮）。
         // 归位判据用状态行的新文案（'默认顺序：'），不是旧的 '（默认）'。
         // 文案一改而这里不改，循环会空跑三次然后拿到一个非默认的基线——
         // 症状是 base.weightArrow 不等于 ⇅，看起来像产品没复位。
         for (let i = 0; i < 3 && status().indexOf('默认顺序：') < 0; i++) await step('weight');
         const baseIds = ids();
         const base = { key: sortKey(), weightArrow: arrow('weight'), weight: wInfo(),
                        status: status(), ids: baseIds };
         // 同一列（权重）两态的颜色：证明"默认"与"用户选的"在屏幕上不同。
         await step('weight');            // 默认 -> 正序（用户选的）
         const chosen = { weight: wInfo() };
         await step('weight');            // 正序 -> 逆序（仍是用户选的）
         await step('weight');            // 逆序 -> 回默认
         const back = { weight: wInfo(), key: sortKey() };
         const one = await step('success');    // 换列 + 正序
         const two = await step('success');    // 逆序
         const three = await step('success');  // 回默认（键也要回 weight）
         return { cells: { weight: !!cell('weight'), hint: !!cell('hint'), success: !!cell('success') },
                  base, chosen, back, one, two, three };
       })()`);
       const kbDictSortOk = !!kbDictSortCycle
         && kbDictSortCycle.cells.weight && kbDictSortCycle.cells.hint && kbDictSortCycle.cells.success
         && kbDictSortCycle.base.key === 'weight'
         // 默认态：**三列一律 ⇅**，和未排序列看不出区别。这是刻意的——
         // 默认顺序只是列表的静止状态，不是"用户按某一列排了序"。
         // 所以第三下从 ▼ 变回 ⇅ 时，字形与颜色一起变，天然可见。
         && kbDictSortCycle.base.weightArrow === '⇅'
         && kbDictSortCycle.base.weight.isDefault === true
         && kbDictSortCycle.base.weight.isSorted === false
         // 第一下：切到命中列 + 正序。三角出现、变青、状态行改口。
         && kbDictSortCycle.one && kbDictSortCycle.one.key === 'success'
         && kbDictSortCycle.one.arrow === '▲' && kbDictSortCycle.one.aria === 'ascending'
         && kbDictSortCycle.one.status.indexOf('排序：命中从低到高') >= 0
         // 第二下：同列逆序，箭头翻转。
         && kbDictSortCycle.two && kbDictSortCycle.two.key === 'success'
         && kbDictSortCycle.two.arrow === '▼' && kbDictSortCycle.two.aria === 'descending'
         // 第三下：键与方向都回默认，序列回到最初那张，状态行说"默认顺序"并给出回执。
         && kbDictSortCycle.three && kbDictSortCycle.three.key === 'weight'
         && /默认顺序：权重从高到低/.test(kbDictSortCycle.three.status)
         && kbDictSortCycle.three.status.indexOf('刚回到默认顺序') >= 0
         && kbDictSortCycle.three.ids === kbDictSortCycle.base.ids
         // 第三下必须看得见：被点的列回 ⇅，承接的权重列也是 ⇅（不是三角）。
         && kbDictSortCycle.three.arrow === '⇅'
         && kbDictSortCycle.three.weightArrow === '⇅'
         // 同一列在「用户选的」与「默认」两态下：标记互斥，且**颜色必须不同**。
         // 只比标记不比颜色的话，把两态画成同一个颜色照样能过（踩过）。
         && kbDictSortCycle.chosen.weight.isDefault === false
         && kbDictSortCycle.chosen.weight.isSorted === true
         && kbDictSortCycle.back.weight.isDefault === true
         && kbDictSortCycle.back.key === 'weight'
         && kbDictSortCycle.chosen.weight.color !== kbDictSortCycle.back.weight.color;
       /* 表头漏斗：分类 / 标签的筛选入口在**列头上**，而且必须**真的筛得动**。
        *
        * 只断言"有个漏斗按钮"什么都证明不了——一个永远打不开的按钮同样存在。这条要：
        *   ① 点开 → 面板出现，选项是服务端给的**全池词表**（8 个分类，不是这一页见过的）；
        *   ② 勾一个 → 行数真的变少，状态行改说"筛选后 N / 全份 M"，列头点亮；
        *   ③ 再勾一个 → **多选**生效（并集），数据层本来就有这个能力、此前没有入口；
        *   ④ 点「不限」→ 回到全份，列头熄灭；
        *   ⑤ 标签漏斗独立工作，且不带上前一个的筛选。
        *
        * ④ 是关键那条：它坏过。面板内容只在**打开那一刻**画一次，勾选之后「不限」按钮
        * 不会出现——于是选了就清不掉，只能刷新页面。所以断言里明确查"勾选之后按钮才在"。
        */
       const kbDictFunnel = await cdp.evaluate(`(async () => {
         const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
         const rows = () => document.querySelectorAll('#kb-value-rows tr[data-value-id]').length;
         const status = () => (document.getElementById('kb-value-statusline') || {}).textContent || '';
         const fbtn = (k) => document.querySelector('.th-filter[data-filter="' + k + '"]');
         const thOf = (k) => { const b = fbtn(k); return b ? b.closest('th') : null; };
         const pop = () => document.querySelector('.vocab-pop');
         const boxesOf = () => pop() ? [...pop().querySelectorAll('.vocab-row input')] : [];
         const esc = async () => {
           if (pop()) { document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); await sleep(220); }
         };
         const waitRows = async (want) => {
           for (let i = 0; i < 70; i++) { await sleep(60); if (rows() === want) return true; }
           return rows() === want;
         };

         // 归位：两条漏斗都清掉，从全份开始
         // 观察点：记录每次列表请求的 URL。多选是否真的发出去了，只能从这里看。
         const sent = [];
         if (!window.__vhkFetchSpy) {
           window.__vhkFetchSpy = true;
           const orig = window.fetch;
           window.fetch = function (...a) {
             const u = String(a[0]);
             if (u.indexOf('/api/kb/values') >= 0) sent.push(u);
             return orig.apply(this, a);
           };
         }
         window.__vhkSent = sent;

         const clearAll = async () => {
           for (const k of ['category', 'tag']) {
             const th = thOf(k);
             if (!th || !th.classList.contains('is-filtered')) continue;
             fbtn(k).click();
             await sleep(280);
             const c = pop() && pop().querySelector('.vocab-clear');
             if (c) { c.click(); await sleep(800); }
             await esc();
           }
           await esc();
         };
         await clearAll();
         const out = {};
         out.rowsBase = rows();

         // ① 打开分类漏斗
         fbtn('category').click();
         await sleep(420);
         out.popOpened = !!pop();
         out.vocabCount = boxesOf().length;
         out.optionsArePoolVocab = out.vocabCount === 8;

         // ② 勾第一个
         const b1 = boxesOf()[0];
         out.firstName = b1 ? b1.value : '';
         if (b1) {
           b1.checked = true;
           b1.dispatchEvent(new Event('change', { bubbles: true }));
         }
         await sleep(1300);
         out.rowsOne = rows();
         out.statusOne = status();
         out.catLit = thOf('category') ? thOf('category').classList.contains('is-filtered') : null;
         out.clearBtnAfterPick = !!(pop() && pop().querySelector('.vocab-clear'));

         // ③ 再勾一个（多选）
         const b2 = boxesOf().find((b) => !b.checked);
         out.secondName = b2 ? b2.value : '';
         if (b2) {
           b2.checked = true;
           b2.dispatchEvent(new Event('change', { bubbles: true }));
           await sleep(1300);
         }
         out.rowsTwo = rows();
         out.statusTwo = status();
         // 多选那一次真正发出去的 URL：0 个分类名 = 退化成了"只发第一个"
         const lastSent = (window.__vhkSent || []).slice(-1)[0] || '';
         // 用**实际点过的那两个名字**，不写死分类名：写死就跟着词表变红，
         // 而那时坏掉的是门禁不是产品。
         out.sentCats = [out.firstName, out.secondName]
           .filter((n) => n && lastSent.indexOf(encodeURIComponent(n)) >= 0);
         // 不用正则：这行在模板字符串里，反斜杠会被吃成非法 flags（踩过）。
         const at = lastSent.indexOf('/api/kb/values');
         out.sentUrl = at >= 0 ? lastSent.slice(at) : lastSent;

         // ④ 点「不限」
         const clr = pop() && pop().querySelector('.vocab-clear');
         out.hadClear = !!clr;
         if (clr) { clr.click(); await sleep(1300); }
         out.rowsCleared = rows();
         out.catLitAfterClear = thOf('category') ? thOf('category').classList.contains('is-filtered') : null;

         // ⑤ 标签漏斗
         await esc();
         fbtn('tag').click();
         await sleep(420);
         out.tagPopOpened = !!pop();
         const tb = boxesOf().find((b) => !b.checked);
         out.tagName = tb ? tb.value : '';
         if (tb) {
           tb.checked = true;
           tb.dispatchEvent(new Event('change', { bubbles: true }));
           await sleep(1300);
         }
         out.rowsTag = rows();
         out.tagLit = thOf('tag') ? thOf('tag').classList.contains('is-filtered') : null;
         out.catLitWhileTag = thOf('category') ? thOf('category').classList.contains('is-filtered') : null;

         // 收尾
         await esc();
         await clearAll();
         out.rowsEnd = rows();
         return out;
       })()`);

       const kbDictFunnelOk = !!kbDictFunnel
         && kbDictFunnel.rowsBase > 1
         && kbDictFunnel.popOpened === true
         && kbDictFunnel.optionsArePoolVocab === true
         && kbDictFunnel.firstName !== ''
         && kbDictFunnel.rowsOne < kbDictFunnel.rowsBase
         && kbDictFunnel.statusOne.indexOf('筛选后') >= 0
         && kbDictFunnel.catLit === true
         && kbDictFunnel.clearBtnAfterPick === true
         && kbDictFunnel.secondName !== ''
         // 多选要**真的多选**：这几次请求里必须有一次同时带了两个分类名。
         // 只比行数是不够的（退化后的行数与单选一模一样，注入②证明过）。
         && kbDictFunnel.sentCats.length === 2
         // 并集不会比单个少；相等是允许的（两个分类若成员完全重合，并集就等于其中之一）。
         && kbDictFunnel.rowsTwo >= kbDictFunnel.rowsOne
         && kbDictFunnel.hadClear === true
         && kbDictFunnel.rowsCleared === kbDictFunnel.rowsBase
         && kbDictFunnel.catLitAfterClear === false
         && kbDictFunnel.tagPopOpened === true
         && kbDictFunnel.tagName !== ''
         && kbDictFunnel.rowsTag < kbDictFunnel.rowsBase
         && kbDictFunnel.tagLit === true
         && kbDictFunnel.catLitWhileTag === false
         && kbDictFunnel.rowsEnd === kbDictFunnel.rowsBase;
       /* 值表的列宽必须**与内容无关**。
        *
        * 这条来自一个真实反馈：「勾选了某些字段后，顶部的标题宽度会变」。
        * 症状不是"筛选坏了"，而是表格在 auto 布局下用内容决定列宽：
        *
        *   未筛选：  词条 186.8   备注 220.2
        *   筛到 1 条：词条 237.0   备注 170.0      ← 同一张表，两列各移 50px
        *
        * 根因是备注列没有裁剪，一条长备注把它 170px 的声明宽度顶到 220，多出来的
        * 只能从唯一没有声明宽度的词条列里扣。于是**任何改变"当前出现哪些备注"的操作**
        * （筛选、搜索、翻页）都会让表头抖一下。
        *
        * 修法是这张表改 table-layout:fixed。这条断言钉的就是"改回去了没有"：
        * 在三种筛选状态之间比**每一列的实际宽度**，差必须为 0。
        *
        * 只断言"筛选生效"是抓不住它的——筛选一直是生效的，抖的是布局。
        */
       const kbDictCols = await cdp.evaluate(`(async () => {
         const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
         const table = () => document.querySelector('#kb-values-panel table.kb-value-grid');
         const widths = () => [...table().querySelectorAll('thead th')]
           .map((th) => Math.round(th.getBoundingClientRect().width * 10) / 10);
         const fbtn = (k) => document.querySelector('.th-filter[data-filter="' + k + '"]');
         const pop = () => document.querySelector('.vocab-pop');
         const rows = () => document.querySelectorAll('#kb-value-rows tr[data-value-id]').length;
         const esc = async () => {
           if (pop()) { document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); await sleep(220); }
         };
         const clearAll = async () => {
           for (const k of ['category', 'tag']) {
             const b = fbtn(k);
             const th = b && b.closest('th');
             if (!th || !th.classList.contains('is-filtered')) continue;
             b.click();
             await sleep(280);
             const c = pop() && pop().querySelector('.vocab-clear');
             if (c) { c.click(); await sleep(800); }
             await esc();
           }
           await esc();
         };

         // 先给 123456（只属于「凭据 · 密码」，筛「接口路径」时会被排除）挂一条长备注。
         // 没有它，这条断言在"全是短值、备注全空"的夹具上是假通过的（实测过）。
         const LONG = '这是一条很长的备注，用来让备注列在 auto 布局下必须变宽，' +
                      '否则这条列宽断言什么都测不出来。';
         const idOf123456 = async () => {
           const r = await fetch('/api/kb/values?limit=50&query=123456');
           const b = await r.json();
           const it = (b.items || []).find((x) => x.value === '123456');
           return it ? it.id : null;
         };
         const setComment = async (id, text) => {
           if (!id) return false;
           const r = await fetch('/api/kb/dict/value', {
             method: 'POST',
             headers: { 'Content-Type': 'application/json' },
             body: JSON.stringify({ value_id: id, comment: text })
           });
           return r.ok;
         };
         const probeId = await idOf123456();
         const seeded = await setComment(probeId, LONG);

         // 重载列表，让长备注进到 DOM 里
         document.querySelector('[data-dict-tab="values"]').click();
         await sleep(1200);

         // 清掉筛选（上面的 clearAll 在注入前跑，这里再跑一次以防状态不干净）
         await clearAll();
         await sleep(400);

         // 布局方式必须真的是 fixed：auto 才是这个缺陷的根源
         const layout = getComputedStyle(table()).tableLayout;
         const base = { rows: rows(), w: widths() };

         // 筛到只剩 1 条（最能改变"哪些备注在场"）
         fbtn('category').click();
         await sleep(400);
         const b1 = [...pop().querySelectorAll('.vocab-row input')].find((b) => b.value === '接口路径');
         if (b1) { b1.checked = true; b1.dispatchEvent(new Event('change', { bubbles: true })); }
         await sleep(1300);
         const one = { rows: rows(), w: widths() };

         await esc();
         await clearAll();   // 回全份

         // 再按"重复"排一次：换的是排序，不是内容集合，但同样会重画整张表
         const hintBtn = document.querySelector('.th-sort[data-sort="hint"]');
         if (hintBtn) { hintBtn.click(); await sleep(1200); }
         const sorted = { rows: rows(), w: widths() };

         await esc();
         await clearAll();
         const back = { rows: rows(), w: widths() };

         // 还原：长备注只是这条断言的素材，不该留在夹具里影响后面的检查。
         await setComment(probeId, '');
         const restored = await idOf123456();
         if (probeId) {
           await fetch('/api/kb/values?limit=50&query=123456');
         }

         return { layout, seeded, restored, base, one, sorted, back };
       })()`);

       const kbDictColsOk = !!kbDictCols
         && kbDictCols.layout === 'fixed'
         // 下限：长备注真的写进去了。没有它，下面的宽度比较在"全是短值"的夹具上
         // 恒真——那是一条假断言，注入 auto 布局照样 PASS（实测过）。
         && kbDictCols.seeded === true
         && kbDictCols.base.w.length === 9
         // 筛到 1 条：真的变了内容（否则这条断言测的是同一张表），但列宽一列都不许动
         && kbDictCols.one.rows < kbDictCols.base.rows
         && kbDictCols.one.w.every((w, i) => Math.abs(w - kbDictCols.base.w[i]) < 0.5)
         // 换排序键重画一次：同样不许动
         && kbDictCols.sorted.w.every((w, i) => Math.abs(w - kbDictCols.base.w[i]) < 0.5)
         // 清掉筛选回到全份：还是原样
         && kbDictCols.back.rows === kbDictCols.base.rows
         && kbDictCols.back.w.every((w, i) => Math.abs(w - kbDictCols.base.w[i]) < 0.5);
       /* 滚动条不得改变表格宽度（即"筛掉几行"不得让表头横向位移）。
        *
        * 上面那条 kbDictCols 只在**同一张表、同一个滚动条状态**下比宽度，所以它抓不到
        * 这一条：值表 17 行时有垂直滚动条、筛到 5 行时没有，容器可用宽度差了 8px
        * （真机 Windows 15–17px）。表格 width:100%，于是 fixed 布局下各列按比例分掉
        * 这几像素——分类列表头右移 8px、标签列和操作列同样右移，左边缘不动。
        * 用户看到的就是"点筛选后表头往右跑一截，清掉又回来"。
        *
        * 夹具只有 7 个值，产生不了滚动条，所以**不能靠筛行数来制造这个差异**。
        * 换一个不依赖行数的判据：直接问"滚动条槽位是不是常驻"——
        *
        *   ① 计算样式里 scrollbar-gutter 必须是 stable（机制在位）；
        *   ② 实测：临时强制 overflow-y:scroll（制造滚动条），容器的 clientWidth
        *      必须不变。若槽位没有预留，clientWidth 会恰好少掉一个滚动条的宽度。
        *
        * ② 是关键。只查 ① 的话，属性写在一条被覆盖的规则里、或者浏览器不认它，
        * 断言照样是绿的——"配置存在"不等于"行为正确"。
        */
       const kbGutter = await cdp.evaluate(`(async () => {
         const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
         const wrap = document.querySelector('#kb-values-panel .tablewrap');
         if (!wrap) return null;

         // 量一段状态：容器 clientWidth + 每一列表头的 x + 有没有垂直滚动条。
         const measure = () => ({
           client: wrap.clientWidth,
           scroll: wrap.scrollHeight > wrap.clientHeight,
           cols: [...wrap.querySelectorAll('thead th')].map((th) => +th.getBoundingClientRect().x.toFixed(1))
         });

         // 把容器压到固定高度来**制造/去掉**垂直滚动条。
         // 必须同时改 flex：.tablewrap.fill 是 flex:1，只写 height 会被 flex 撑回去，
         // 于是"强制出滚动条"那一步其实没生效，两态一模一样——这条断言就成了摆设
         // （第一版就是这么写的，结论恒真）。
         const setHeight = async (h) => {
           if (h === null) {
             wrap.style.height = '';
             wrap.style.flex = '';
           } else {
             wrap.style.height = h;
             wrap.style.flex = '0 0 auto';
           }
           await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
           await sleep(60);
           return measure();
         };

         const out = { gutter: getComputedStyle(wrap).scrollbarGutter || '(unsupported)' };
         out.natural = measure();
         out.noBar = await setHeight('3000px');   // 容器极高：一定没有垂直滚动条
         out.withBar = await setHeight('120px');  // 容器极矮：一定有垂直滚动条
         await setHeight(null);
         out.restored = measure();

         // 对照：把槽位关掉，同一个对比必须能分出差异。
         // 没有这一步，这条断言只是"我改了一行 CSS 然后它就绿了"，无法证明它在测这件事。
         wrap.style.scrollbarGutter = 'auto';
         await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
         out.autoNoBar = await setHeight('3000px');
         out.autoWithBar = await setHeight('120px');
         await setHeight(null);
         wrap.style.scrollbarGutter = '';
         await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
         out.final = measure();
         return out;
       })()`);

       const kbGutterOk = !!kbGutter
         // ① 机制在位
         && kbGutter.gutter === 'stable'
         // ② 两态真的测到了不同状态（否则下面的比较是自比自）
         && kbGutter.noBar.scroll === false
         && kbGutter.withBar.scroll === true
         // ③ 关键：滚动条出现/消失，可用宽度不变
         && kbGutter.noBar.client === kbGutter.withBar.client
         && kbGutter.restored.client === kbGutter.natural.client
         // ④ 用户可见症状：九列表头 x 一列都不许动
         && kbGutter.noBar.cols.length === 9
         && kbGutter.noBar.cols.every((x, i) => Math.abs(x - kbGutter.withBar.cols[i]) < 0.5)
         && kbGutter.final.cols.every((x, i) => Math.abs(x - kbGutter.natural.cols[i]) < 0.5)
         // ⑤ 对照组：拿掉槽位后，同一个对比**必须**分出差异。
         // 这一条证明上面 ③④ 不是恒真——方法本身是敏锐的。
         && kbGutter.autoNoBar.scroll === false
         && kbGutter.autoWithBar.scroll === true
         && kbGutter.autoNoBar.client !== kbGutter.autoWithBar.client;
       /* 复选框必须自绘且用主题色，不能是系统默认的白块 / 亮蓝块。
        *
        * 用户反馈的原文是"白色的复选框感觉和暗色系系统不是很搭"。根因是平台原生渲染：
        * 未勾 = 纯白填充 + 近黑边框（实测 13px，background rgba(0,0,0,0)、内部填白），
        * 勾选 = 浏览器默认 accent-color 的亮蓝。两者都跟这套琥珀 + 青的主题无关。
        *
        * 这条断言盯四件事：
        *   ① appearance 必须是 none —— 证明走的是自绘，不是等系统给颜色；
        *   ② 未勾选的背景必须足够暗（亮度低于 0.35）——不能是白块；
        *   ③ 勾选后的背景必须是主题琥珀或接近它 —— 不能是亮蓝；
        *   ④ 不确定态（部分选中）必须画得出来，否则"9/17 已选"会读成"没选"。
        *
        * 为什么不在门禁的 contrast 检查里做：那个只测**文字节点**，图形控件不在范围内。
        * 一个 13px 的纯白方块对比度极高，它永远抓不到这个缺陷。
        */
       const kbCheckbox = await cdp.evaluate(`(async () => {
         const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
         const parity = (c) => {
           const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
           const m = /rgba?\\(([^)]+)\\)/.exec(c || '');
           if (!m) return null;
           const p = m[1].split(',').map(Number);
           if (p.length > 3 && p[3] === 0) return null;
           return 0.2126 * f(p[0]) + 0.7152 * f(p[1]) + 0.0722 * f(p[2]);
         };

         const tab = document.querySelector('[data-dict-tab="values"]');
         if (tab) tab.click();
         for (let i = 0; i < 80; i++) { await sleep(80); if (document.querySelector('#kb-value-rows input[type="checkbox"]')) break; }

         const rows = [...document.querySelectorAll('#kb-value-rows input[type="checkbox"]')];
         const head = document.getElementById('kb-value-all');
         if (!rows.length || !head) return null;

         const out = {};
         for (const b of rows) b.checked = false;
         head.checked = false; head.indeterminate = false;
         await sleep(150);
         const cs0 = getComputedStyle(rows[0]);
         out.appearance = cs0.appearance;
         out.uncheckedBg = cs0.backgroundColor;
         out.uncheckedLum = parity(cs0.backgroundColor);

         rows[0].checked = true;
         rows[0].dispatchEvent(new Event('change', { bubbles: true }));
         await sleep(250);
         const cs1 = getComputedStyle(rows[0]);
         out.checkedBg = cs1.backgroundColor;
         out.checkedLum = parity(cs1.backgroundColor);

         // 先滚进视口再量坐标：下面要按这个坐标截屏取像素，
         // 元素在视口外时 getBoundingClientRect 会给负数，截图就截错了地方。
         rows[0].scrollIntoView({ block: 'center', inline: 'center' });
         await sleep(200);
         const r = rows[0].getBoundingClientRect();
         out.box = { x: r.x, y: r.y, w: +r.width.toFixed(1), h: +r.height.toFixed(1) };
         out.boxInViewport = r.x >= 0 && r.y >= 0
           && r.right <= window.innerWidth && r.bottom <= window.innerHeight;

         out.headIndeterminate = head.indeterminate;
         const csI = getComputedStyle(head);
         out.indeterminateBg = csI.backgroundColor;
         out.indeterminateLum = parity(csI.backgroundColor);
         out.type = rows[0].type;
         out.tabIndex = rows[0].tabIndex;
         out.headAria = head.getAttribute('aria-label');
         return out;
       })()`);

       /* 光看计算样式证明不了"勾真的画出来了"。
        *
        * 实测过：把 ::after 改成 content:none + display:none（勾完全不渲染），
        * getComputedStyle(::after) 依然返回边框色——CSS 值是有的，只是没画。
        * 于是"查 borderColor 非透明"这条断言在勾消失时照样是绿的。
        *
        * 只有看**像素**才算数：截下这颗 13×13 的复选框，数一数勾的颜色占了几个点。
        * 琥珀底 + 近黑勾，勾的点必须是"明显比底色暗"的那些。
        */
       let kbCheckboxPixels = null;
       if (kbCheckbox && kbCheckbox.box && kbCheckbox.boxInViewport) {
         const b = kbCheckbox.box;
         const shot = await cdp.send('Page.captureScreenshot', {
           format: 'png',
           clip: { x: b.x, y: b.y, width: b.w, height: b.h, scale: 4 }
         });
         kbCheckboxPixels = await cdp.evaluate(`(() => {
           // 把截出来的图塞进一个 canvas，读回像素（CDP 只给 base64 PNG，浏览器里解码最省事）
           return new Promise((resolve) => {
             const img = new Image();
             img.onload = () => {
               const cv = document.createElement('canvas');
               cv.width = img.width; cv.height = img.height;
               const g = cv.getContext('2d');
               g.drawImage(img, 0, 0);
               const d = g.getImageData(0, 0, cv.width, cv.height).data;
               const W = cv.width, H = cv.height;
               let dark = 0, amber = 0, total = 0, darkest = 255;
               let darkIn = 0, totalIn = 0;
               // 内区：去掉外圈 25%，避开圆角与 1px 边框的抗锯齿。
               // 全区统计会把圆角处露出的页面背景（#0a0f16，亮度约 15）算成暗像素——
               // 实测勾被删掉时全区暗像素比仍有 0.066，足以骗过任何宽松阈值。
               const m = Math.round(W * 0.25);
               for (let y = 0; y < H; y++) {
                 for (let x = 0; x < W; x++) {
                   const i = (y * W + x) * 4;
                   const lum = 0.2126 * d[i] + 0.7152 * d[i + 1] + 0.0722 * d[i + 2];
                   total++;
                   if (lum < 60) dark++;
                   if (lum > 120 && d[i] > 150 && d[i + 2] < 120) amber++;
                   if (lum < darkest) darkest = lum;
                   if (x >= m && x < W - m && y >= m && y < H - m) {
                     totalIn++;
                     if (lum < 60) darkIn++;
                   }
                 }
               }
               resolve({ total, dark, amber, darkest: Math.round(darkest),
                         darkRatio: +(dark / total).toFixed(4),
                         darkIn, totalIn, darkRatioIn: +(darkIn / totalIn).toFixed(4) });
             };
             img.onerror = () => resolve({ err: 'decode failed' });
             img.src = 'data:image/png;base64,${shot.data}';
           });
         })()`);
       }

       const kbCheckboxOk = !!kbCheckbox
         // ① 自绘：不是系统给的配色
         && kbCheckbox.appearance === 'none'
         // ② 未勾必须是暗底（白块亮度 ~1.0，这里要求 < 0.35）
         && kbCheckbox.uncheckedLum !== null && kbCheckbox.uncheckedLum < 0.35
         // ③ 勾选是主题琥珀（亮度 0.42；亮蓝 #4a9eff 也在这个区间，所以下面还要看色相）
         && kbCheckbox.checkedLum !== null && kbCheckbox.checkedLum > 0.40
         // ④ 像素层：勾真的画出来了（暗色点占一定比例），不是只有底色
         && kbCheckbox.boxInViewport === true
         && kbCheckboxPixels && !kbCheckboxPixels.err
         // 内区暗像素比：实测有勾 0.20、无勾 0.00。
         // 不用全区比——圆角抗锯齿会给无勾状态也贡献 0.066。
         && kbCheckboxPixels.darkRatioIn > 0.08
         && kbCheckboxPixels.amber > 0
         // ⑤ 不确定态画得出来
         && kbCheckbox.headIndeterminate === true
         && kbCheckbox.indeterminateLum !== null
         // ⑥ 自绘不许弄丢原生语义
         && kbCheckbox.type === 'checkbox'
         && kbCheckbox.tabIndex === 0
         && kbCheckbox.headAria === '全选当前页';
      /* v6 删掉了「作者分」：原文 Fuzz Armory 没有这个字段。
       *
       * 三条一起守，因为"删了一列"很容易变成"删错了一列"：
       *   ① 表里没有「作者分」这个表头；
       *   ② 接口不返回 author_weight；
       *   ③ 权重真的只由两个计数算出——拿接口返回的第一个值手算一遍，必须对得上。
       *
       * ③ 是关键：①② 只证明"看不见了"，不证明"不算了"。一列删了但权重仍把它算进去，
       * 页面上是看不出来的（数字照样有，只是没来由）。 */
      const kbDictNoAuthorOk = !!kbDict
        && kbDict.headers.indexOf('作者分') < 0
        && !Object.prototype.hasOwnProperty.call(kbDictApi.items[0] || {}, 'author_weight');
      /* 路径规则（spec §17.5 Q）：归到路径类的值必须去掉前导斜杠。
       *
       * 这条规则会**改值**，是本项目唯一会改值的地方。它需要两道门：
       *   ① API 层：预览按分类生效；**不带分类时必须原样**——否则口令字典里的 /admin
       *      会被改掉，而那里斜杠是值本身；
       *   ② 「重复」要对：/admin 与 admin 合并之后计数相加，不是覆盖。
       *
       * 只测"带分类能去掉"不够：范围放大到所有分类（一个很自然的写错）会让口令字典被改，
       * 而那时"路径能去掉"这条还是绿的。所以两条都测。 */
      const kbTabsProbe = await cdp.evaluate(`(() => {
        const n = Array.from(document.querySelectorAll('#kb-dict-tabs [data-dict-tab]'));
        return n.map((b) => b.dataset.dictTab);
      })()`);
      const kbExport = await getJson('/api/kb/dict/export?preview=1');
      const kbGen = await post('/api/kb/dict/generate',
        { kind: 'brute', brute: { charset: 'digits', min_len: 1, max_len: 2 } });
      /* 记录一次命中：权重里那 90 分**唯一的来源**。这里不只验接口回 200——回 200 而库里
       * 没变，是写端点最典型的假成功。所以要看到 success_count 真的 +1、时刻落库、并且
       * 重新查询之后仍然是新值。 */
      const hitBefore = (await getJson('/api/kb/values?limit=1&sort=weight')).items[0];
      const hitRes = await post('/api/kb/dict/hit', { value_id: hitBefore.id, delta: 1 });
      const hitAfter = (await getJson('/api/kb/values?limit=1&sort=weight')).items[0];
      const kbHitOk = !!hitBefore && !!hitRes
        && hitRes.success_count === (hitBefore.success_count || 0) + 1
        && typeof hitRes.last_hit_at === 'string' && hitRes.last_hit_at.length > 0
        && hitAfter.success_count === hitRes.success_count
        && hitAfter.weight > hitBefore.weight;

      const kbStats = await getJson('/api/kb/dict/stats');
      /* 统计面板的两条渲染断言。它们守的是**截图才发现过的那类 bug**：
       *   ① 权重是渐近式算出来的（0.9090909090909091），直接塞进 String() 会让统计页
       *      显示一长串尾巴；值表那边有位小数格式化，统计页曾经漏了。
       *   ② 更严重的是漏了格式化之后我用了一个**不在作用域内**的函数，renderStats 抛
       *      ReferenceError、静默中断——症状是"权重最高的值"整张卡消失，页面不报错。
       * 两条都只看渲染结果，不看接口数据：接口是对的，坏的是画出来的东西。 */
      /* 点击之后必须**等渲染完成**：renderStats 是 async 的（先 fetch /api/kb/dict/stats），
       * 点完立刻读 textContent 只会拿到空面板——那会变成一条永远红的假检查（我第一版就是
       * 这样，绿的时候也报红）。这里轮询到出现标题为止，最多等 6 秒。
       *
       * 而且不能拿整个面板的 textContent 去正则匹配浮点：textContent 是**无分隔拼接**，
       * 桶标签 "0–0.5" 后面紧跟计数 "10" 会拼成 "0.5100"，被 \d\.\d{3,} 当成一个四位小数。
       * 所以只取「权重最高的值」那张卡里的数值单元格，逐个判断。 */
      /* 概览页不许漏出原始浮点，且分类/权重两张分布卡必须真的渲染出来。
       *
       * 这条原先挂在「权重最高的值」那张卡上；卡按用户要求删了（2026-11-22），但**意图**
       * 还在：任何一个统计数字漏出 0.9090909090909091 都该被看见。
       *
       * 两个坑都还在，注释留着免得下次重踩：
       *   1. 点完页签立刻读 textContent 只会拿到空面板 → 轮询到卡片出现为止；
       *   2. textContent 是**无分隔拼接**，桶标签 "0–0.5" 后面紧跟计数 "10" 会拼成
       *      "0.5100"，被 \d\.\d{3,} 当成四位小数 → 只能逐个数值单元格取。 */
      const statsProbe = await cdp.evaluate(`(async () => {
        const b = document.querySelector('[data-dict-tab="stats"]');
        const n = document.getElementById('kb-panel-stats');
        if (!b || !n) return null;
        if (b.click) b.click();
        for (let i = 0; i < 60; i++) {
          if (n.querySelectorAll('.card > h2').length >= 2) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        // 2026-11-22 起概览照 mockup 重做：卡片是 .card > h2，数值是分布行的 .num。
        // 旧选择器（.kb-stat-card / .kb-stat-row .n）已经不存在——不跟着改，这条会永远红，
        // 而"红"的原因会是"页面没错、门禁在看一张不存在的卡"。
        const cards = Array.from(n.querySelectorAll('.card'));
        const titles = cards.map((c) => (c.querySelector('h2') || {}).textContent || '');
        const nums = Array.from(n.querySelectorAll('.drow .num')).map((e) => e.textContent.trim());
        return { titles, nums, cards: cards.length };
      })()`);
      // 两张分布卡都在（分类分布、权重分布），且确实画出了行。
      const kbStatsDistOk = !!statsProbe && statsProbe.cards >= 2
        && statsProbe.titles.some((t) => t.indexOf('分类分布') >= 0)
        && statsProbe.titles.some((t) => t.indexOf('权重分布') >= 0)
        && statsProbe.nums.length >= 8;
      // 权重显示为一位小数（0.9 / 12.3）或整数。出现 0.9090909090909091 就是原始浮点漏了。
      const kbStatsNoRawFloat = !!statsProbe
        && statsProbe.nums.every((t) => /^\d+(\.\d+)?$/.test(t) && t.split('.')[1] === undefined
             || /^\d+\.\d$/.test(t));

      const slashPreview = await post('/api/kb/dict/preview',
        { file: auditSlashFile, categories: ['接口路径'] });
      const slashPlain = await post('/api/kb/dict/preview', { file: auditSlashFile });
      const kbSlashApiOk = !!slashPreview && !!slashPlain
        && slashPreview.path_slash && slashPreview.path_slash.applied === true
        && slashPreview.path_slash.changed === 2
        && Array.isArray(slashPreview.path_slash.changes)
        && slashPreview.path_slash.changes.length === 2
        && slashPreview.sample.every((v) => v !== '' && v[0] !== '/')
        && slashPlain.path_slash && slashPlain.path_slash.applied === false
        && slashPlain.sample.some((v) => v[0] === '/');

      const kbDictWeightOk = !!kbDictApi.items.length && (() => {
        const it = kbDictApi.items[0];
        const rule = kbDictApi.weight_rule || {};
        /* 与 internal/kb 的公式同构：两项各有预算，n/(n+半程) 逐次递减，恒在 [0,100)。
         * 2026-11-22 从「系数×次数 + 硬上限」换成这个——硬上限会让数据一多就把有价值的
         * 值压到同一条线上，按权重排序等于没排。半程常数从接口的 weight_rule 里取，不写死，
         * 否则改了 kb.json 之后门禁会假红或假绿。 */
        const half = (v) => (typeof v === 'number' && v > 0 ? v : 20);
        const h = Math.max(0, it.hint_count || 0);
        const sc = Math.max(0, it.success_count || 0);
        const w = 10 * h / (h + half(rule.hint_half)) + 90 * sc / (sc + half(rule.success_half));
        return Math.abs(w - it.weight) < 1e-9;
      })();
      /* 分类是封闭词表：接口给的选项必须**恰好**是那 8 个、顺序就是界面顺序，与池里有没有
       * 值无关。若哪天它退回"池里出现过的分类"，这条会红——那正是要防的回归：下拉里少一个
       * 分类，用户会以为这个分类不存在。 */
      const kbCatWanted = ['接口路径', '接口参数', '子域名', '文件扩展名',
        '凭据 · 账号', '凭据 · 密码', '凭据 · 默认', '攻击载荷'];
      const kbCatOptionsOk = Array.isArray(kbDictApi.category_options)
        && kbDictApi.category_options.length === kbCatWanted.length
        && kbDictApi.category_options.every((v, i) => v === kbCatWanted[i]);
      /* 界面层：导入对话框里必须是 **8 个勾选框**，不能是文本框。
       * 只验接口不够——接口对了但界面还让人自由输入，作者照样能敲出一个词表外的名字，
       * 然后在点"确认导入"时才被拒。 */
      const kbCatPickerOk = !!kbDict && kbDict.importCatBoxes === kbCatWanted.length;

      /* 六个模块页签：点得开、且每一页**真的有内容**。
       *
       * 只验"页签存在"没有意义——一个空的导出面板与一个没接线的导出面板长得一样。所以每页
       * 各自验一条能落地的证据：导出要有值行、生成要有生成结果、统计要有非零的池子数。
       * 变型与收集这一轮**故意**没有接线，它们要验的是"有没有说清为什么"——一条空面板才是
       * 缺陷，一条讲清了缺什么的说明不是。 */
      // 注意变量是 kbTabsProbe（探针的返回值），不是 kbDict 上的字段——我第一版写成了
      // kbDict.dictTabs，于是这条永远是 false，而"页签明明在"这件事从报告里看不出来。
      const kbTabsOk = Array.isArray(kbTabsProbe)
        && kbTabsProbe.length === 5
        // 2026-11-22 合并布局：导出不再是第六个页签（它是词条页上的一个按钮），
        // 首屏默认停「概览」。页签顺序变了，这条断言也必须跟着变，否则门禁在验一个
        // 已经不存在的形状。
        && kbTabsProbe.join(',') === 'stats,values,generate,variant,collect';

      const kbExportOk = !!kbExport && kbExport.count > 0
        && Array.isArray(kbExport.values) && kbExport.values.length === kbExport.count
        && typeof kbExport.text === 'string' && kbExport.text.length > 0
        && kbExport.line_ending === 'lf';

      const kbGenOk = !!kbGen && kbGen.count > 0
        && Array.isArray(kbGen.values) && kbGen.values.length === kbGen.count
        && (kbGen.total === 0 || kbGen.count <= kbGen.total)
        && typeof kbGen.note === 'string' && kbGen.note.length > 0;

      const kbStatsOk = !!kbStats && kbStatsDistOk && kbStatsNoRawFloat
        && typeof kbStats.values === 'number'
        && Array.isArray(kbStats.by_category)
        && kbStats.by_category.length === 8
        && Array.isArray(kbStats.weight_buckets)
        && kbStats.weight_buckets.reduce((a, b) => a + b.count, 0) === kbStats.values;

      add('kb-dict', !!(kbDictRowsOk && kbDictCountOk && kbDictModeOk && kbDictSearchOk
          && kbTabsOk && kbExportOk && kbGenOk && kbStatsOk && kbHitOk
          && kbCatOptionsOk && kbCatPickerOk
          && kbDictPoolOk && kbDictDetailDlgOk && kbDictSortOk && kbDictFunnelOk && kbDictColsOk && kbGutterOk && kbCheckboxOk && kbDictNoAuthorOk && kbDictWeightOk && kbSlashApiOk),
        kbDict ? { rows: kbDict.valueRows.length, api: kbDictApi.items.length,
          dictTabs: kbTabsProbe, exportCount: kbExport && kbExport.count, genCount: kbGen && kbGen.count, statsValues: kbStats && kbStats.values,
          /* 把每一条子断言的结果也报出来。一个只说"false"的复合检查，排查时等于没有信息——
           * 这一条刚才就让我猜了一轮。 */
          sub: { rows: kbDictRowsOk, count: kbDictCountOk, mode: kbDictModeOk, search: kbDictSearchOk,
            pool: kbDictPoolOk, detailDlg: kbDictDetailDlgOk, sort: kbDictSortOk, funnel: kbDictFunnelOk, cols: kbDictColsOk, gutter: kbGutterOk, checkbox: kbCheckboxOk, noAuthor: kbDictNoAuthorOk,
            weight: kbDictWeightOk, slash: kbSlashApiOk, tabs: kbTabsOk,
            exportOk: kbExportOk, genOk: kbGenOk, statsOk: kbStatsOk,
            hit: kbHitOk, hitCount: hitRes && hitRes.success_count,
            statsDist: kbStatsDistOk, statsNoRawFloat: kbStatsNoRawFloat,
            statsBuckets: kbStats && kbStats.weight_buckets ? kbStats.weight_buckets.reduce((a, b) => a + b.count, 0) : null,
            statsCats: kbStats && kbStats.by_category ? kbStats.by_category.length : null,
            exportValues: kbExport && kbExport.values ? kbExport.values.length : null,
            exportEol: kbExport && kbExport.line_ending,
            genValues: kbGen && kbGen.values ? kbGen.values.length : null,
            genNote: kbGen && kbGen.note },
          status: kbDict.valueStatus, listHidden: kbDict.listHidden,
          statusHidden: kbDict.statusHidden, search: kbDict.searchPlaceholder,
          drawer: kbDict.drawerEmpty.slice(0, 30), headers: kbDict.headers,
          catBoxes: kbDict.importCatBoxes, catOptions: kbDictApi.category_options,
          firstWeight: kbDictApi.items[0] ? kbDictApi.items[0].weight : null,
          slash: slashPreview ? slashPreview.path_slash : null,
          sharedSources: kbDictShared ? kbDictShared.sources : null } : {});

      await visit('/plugins');
      // 插件页**不再**检查 MCP 工具清单（2026-11-25）：清单只属于模型管理 → MCP 管理，
      // 那一处由下面 models 那格的 #model-tools 检查覆盖。这里只钉插件自己该有的东西。
      const plugins = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return {
          hasMcpTools: !!document.querySelector('#plugin-tools'),
          tables: t('#plugin-tables'),
          schema: t('#plugin-schema')
        };
      })()`);
      // 反向断言：MCP 工具清单**不许**回到插件页上。它回去就说明两个模块又开始重复了。
      add('plugins', !!(plugins && plugins.hasMcpTools === false
        && /finding/.test(plugins.tables) && /request/.test(plugins.tables)
        && /upstream/.test(plugins.tables) && /未建/.test(plugins.tables) && /^v2$/.test(plugins.schema)),
      plugins || {});

      await visit('/projects');
      let apiItems = [];
      let apiPaths = [];
      try {
        const r = await fetch(base + '/api/projects', { signal: AbortSignal.timeout(3000) });
        const body = await r.json();
        apiItems = (body && body.items) || [];
        apiPaths = apiItems.map((p) => p.db_path).filter(Boolean);
      } catch {
        apiItems = [];
        apiPaths = [];
      }
      const projects = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        const rows = [...document.querySelectorAll('#project-rows > tr:not(.row-panel)')];
        const cells = rows.length ? [...rows[0].children] : [];
        const btn = (id) => {
          const b = document.getElementById(id);
          return b ? { disabled: b.disabled, aria: b.getAttribute('aria-disabled'), popup: b.getAttribute('aria-haspopup') } : null;
        };
        return {
          count: t('#project-count'),
          search: !!document.querySelector('#project-search'),
          inlineForm: !!document.querySelector('#project-form') || !!document.querySelector('#new-project'),
          buttons: { new: btn('act-new'), temp: btn('act-temp'), folder: btn('act-folder'), imported: btn('act-import') },
          headers: [...document.querySelectorAll('.proj-grid thead th')].map((th) => th.textContent.replace(/[▲▼\\s]/g, '')),
          rows: rows.length,
          paths: rows.map((tr) => { const n = tr.querySelector('td.path-cell .p'); return n ? n.textContent : ''; }),
          pathTitles: rows.map((tr) => { const n = tr.querySelector('td.path-cell .p'); return n ? n.title : ''; }),
          pathActs: rows.map((tr) => !!tr.querySelector('td.path-cell [data-act="reveal"]')),
          pathFits: rows.map((tr) => {
            const n = tr.querySelector('td.path-cell .p');
            return n ? { scroll: n.scrollWidth, client: n.clientWidth } : null;
          }),
          sizes: rows.map((tr) => tr.children[3] ? tr.children[3].textContent.trim() : ''),
          ops: rows.map((tr) => [...tr.querySelectorAll('td:last-child button, td:last-child a')].map((n) => n.textContent.trim())),
          bg: cells.length > 1 ? cells[1].textContent.trim() : '',
          bgCells: rows.map((tr) => {
            const td = tr.children[1];
            const span = td ? td.querySelector('.bg-note') : null;
            const cs = span ? getComputedStyle(span) : null;
            return { text: span ? span.textContent.trim() : '', width: td ? td.clientWidth : 0, clamp: cs ? cs.webkitLineClamp : '' };
          }),
          rowText: t('#project-rows'),
          activity: t('#recent-activity'),
          rail: { schema: t('#rf-schema'), version: t('#rf-version'), data: t('#rf-data'), tools: t('#rf-tools') },
          dupCounts: ['#rf-projects', '#rf-requests', '#rf-findings'].filter((s) => document.querySelector(s)).length,
          dupRuntime: document.querySelector('#runtime-note') ? 1 : 0,
          summarySection: !!document.querySelector('.sum-tiles') || !!document.querySelector('#sum-projects') || /汇总/.test((document.querySelector('.main') || {}).innerText || '')
        };
      })()`);
      /* 项目页照 Yakit 的四个色块操作行 + 六列表格：
         - 只有「新建项目」可用；临时项目/新建文件夹/导入必须是 disabled + aria-disabled；
         - 「新建项目」带 aria-haspopup="dialog"，页面上**没有**内联表单（新建走模态框，
           模态的交互/请求/409/201 另有 projects-create-modal 一项）；
         - 表头必须是 项目 / 项目背景 / 存储路径 / 占用大小 / 最近活动 / 操作，
           批次/请求/发现三列是用户明确换掉的，出现即红；
         - 存储路径的**可见文本可以是单行省略（含 …）**，但 title 必须等于 API 的 db_path 全串，
           每行有 reveal 入口、路径不被裁切；完整路径浮层与 POST reveal 另测；
         - 项目背景 >=150px / 两行内 / 非空至少 4 字；
         - 每行大小是格式化数字或 —、操作有 编辑/删除/进入；
         - 「汇总」区块不许回来；运行时只在左栏底部。 */
      const sizeOk = (v) => /^(\d+(\.\d+)? (B|KB|MB)|—)$/.test(v);
      const opsOk = (arr) => ['编辑', '删除', '进入'].every((x) => arr.includes(x));
      const sameSet = (a, b) => a.length === b.length && JSON.stringify([...a].sort()) === JSON.stringify([...b].sort());
      add('projects', !!(projects
        && /^共 \d+ 个$/.test(projects.count)
        && projects.search
        && projects.inlineForm === false
        && projects.buttons.new && !projects.buttons.new.disabled && projects.buttons.new.popup === 'dialog'
        && ['temp', 'folder', 'imported'].every((k) => projects.buttons[k] && projects.buttons[k].disabled && projects.buttons[k].aria === 'true')
        && projects.headers.length === 6
        && ['项目', '项目背景', '存储路径', '占用大小', '最近活动', '操作'].every((h, i) => projects.headers[i] === h)
        && !/批次|请求|发现/.test(projects.headers.join(' '))
        && projects.rows >= 1
        && apiPaths.length === projects.rows
        && projects.paths.length === projects.rows && projects.paths.every((p) => p.length > 0)
        && projects.pathActs.length === projects.rows && projects.pathActs.every(Boolean)
        && projects.pathTitles.length === projects.rows && sameSet(projects.pathTitles, apiPaths)
        && projects.pathFits.every((f) => f && f.scroll <= f.client + 1)
        && projects.sizes.length === projects.rows && projects.sizes.every(sizeOk)
        && projects.ops.length === projects.rows && projects.ops.every(opsOk)
        && projects.bg.length > 0
        && projects.bgCells.length === projects.rows
        && projects.bgCells.every((c) => c.width >= 150 && c.clamp === '2'
          && (c.text === '—' || c.text.length >= 4))
        && projects.bgCells.some((c) => c.text !== '—' && c.text.length >= 4)
        && /\d{2}-\d{2} \d{2}:\d{2}/.test(projects.rowText)
        && /20\d\d-/.test(projects.activity)
        && /^v2$/.test(projects.rail.schema)
        && projects.rail.version === '0.1.0-m1'
        && projects.rail.data !== '' && projects.rail.data.indexOf('—') !== 0
        && /MCP/.test(projects.rail.tools)
        && projects.dupCounts === 0 && projects.dupRuntime === 0
        && !projects.summarySection),
      { count: projects && projects.count, headers: projects && projects.headers, rows: projects && projects.rows, paths: projects && projects.paths, apiPaths, pathFits: projects && projects.pathFits, sizes: projects && projects.sizes, ops: projects && projects.ops, bgCells: projects && projects.bgCells });

      /* 路径完整浮层：鼠标悬停/键盘聚焦都出现，文本必须等于 title 里的 db_path 全串，
         位置是 fixed（body 下），不能被表格的 overflow 容器裁掉。 */
      const pathSel = '#project-rows td.path-cell [data-act="reveal"]';
      const tipHover = await cdp.evaluate(`(async () => {
        const b = document.querySelector(${JSON.stringify(pathSel)});
        b.dispatchEvent(new MouseEvent('mouseenter', { bubbles: false }));
        await new Promise((r) => setTimeout(r, 140));
        const p = document.getElementById('path-pop');
        const r = p ? p.getBoundingClientRect() : { left: 0, top: 0, right: 0, bottom: 0 };
        return {
          open: !!p && !p.hidden, text: p ? p.textContent : '', title: b.title,
          pos: p ? getComputedStyle(p).position : '', rect: { left: r.left, top: r.top, right: r.right, bottom: r.bottom },
          vw: innerWidth, vh: innerHeight
        };
      })()`);
      await cdp.evaluate(`document.querySelector(${JSON.stringify(pathSel)}).dispatchEvent(new MouseEvent('mouseleave', { bubbles: false }))`);
      await sleep(300);
      const tipAfterLeave = await cdp.evaluate(`(() => { const p = document.getElementById('path-pop'); return !!p && !p.hidden; })()`);
      const tipFocus = await cdp.evaluate(`(async () => {
        const b = document.querySelector(${JSON.stringify(pathSel)});
        b.focus();
        // headless 下 focus() 不派发原生 focus 事件（元素本身确实成为 activeElement），
        // 这里补发同名事件，验证的是"聚焦处理器确实会显示浮层"这条接线。
        b.dispatchEvent(new FocusEvent('focus'));
        await new Promise((r) => setTimeout(r, 140));
        const p = document.getElementById('path-pop');
        return { open: !!p && !p.hidden, text: p ? p.textContent : '', title: b.title, focused: document.activeElement === b };
      })()`);
      await cdp.evaluate(`(() => {
        const b = document.querySelector(${JSON.stringify(pathSel)});
        b.dispatchEvent(new FocusEvent('blur'));
        b.blur();
      })()`);
      await sleep(300);
      const tipAfterBlur = await cdp.evaluate(`(() => { const p = document.getElementById('path-pop'); return !!p && !p.hidden; })()`);
      add('projects-path-pop', !!(tipHover && tipHover.open && tipHover.pos === 'fixed'
        && tipHover.text === tipHover.title && apiPaths.includes(tipHover.text)
        && tipHover.rect.left >= 0 && tipHover.rect.top >= 0
        && tipHover.rect.right <= tipHover.vw + 1 && tipHover.rect.bottom <= tipHover.vh + 1
        && !tipAfterLeave && tipFocus && tipFocus.open && tipFocus.focused
        && tipFocus.text === tipFocus.title && !tipAfterBlur),
      { hover: tipHover, afterLeave: tipAfterLeave, focus: tipFocus, afterBlur: tipAfterBlur });

      /* 点击路径必须发出 POST /api/projects/{id}/reveal。审计在 CDP 的 Fetch 阶段拦截并
         fulfill，绝不让请求到达服务端——否则真的可能弹出资源管理器。先验证 2xx 静默成功，
         再验证 5xx 时路径旁出现后端原文错误。 */
      let reveal = { enabled: false };
      try {
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*reveal*', requestStage: 'Request' }] });
        reveal.enabled = true;
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector(${JSON.stringify(pathSel)}).click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && /\/api\/projects\/\d+\/reveal$/.test(e.params.request.url)), { timeoutMs: 4000, label: 'reveal POST' });
        reveal.method = paused.params.request.method;
        reveal.url = paused.params.request.url;
        const reqHeaders = paused.params.request.headers || {};
        const ctKey = Object.keys(reqHeaders).find((k) => k.toLowerCase() === 'content-type');
        reveal.contentType = ctKey ? reqHeaders[ctKey] : '';
        reveal.body = paused.params.request.postData;
        reveal.busy = await cdp.evaluate(`(() => {
          const w = document.querySelector('#project-rows td.path-cell .path-wrap');
          const s = w ? w.querySelector('.path-busy') : null;
          return { isBusy: !!w && w.classList.contains('is-busy'), text: s ? s.textContent : '' };
        })()`);
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 202,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from('{}').toString('base64')
        });
        await sleep(700);
        reveal.success = await cdp.evaluate(`(() => {
          const w = document.querySelector('#project-rows td.path-cell .path-wrap');
          const err = w ? w.querySelector('.path-err') : null;
          return { isBusy: !!w && w.classList.contains('is-busy'), errHidden: !err || err.hidden, err: err ? err.textContent : '' };
        })()`);
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector(${JSON.stringify(pathSel)}).click()`);
        const paused2 = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && /\/api\/projects\/\d+\/reveal$/.test(e.params.request.url)), { timeoutMs: 4000, label: 'second reveal POST' });
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused2.params.requestId,
          responseCode: 500,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify({ error: '模拟资源管理器失败' })).toString('base64')
        });
        await sleep(700);
        reveal.failure = await cdp.evaluate(`(() => {
          const w = document.querySelector('#project-rows td.path-cell .path-wrap');
          const err = w ? w.querySelector('.path-err') : null;
          return { isBusy: !!w && w.classList.contains('is-busy'), errHidden: !err || err.hidden, err: err ? err.textContent : '' };
        })()`);
        // 404 / 501 必须是各自的可读文案，而不是统一的"打开失败"。
        const statusCase = async (code, body) => {
          cdp.events.length = 0;
          await cdp.evaluate(`document.querySelector(${JSON.stringify(pathSel)}).click()`);
          const p = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
            && e.params && /\/api\/projects\/\d+\/reveal$/.test(e.params.request.url)), { timeoutMs: 4000, label: 'reveal POST ' + code });
          await cdp.send('Fetch.fulfillRequest', {
            requestId: p.params.requestId,
            responseCode: code,
            responseHeaders: [{ name: 'content-type', value: 'application/json' }],
            body: Buffer.from(JSON.stringify(body)).toString('base64')
          });
          await sleep(700);
          return cdp.evaluate(`(() => {
            const err = document.querySelector('#project-rows td.path-cell .path-err');
            return { hidden: !err || err.hidden, text: err ? err.textContent : '' };
          })()`);
        };
        reveal.err404 = await statusCase(404, { error: 'hidden 404 body' });
        reveal.err501 = await statusCase(501, { error: 'hidden 501 body' });
      } catch (e) {
        reveal.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
      }
      add('projects-path-reveal', !!(reveal.enabled && reveal.method === 'POST'
        && /\/api\/projects\/\d+\/reveal$/.test(reveal.url || '')
        && /application\/json/i.test(reveal.contentType || '') && reveal.body === '{}'
        && reveal.busy && reveal.busy.isBusy && /正在打开/.test(reveal.busy.text)
        && reveal.success && !reveal.success.isBusy && reveal.success.errHidden
        && reveal.failure && !reveal.failure.isBusy && !reveal.failure.errHidden
        && /模拟资源管理器失败/.test(reveal.failure.err)
        && reveal.err404 && !reveal.err404.hidden && /项目已不存在/.test(reveal.err404.text)
        && reveal.err501 && !reveal.err501.hidden && /当前系统不支持打开文件管理器/.test(reveal.err501.text)),
      reveal);

      /* 三个"未实现"块必须真的什么都不做：点它们之前与之后，URL、新建模态框的存在、
         项目行数都必须一样。 */
      const beforeClick = await cdp.evaluate(`(() => ({
        url: location.pathname + location.search,
        createOpen: !!document.querySelector('#create-modal'),
        rows: document.querySelectorAll('#project-rows > tr:not(.row-panel)').length
      }))()`);
      await cdp.evaluate(`document.querySelector('#act-temp').click()`);
      await cdp.evaluate(`document.querySelector('#act-folder').click()`);
      await cdp.evaluate(`document.querySelector('#act-import').click()`);
      await settle();
      const afterClick = await cdp.evaluate(`(() => ({
        url: location.pathname + location.search,
        createOpen: !!document.querySelector('#create-modal'),
        rows: document.querySelectorAll('#project-rows > tr:not(.row-panel)').length
      }))()`);
      add('projects-actions', !!(beforeClick && afterClick
        && beforeClick.url === afterClick.url
        && beforeClick.createOpen === afterClick.createOpen && beforeClick.createOpen === false
        && beforeClick.rows === afterClick.rows),
      { beforeClick, afterClick });

      /* 搜索与最近活动排序是真实现：搜索后行数缩小且每行都命中，清空后恢复；
         点「最近活动」表头两次，分别验证升序/降序（— 永远排最后）。 */
      const firstName = await cdp.evaluate(`(() => { const n = document.querySelector('#project-rows tr .pn'); return n ? n.textContent.trim() : ''; })()`);
      const beforeRows = projects ? projects.rows : 0;
      await cdp.evaluate(`(() => {
        const i = document.querySelector('#project-search');
        i.value = ${JSON.stringify(firstName)};
        i.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await settle();
      const searched = await cdp.evaluate(`(() => {
        const rows = [...document.querySelectorAll('#project-rows > tr:not(.row-panel)')];
        const names = [...document.querySelectorAll('#project-rows tr .pn')].map((n) => n.textContent.trim());
        return { rows: rows.length, names: names };
      })()`);
      await cdp.evaluate(`(() => {
        const i = document.querySelector('#project-search');
        i.value = '';
        i.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      await settle();
      const restored = await cdp.evaluate(`document.querySelectorAll('#project-rows > tr:not(.row-panel)').length`);
      const readDates = `[...document.querySelectorAll('#project-rows > tr:not(.row-panel)')].map((tr) => tr.children[4] ? tr.children[4].textContent.trim() : '')`;
      await cdp.evaluate(`document.querySelector('.proj-grid th[data-sort="recent"]').click()`);
      await settle();
      const ascDates = await cdp.evaluate(readDates);
      await cdp.evaluate(`document.querySelector('.proj-grid th[data-sort="recent"]').click()`);
      await settle();
      const descDates = await cdp.evaluate(readDates);
      const dated = (arr) => arr.filter((d) => d !== '—');
      const sortedBy = (arr, dir) => {
        const firstEmpty = arr.indexOf('—');
        if (firstEmpty !== -1 && arr.slice(firstEmpty).some((d) => d !== '—')) return false;
        const vals = dated(arr);
        return vals.every((v, i) => i === 0 || (dir === 'asc' ? vals[i - 1] <= v : vals[i - 1] >= v));
      };
      add('projects-search-sort', !!(
        firstName && beforeRows >= 1
        && searched && searched.rows >= 1 && searched.rows <= beforeRows
        && searched.names.every((n) => n.indexOf(firstName) >= 0)
        && restored === beforeRows
        && sortedBy(ascDates, 'asc') && sortedBy(descDates, 'desc')
      ), { firstName, beforeRows, searched, restored, ascDates, descDates });

      /* 编辑：模态框预填三个字段；Esc/遮罩关闭回焦；409 留框、200 只更新该行。
         全程 Fetch 拦截 PATCH，不真改 API。 */
      const editInfo = await cdp.evaluate(`(() => {
        const b = document.querySelector('#project-rows [data-act="edit"]');
        const tr = b ? b.closest('tr') : null;
        return { id: b ? b.dataset.id : '', name: tr ? tr.querySelector('.pn').textContent.trim() : '' };
      })()`);
      const editApi = apiItems.find((p) => String(p.id) === editInfo.id) || null;
      const readEditModal = `(() => {
        const scrim = document.querySelector('#edit-scrim');
        const dlg = document.querySelector('#edit-modal');
        const name = document.querySelector('#edit-name');
        const notes = document.querySelector('#edit-notes');
        const save = document.querySelector('#edit-save');
        const cancel = document.querySelector('#edit-cancel');
        if (!scrim || !dlg || !name || !notes || !save || !cancel) return { open: false };
        const r = dlg.getBoundingClientRect();
        const cr = cancel.getBoundingClientRect();
        const sr = save.getBoundingClientRect();
        return {
          open: true, scrim: true, dialog: true, role: dlg.getAttribute('role'),
          ariaModal: dlg.getAttribute('aria-modal'),
          title: document.querySelector('#edit-title') ? document.querySelector('#edit-title').textContent : '',
          name: name.value, notes: notes.value,
          inputs: [...dlg.querySelectorAll('input')].map((n) => ({ id: n.id, type: n.type })),
          maxName: name.maxLength, maxNotes: notes.maxLength,
          focusName: document.activeElement === name,
          saveText: save.textContent, saveDisabled: save.disabled,
          cancelWidth: cr.width, saveWidth: sr.width,
          bodyOverflow: getComputedStyle(document.body).overflow,
          bodyLocked: document.body.classList.contains('modal-open'),
          centerX: (r.left + r.right) / 2, centerY: (r.top + r.bottom) / 2, vw: innerWidth, vh: innerHeight
        };
      })()`;
      await cdp.evaluate(`document.querySelector('#project-rows [data-act="edit"]').click()`);
      await sleep(120);
      const editModal = await cdp.evaluate(readEditModal);
      await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
      await sleep(120);
      const editEsc = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#edit-modal'),
        focusText: document.activeElement ? document.activeElement.textContent.trim() : '',
        bodyLocked: document.body.classList.contains('modal-open')
      }))()`);
      await cdp.evaluate(`document.querySelector('#project-rows [data-act="edit"]').click()`);
      await sleep(120);
      await cdp.evaluate(`document.querySelector('#edit-scrim').dispatchEvent(new MouseEvent('click', { bubbles: true }))`);
      await sleep(120);
      const editScrim = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#edit-modal'),
        focusText: document.activeElement ? document.activeElement.textContent.trim() : ''
      }))()`);

      let editFail = {};
      try {
        await cdp.evaluate(`document.querySelector('#project-rows [data-act="edit"]').click()`);
        await sleep(100);
        await cdp.evaluate(`(() => {
          const n = document.querySelector('#edit-name');
          n.value = ${JSON.stringify(editInfo.name + '-409')};
          n.dispatchEvent(new Event('input', { bubbles: true }));
        })()`);
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*api/projects/*', requestStage: 'Request' }] });
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector('#edit-save').click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && e.params.request.method === 'PATCH'), { timeoutMs: 4000, label: 'edit PATCH 409' });
        editFail.busy = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#edit-modal'),
          saveText: document.querySelector('#edit-save') ? document.querySelector('#edit-save').textContent : '',
          saveDisabled: document.querySelector('#edit-save') ? document.querySelector('#edit-save').disabled : null,
          nameDisabled: document.querySelector('#edit-name') ? document.querySelector('#edit-name').disabled : null,
          notesDisabled: document.querySelector('#edit-notes') ? document.querySelector('#edit-notes').disabled : null,
          cancelDisabled: document.querySelector('#edit-cancel') ? document.querySelector('#edit-cancel').disabled : null
        }))()`);
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 409,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify({ error: 'name taken' })).toString('base64')
        });
        await sleep(500);
        editFail.after = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#edit-modal'),
          note: document.querySelector('#edit-note') ? document.querySelector('#edit-note').textContent : '',
          noteHidden: document.querySelector('#edit-note') ? document.querySelector('#edit-note').hidden : null,
          saveDisabled: document.querySelector('#edit-save') ? document.querySelector('#edit-save').disabled : null,
          nameDisabled: document.querySelector('#edit-name') ? document.querySelector('#edit-name').disabled : null
        }))()`);
      } catch (e) {
        editFail.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
        await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
        await sleep(120);
      }

      let editOk = {};
      try {
        const newName = editInfo.name + '·已改';
        await cdp.evaluate(`document.querySelector('#project-rows [data-act="edit"]').click()`);
        await sleep(100);
        await cdp.evaluate(`(() => {
          const n = document.querySelector('#edit-name');
          n.value = ${JSON.stringify(newName)};
          n.dispatchEvent(new Event('input', { bubbles: true }));
        })()`);
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*api/projects/*', requestStage: 'Request' }] });
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector('#edit-save').click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && e.params.request.method === 'PATCH'), { timeoutMs: 4000, label: 'edit PATCH 200' });
        const headers = paused.params.request.headers || {};
        const ctKey = Object.keys(headers).find((k) => k.toLowerCase() === 'content-type');
        editOk.request = { contentType: ctKey ? headers[ctKey] : '', body: paused.params.request.postData || '' };
        const updated = Object.assign({}, editApi, { name: newName });
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 200,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify(updated)).toString('base64')
        });
        await sleep(500);
        editOk.after = await cdp.evaluate(`(() => {
          const b = document.querySelector('#project-rows [data-act="edit"][data-id="${editInfo.id}"]');
          const tr = b ? b.closest('tr') : null;
          return {
            modalOpen: !!document.querySelector('#edit-modal'),
            rowName: tr ? tr.querySelector('.pn').textContent.trim() : '',
            focusText: document.activeElement ? document.activeElement.textContent.trim() : ''
          };
        })()`);
        const list = await fetch(base + '/api/projects', { signal: AbortSignal.timeout(3000) });
        const body = await list.json();
        const still = ((body && body.items) || []).find((p) => String(p.id) === editInfo.id);
        editOk.apiName = still ? still.name : '';
      } catch (e) {
        editOk.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
      }

      add('projects-edit-modal', !!(editInfo.id && editApi && editModal.open && editModal.scrim && editModal.dialog
        && editModal.role === 'dialog' && editModal.ariaModal === 'true'
        && editModal.title === '编辑项目「' + editInfo.name + '」'
        && editModal.name === editInfo.name && editApi.name === editInfo.name
        && editModal.notes === (editApi.notes || '')
        && editModal.inputs.length === 2
        && editModal.inputs[0].id === 'edit-name' && editModal.inputs[0].type === 'text'
        && editModal.inputs[1].id === 'edit-notes' && editModal.inputs[1].type === 'text'
        && !editModal.inputs.some((n) => n.type === 'date')
        && editModal.maxName === 80 && editModal.maxNotes === 200
        && editModal.focusName && editModal.bodyLocked && editModal.bodyOverflow === 'hidden'
        && editModal.saveText === '保存' && editModal.saveDisabled === false
        && Math.abs(editModal.cancelWidth - editModal.saveWidth) <= 1
        && Math.abs(editModal.centerX - editModal.vw / 2) <= 24
        && Math.abs(editModal.centerY - editModal.vh / 2) <= 24
        && !editEsc.open && /编辑/.test(editEsc.focusText) && !editEsc.bodyLocked
        && !editScrim.open && /编辑/.test(editScrim.focusText)
        && editFail.busy && editFail.busy.open && editFail.busy.saveText === '保存中…'
        && editFail.busy.saveDisabled === true && editFail.busy.nameDisabled === true
        && editFail.busy.notesDisabled === true && editFail.busy.cancelDisabled === true
        && editFail.after && editFail.after.open && editFail.after.noteHidden === false
        && editFail.after.note === '项目名已被占用'
        && editFail.after.saveDisabled === false && editFail.after.nameDisabled === false
        && editOk.request && /application\/json/i.test(editOk.request.contentType)
        && !/authorized_until/.test(editOk.request.body || '')
        && editOk.after && !editOk.after.modalOpen && editOk.after.rowName === editInfo.name + '·已改'
        && /编辑/.test(editOk.after.focusText) && editOk.apiName === editInfo.name),
      { editInfo, editApi: editApi ? { id: editApi.id, name: editApi.name, notes: editApi.notes } : null, editModal, editEsc, editScrim, editFail, editOk });

      /* 删除：点「删除」必须弹居中模态框（不是行内面板）。输入错误/正确、Esc、
         遮罩、背景滚动锁、焦点回到触发按钮，以及警告里的数量与库文件路径。 */
      const delName = await cdp.evaluate(`(() => {
        const b = document.querySelector('#project-rows [data-act="del"]');
        const tr = b ? b.closest('tr') : null;
        const n = tr ? tr.querySelector('.pn') : null;
        return n ? n.textContent.trim() : '';
      })()`);
      await cdp.evaluate(`document.querySelector('#project-rows [data-act="del"]').click()`);
      await settle();
      const delModal = await cdp.evaluate(`(() => {
        const scrim = document.querySelector('#delete-scrim');
        const dlg = document.querySelector('#delete-modal');
        const input = document.querySelector('#del-confirm');
        const warn = document.querySelector('#delete-warn');
        const doBtn = document.querySelector('#del-do');
        if (!scrim || !dlg || !input) return { open: false };
        const r = dlg.getBoundingClientRect();
        return {
          open: true, scrim: !!scrim, dialog: !!dlg,
          role: dlg.getAttribute('role'), ariaModal: dlg.getAttribute('aria-modal'),
          title: document.querySelector('#delete-title') ? document.querySelector('#delete-title').textContent : '',
          warn: warn ? warn.textContent : '', placeholder: input.placeholder,
          confirmText: doBtn ? doBtn.textContent : '', disabled: doBtn ? doBtn.disabled : null,
          activeIsInput: document.activeElement === input,
          bodyOverflow: getComputedStyle(document.body).overflow,
          bodyLocked: document.body.classList.contains('modal-open'),
          centerX: (r.left + r.right) / 2, centerY: (r.top + r.bottom) / 2, vw: innerWidth, vh: innerHeight
        };
      })()`);
      await cdp.evaluate(`(() => {
        const i = document.querySelector('#del-confirm');
        i.value = '__wrong__';
        i.dispatchEvent(new Event('input', { bubbles: true }));
      })()`);
      const delWrong = await cdp.evaluate(`document.querySelector('#del-do').disabled`);
      const correctEnabled = await cdp.evaluate(`(() => {
        const i = document.querySelector('#del-confirm');
        i.value = ${JSON.stringify(delName)};
        i.dispatchEvent(new Event('input', { bubbles: true }));
        return !document.querySelector('#del-do').disabled;
      })()`);
      await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
      await sleep(120);
      const delEsc = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#delete-modal'),
        focusText: document.activeElement ? document.activeElement.textContent.trim() : '',
        bodyLocked: document.body.classList.contains('modal-open')
      }))()`);
      await cdp.evaluate(`document.querySelector('#project-rows [data-act="del"]').click()`);
      await settle();
      await cdp.evaluate(`document.querySelector('#delete-scrim').dispatchEvent(new MouseEvent('click', { bubbles: true }))`);
      await sleep(120);
      const delScrim = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#delete-modal'),
        focusText: document.activeElement ? document.activeElement.textContent.trim() : ''
      }))()`);
      add('projects-delete', !!(delModal.open && delModal.scrim && delModal.dialog
        && delModal.role === 'dialog' && delModal.ariaModal === 'true'
        && delModal.title === '删除项目「' + delName + '」'
        && /批次/.test(delModal.warn) && /请求/.test(delModal.warn) && /发现/.test(delModal.warn)
        && delModal.warn.indexOf('G:') >= 0
        && delModal.placeholder === delName && delModal.confirmText === '确定删除'
        && delModal.disabled === true && delModal.activeIsInput
        && delModal.bodyLocked && delModal.bodyOverflow === 'hidden'
        && Math.abs(delModal.centerX - delModal.vw / 2) <= 24
        && Math.abs(delModal.centerY - delModal.vh / 2) <= 24
        && delWrong === true && correctEnabled === true
        && !delEsc.open && /删除/.test(delEsc.focusText) && !delEsc.bodyLocked
        && !delScrim.open && /删除/.test(delScrim.focusText)),
      { delModal, delWrong, correctEnabled, delEsc, delScrim });

      /* 删除失败必须留在模态框内显示后端原文；提交中输入/取消/确定都锁住。
         同样用 Fetch 拦截，绝不让审计真删掉临时项目。 */
      let delFail = {};
      try {
        await cdp.evaluate(`document.querySelector('#project-rows [data-act="del"]').click()`);
        await settle();
        await cdp.evaluate(`(() => {
          const i = document.querySelector('#del-confirm');
          i.value = ${JSON.stringify(delName)};
          i.dispatchEvent(new Event('input', { bubbles: true }));
        })()`);
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*api/projects/*', requestStage: 'Request' }] });
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector('#del-do').click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && e.params.request.method === 'DELETE'), { timeoutMs: 4000, label: 'delete request' });
        delFail.busy = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#delete-modal'),
          button: document.querySelector('#del-do') ? document.querySelector('#del-do').textContent : '',
          confirmDisabled: document.querySelector('#del-do') ? document.querySelector('#del-do').disabled : null,
          inputDisabled: document.querySelector('#del-confirm') ? document.querySelector('#del-confirm').disabled : null,
          cancelDisabled: document.querySelector('#del-cancel') ? document.querySelector('#del-cancel').disabled : null
        }))()`);
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 500,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify({ error: '模拟删除失败：文件被占用' })).toString('base64')
        });
        await sleep(600);
        delFail.after = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#delete-modal'),
          note: document.querySelector('#del-note') ? document.querySelector('#del-note').textContent : '',
          noteHidden: document.querySelector('#del-note') ? document.querySelector('#del-note').hidden : null,
          confirmDisabled: document.querySelector('#del-do') ? document.querySelector('#del-do').disabled : null,
          inputDisabled: document.querySelector('#del-confirm') ? document.querySelector('#del-confirm').disabled : null
        }))()`);
      } catch (e) {
        delFail.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
        await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
        await sleep(120);
      }
      add('projects-delete-error', !!(delFail.busy && delFail.busy.open
        && delFail.busy.button === '删除中…' && delFail.busy.confirmDisabled === true
        && delFail.busy.inputDisabled === true && delFail.busy.cancelDisabled === true
        && delFail.after && delFail.after.open && delFail.after.noteHidden === false
        && /模拟删除失败：文件被占用/.test(delFail.after.note)
        && delFail.after.confirmDisabled === false && delFail.after.inputDisabled === false),
      delFail);

      /* 新建：点「新建项目」必须弹**居中模态框**（不是内联表单）。空名称主按钮禁用，
         填名称后可用；Esc/遮罩关闭且焦点回到触发按钮；POST 只发 name/notes；
         409 留在框内显示原文，201 关闭模态、新行出现（用返回的那一行更新本地列表）。 */
      const beforeCreateRows = await cdp.evaluate(`document.querySelectorAll('#project-rows > tr:not(.row-panel)').length`);
      await cdp.evaluate(`document.querySelector('#act-new').click()`);
      await sleep(120);
      const createModal = await cdp.evaluate(`(() => {
        const scrim = document.querySelector('#create-scrim');
        const dlg = document.querySelector('#create-modal');
        const name = document.querySelector('#new-name');
        const notes = document.querySelector('#new-notes');
        const doBtn = document.querySelector('#create-do');
        const cancel = document.querySelector('#create-cancel');
        const hint = dlg ? dlg.querySelector('.msg-note') : null;
        if (!scrim || !dlg || !name || !notes || !doBtn || !cancel) return { open: false };
        const r = dlg.getBoundingClientRect();
        const cr = cancel.getBoundingClientRect();
        const dr = doBtn.getBoundingClientRect();
        return {
          open: true, scrim: !!scrim, dialog: !!dlg,
          role: dlg.getAttribute('role'), ariaModal: dlg.getAttribute('aria-modal'),
          title: document.querySelector('#create-title') ? document.querySelector('#create-title').textContent : '',
          inputs: [...dlg.querySelectorAll('input')].map((n) => ({ id: n.id, type: n.type, max: n.maxLength })),
          nameValue: name.value, notesValue: notes.value,
          focusName: document.activeElement === name,
          confirmText: doBtn.textContent, confirmDisabled: doBtn.disabled,
          cancelText: cancel.textContent,
          buttonsEqual: Math.abs(cr.width - dr.width) <= 1,
          hint: hint ? hint.textContent : '',
          bodyLocked: document.body.classList.contains('modal-open'),
          bodyOverflow: getComputedStyle(document.body).overflow,
          centerX: (r.left + r.right) / 2, centerY: (r.top + r.bottom) / 2, vw: innerWidth, vh: innerHeight
        };
      })()`);
      const createTyped = await cdp.evaluate(`(() => {
        const n = document.querySelector('#new-name');
        n.value = '审计新建项目';
        n.dispatchEvent(new Event('input', { bubbles: true }));
        const notes = document.querySelector('#new-notes');
        notes.value = '审计模态创建';
        notes.dispatchEvent(new Event('input', { bubbles: true }));
        return { enabled: !document.querySelector('#create-do').disabled };
      })()`);
      await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
      await sleep(120);
      const createEsc = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#create-modal'),
        focusId: document.activeElement ? document.activeElement.id : '',
        focusText: document.activeElement ? document.activeElement.textContent.replace(/\\s+/g, ' ').trim() : '',
        bodyLocked: document.body.classList.contains('modal-open')
      }))()`);
      await cdp.evaluate(`document.querySelector('#act-new').click()`);
      await sleep(120);
      await cdp.evaluate(`document.querySelector('#create-scrim').dispatchEvent(new MouseEvent('click', { bubbles: true }))`);
      await sleep(120);
      const createScrim = await cdp.evaluate(`(() => ({
        open: !!document.querySelector('#create-modal'),
        focusId: document.activeElement ? document.activeElement.id : ''
      }))()`);

      let createFail = {};
      try {
        await cdp.evaluate(`document.querySelector('#act-new').click()`);
        await sleep(120);
        await cdp.evaluate(`(() => {
          const n = document.querySelector('#new-name');
          n.value = '审计重复项目';
          n.dispatchEvent(new Event('input', { bubbles: true }));
        })()`);
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*api/projects', requestStage: 'Request' }] });
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector('#create-do').click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && e.params.request.method === 'POST'
          && /\/api\/projects$/.test(new URL(e.params.request.url).pathname)), { timeoutMs: 4000, label: 'create POST 409' });
        const headers = paused.params.request.headers || {};
        const ctKey = Object.keys(headers).find((k) => k.toLowerCase() === 'content-type');
        createFail.request = {
          method: paused.params.request.method,
          path: new URL(paused.params.request.url).pathname,
          contentType: ctKey ? headers[ctKey] : '',
          body: paused.params.request.postData || ''
        };
        createFail.busy = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#create-modal'),
          confirmText: document.querySelector('#create-do') ? document.querySelector('#create-do').textContent : '',
          confirmDisabled: document.querySelector('#create-do') ? document.querySelector('#create-do').disabled : null,
          nameDisabled: document.querySelector('#new-name') ? document.querySelector('#new-name').disabled : null,
          notesDisabled: document.querySelector('#new-notes') ? document.querySelector('#new-notes').disabled : null,
          cancelDisabled: document.querySelector('#create-cancel') ? document.querySelector('#create-cancel').disabled : null
        }))()`);
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 409,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify({ error: 'project name taken' })).toString('base64')
        });
        await sleep(500);
        createFail.after = await cdp.evaluate(`(() => ({
          open: !!document.querySelector('#create-modal'),
          note: document.querySelector('#create-note') ? document.querySelector('#create-note').textContent : '',
          noteHidden: document.querySelector('#create-note') ? document.querySelector('#create-note').hidden : null,
          confirmDisabled: document.querySelector('#create-do') ? document.querySelector('#create-do').disabled : null,
          nameDisabled: document.querySelector('#new-name') ? document.querySelector('#new-name').disabled : null,
          cancelDisabled: document.querySelector('#create-cancel') ? document.querySelector('#create-cancel').disabled : null
        }))()`);
      } catch (e) {
        createFail.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
        await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
        await sleep(120);
      }

      let createOk = {};
      try {
        await cdp.evaluate(`document.querySelector('#act-new').click()`);
        await sleep(120);
        await cdp.evaluate(`(() => {
          const n = document.querySelector('#new-name');
          n.value = '审计新建项目';
          n.dispatchEvent(new Event('input', { bubbles: true }));
          const m = document.querySelector('#new-notes');
          m.value = '审计模态创建';
          m.dispatchEvent(new Event('input', { bubbles: true }));
        })()`);
        await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*api/projects', requestStage: 'Request' }] });
        cdp.events.length = 0;
        await cdp.evaluate(`document.querySelector('#create-do').click()`);
        const paused = await waitFor(() => cdp.events.find((e) => e.method === 'Fetch.requestPaused'
          && e.params && e.params.request.method === 'POST'
          && /\/api\/projects$/.test(new URL(e.params.request.url).pathname)), { timeoutMs: 4000, label: 'create POST 201' });
        const headers = paused.params.request.headers || {};
        const ctKey = Object.keys(headers).find((k) => k.toLowerCase() === 'content-type');
        createOk.request = {
          method: paused.params.request.method,
          path: new URL(paused.params.request.url).pathname,
          contentType: ctKey ? headers[ctKey] : '',
          body: paused.params.request.postData || ''
        };
        const fakeCreated = {
          id: 999999, name: '审计新建项目', status: 'active', notes: '审计模态创建',
          created_at: '2026-11-19T06:00:00Z', created_at_text: '2026-11-19 14:00',
          run_count: 0, request_count: 0, finding_count: 0,
          db_path: 'G:\\audit\\projects\\999999.db', size_bytes: 1234,
          last_activity: null, last_activity_text: '—'
        };
        await cdp.send('Fetch.fulfillRequest', {
          requestId: paused.params.requestId,
          responseCode: 201,
          responseHeaders: [{ name: 'content-type', value: 'application/json' }],
          body: Buffer.from(JSON.stringify(fakeCreated)).toString('base64')
        });
        await sleep(600);
        createOk.after = await cdp.evaluate(`(() => {
          const rows = [...document.querySelectorAll('#project-rows > tr:not(.row-panel)')];
          const names = rows.map((tr) => { const n = tr.querySelector('.pn'); return n ? n.textContent.trim() : ''; });
          return {
            modalOpen: !!document.querySelector('#create-modal'),
            bodyLocked: document.body.classList.contains('modal-open'),
            rows: rows.length, names,
            focusId: document.activeElement ? document.activeElement.id : '',
            status: document.querySelector('#list-status') ? document.querySelector('#list-status').textContent : ''
          };
        })()`);
      } catch (e) {
        createOk.error = e.message;
      } finally {
        try { await cdp.send('Fetch.disable'); } catch { /* ignore */ }
        await cdp.evaluate(`document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }))`);
        await sleep(120);
      }

      const parseJsonBody = (req) => {
        try { return JSON.parse(req.body || '{}'); } catch { return null; }
      };
      const failBody = createFail.request ? parseJsonBody(createFail.request) : null;
      const okBody = createOk.request ? parseJsonBody(createOk.request) : null;
      add('projects-create-modal', !!(createModal.open && createModal.scrim && createModal.dialog
        && createModal.role === 'dialog' && createModal.ariaModal === 'true'
        && createModal.title === '新建项目'
        && createModal.inputs.length === 2
        && createModal.inputs[0].id === 'new-name' && createModal.inputs[0].type === 'text' && createModal.inputs[0].max === 80
        && createModal.inputs[1].id === 'new-notes' && createModal.inputs[1].type === 'text' && createModal.inputs[1].max === 200
        && !createModal.inputs.some((n) => n.type === 'date')
        && createModal.nameValue === '' && createModal.notesValue === ''
        && createModal.focusName && createModal.bodyLocked && createModal.bodyOverflow === 'hidden'
        && createModal.confirmText === '创建' && createModal.confirmDisabled === true
        && createModal.cancelText === '取消' && createModal.buttonsEqual
        && /名称必填/.test(createModal.hint)
        && Math.abs(createModal.centerX - createModal.vw / 2) <= 24
        && Math.abs(createModal.centerY - createModal.vh / 2) <= 24
        && createTyped.enabled === true
        && !createEsc.open && createEsc.focusId === 'act-new' && !createEsc.bodyLocked
        && !createScrim.open && createScrim.focusId === 'act-new'
        && createFail.request && createFail.request.method === 'POST' && createFail.request.path === '/api/projects'
        && /application\/json/i.test(createFail.request.contentType)
        && failBody && failBody.name === '审计重复项目' && !('notes' in failBody) && !failBody.authorized_until
        && createFail.busy && createFail.busy.open && createFail.busy.confirmText === '创建中…'
        && createFail.busy.confirmDisabled === true && createFail.busy.nameDisabled === true
        && createFail.busy.notesDisabled === true && createFail.busy.cancelDisabled === true
        && createFail.after && createFail.after.open && createFail.after.noteHidden === false
        && createFail.after.note === '项目名已被占用'
        && createFail.after.confirmDisabled === false && createFail.after.nameDisabled === false
        && createFail.after.cancelDisabled === false
        && createOk.request && createOk.request.method === 'POST' && createOk.request.path === '/api/projects'
        && /application\/json/i.test(createOk.request.contentType)
        && okBody && okBody.name === '审计新建项目' && okBody.notes === '审计模态创建' && !okBody.authorized_until
        && createOk.after && createOk.after.modalOpen === false && createOk.after.bodyLocked === false
        && createOk.after.rows === beforeCreateRows + 1
        && createOk.after.names.indexOf('审计新建项目') >= 0
        && createOk.after.focusId === 'act-new'
        && /已新建项目「审计新建项目」/.test(createOk.after.status)),
      { createModal, createTyped, createEsc, createScrim, createFail, createOk, beforeCreateRows });

      await visit('/no-such-page');
      const nf = {
        status: await cdp.evaluate(text('#nf-status')),
        meta: await cdp.evaluate(text('#nf-meta'))
      };
      add('not-found', !!(/项目/.test(nf.status) && /schema/.test(nf.status) && /^v2$/.test(nf.meta)), nf);

      await visit('/p/' + projectId + '/overview');
      const pfoot = await cdp.evaluate(`(() => {
        const t = (s) => { const n = document.querySelector(s); return n ? n.textContent.replace(/\\s+/g, ' ').trim() : ''; };
        return { runs: t('#rf-runs'), requests: t('#rf-requests'), findings: t('#rf-findings'), schema: t('#rf-schema'), version: t('#rf-version'), data: t('#rf-data'), tools: t('#rf-tools') };
      })()`);
      add('project-rail-foot', !!(pfoot && /^[0-9]+$/.test(pfoot.runs) && /^[0-9]+$/.test(pfoot.requests)
        && /^[0-9]+$/.test(pfoot.findings) && /^v2$/.test(pfoot.schema) && pfoot.version === '0.1.0-m1'
        && pfoot.data.indexOf('—') !== 0 && /MCP/.test(pfoot.tools)),
      pfoot || {});

      return { results, violations };
    };

    /* ---- nav 两层：左栏只画当前所在那一层的项，项目页顶栏必须能回项目管理 ----
     *
     * 这是界面里最容易被"顺手改回去"的一条：一个把十项都画出来的实现，在测量层（对比度/
     * 截断/对齐）里完全正常，只在信息架构上错了。所以它在真实 DOM 上量：
     *   - 全局页：左栏里不许出现项目内那六个词；顶栏不许出现项目名或"← 项目管理"。
     *   - 项目页：左栏里不许出现插件/模型/知识中心（以及它们的功能名）；顶栏必须有
     *     "← 项目管理" 返回链路。
     *   - 授权概念已整体移除：/projects 与 /p/{id}/scope 的正文不许再出现「授权」。
     *
     * 量的是 textContent，所以它证明的是"这些字真的没有画在页面上"，不是"源码里没有这个词"。 */
    const runNavLayers = async () => {
      const violations = [];
      const inspect = `(() => {
        const rail = document.querySelector('.rail');
        const top = document.querySelector('.top');
        return {
          rail: rail ? rail.textContent.replace(/\\s+/g, ' ').trim() : null,
          top: top ? top.textContent.replace(/\\s+/g, ' ').trim() : null,
          body: document.body ? document.body.textContent.replace(/\\s+/g, ' ').trim() : null
        };
      })()`;
      const pages = [
        // 顺序与左栏一致（项目管理 → 知识中心 → 模型管理 → 插件管理 → 资源中心 → 系统设置），
        // 这样报告里读到的次序就是用户看到的次序。
        { key: 'projects', path: '/projects', layer: 'global' },
        { key: 'kb', path: '/kb', layer: 'global' },
        { key: 'models', path: '/models', layer: 'global' },
        // 第二层子页仍然是全局层：它有子目录，但没有项目内页的七项，也没有「← 项目管理」。
        { key: 'models/skills', path: '/models/skills', layer: 'global' },
        { key: 'plugins', path: '/plugins', layer: 'global' },
        { key: 'resources', path: '/resources', layer: 'global' },
        { key: 'resources/runtimes', path: '/resources/runtimes', layer: 'global' },
        { key: 'resources/attachments', path: '/resources/attachments', layer: 'global' },
        { key: 'settings', path: '/settings', layer: 'global' },
        { key: 'p/overview', path: '/p/' + projectId + '/overview', layer: 'project' },
        { key: 'p/console', path: '/p/' + projectId + '/console', layer: 'project' },
        { key: 'p/scope', path: '/p/' + projectId + '/scope', layer: 'project' },
        { key: 'p/recon', path: '/p/' + projectId + '/recon', layer: 'project' },
        { key: 'p/requests', path: projectRequests, layer: 'project' },
        { key: 'p/findings', path: '/p/' + projectId + '/findings', layer: 'project' },
        { key: 'p/report', path: '/p/' + projectId + '/report', layer: 'project' }
      ];
      for (const page of pages) {
        await cdp.send('Page.navigate', { url: base + page.path });
        await settle();
        const dom = await cdp.evaluate(inspect);
        if (!dom || dom.rail === null || dom.top === null) {
          violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.rail',
            text: 'no rail/top element: the shell did not render' });
          continue;
        }
        if (page.layer === 'global') {
          for (const label of PROJECT_LABELS) {
            if (dom.rail.includes(label)) {
              violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.rail',
                text: 'a global page shows the project item "' + label + '" in the rail' });
            }
          }
          // 全局区的**顺序**。左栏是这个产品唯一一张地图，位置变了和改名是同一类破坏，只是更隐蔽
          // （页面看起来完全正常，只是次序不对）。判据用 rail 的 textContent 里各标签首次出现的
          // 位置必须单调递增——textContent 保留 DOM 顺序，所以这是真的顺序检查，不是"都在就行"。
          let prevAt = -1;
          for (const label of GLOBAL_LABELS) {
            const at = dom.rail.indexOf(label);
            if (at < 0) {
              violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.rail',
                text: 'the global rail is missing "' + label + '"' });
              continue;
            }
            if (at < prevAt) {
              violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.rail',
                text: 'the global rail order is wrong at "' + label + '": got '
                  + GLOBAL_LABELS.join(' / ') });
              break;
            }
            prevAt = at;
          }
          // 授权概念已整体移除：只有项目管理页做正文级负向断言。
          if (page.key === 'projects' && dom.body && dom.body.includes('授权')) {
            violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: 'body',
              text: 'the projects page still mentions 授权 after the authorization concept was removed' });
          }
          if (dom.top.includes('← 项目管理')) {
            violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.top',
              text: 'a global page shows the back-to-projects link; it is already the global section' });
          }
        } else {
          for (const word of GLOBAL_ONLY_WORDS) {
            if (dom.rail.includes(word)) {
              violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.rail',
                text: 'a project page shows the global-only entry "' + word + '" in the rail' });
            }
          }
          if (!dom.top.includes('← 项目管理')) {
            violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: '.top',
              text: 'a project page has no "← 项目管理" way back to the global section' });
          }
          // 授权概念已整体移除：只有项目管理页与目标范围页做正文级负向断言。
          if ((page.key === 'projects' || page.key === 'p/scope') && dom.body && dom.body.includes('授权')) {
            violations.push({ type: 'nav-layer', page: page.key, state: 'default', selector: 'body',
              text: 'the page still mentions 授权 after the authorization concept was removed' });
          }
        }
      }
      return violations;
    };

    /* ---- 另一个项目必须是空态：A 的数据不许出现在 B 的页面上 ----
     *
     * 打开空项目 B 的请求记录页，读表格：必须没有可点开的请求行（`tr.is-clickable`），并且
     * 表格里是那句空态（"这个批次里还没有请求"）。这是项目隔离在**渲染结果**上的那一条：
     * Go 侧已经有 API 级的用例（TestProjectIsolationBetweenTwoProjects），这里补的是页面。 */
    const runEmptyProject = async () => {
      const path = '/p/' + emptyProjectId + '/requests';
      await cdp.send('Page.navigate', { url: base + path });
      await settle();
      const got = await cdp.evaluate(`(() => {
        const tbody = document.querySelector('tbody');
        return {
          clickable: document.querySelectorAll('tbody tr.is-clickable').length,
          rows: document.querySelectorAll('tbody tr').length,
          text: tbody ? tbody.textContent.replace(/\\s+/g, ' ').trim() : null
        };
      })()`);
      const ok = !!got && got.clickable === 0 && typeof got.text === 'string' && got.text.includes('还没有请求');
      if (ok) return [];
      return [{
        type: 'project-isolation',
        page: 'p/requests-empty',
        state: 'default',
        selector: 'tbody',
        text: JSON.stringify(got)
      }];
    };

    const results = [];
    for (const page of PAGES) {
      const states = page.states || [{ name: 'default', actions: [] }];
      for (const state of states) {
        if (args.verbose) log('[ui-audit] ' + page.key + ' / ' + state.name);
        await cdp.send('Page.navigate', { url: base + page.path });
        await settle();
        for (const action of state.actions || []) {
          try { await cdp.evaluate(action); } catch (e) { log('[ui-audit] action failed on ' + page.key + ': ' + e.message); }
        }
        const r = await runProbe({ minFontSize: THRESHOLDS.minFontSize, alignEpsilon: THRESHOLDS.alignEpsilon });
        if (!r) throw new Error('probe returned nothing on ' + page.key);
        results.push({ page: page.key, state: state.name, ...r });

        if (args.shots) {
          const dir = path.resolve(ROOT, args.shots);
          await fsp.mkdir(dir, { recursive: true });
          const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
          if (shot && shot.data) {
            const name = page.key + '__' + state.name.replace(/[^a-z0-9+_-]+/gi, '-') + '.png';
            await fsp.writeFile(path.join(dir, name), Buffer.from(shot.data, 'base64'));
          }
        }
      }
    }

    /* ---- 5. prefers-reduced-motion：不只看规则在不在，还要看降级之后真的停了 ---- */
    await cdp.send('Emulation.setEmulatedMedia', {
      features: [{ name: 'prefers-reduced-motion', value: 'reduce' }]
    });
    await cdp.send('Page.navigate', { url: base + projectRequests });
    await settle();
    const reduceResult = await runProbe({
      minFontSize: THRESHOLDS.minFontSize,
      alignEpsilon: THRESHOLDS.alignEpsilon,
      motionEmulated: true
    });
    await cdp.send('Emulation.setEmulatedMedia', { features: [] });

    /* ---- 5.5 窄屏详情抽屉：1024 / 768 / 960 / 390 打开与关闭，1440 常驻 ---- */
    const narrow = await runNarrowDrawer();

    /* ---- 5.6 nav 两层：全局页的左栏里没有项目项，项目页的左栏里没有全局项 ---- */
    const navLayerViolations = await runNavLayers();

    /* ---- 5.7 另一个项目是空态（项目隔离的页面那一侧） ---- */
    const emptyProjectViolations = await runEmptyProject();

    /* ---- 5.8 大屏纵向填充：2560×1528 / 1920×1080，三列最后一内容块离底 ≤300 ---- */
    const vertical = await runVerticalFill();

    /* ---- 5.9 空态页与左栏底栏的真数据（不是只量排版） ---- */
    const realData = await runRealData();

    /* ---- 6. 汇总 ---- */
    // 已知问题放行清单：按 **(页面 × 状态 × 类型 × 选择器)** 精确放行，而不是只数条数。
    //
    // 为什么是"选择器多重集"而不是"每页每类几条"：条数口径抓不到"修好一处、同时在别处新增一处"
    // ——两件事都发生了，条数不变，门禁却会绿。这是 2026-11-26 审核用扰动仿真证明的漏洞，
    // 而条数口径的注释当时还写着"修好一条会红"，等于在教后人相信一个不成立的不变式。
    //
    // 规则：
    //   · 每个条目钉死 page + state + type + selector 与**精确条数**；
    //   · 条数不对（多或少）→ knownProblems，红。少 = 可能修好了，逼你删条目；多 = 新回归；
    //   · 选择器对不上 → 该违规进 unexpected，红。**换元素、换位置一样会红**；
    //   · vertical-fill 额外有 maxValue：严重度恶化（gap 变大）也红，避免"接近满屏空白再恶化"
    //     被当成老问题放过去；
    //   · 同一 (page,state,type,selector) 出现两条清单 = 配置错误，直接红。
    //
    // 每次运行把**放行的每一条**（不是抽样几条）写进日志与 JSON 的 allowlist.allowed，
    // 保证人可复核"放行的还是不是原来那批元素"。
    //
    // 修完 FIX-0002 / FIX-0003 之后：删掉对应条目。清单空了就把这段与 KNOWN_BAD 一起删。
    const KNOWN_BAD = [
      { ticket: 'FIX-0002', page: 'kb-playbook', state: 'default', type: 'font-size', count: 1,
        selector: 'section#kb-playbook-panel.page-fill > div.pb > div.pb-tabs > span.pb-tabnote' },
      { ticket: 'FIX-0002', page: 'kb-playbook', state: 'default', type: 'font-size', count: 4,
        selector: 'div.pb-panel > div.pb-stats > div.pb-stat > div.pb-stat-k' },
      { ticket: 'FIX-0002', page: 'kb-playbook', state: 'default', type: 'font-size', count: 4,
        selector: 'div.pb-panel > div.pb-stats > div.pb-stat > div.pb-stat-s' },
      { ticket: 'FIX-0002', page: 'kb-playbook', state: 'default', type: 'font-size', count: 1,
        selector: 'div.pb-overview-tail > div.pb-card > div.pb-card-h > span.pb-card-sub' },
      { ticket: 'FIX-0003', page: 'kb-playbook', state: 'vertical-2560', type: 'vertical-fill', count: 1,
        selector: '.main', maxValue: 1300 },
      { ticket: 'FIX-0003', page: 'kb-playbook', state: 'vertical-1920', type: 'vertical-fill', count: 1,
        selector: '.main', maxValue: 800 }
    ];

    const byType = { contrast: 0, clipping: 0, alignment: 0, 'horizontal-scroll': 0, 'reduced-motion': 0, 'font-size': 0, 'narrow-drawer': 0, 'nav-layer': 0, 'project-isolation': 0, 'vertical-fill': 0, 'real-data': 0 };
    const allViolations = [];
    for (const r of results) {
      for (const v of r.violations) {
        byType[v.type] = (byType[v.type] || 0) + 1;
        allViolations.push({ page: r.page, state: r.state, ...v });
      }
    }
    for (const v of narrow.violations) {
      byType[v.type] = (byType[v.type] || 0) + 1;
      allViolations.push(v);
    }
    for (const v of navLayerViolations) {
      byType[v.type] = (byType[v.type] || 0) + 1;
      allViolations.push(v);
    }
    for (const v of emptyProjectViolations) {
      byType[v.type] = (byType[v.type] || 0) + 1;
      allViolations.push(v);
    }
    for (const v of vertical.violations) {
      byType[v.type] = (byType[v.type] || 0) + 1;
      allViolations.push(v);
    }
    for (const v of realData.violations) {
      byType[v.type] = (byType[v.type] || 0) + 1;
      allViolations.push(v);
    }
    const motionViolations = [];
    if (reduceResult) {
      for (const v of reduceResult.violations) {
        if (v.type === 'reduced-motion' || v.type === 'contrast' || v.type === 'font-size') {
          byType[v.type] = (byType[v.type] || 0) + 1;
          motionViolations.push({ page: 'requests', state: 'reduced-motion', ...v });
          allViolations.push({ page: 'requests', state: 'reduced-motion', ...v });
        }
      }
    }

    const commit = spawnSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT, encoding: 'utf8' });

    /* ---- 6.1 按精确签名放行已知问题，剩下的才算回归 ---- */
    const knownUsed = [];
    const knownProblems = [];
    const unexpectedViolations = [];
    const allowedViolations = [];
    {
      const sig = (v) => [v.page, v.state, v.type, v.selector].join(' | ');
      const groups = new Map();
      for (const v of allViolations) {
        const k = sig(v);
        if (!groups.has(k)) groups.set(k, []);
        groups.get(k).push(v);
      }
      const absorbed = new Set();

      // 配置自检：同一签名不许出现两条清单（会出现"各自 slice 同一批对象"的算术不自洽）
      const seenSig = new Map();
      for (const kb of KNOWN_BAD) {
        const k = [kb.page, kb.state, kb.type, kb.selector].join(' | ');
        if (seenSig.has(k)) {
          knownProblems.push({ ticket: kb.ticket, signature: k, expected: kb.count, found: -1,
            hint: '放行清单配置错误：同一签名出现了两条，请合并' });
        }
        seenSig.set(k, true);
        if (!Number.isInteger(kb.count) || kb.count <= 0) {
          knownProblems.push({ ticket: kb.ticket, signature: k, expected: kb.count, found: -1,
            hint: '放行清单配置错误：count 必须是正整数' });
        }
      }

      for (const kb of KNOWN_BAD) {
        const k = [kb.page, kb.state, kb.type, kb.selector].join(' | ');
        const list = groups.get(k) || [];
        if (list.length !== kb.count) {
          knownProblems.push({
            ticket: kb.ticket, signature: k, expected: kb.count, found: list.length,
            hint: list.length < kb.count
              ? '实际条数比清单少：缺陷可能已经修好，请核对后把这条删掉或改小'
              : '实际条数比清单多：多出来的是新回归，不要靠改清单消化它'
          });
        }
        const take = list.slice(0, kb.count);
        for (const v of take) { absorbed.add(v); allowedViolations.push({ ticket: kb.ticket, ...v }); }
        knownUsed.push({
          ticket: kb.ticket, signature: k,
          expected: kb.count, found: list.length, absorbed: take.length
        });
        // 严重度上限：gap 变大也算回归
        if (kb.maxValue !== undefined) {
          for (const v of take) {
            const num = v.type === 'vertical-fill' ? v.gap : v.fontSize;
            if (typeof num === 'number' && num > kb.maxValue) {
              absorbed.delete(v);
              const i = allowedViolations.findIndex((x) => x === v || (x.ticket === kb.ticket && x.selector === v.selector && x.state === v.state));
              if (i >= 0) allowedViolations.splice(i, 1);
              knownProblems.push({
                ticket: kb.ticket, signature: k, expected: kb.maxValue, found: num,
                hint: '严重度超出放行上限（' + num + ' > ' + kb.maxValue + '）：这是恶化，不能算老问题'
              });
            }
          }
        }
      }

      for (const v of allViolations) if (!absorbed.has(v)) unexpectedViolations.push(v);
    }

    const report = {
      tool: 'vhk-ui-audit',
      schemaVersion: 1,
      generatedAt: new Date().toISOString(),
      ok: unexpectedViolations.length === 0 && knownProblems.length === 0,
      target: {
        baseUrl: base,
        binary: path.relative(ROOT, binPath) || binPath,
        commit: (commit.stdout || '').trim() || null,
        browser: browserPath,
        browserProduct: version ? version.Browser : null,
        viewport: VIEWPORT.width + 'x' + VIEWPORT.height
      },
      thresholds: THRESHOLDS,
      summary: {
        pages: PAGES.length,
        states: results.length,
        violations: allViolations.length,
        knownAllowed: allViolations.length - unexpectedViolations.length,
        unexpected: unexpectedViolations.length,
        knownProblems: knownProblems.length,
        byType
      },
      // 注意命名为 allowlist（不是 knownAllowed）：summary.knownAllowed 是**数字**，
      // 这里若同名，消费者写 report.knownAllowed 会拿到对象而不是数量。
      // allowed 里放的是**每一条**被放行的违规（不是抽样），用来复核"放行的还是不是原来那批元素"。
      allowlist: {
        entries: knownUsed,
        problems: knownProblems,
        allowed: allowedViolations.map((v) => ({
          ticket: v.ticket, type: v.type, page: v.page, state: v.state, selector: v.selector,
          fontSize: v.fontSize, gap: v.gap, text: String(v.text || '').slice(0, 60)
        }))
      },
      checks: {
        contrast: 'every visible text node ≥ 4.5:1 (≥3:1 for ≥24px, or ≥18.66px bold); gradient text is skipped, see skippedGradientText',
        clipping: 'no overflow:hidden/ellipsis clipping without a title/aria-label explaining the cut',
        alignment: 'main content edge, headings, panels, tables and section heads share one left x (±0.5px); left/right margins equal',
        horizontalScroll: 'documentElement.scrollWidth ≤ innerWidth',
        reducedMotion: 'a prefers-reduced-motion media query exists AND stops every animation/transition when emulated',
        fontSize: 'no text below ' + THRESHOLDS.minFontSize + 'px',
        narrowDrawer: 'requests at 1024/768/960/390: detail opens as a right drawer (width>0, visibility visible), backdrop, Escape and the close button all close it, focus returns to the trigger; at 1440 the side stays a persistent panel with no scrim or close button',
        verticalFill: 'at 2560x1528 and 1920x1080, every page\'s rail, main and side: the lowest bordered/non-page-background panel ends within ' + THRESHOLDS.panelFillGap + 'px of the viewport bottom (hard); the last text-bearing element gap is reported as lastTextGap (not asserted: data pages and empty pages differ)',
        realData: 'models shows the 5 capability.Tools() names (dotted protocol names) and the real model_config/model_audit state + schema; kb shows the six kind tabs with counts from /api/kb/summary, a row list identical to /api/kb/entries, a 显示 N / 共 M status line, the real knowledge root, and a per-file broken-entry notice; plugins shows its real tables and missing tables; projects has the Yakit header (项目管理 + 共 N 个 + search), four action blocks (only 新建项目 enabled; 临时项目/新建文件夹/导入 disabled + aria-disabled and inert), a 6-column table (project/#id, background >=150px, single-line middle-shortened db_path whose title equals the API value, copy + reveal, formatted size_bytes, last activity, edit/delete/enter), a fixed full-path popover on hover/focus and a POST reveal guarded by request interception, no 汇总 section, and runtime only in the left rail footer; 404 and both rail footers show real counts, schema v2, build version and the data dir',
        navLayer: 'the rail of a global page (4 pages) contains none of the six project items; the rail of a project page (6 pages) contains none of the global-only entries (plugin/model/kb, by page name or by feature name) and its top bar carries "← 项目管理"; /projects and /p/{id}/scope never mention 授权 after the authorization concept was removed',
        projectIsolation: 'a second, empty project renders an empty request table (no clickable rows, the honest empty-state line) - the seeded project\'s requests must not appear there'
      },
      pages: results,
      narrowDrawer: narrow.results,
      verticalFill: vertical.results,
      realData: realData.results,
      navigation: {
        projectId,
        emptyProjectId,
        layers: navLayerViolations.length === 0 ? 'two-layered' : 'mixed',
        emptyProjectIsEmpty: emptyProjectViolations.length === 0,
        violations: navLayerViolations.concat(emptyProjectViolations)
      },
      reducedMotionPass: reduceResult ? reduceResult.reducedMotion : null,
      violations: allViolations,
      diagnostics: {
        gradientTextSkipped: results.flatMap((r) => (r.skippedGradientText || []).map((g) => ({ page: r.page, ...g }))),
        minFontSizePerPage: Object.fromEntries(results.map((r) => [r.page + '/' + r.state, r.minFontSize])),
        alignmentPerPage: Object.fromEntries(results.map((r) => [r.page + '/' + r.state, r.alignment]))
      }
    };

    const json = JSON.stringify(report, null, 2);
    process.stdout.write(json + '\n');
    if (args.out) {
      await fsp.writeFile(path.resolve(ROOT, args.out), json + '\n', 'utf8');
    }

    if (!args.quiet) {
      log('');
      log('[ui-audit] ' + PAGES.length + ' pages / ' + results.length + ' states, ' +
        results.reduce((n, r) => n + r.checkedTextElements, 0) + ' text nodes measured');
      log('[ui-audit] violations: ' + allViolations.length + '  ' +
        (Object.entries(byType).filter(([, n]) => n > 0).map(([k, n]) => k + '=' + n).join(' ') || '(none)'));
      if (knownUsed.length > 0) {
        log('[ui-audit] known-allowed: ' + (allViolations.length - unexpectedViolations.length) +
          ' of ' + allViolations.length + '  (unexpected: ' + unexpectedViolations.length + ')');
        for (const k of knownUsed) {
          log('  ~ ' + k.ticket + '  ' + k.signature + '  清单 ' + k.expected +
            ' 条，实测 ' + k.found + ' 条，放行 ' + k.absorbed + ' 条');
        }
        // 逐条列出放行了什么——只在日志里给个总数，等于让人无法复核"放行的还是不是那批元素"
        for (const v of allowedViolations) {
          log('  ~ [已放行] ' + v.ticket + '  ' + v.page + '/' + v.state + ' [' + v.type + '] ' +
            v.selector +
            (v.type === 'vertical-fill' ? ' gap=' + v.gap : '') +
            (v.type === 'font-size' ? ' size=' + v.fontSize : '') +
            '  :: ' + String(v.text || '').slice(0, 40));
        }
      }
      for (const p of knownProblems) {
        log('  ! 放行清单过期 ' + p.ticket + '  ' + p.signature +
          '  期望 ' + p.expected + '，实际 ' + p.found + '：' + p.hint);
      }
      log('[ui-audit] narrow drawer: ' + narrow.results.map((r) => (r.viewportWidth + 'px=' + (r.ok ? 'ok' : 'FAIL'))).join(' '));
      for (const vp of ['2560x1528', '1920x1080']) {
        const rs = vertical.results.filter((r) => r.viewport === vp);
        const bad = rs.filter((r) => !r.ok);
        const worstPanel = rs.reduce((m, r) => Math.max(m, r.lowestPanelGap), 0);
        const worstText = rs.reduce((m, r) => Math.max(m, r.lastTextGap), 0);
        log('[ui-audit] vertical fill ' + vp + ': lowestPanel max=' + worstPanel + 'px, lastText max=' + worstText
          + 'px, ' + bad.length + ' page(s) over ' + THRESHOLDS.panelFillGap);
      }
      log('[ui-audit] real data: ' + (realData.violations.length === 0 ? 'PASS' : realData.violations.length + ' violation(s)'));
      log('[ui-audit] nav layers: ' + (navLayerViolations.length === 0 ? 'PASS' : navLayerViolations.length + ' violation(s)'));
      log('[ui-audit] empty project renders empty: ' + (emptyProjectViolations.length === 0 ? 'PASS' : 'FAIL'));
      for (const v of unexpectedViolations.slice(0, 30)) {
        log('  - [' + v.type + '] ' + v.page + '/' + v.state + ' ' + v.selector +
          (v.ratio !== undefined ? ' ratio=' + v.ratio + ' (need ' + v.need + ')' : '') +
          (v.fontSize !== undefined && v.type === 'font-size' ? ' size=' + v.fontSize : '') +
          (v.gap !== undefined ? ' gap=' + v.gap + ' (need ≤' + v.need + ')' : '') +
          ' :: ' + String(v.text || '').slice(0, 60));
      }
      if (unexpectedViolations.length > 30) log('  ... ' + (unexpectedViolations.length - 30) + ' more (see JSON)');
      log('[ui-audit] ' + (unexpectedViolations.length === 0 && knownProblems.length === 0 ? 'PASS' : 'FAIL'));
    }

    return unexpectedViolations.length === 0 && knownProblems.length === 0 ? 0 : 1;
  } catch (e) {
    log('[ui-audit] ERROR: ' + (e && e.stack ? e.stack : e));
    return 3;
  } finally {
    await cleanup();
  }
}

/* 看门狗：测量卡住时给一个明确的退出码，而不是让 CI 挂在那里。
   退出码 3 是"没测完"，绝不能被当成通过。 */
const KILL_AFTER = Number((process.argv.find((a) => a.startsWith('--timeout-ms=')) || '').split('=')[1]) ||
  (() => {
    const i = process.argv.indexOf('--timeout-ms');
    return i >= 0 ? Number(process.argv[i + 1]) : 0;
  })() || 240000;

const watchdog = setTimeout(() => {
  process.stderr.write('[ui-audit] ERROR: watchdog fired after ' + KILL_AFTER + 'ms; measurement did not finish\n');
  process.exit(3);
}, Math.max(1000, KILL_AFTER));
watchdog.unref?.();

main(process.argv.slice(2)).then(
  (code) => process.exit(code),
  (e) => {
    process.stderr.write('[ui-audit] ERROR: ' + (e && e.stack ? e.stack : e) + '\n');
    process.exit(3);
  }
);
