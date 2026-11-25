#!/usr/bin/env node
/* 交接工单（handoff）工具。开发协作辅助，不是产品代码。
 *
 * 作用：用户验模块时发现的问题，由集成者（lead）写成工单，落到 .dev-env/handoff/tickets/；
 * 模块会话按工单修，改完把状态推到 fixed 并写回执；lead 复验后推到 verified/closed。
 *
 * 为什么不是聊天：跨会话没有消息通道，而工单是**持久、可查、带状态机**的——谁在什么时候
 * 改了什么、用什么命令证明的，都留在同一个文件里。会话换掉、上下文丢了，工单还在。
 *
 * 状态机：
 *   open      集成者已建单，等模块会话认领
 *   acked     模块会话已认领（会开始处理）
 *   fixing    正在修
 *   fixed     模块会话说修完了，附回执（文件/提交/验证输出）
 *   verified  集成者复验通过
 *   closed    用户复测通过（或确认无需再验）
 *   rejected  不予修复（必须写理由）
 *
 * 权限（约定，不是技术强制）：模块会话只能把状态推到 acked/fixing/fixed；
 * rejected/verified/closed 只有集成者能设。
 *
 * 用法：
 *   node scripts/handoff.mjs list [--module dict] [--state open]
 *   node scripts/handoff.mjs new --module dict --title "值表..." --severity P1 --body <file>
 *   node scripts/handoff.mjs set FIX-0001 fixing --by dict-session --note "开始处理"
 *   node scripts/handoff.mjs board
 *   node scripts/handoff.mjs show FIX-0001
 */
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const DIR = path.join(ROOT, '.dev-env', 'handoff');
const TICKETS = path.join(DIR, 'tickets');
const REGISTRY = path.join(DIR, 'registry.json');

const STATES = ['open', 'acked', 'fixing', 'fixed', 'verified', 'closed', 'rejected'];
const MODULE_STATES = new Set(['acked', 'fixing', 'fixed']);
const SEVERITIES = ['P0', 'P1', 'P2', 'P3'];

/* --------------------------------------------------------------- 参数 */

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2);
      const v = argv[i + 1];
      if (v === undefined || v.startsWith('--')) out[k] = true;
      else { out[k] = v; i++; }
    } else out._.push(a);
  }
  return out;
}

function usage() {
  return [
    'usage:',
    '  node scripts/handoff.mjs list [--module 字典库] [--state open]',
    '  node scripts/handoff.mjs new --module 字典库 --title T [--severity P1] [--body FILE]',
    '  node scripts/handoff.mjs set ID STATE [--by NAME] [--note TEXT]',
    '  node scripts/handoff.mjs show ID',
    '  node scripts/handoff.mjs board',
    '  node scripts/handoff.mjs stale [--minutes 45]',
    '  node scripts/handoff.mjs sync          # 看三个会话有没有回填进度同步单',
    '  node scripts/handoff.mjs report        # 给人看的一页：能测什么 / 谁在修 / 等你定什么',
    '',
    '模块名：字典库 / 流程库 / 资产视图 / 共享壳（负责人见 .dev-env/handoff/registry.json）',
    'states: ' + STATES.join(' / ')
  ].join('\n');
}

/* --------------------------------------------------------------- 存储 */

function ensureDirs() {
  fs.mkdirSync(TICKETS, { recursive: true });
}

function defaultRegistry() {
  return {
    modules: {
      字典库: {
        label: '字典库',
        owner: '字典库 - 负责人',
        files: ['internal/httpapi/static/module-dict.js', 'internal/httpapi/static/module-dict.css']
      },
      流程库: {
        label: '流程库',
        owner: '流程库 - 负责人',
        files: ['internal/httpapi/static/module-playbook.js', 'internal/httpapi/static/module-playbook.css']
      },
      资产视图: {
        label: '资产视图',
        owner: '资产视图 - 负责人',
        files: [
          'internal/httpapi/static/module-assets.js',
          'internal/httpapi/static/module-assets.css',
          'internal/httpapi/static/asset-levels.js',
          'internal/httpapi/static/asset-levels.css'
        ]
      },
      共享壳: {
        label: '共享壳 / 集成',
        owner: '共享壳 - 负责人（lead）',
        files: [
          'internal/httpapi/static/app.js',
          'internal/httpapi/static/app.css',
          'internal/httpapi/pages.go',
          'internal/httpapi/server.go',
          'scripts/ui-audit.mjs',
          'scripts/dev-seed.mjs'
        ]
      }
    }
  };
}

// 旧编号只是兼容别名：对外（工单、看板、文档、对话）一律用会话名"字典库 / 流程库 / 资产视图 / 共享壳"。
const MODULE_ALIASES = {
  dict: '字典库', '字典': '字典库', dictionary: '字典库',
  playbook: '流程库', '流程': '流程库',
  assets: '资产视图', '资产': '资产视图', asset: '资产视图',
  shared: '共享壳', '壳': '共享壳', lead: '共享壳'
};

function normalizeModule(reg, name) {
  if (!name) return '';
  if (reg.modules[name]) return name;
  const alias = MODULE_ALIASES[String(name).toLowerCase()] || MODULE_ALIASES[name];
  if (alias && reg.modules[alias]) return alias;
  return String(name);
}

// cjkWidth 给表格对齐用：中文/全角按 2 列算，padEnd 按字符算会把中文列挤歪。
function displayWidth(s) {
  let w = 0;
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    w += (c >= 0x1100 && (c <= 0x115f || c === 0x2329 || c === 0x232a
      || (c >= 0x2e80 && c <= 0xa4cf) || (c >= 0xac00 && c <= 0xd7a3)
      || (c >= 0xf900 && c <= 0xfaff) || (c >= 0xfe30 && c <= 0xfe4f)
      || (c >= 0xff00 && c <= 0xff60) || (c >= 0xffe0 && c <= 0xffe6)
      || (c >= 0x1f300 && c <= 0x1f64f))) ? 2 : 1;
  }
  return w;
}

function padDisplay(s, width) {
  const text = String(s);
  return text + ' '.repeat(Math.max(0, width - displayWidth(text)));
}

function loadRegistry() {
  if (!fs.existsSync(REGISTRY)) {
    const reg = defaultRegistry();
    fs.mkdirSync(DIR, { recursive: true });
    fs.writeFileSync(REGISTRY, JSON.stringify(reg, null, 2) + '\n', 'utf8');
    return reg;
  }
  return JSON.parse(fs.readFileSync(REGISTRY, 'utf8'));
}

function ticketPath(id) {
  return path.join(TICKETS, id + '.md');
}

function readTicket(file) {
  const raw = fs.readFileSync(file, 'utf8');
  const m = /^---json\r?\n([\s\S]*?)\r?\n---\r?\n?/.exec(raw);
  if (!m) throw new Error(path.basename(file) + ': missing ---json header');
  let meta;
  try { meta = JSON.parse(m[1]); } catch (e) { throw new Error(path.basename(file) + ': bad JSON header: ' + e.message); }
  return { meta, body: raw.slice(m[0].length) };
}

function writeTicket(meta, body) {
  meta.updated_at = new Date().toISOString();
  const raw = '---json\n' + JSON.stringify(meta, null, 2) + '\n---\n' + body;
  fs.writeFileSync(ticketPath(meta.id), raw, 'utf8');
}

function listTickets() {
  if (!fs.existsSync(TICKETS)) return [];
  return fs.readdirSync(TICKETS)
    .filter((n) => n.endsWith('.md'))
    .sort()
    .map((n) => readTicket(path.join(TICKETS, n)));
}

function nextID() {
  const nums = listTickets()
    .map((t) => /^FIX-(\d+)$/.exec(t.meta.id))
    .filter(Boolean)
    .map((m) => Number(m[1]));
  const n = (nums.length ? Math.max(...nums) : 0) + 1;
  return 'FIX-' + String(n).padStart(4, '0');
}

/* --------------------------------------------------------------- 命令 */

function cmdList(args) {
  const reg = loadRegistry();
  let items = listTickets();
  if (args.module) {
    const want = normalizeModule(reg, args.module);
    items = items.filter((t) => t.meta.module === want);
  }
  if (args.state) items = items.filter((t) => t.meta.state === args.state);
  if (!items.length) { console.log('(no tickets)'); return; }
  console.log(padDisplay('ID', 9) + padDisplay('模块', 12) + padDisplay('SEV', 5)
    + padDisplay('状态', 10) + '标题');
  for (const t of items) {
    console.log(padDisplay(t.meta.id, 9) + padDisplay(t.meta.module, 12)
      + padDisplay(t.meta.severity, 5) + padDisplay(t.meta.state, 10) + t.meta.title);
  }
}

function cmdShow(args) {
  const id = args._[1];
  if (!id) throw new Error('show needs an id');
  const t = readTicket(ticketPath(id));
  console.log(JSON.stringify(t.meta, null, 2));
  console.log(t.body);
}

function cmdNew(args) {
  const reg = loadRegistry();
  const moduleName = normalizeModule(reg, args.module);
  if (!args.module || !reg.modules[moduleName]) {
    throw new Error('--module must be one of: ' + Object.keys(reg.modules).join(', '));
  }
  if (!args.title) throw new Error('--title is required');
  const severity = args.severity || 'P1';
  if (!SEVERITIES.includes(severity)) throw new Error('--severity must be one of: ' + SEVERITIES.join(', '));
  let body = '';
  if (args.body) body = fs.readFileSync(path.resolve(String(args.body)), 'utf8');
  if (!body) {
    body = [
      '## 现象（用户验收时看到的）',
      '',
      '## 期望',
      '',
      '## 复现步骤',
      '1. 打开 http://127.0.0.1:18080/...',
      '',
      '## 判据（修好要能证明什么）',
      '- [ ] ',
      '',
      '## 回执（模块会话填写）',
      '- 修改文件：',
      '- 提交：',
      '- 验证命令与输出：',
      '- 未验证 / 风险：',
      ''
    ].join('\n');
  }
  const now = new Date().toISOString();
  const meta = {
    id: nextID(),
    module: moduleName,
    owner: reg.modules[moduleName].owner,
    title: String(args.title),
    severity,
    state: 'open',
    opened_at: now,
    updated_at: now,
    opened_by: args.by || 'lead',
    timeline: [{ at: now, by: args.by || 'lead', state: 'open', note: '工单创建' }]
  };
  writeTicket(meta, body);
  console.log('created ' + meta.id + ' (' + meta.module + ', ' + severity + '): ' + meta.title);
  console.log('  ' + ticketPath(meta.id));
}

function cmdSet(args) {
  const [id, state] = args._.slice(1);
  if (!id || !state) throw new Error('set needs ID and STATE');
  if (!STATES.includes(state)) throw new Error('unknown state: ' + state + ' (allowed: ' + STATES.join(', ') + ')');
  const t = readTicket(ticketPath(id));
  const by = args.by || 'lead';
  if (state === 'rejected' && !args.note) throw new Error('rejected needs --note explaining why');
  if (MODULE_STATES.has(state) && !t.meta.owner) throw new Error('ticket has no owner');
  t.meta.state = state;
  t.meta.timeline = t.meta.timeline || [];
  t.meta.timeline.push({ at: new Date().toISOString(), by, state, note: args.note || '' });
  writeTicket(t.meta, t.body);
  console.log(id + ' -> ' + state + (args.note ? '  (' + args.note + ')' : ''));
}

// cmdStale 找出"停在中间态太久"的工单。监督靠它，不靠记忆：
// fixing 太久 = 会话没进展；fixed 太久 = lead 该复验了。
function cmdStale(args) {
  const minutes = Number(args.minutes || 45);
  if (!Number.isFinite(minutes) || minutes <= 0) throw new Error('--minutes must be a positive number');
  const now = Date.now();
  const rows = listTickets()
    .filter((t) => ['acked', 'fixing', 'fixed'].includes(t.meta.state))
    .map((t) => ({ t, age: Math.round((now - Date.parse(t.meta.updated_at)) / 60000) }))
    .filter((r) => r.age >= minutes);
  if (!rows.length) { console.log('(nothing stale over ' + minutes + 'm)'); return; }
  for (const { t, age } of rows) {
    console.log(t.meta.id + '  ' + t.meta.state.padEnd(7) + '  ' + age + 'm  ' + t.meta.title
      + '  [' + t.meta.module + ']');
  }
  console.log('');
  console.log('fixing 太久 -> 去催模块会话，或在同一批文件上派子代理；fixed 太久 -> lead 该复验了。');
}

// cmdSync 看三个会话有没有回填进度同步单。回执区里只剩模板行（"- 当前在做："）就是没回。
function cmdSync(args) {
  const dir = path.join(DIR, 'sync');
  if (!fs.existsSync(dir)) {
    console.log('(no sync dir; create .dev-env/handoff/sync/<模块>.md)');
    return;
  }
  const files = fs.readdirSync(dir).filter((n) => n.endsWith('.md')).sort();
  if (!files.length) { console.log('(no sync notes)'); return; }
  for (const name of files) {
    const p = path.join(dir, name);
    const text = fs.readFileSync(p, 'utf8');
    const at = text.indexOf('## 回执');
    const tail = at >= 0 ? text.slice(at) : '';
    const lines = tail.split(/\r?\n/).filter((l) => /^- /.test(l.trim()));
    const filled = lines.filter((l) => !/^- .*[：:]\s*$/.test(l.trim()));
    const stat = filled.length ? '已回执 ' + filled.length + ' 行' : '待回执';
    const d = fs.statSync(p).mtime;
    const pad = (n) => String(n).padStart(2, '0');
    const mtime = d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate())
      + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
    console.log(padDisplay(name.replace(/\.md$/, ''), 12) + padDisplay(stat, 14) + mtime);
  }
}

// cmdReport 是给用户看的一页：能测什么、谁在修、谁卡了、等你定什么。
// 不给文件路径、不给工单细节——用户只想知道"我现在该做什么"。
function cmdReport(args) {
  const reg = loadRegistry();
  const items = listTickets();
  const now = Date.now();
  const ageMin = (t) => Math.round((now - Date.parse(t.meta.updated_at)) / 60000);

  const bucket = {
    testable: items.filter((t) => ['verified'].includes(t.meta.state)),
    awaitingMe: items.filter((t) => t.meta.state === 'fixed'),
    inProgress: items.filter((t) => ['acked', 'fixing'].includes(t.meta.state)),
    waitingClaim: items.filter((t) => t.meta.state === 'open'),
  };

  const far = (shown, label) => { if (shown) console.log(''); console.log(label + '：' + shown); };
  const leg = (t) => t.meta.id + '  ' + padDisplay(t.meta.module, 12) + t.meta.severity + '  '
    + t.meta.title + '  （' + ageMin(t) + 'm）';

  console.log('');
  console.log('══════ 现在可以测 ══════');
  if (bucket.testable.length) bucket.testable.forEach((t) => console.log('  ' + leg(t)));
  else console.log('  无');

  console.log('');
  console.log('══════ 已修好，等我复验（先别测）══════');
  if (bucket.awaitingMe.length) bucket.awaitingMe.forEach((t) => console.log('  ' + leg(t)));
  else console.log('  无');

  console.log('');
  console.log('══════ 正在修 ══════');
  if (bucket.inProgress.length) bucket.inProgress.forEach((t) => console.log('  ' + leg(t)));
  else console.log('  无');

  console.log('');
  console.log('══════ 已建单，等人认领 ══════');
  if (bucket.waitingClaim.length) bucket.waitingClaim.forEach((t) => console.log('  ' + leg(t)));
  else console.log('  无');

  console.log('');
  console.log('══════ 各会话自报进度 ══════');
  const dir = path.join(DIR, 'sync');
  if (fs.existsSync(dir)) {
    for (const name of fs.readdirSync(dir).filter((n) => n.endsWith('.md')).sort()) {
      const text = fs.readFileSync(path.join(dir, name), 'utf8');
      const at = text.indexOf('## 回执');
      const tail = at >= 0 ? text.slice(at) : '';
      const filled = tail.split(/\r?\n/)
        .filter((l) => /^- /.test(l.trim()) && !/^- .*[：:]\s*$/.test(l.trim()));
      const mod = name.replace(/\.md$/, '');
      const open = items.filter((t) => t.meta.module === mod
        && !['closed', 'rejected'].includes(t.meta.state));
      console.log('  ' + padDisplay(mod, 12)
        + (filled.length ? '已回执' : '待回执') + '　未关闭工单 ' + open.length);
    }
  }

  const dec = path.join(DIR, 'decisions.md');
  console.log('');
  console.log('══════ 等你决定 ══════');
  if (fs.existsSync(dec)) {
    const text = fs.readFileSync(dec, 'utf8');
    const heads = text.split(/\r?\n/).filter((l) => /^## /.test(l));
    if (heads.length) heads.forEach((h) => console.log('  ' + h.replace(/^## /, '')));
    else console.log('  无');
  } else {
    console.log('  无');
  }
  console.log('');
}

function cmdBoard() {
  const items = listTickets();
  const reg = loadRegistry();
  const byModule = {};
  for (const name of Object.keys(reg.modules)) byModule[name] = [];
  for (const t of items) (byModule[t.meta.module] = byModule[t.meta.module] || []).push(t);
  const lines = [];
  lines.push('# 模块交接板');
  lines.push('');
  lines.push('> 由 `node scripts/handoff.mjs board` 生成；工单源文件在 `.dev-env/handoff/tickets/`。');
  lines.push('> 状态机：open → acked → fixing → fixed → verified → closed（rejected 需理由）。');
  lines.push('');
  const order = ['P0', 'P1', 'P2', 'P3'];
  const open = items.filter((t) => !['closed', 'rejected'].includes(t.meta.state));
  lines.push('未关闭：' + open.length + ' / 总计：' + items.length);
  lines.push('');
  for (const name of Object.keys(reg.modules)) {
    const list = byModule[name] || [];
    if (!list.length) continue;
    lines.push('## ' + reg.modules[name].label + '　负责人：' + reg.modules[name].owner);
    lines.push('');
    lines.push('| ID | 严重度 | 状态 | 标题 | 更新时间 |');
    lines.push('|---|---|---|---|---|');
    for (const t of list.sort((a, b) => order.indexOf(a.meta.severity) - order.indexOf(b.meta.severity))) {
      lines.push('| ' + t.meta.id + ' | ' + t.meta.severity + ' | ' + t.meta.state + ' | '
        + t.meta.title.replace(/\|/g, '\\|') + ' | ' + t.meta.updated_at + ' |');
    }
    lines.push('');
  }
  const text = lines.join('\n') + '\n';
  ensureDirs();
  fs.writeFileSync(path.join(DIR, 'board.md'), text, 'utf8');
  console.log(text);
}

/* --------------------------------------------------------------- 入口 */

function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (!cmd || args.help) { console.log(usage()); return 0; }
  ensureDirs();
  switch (cmd) {
    case 'list': cmdList(args); break;
    case 'show': cmdShow(args); break;
    case 'new': cmdNew(args); break;
    case 'set': cmdSet(args); break;
    case 'board': cmdBoard(); break;
    case 'stale': cmdStale(args); break;
    case 'sync': cmdSync(args); break;
    case 'report': cmdReport(args); break;
    default: throw new Error('unknown command: ' + cmd + '\n' + usage());
  }
  return 0;
}

try {
  process.exit(main());
} catch (e) {
  console.error('[handoff] ' + e.message);
  process.exit(2);
}
