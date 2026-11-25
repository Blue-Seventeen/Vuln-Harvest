// Delivery gate for 资产层级图: the graph must NOT draw column titles, column notes
// or column rails. Those three were removed on request ("这几个值删了吧，不用再图中展示")
// — the graph only answers "谁属于谁"; "哪一层还没采到" belongs in the panel.
//
// Why a dedicated script instead of folding this into ui-audit.mjs:
//   - ui-audit is the 集成者's file and measures layout/contrast across 22 pages.
//     This is one module's behavioural invariant; it should fail on its own name.
//   - It needs a rendered graph to judge. ui-audit cannot express "if the graph is
//     empty, this check is vacuous" — and a vacuous check is worse than no check.
//
// History (do not "clean up" this note): commit 81011b1 claimed these three gates
// existed when they only lived in a throwaway local script under a path no one else
// can run. This file is the兑现 of that claim. If you ever move/rename it, keep the
// names noColumnTitles / noColumnNotes / noColumnRails so the claim stays traceable.
//
// Usage:
//   node scripts/asset-levels-check.mjs
//   node scripts/asset-levels-check.mjs --url http://127.0.0.1:18080/p/1/recon
//   node scripts/asset-levels-check.mjs --no-start        # 不尝试拉起环境
//
// Exit codes:
//   0  全过
//   1  断言红（页面上真的多出了列标题/列注/列轨，或页面抛异常）
//   2  前置失败，无法判定（环境起不来 / 没有浏览器 / 图没渲染出节点）
//      —— 刻意与 1 分开：图没画出来时"没有列标题"会平凡通过，那是假绿。
'use strict';

import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function arg(name, fallback) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}
const flag = (name) => process.argv.indexOf('--' + name) >= 0;

const URL_ = arg('url', 'http://127.0.0.1:18080/p/1/recon');
const WAIT = Number(arg('wait', '3500'));
const CDP_PORT = Number(arg('port', '9455'));
const NO_START = flag('no-start');
const CHROME = arg('chrome', '');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ── 浏览器：Chrome 优先，退回 Edge。找不到就是前置失败，不是断言失败 ──────────
function findBrowser() {
  if (CHROME) {
    return fs.existsSync(CHROME) ? CHROME : null;
  }
  const candidates = [
    'C:/Program Files/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Google/Chrome/Application/chrome.exe',
    'C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',
    'C:/Program Files/Microsoft/Edge/Application/msedge.exe',
  ];
  for (const c of candidates) if (fs.existsSync(c)) return c;
  return null;
}

async function reachable(url) {
  try {
    const r = await fetch(url, { method: 'GET' });
    return r.ok;
  } catch (e) {
    return false;
  }
}

// ── 环境：优先复用 18080；没起就用官方脚本拉起，绝不自己开端口 ────────────────
async function ensureEnv() {
  if (await reachable(URL_)) return { ok: true, started: false };
  if (NO_START) return { ok: false, why: '环境没起（--no-start 已禁止自动拉起）' };

  const ps = spawnSync('powershell', [
    '-NoProfile', '-ExecutionPolicy', 'Bypass',
    '-File', path.join(ROOT, 'scripts', 'dev-env.ps1'), 'start',
  ], { cwd: ROOT, encoding: 'utf8' });

  for (let i = 0; i < 25; i++) {
    await sleep(800);
    if (await reachable(URL_)) return { ok: true, started: true };
  }
  return {
    ok: false,
    why: '环境拉不起来：scripts/dev-env.ps1 start 之后 ' + URL_ + ' 仍不可达'
      + (ps && ps.status !== 0 ? '（dev-env 退出码 ' + ps.status + '）' : ''),
  };
}

// ── CDP ───────────────────────────────────────────────────────────────────
class Cdp {
  constructor(ws) {
    this.ws = ws; this.id = 0; this.pending = new Map(); this.events = [];
    ws.addEventListener('message', (ev) => {
      const m = JSON.parse(ev.data);
      if (m.id && this.pending.has(m.id)) {
        const { resolve, reject } = this.pending.get(m.id);
        this.pending.delete(m.id);
        if (m.error) reject(new Error(JSON.stringify(m.error)));
        else resolve(m.result);
      } else if (m.method) {
        this.events.push(m);
      }
    });
  }
  send(method, params) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }
  async eval(expression) {
    const r = await this.send('Runtime.evaluate', {
      expression, returnByValue: true, awaitPromise: true,
    });
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error('page threw: '
        + String((d.exception && (d.exception.description || d.exception.value)) || d.text).slice(0, 300));
    }
    return r.result.value;
  }
  static async attach(wsUrl) {
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('ws connect timed out')), 15000);
      ws.addEventListener('open', () => { clearTimeout(t); resolve(); });
      ws.addEventListener('error', () => { clearTimeout(t); reject(new Error('ws error')); });
    });
    return new Cdp(ws);
  }
}

function bail(code, payload) {
  console.log(JSON.stringify(Object.assign({ ok: false, url: URL_ }, payload), null, 2));
  process.exit(code);
}

// 页面上要量的东西。判定"列标题"用的是**前缀** ag-col- 而不是三个精确类名：
// 有人重写时改叫 ag-col-head / ag-col-label，精确类名会漏，前缀不会。
// 注意 ag-cols（层的分组 <g>）不匹配 ag-col-，所以不会被误判。
const PROBE = `(() => {
  const svg = document.querySelector('svg.asset-graph');
  if (!svg) return JSON.stringify({ svg: false });
  const marked = [...svg.querySelectorAll('[class^="ag-col-"], [class*=" ag-col-"]')]
    .map((e) => String(e.getAttribute('class') || ''));
  const texts = [...svg.querySelectorAll('text')].map((t) => t.textContent || '');
  return JSON.stringify({
    svg: true,
    nodes: svg.querySelectorAll('.ag-node').length,
    edges: svg.querySelectorAll('.ag-edge').length,
    marked: marked,
    titles: marked.filter((c) => c.indexOf('ag-col-title') >= 0).length,
    notes: marked.filter((c) => c.indexOf('ag-col-note') >= 0).length,
    rails: marked.filter((c) => c.indexOf('ag-col-rail') >= 0).length,
    undecided: texts.filter((t) => t.indexOf('未推导') >= 0).length
  });
})()`;

(async () => {
  const env = await ensureEnv();
  if (!env.ok) bail(2, { stage: 'env', error: env.why });

  const browser = findBrowser();
  if (!browser) bail(2, { stage: 'browser', error: '找不到 Chrome/Edge，可用 --chrome <path> 指定' });

  const profile = path.join(process.env.TEMP || '.', 'vhk-asset-levels-' + process.pid);
  const chrome = spawn(browser, [
    '--headless', '--disable-gpu', '--no-sandbox', '--hide-scrollbars',
    '--remote-debugging-port=' + CDP_PORT,
    '--user-data-dir=' + profile,
    '--window-size=1600,1000', 'about:blank',
  ], { stdio: 'ignore' });

  const cleanup = () => { try { chrome.kill(); } catch (e) { /* 已经退出 */ } };

  let targets = null;
  for (let i = 0; i < 50; i++) {
    await sleep(200);
    try {
      targets = await (await fetch('http://127.0.0.1:' + CDP_PORT + '/json/list')).json();
      if (targets && targets.length) break;
    } catch (e) { /* 还没起来 */ }
  }
  if (!targets || !targets.length) {
    cleanup();
    bail(2, { stage: 'cdp', error: 'CDP 没起来（浏览器不可用？）' });
  }

  const cdp = await Cdp.attach(
    (targets.find((t) => t.type === 'page') || targets[0]).webSocketDebuggerUrl);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');
  await cdp.send('Page.navigate', { url: URL_ });
  await sleep(WAIT);

  const exceptions = cdp.events
    .filter((e) => e.method === 'Runtime.exceptionThrown')
    .map((e) => String((e.params.exceptionDetails.exception
      && e.params.exceptionDetails.exception.description) || e.params.exceptionDetails.text).slice(0, 300));

  const probe = JSON.parse(await cdp.eval(PROBE));
  cleanup();

  // 页面抛异常 = 模块真的坏了，这是断言级的失败，不是"无法判定"
  if (exceptions.length) {
    bail(1, { stage: 'runtime', checks: [], failed: ['noPageExceptions'], error: exceptions[0] });
  }

  // 前置：图得真的画出来了，否则下面三条会平凡通过（假绿）
  if (!probe.svg) {
    bail(2, { stage: 'render', error: '页面上没有 svg.asset-graph，无法判定（这本身可能就是缺陷）' });
  }
  if (!(probe.nodes > 0)) {
    bail(2, { stage: 'render', nodes: 0, error: '图渲染出 0 个节点，无法判定列标题是否回归' });
  }

  const checks = [
    ['noColumnTitles', probe.titles === 0, '图上还有 ' + probe.titles + ' 个列标题（ag-col-title）'],
    ['noColumnNotes', probe.notes === 0, '图上还有 ' + probe.notes + ' 个列注（ag-col-note，例如「未推导」）'],
    ['noColumnRails', probe.rails === 0, '图上还有 ' + probe.rails + ' 条列轨（ag-col-rail）'],
    ['noUndecidedTextInGraph', probe.undecided === 0,
      '图上还有 ' + probe.undecided + ' 处「未推导」文案（应在面板里说，不画在图上）'],
  ];

  const failed = checks.filter((c) => !c[1]);
  if (failed.length) {
    console.log(JSON.stringify({
      ok: false,
      url: URL_,
      stage: 'assertions',
      graph: { nodes: probe.nodes, edges: probe.edges },
      markedClasses: probe.marked,
      checks: checks.map((c) => ({ name: c[0], pass: c[1] })),
      failed: failed.map((c) => c[0]),
    }, null, 2));
    for (const c of failed) console.error('FAIL ' + c[0] + ' — ' + c[2]);
    process.exit(1);
  }

  console.log(JSON.stringify({
    ok: true,
    url: URL_,
    startedEnv: env.started,
    graph: { nodes: probe.nodes, edges: probe.edges },
    checks: checks.map((c) => ({ name: c[0], pass: true })),
    failed: [],
  }, null, 2));
  process.exit(0);
})().catch((e) => {
  console.log(JSON.stringify({ ok: false, url: URL_, stage: 'internal', error: e.message }, null, 2));
  process.exit(2);
});
