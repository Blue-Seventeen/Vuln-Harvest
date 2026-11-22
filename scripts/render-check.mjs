// Delivery gate: prove a page actually RENDERED, not merely that the server answered.
//
// Why this exists: on 2026-11-22 a URL was handed over after checking only
// `HTTP 200`. The shell HTML was served, then the server died before the data call
// and the page sat on "加载中…" forever. HTTP 200 answers "is a server there", not
// "does this page work". This script answers the second question.
//
// It fails loudly (exit 1) when:
//   - the page throws, or logs an error
//   - a skeleton/loading placeholder survives after the wait
//   - the asset graph has zero nodes
//
// Usage:
//   node scripts/render-check.mjs                     # default: /p/1/recon on :18080
//   node scripts/render-check.mjs --url http://... --shot out.png --wait 4000
'use strict';

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

function arg(name, fallback) {
  const i = process.argv.indexOf('--' + name);
  return i >= 0 && i + 1 < process.argv.length ? process.argv[i + 1] : fallback;
}

const URL_ = arg('url', 'http://127.0.0.1:18080/p/1/recon');
const SHOT = arg('shot', '');
const WAIT = Number(arg('wait', '4000'));
const CHROME = arg('chrome', 'C:/Program Files/Google/Chrome/Application/chrome.exe');
const PORT = Number(arg('port', '9444'));

// Selectors whose text means "still loading". If any is left after WAIT ms, the
// page is not done - even when every HTTP response was 200.
const LOADING_TEXT = '加载中';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class Cdp {
  constructor(ws) {
    this.ws = ws; this.id = 0; this.pending = new Map(); this.events = [];
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      } else if (msg.method) {
        this.events.push(msg);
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
    const r = await this.send('Runtime.evaluate', { expression, returnByValue: true });
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error('page threw: ' + ((d.exception && (d.exception.description || d.exception.value)) || d.text));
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

(async () => {
  const profile = path.join(process.env.TEMP || '.', 'vhk-render-check-' + process.pid);
  const chrome = spawn(CHROME, [
    '--headless', '--disable-gpu', '--no-sandbox', '--hide-scrollbars',
    '--remote-debugging-port=' + PORT,
    '--user-data-dir=' + profile,
    '--window-size=1500,1000', 'about:blank'
  ], { stdio: 'ignore' });

  const fail = (msg) => {
    console.log(JSON.stringify({ ok: false, url: URL_, error: msg }, null, 2));
    try { chrome.kill(); } catch (e) { /* gone */ }
    process.exit(1);
  };

  let targets = null;
  for (let i = 0; i < 50; i++) {
    await sleep(200);
    try {
      targets = await (await fetch('http://127.0.0.1:' + PORT + '/json/list')).json();
      if (targets && targets.length) break;
    } catch (e) { /* not up yet */ }
  }
  if (!targets || !targets.length) fail('no CDP target (is chrome usable at ' + CHROME + '?)');

  const cdp = await Cdp.attach((targets.find((t) => t.type === 'page') || targets[0]).webSocketDebuggerUrl);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');
  await cdp.send('Log.enable');
  await cdp.send('Page.navigate', { url: URL_ });
  await sleep(WAIT);

  const exceptions = cdp.events
    .filter((e) => e.method === 'Runtime.exceptionThrown')
    .map((e) => (e.params.exceptionDetails.exception && e.params.exceptionDetails.exception.description) || e.params.exceptionDetails.text);
  const consoleErrors = cdp.events
    .filter((e) => e.method === 'Runtime.consoleAPICalled' && e.params.type === 'error')
    .map((e) => e.params.args.map((a) => a.value || a.description || '').join(' '));

  const probe = await cdp.eval(`(() => {
    const txt = document.body ? document.body.innerText : '';
    const loadingHits = (txt.match(/${LOADING_TEXT}/g) || []).length;
    return JSON.stringify({
      title: document.title,
      page: document.body ? document.body.dataset.page : '',
      nodes: document.querySelectorAll('.ag-node').length,
      edges: document.querySelectorAll('.ag-edge').length,
      hosts: document.querySelectorAll('.ag-node.is-host').length,
      svg: !!document.querySelector('svg.asset-graph'),
      loadingPlaceholders: loadingHits,
      statusText: (document.getElementById('list-status') || {}).textContent || '',
      errorNotes: [...document.querySelectorAll('.msg-note.is-error')].map((n) => n.textContent)
    });
  })()`);
  const p = JSON.parse(probe);

  if (SHOT) {
    const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(SHOT, Buffer.from(shot.data, 'base64'));
  }

  chrome.kill();

  const problems = [];
  if (exceptions.length) problems.push('page exceptions: ' + exceptions.join(' | '));
  if (consoleErrors.length) problems.push('console errors: ' + consoleErrors.slice(0, 3).join(' | '));
  if (p.loadingPlaceholders > 0) problems.push('still shows 「' + LOADING_TEXT + '」 ' + p.loadingPlaceholders + ' times after ' + WAIT + 'ms');
  if (p.errorNotes.length) problems.push('error note on page: ' + p.errorNotes.join(' | '));
  if (p.nodes === 0 && /recon/.test(URL_)) problems.push('asset graph rendered 0 nodes');

  const out = {
    ok: problems.length === 0,
    url: URL_,
    page: p.page,
    graph: { nodes: p.nodes, edges: p.edges, hosts: p.hosts, svg: p.svg },
    status: p.statusText.trim(),
    screenshot: SHOT || undefined,
    problems
  };
  console.log(JSON.stringify(out, null, 2));
  process.exit(problems.length === 0 ? 0 : 1);
})().catch((err) => { console.log('ERROR: ' + err.message); process.exit(1); });