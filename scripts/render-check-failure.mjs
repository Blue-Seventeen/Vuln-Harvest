// Reverse validation: prove the page REPORTS a failed data load instead of sitting on
// 「加载中…」forever. This is the exact screen the user saw on 2026-11-22, and the
// reason it looked alive was that only the status line was updated - the big panels
// kept the server-rendered "加载中…" placeholder.
//
// Method: load the page normally, but fail /api/assets at the network layer via CDP
// Fetch interception. That isolates "the data call failed" from "the server is gone",
// which is the case that actually happened (HTML served, then the server died).
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';

const CHROME = 'C:/Program Files/Google/Chrome/Application/chrome.exe';
const PORT = 9446;
const URL_ = process.argv[2] || 'http://127.0.0.1:18080/p/1/recon';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class Cdp {
  constructor(ws) {
    this.ws = ws; this.id = 0; this.pending = new Map(); this.handlers = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
        return;
      }
      const h = this.handlers.get(msg.method);
      if (h) h(msg.params);
    });
  }
  on(method, fn) { this.handlers.set(method, fn); }
  send(method, params) {
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }
  async eval(expression) {
    const r = await this.send('Runtime.evaluate', { expression, returnByValue: true });
    if (r.exceptionDetails) throw new Error('page threw: ' + JSON.stringify(r.exceptionDetails).slice(0, 300));
    return r.result.value;
  }
  static async attach(wsUrl) {
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('ws timeout')), 15000);
      ws.addEventListener('open', () => { clearTimeout(t); resolve(); });
      ws.addEventListener('error', () => { clearTimeout(t); reject(new Error('ws error')); });
    });
    return new Cdp(ws);
  }
}

(async () => {
  const profile = path.join(process.env.TEMP || '.', 'vhk-fail-check-' + process.pid);
  const chrome = spawn(CHROME, ['--headless', '--disable-gpu', '--no-sandbox',
    '--remote-debugging-port=' + PORT, '--user-data-dir=' + profile,
    '--window-size=1500,1000', 'about:blank'], { stdio: 'ignore' });

  let targets = null;
  for (let i = 0; i < 50; i++) {
    await sleep(200);
    try {
      targets = await (await fetch('http://127.0.0.1:' + PORT + '/json/list')).json();
      if (targets && targets.length) break;
    } catch (e) { /* not up */ }
  }
  if (!targets || !targets.length) { console.log('FAIL: no CDP target'); chrome.kill(); process.exit(1); }

  const cdp = await Cdp.attach((targets.find((t) => t.type === 'page') || targets[0]).webSocketDebuggerUrl);
  await cdp.send('Runtime.enable');
  await cdp.send('Page.enable');
  await cdp.send('Fetch.enable', { patterns: [{ urlPattern: '*/api/assets*' }] });

  // 每个 /api/assets 请求都以 "Fail" 处理 —— 模拟服务在数据调用途中消失。
  cdp.on('Fetch.requestPaused', async (params) => {
    try {
      await cdp.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'ConnectionRefused' });
    } catch (e) { /* already resolved */ }
  });

  await cdp.send('Page.navigate', { url: URL_ });
  await sleep(4000);

  const probe = await cdp.eval(`(() => {
    const bodyText = document.body ? document.body.innerText : '';
    return JSON.stringify({
      loadingHits: (bodyText.match(/加载中/g) || []).length,
      errorNotes: [...document.querySelectorAll('.msg-note.is-error')].map((n) => n.textContent),
      status: (document.getElementById('list-status') || {}).textContent || '',
      summary: (document.getElementById('assets-summary') || {}).textContent || '',
      levels: (document.getElementById('asset-levels') || {}).textContent || '',
      graphBody: (document.getElementById('graph-body') || {}).textContent || ''
    });
  })()`);
  const p = JSON.parse(probe);

  const shotPath = process.argv[3] || '';
  if (shotPath) {
    const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(shotPath, Buffer.from(shot.data, 'base64'));
  }
  chrome.kill();

  // 修复后的判据：不能再有「加载中」，且至少一处明确报错。
  const ok = p.loadingHits === 0 && p.errorNotes.length > 0;
  console.log(JSON.stringify({
    ok,
    judge: 'no 「加载中」 left AND at least one error note shown',
    loadingHits: p.loadingHits,
    errorNotes: p.errorNotes,
    status: p.status.trim(),
    summary: p.summary.trim(),
    levels: p.levels.trim().slice(0, 80),
    graphBody: p.graphBody.trim().slice(0, 80),
    screenshot: shotPath || undefined
  }, null, 2));
  process.exit(ok ? 0 : 1);
})().catch((err) => { console.log('ERROR: ' + err.message); process.exit(1); });