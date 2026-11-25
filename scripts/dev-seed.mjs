#!/usr/bin/env node
/* 共享开发环境的数据种子。开发辅助，不是产品代码。
 *
 * 为什么需要它：三个前端模块各自起环境时，字典库会话铺了值、资产会话铺了请求、流程会话
 * 什么都没铺——用户看到的每个环境都只是产品的一角。共享环境必须一次铺全：项目 + 请求 +
 * 发现 + 知识条目 + 字典值，这样任何一个模块的页面都有真数据可看。
 *
 * 幂等：重复执行不会复制请求（按 dedup 合并）、不会覆盖已有知识文件、字典导入按文件
 * sha256 判重。所以 scripts/dev-env.ps1 每次 start 都可以安全地跑一遍。
 *
 * 用法：
 *   node scripts/dev-seed.mjs --base http://127.0.0.1:18080 --data-dir .dev-env/data
 *   node scripts/dev-seed.mjs --base ... --data-dir ... --status
 *   node scripts/dev-seed.mjs --base ... --data-dir ... --force
 */
import fs from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function parseArgs(argv) {
  const out = {
    base: 'http://127.0.0.1:18080',
    dataDir: path.join(ROOT, '.dev-env', 'data'),
    status: false,
    force: false
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--base') out.base = argv[++i];
    else if (a === '--data-dir') out.dataDir = path.resolve(argv[++i]);
    else if (a === '--status') out.status = true;
    else if (a === '--force') out.force = true;
    else if (a === '--help' || a === '-h') {
      process.stdout.write('usage: node scripts/dev-seed.mjs [--base URL] [--data-dir DIR] [--status] [--force]\n');
      process.exit(0);
    } else throw new Error('unknown argument: ' + a);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const base = args.base.replace(/\/+$/, '');

async function request(method, p, body) {
  const opts = { method, signal: AbortSignal.timeout(15000) };
  if (body !== undefined) {
    opts.headers = { 'content-type': 'application/json' };
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(base + p, opts);
  const text = await res.text();
  if (!res.ok) throw new Error(method + ' ' + p + ' -> ' + res.status + ': ' + text.slice(0, 500));
  return text ? JSON.parse(text) : null;
}

const get = (p) => request('GET', p);
const post = (p, body) => request('POST', p, body);

/* --------------------------------------------------------------- 知识条目 */
/* 条目文件是知识库的权威（C3）。写文件而不是走 API：写侧还没实现，而读侧每次请求都重扫
 * 目录，所以文件落盘就在页面上可见。 */
const KB_ENTRIES = [
  {
    kind: 'fingerprint', slug: 'dev-weblogic',
    header: {
      schema: 1, id: 'fingerprint/dev-weblogic', kind: 'fingerprint',
      title: 'Oracle WebLogic Server',
      summary: '用 Server 响应头与 Console 页面标题识别 WebLogic。',
      product_id: 'oracle/weblogic',
      match: { headers: { Server: 'WebLogic' } },
      created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# Oracle WebLogic Server\n\n共享开发环境样例：用于指纹库列表与详情。\n'
  },
  {
    kind: 'vulnerability', slug: 'dev-upload',
    header: {
      schema: 1, id: 'vulnerability/dev-upload', kind: 'vulnerability',
      title: '任意文件上传（手法）',
      summary: '上传一个只读测试文件并访问它，用可回读的内容证明写入。',
      vuln_class: 'upload',
      created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# 任意文件上传\n\n共享开发环境样例。\n'
  },
  {
    kind: 'evasion', slug: 'dev-waf-comment',
    header: {
      schema: 1, id: 'evasion/dev-waf-comment', kind: 'evasion',
      title: 'MySQL 版本注释吞 SQL 关键字',
      summary: '关键字被拦时，把它塞进版本条件注释里，而 WAF 的正则不解析注释语法。',
      status: 'active',
      applies_to: 'MySQL 5.7 词法',
      why_it_works: 'MySQL 会把 /*!50000x*/ 里的内容按版本条件执行，而过滤器的正则不解析注释语法。',
      created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# 版本注释\n\n共享开发环境样例：已确认。\n'
  },
  {
    kind: 'evasion', slug: 'dev-waf-draft',
    header: {
      schema: 1, id: 'evasion/dev-waf-draft', kind: 'evasion',
      title: '宝塔 WAF 用大小写混写绕关键字',
      summary: '从资料里抄的手法，还没在真实目标上试过。',
      status: 'draft',
      applies_to: '宝塔 WAF 3.x',
      why_it_works: 'WAF 的匹配是大小写敏感的，而 MySQL 的关键字不区分大小写。',
      created_at: '2026-11-20T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# 大小写混写\n\n共享开发环境样例：草稿，默认不进检索。\n'
  },
  {
    kind: 'playbook', slug: 'dev-theory-web',
    header: {
      schema: 1, id: 'playbook/dev-theory-web', kind: 'playbook',
      title: 'Web 渗透思路（理论）',
      summary: '从信息收集到报告的一条理论路径，节点只表示从属关系，不表示顺序。',
      stance: 'theory',
      nodes: [
        { id: 'scope', title: '确认范围', description: '先确认授权与目标边界。' },
        { id: 'recon', title: '信息收集', description: '域名、端口、指纹。', parent: 'scope' },
        { id: 'verify', title: '验证漏洞', description: '每条结论都要有可重放证据。', parent: 'scope' }
      ],
      created_at: '2026-11-25T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# Web 渗透思路\n\n共享开发环境样例：理论派。\n'
  },
  {
    kind: 'playbook', slug: 'dev-workflow-upload',
    header: {
      schema: 1, id: 'playbook/dev-workflow-upload', kind: 'playbook',
      title: '文件上传验证（编排）',
      summary: '给定目标与上传路径，按顺序验证上传是否可回读。',
      stance: 'workflow',
      params: [
        { name: 'target', type: 'text', required: true, description: '目标基地址' },
        { name: 'upload_path', type: 'text', required: true, description: '上传端点路径' }
      ],
      entry_node: 'probe',
      nodes: [
        { id: 'probe', title: '探测上传点', description: '确认端点存在且接受 multipart。' },
        { id: 'upload', title: '上传只读测试文件', description: '内容带随机标记以便回读。' },
        { id: 'readback', title: '回读验证', description: '访问上传后的文件并比对标记。' }
      ],
      edges: [
        { from: 'probe', to: 'upload' },
        { from: 'upload', to: 'readback' }
      ],
      success_criteria: ['回读内容与上传内容逐字节一致'],
      created_at: '2026-11-25T10:00:00+08:00', updated_at: '2026-11-25T10:00:00+08:00'
    },
    body: '# 文件上传验证\n\n共享开发环境样例：工作流派。执行器未落地，页面上不应出现运行按钮。\n'
  }
];

async function seedKbEntries(dataDir) {
  let written = 0;
  for (const e of KB_ENTRIES) {
    const abs = path.join(dataDir, 'kb', 'entries', e.kind, e.slug + '.md');
    try {
      await fs.access(abs);
      continue; // 已存在：可能是模块会话自己改过的版本，绝不覆盖。
    } catch { /* not exists */ }
    await fs.mkdir(path.dirname(abs), { recursive: true });
    await fs.writeFile(abs, '---json\n' + JSON.stringify(e.header, null, 2) + '\n---\n' + e.body, 'utf8');
    written++;
  }
  return written;
}

/* --------------------------------------------------------------- 字典值 */
const DICTS = [
  {
    file: 'dictionaries/dev-paths/values.txt',
    categories: ['接口路径'],
    tags: ['开发共享'],
    values: ['/admin', '/login', '/backup', '/manage', '/config']
  },
  {
    file: 'dictionaries/dev-passwords/values.txt',
    categories: ['凭据 · 密码'],
    tags: ['开发共享'],
    values: ['admin', '123456', 'root', 'password']
  }
];

async function seedDictionaries(dataDir) {
  for (const spec of DICTS) {
    const abs = path.join(dataDir, 'kb', ...spec.file.split('/'));
    await fs.mkdir(path.dirname(abs), { recursive: true });
    try {
      await fs.access(abs);
    } catch {
      await fs.writeFile(abs, spec.values.join('\n') + '\n', 'utf8');
    }
    const preview = await post('/api/kb/dict/preview', { file: spec.file });
    if (!preview || preview.problem) {
      throw new Error('dictionary preview failed for ' + spec.file + ': ' + ((preview && preview.problem) || 'no response'));
    }
    const res = await post('/api/kb/dict/import', {
      file: spec.file,
      expected_values_sha256: preview.values_sha256,
      categories: spec.categories,
      tags: spec.tags
    });
    if (!res || !res.outcome) {
      throw new Error('dictionary import failed for ' + spec.file + ': ' + JSON.stringify(res));
    }
  }
}

/* --------------------------------------------------------------- 请求与发现 */
const REQUESTS = [
  {
    raw: 'GET /api/users/1 HTTP/1.1\r\nHost: app.example.test\r\nAccept: application/json\r\n\r\n',
    source: 'seed',
    resp_status: 200,
    resp_headers: 'Content-Type: application/json\r\nSet-Cookie: session=dev-session-token\r\n',
    resp_body: '{"id":1,"email":"ada@example.test","password":"dev-not-a-real-secret","aws_access_key_id":"AKIAIOSFODNN7EXAMPLE"}'
  },
  {
    raw: 'POST /legacy/report.jsp HTTP/1.1\r\nHost: legacy.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&password=dev-not-a-real-secret',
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

async function ensureProject() {
  const body = await get('/api/projects');
  const items = (body && body.items) || [];
  if (items.length) return items.find((p) => p.request_count > 0) || items[0];
  const created = await post('/api/projects', { name: '共享开发环境', notes: '并行模块共用的临时项目' });
  return created;
}

async function seedRequests(projectId) {
  const before = await get('/api/requests?project=' + projectId);
  if (!args.force && before && before.total > 0) {
    return { skipped: true, total: before.total };
  }
  const imported = [];
  for (const seed of REQUESTS) {
    imported.push(await post('/api/import?project=' + projectId, seed));
  }
  for (const rec of imported) {
    if (rec && rec.request_id) {
      await post('/api/analyze?project=' + projectId, { request_id: rec.request_id, analyzer: 'secret' });
    }
  }
  return { skipped: false, imported: imported.length };
}

/* --------------------------------------------------------------- 状态 */
async function printStatus(projectId) {
  const [meta, projects, kb, requests, findings] = await Promise.all([
    get('/api/meta'),
    get('/api/projects'),
    get('/api/kb/summary'),
    get('/api/requests?project=' + projectId),
    get('/api/findings?project=' + projectId)
  ]);
  const counts = (kb && kb.counts) || {};
  const line = (label, value) => process.stdout.write((label + ' ').padEnd(15) + value + '\n');
  line('version', (meta && meta.version) + ' / schema ' + (meta && meta.schema_version));
  line('data dir', meta && meta.data_dir);
  line('projects', ((projects && projects.items) || []).length);
  line('requests', requests && requests.total);
  line('findings', findings && findings.total);
  line('kb total', kb && kb.total);
  line('dictionary', (kb && kb.dictionary_known ? kb.dictionary_values : 'unknown'));
  for (const k of ['fingerprint', 'vulnerability', 'evasion', 'playbook']) {
    line('kb ' + k, counts[k] || 0);
  }
  if (kb && kb.errors && kb.errors.length) line('kb errors', kb.errors.length);
}

/* --------------------------------------------------------------- 主流程 */
try {
  const project = await ensureProject();
  if (!project || !project.id) throw new Error('no project could be resolved; is the server up?');
  if (args.status) {
    await printStatus(project.id);
    process.exit(0);
  }
  const written = await seedKbEntries(args.dataDir);
  await seedDictionaries(args.dataDir);
  const req = await seedRequests(project.id);
  process.stdout.write('[dev-seed] project=' + project.id + ' kb files written=' + written
    + ' requests=' + (req.skipped ? 'kept ' + req.total : 'imported ' + req.imported) + '\n');
  await printStatus(project.id);
} catch (err) {
  process.stderr.write('[dev-seed] FAIL: ' + err.message + '\n');
  process.exit(2);
}
