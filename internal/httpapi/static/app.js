'use strict';
// ===========================================================================
// Vuln-Harvest 界面的全部 JS。十个页面共用这一份，页面里没有一行内联脚本。
//
// 三条规矩（都有一条测试在守）：
//   1. 只用 textContent 写文本，**任何地方都不许用 innerHTML**：页面上显示的每一个值
//      （主机、路径、标题、报文原文、报告正文）都可能来自被扫目标。
//   2. 每一次 fetch 都包在 try/catch 里，并且先看 res.ok：一个没被 catch 的请求会让页面
//      停在上一句话上，"连接断了"与"没有数据"从此同形。
//   3. 时间与状态的**显示形态由服务端给**（*_text 字段）：状态 0 是 "—"，时间是本地时间。
//      页面只负责把它放进格子里，不自己再算一遍。
// ===========================================================================

// ---------------------------------------------------------------- 页面清单
// 两层导航：全局四页与项目内六页。它是导航的唯一清单（URL 与页面文件在 pages.go 的
// pageFiles 里，两处必须同时改；页面守卫会核对每个路径都有一张页面）。
const GLOBAL_PAGES = [
  { path: '/projects', label: '项目管理' },
  { path: '/plugins', label: '插件管理' },
  { path: '/models', label: '模型管理' },
  { path: '/kb', label: '知识中心' }
];
const PROJECT_PAGES = [
  { path: '/overview', label: '项目概览' },
  { path: '/scope', label: '目标范围' },
  { path: '/recon', label: '资产侦察' },
  { path: '/requests', label: '请求记录' },
  { path: '/findings', label: '漏洞发现' },
  { path: '/report', label: '报告导出' }
];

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

// navHref 把当前的查询串带到导航链接上（批次选择不会因为换一页就丢掉）。
function navHref(path) {
  return location.search ? path + location.search : path;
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

// ---------------------------------------------------------------- 网络
// getJSON 发一次 GET，并**区分三种结局**：网络没通（throw）、服务端拒绝（非 2xx）、成功但
// 形状不对（由调用方检查）。三种都会把话说出来，没有任何一种会退化成"空列表"。
async function getJSON(url) {
  let res;
  try {
    res = await fetch(url, { headers: { accept: 'application/json' } });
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
    throw new Error(res.status + ' ' + ((data && data.error) ? data.error : '服务端返回的不是 JSON，没有给出原因'));
  }
  if (!data) {
    throw new Error(res.status + ' 的响应不是 JSON');
  }
  return data;
}

// postJSON 同理：导入与分析都是写动作，失败必须显式。
async function postJSON(url, payload) {
  let res;
  try {
    res = await fetch(url, {
      method: 'POST',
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
    throw new Error(res.status + ' ' + ((data && data.error) ? data.error : '服务端返回的不是 JSON，没有给出原因'));
  }
  return data;
}

// setStatus 写状态行；isError 决定它是不是一条失败消息（失败必须与"没有数据"分开配色）。
function setStatus(node, text, isError) {
  if (!node) return;
  node.textContent = text;
  node.className = isError ? 'statusline is-error' : 'statusline';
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

// severityBadge 把服务端给的严重度显示形态折成一个徽章（颜色按档）。
// severityBadge 画严重度徽章：**类名取英文枚举，文字取服务端给的中文标签**。
//
// 中文标签（高危 / 中危 / …）由 store.SeverityLabel 在服务端算好，界面三处（发现列表、抽屉、
// 报告预览）用的是同一个字段 severity_label。界面这一层只负责"哪个档配哪个颜色"——那是样式
// 映射，不是文案映射；文案在这里再写一份的话，报告与列表迟早会各叫一套。
function severityBadge(severity, label) {
  const s = String(severity || '').toLowerCase();
  const map = {
    critical: 'badge badge-critical',
    high: 'badge badge-high',
    medium: 'badge badge-medium',
    low: 'badge badge-low',
    info: 'badge badge-info'
  };
  const text = label || severity || '未知';
  return el('span', map[s] || 'badge badge-unknown', text);
}
// ------------------------------------------------------------------ 顶部框架
// renderChrome 画出顶部范围条、全局导航与项目内页签。
//
// 当前项靠 aria-current="page" + .is-active 两条同时表态（前者给读屏器与测试，后者给人眼）。
function renderChrome() {
  const holder = $('chrome');
  if (!holder) return;
  clear(holder);

  const top = el('header', 'topbar');
  const brand = el('div', 'brand');
  brand.appendChild(el('span', 'brand-mark', 'Vuln-Harvest'));
  brand.appendChild(el('span', 'brand-ver', '0.1.0-m1'));
  top.appendChild(brand);

  const scope = el('div', 'scope');

  const projectField = el('div', 'scope-field');
  const projectLabel = el('label', '', '项目');
  projectLabel.htmlFor = 'project-select';
  const projectSelect = el('select');
  projectSelect.id = 'project-select';
  projectSelect.setAttribute('aria-label', '当前项目');
  projectField.appendChild(projectLabel);
  projectField.appendChild(projectSelect);
  scope.appendChild(projectField);

  const batchField = el('div', 'scope-field');
  const batchLabel = el('label', '', '批次');
  batchLabel.htmlFor = 'batch-select';
  const batchSelect = el('select');
  batchSelect.id = 'batch-select';
  batchSelect.setAttribute('aria-label', '当前批次');
  batchField.appendChild(batchLabel);
  batchField.appendChild(batchSelect);
  scope.appendChild(batchField);

  top.appendChild(scope);
  const authSlot = el('div');
  authSlot.id = 'auth-slot';
  top.appendChild(authSlot);
  holder.appendChild(top);

  // 全局条：低对比。
  const global = el('nav', 'globalnav');
  global.setAttribute('aria-label', '全局');
  for (const page of GLOBAL_PAGES) {
    const a = el('a', '', page.label);
    a.href = navHref(page.path);
    if (here() === page.path) {
      a.className = 'is-active';
      a.setAttribute('aria-current', 'page');
    }
    global.appendChild(a);
  }
  holder.appendChild(global);

  // 项目内页签：高对比、贴着内容区。
  const tabs = el('nav', 'tabbar');
  tabs.setAttribute('aria-label', '项目内');
  for (const page of PROJECT_PAGES) {
    const a = el('a', '', page.label);
    a.href = navHref(page.path);
    // "/" 与 "/requests" 是同一页（首页就是请求记录），所以两者都点亮"请求记录"。
    const current = here() === page.path || (here() === '/' && page.path === '/requests');
    if (current) {
      a.className = 'is-active';
      a.setAttribute('aria-current', 'page');
    }
    tabs.appendChild(a);
  }
  const meta = el('span', 'tab-meta');
  meta.id = 'tab-meta';
  tabs.appendChild(meta);
  holder.appendChild(tabs);
}

// renderScopeBar 把 /api/scope 的答案放进范围条的两个下拉与授权胶囊。
//
// 只有一个项目、一个批次时这两个下拉照样正常工作（一个选项也是选项）：它们的值来自服务端，
// 不是写死的。
function renderScopeBar(data) {
  const projectSelect = $('project-select');
  const batchSelect = $('batch-select');
  if (projectSelect) {
    clear(projectSelect);
    if (!data.projects || data.projects.length === 0) {
      const option = el('option', '', '（没有项目）');
      option.value = '';
      projectSelect.appendChild(option);
      projectSelect.disabled = true;
    } else {
      for (const p of data.projects) {
        const option = el('option', '', p.name + '（' + p.batches + ' 批）');
        option.value = String(p.id);
        if (p.id === data.current_project) option.selected = true;
        projectSelect.appendChild(option);
      }
      projectSelect.addEventListener('change', () => navigate('project', projectSelect.value));
    }
  }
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
  const authSlot = $('auth-slot');
  if (authSlot) {
    clear(authSlot);
    // 没有授权数据时**整块不渲染**：不显示"剩余 0 天"（那是一句断言，而事实是不知道）。
    if (data.authorization) {
      const days = data.authorization.days_left;
      const pill = el('span', 'auth-pill');
      if (days < 0) {
        pill.className = 'auth-pill is-expired';
        pill.appendChild(el('span', '', '授权已于 ' + data.authorization.until + ' 到期'));
      } else if (days <= 7) {
        pill.className = 'auth-pill is-soon';
        pill.appendChild(el('span', '', '授权剩 '));
        pill.appendChild(el('span', 'auth-num', days));
        pill.appendChild(el('span', '', ' 天'));
      } else {
        pill.appendChild(el('span', '', '授权剩 '));
        pill.appendChild(el('span', 'auth-num', days));
        pill.appendChild(el('span', '', ' 天（至 ' + data.authorization.until + '）'));
      }
      authSlot.appendChild(pill);
    }
  }
  const tabMeta = $('tab-meta');
  if (tabMeta) {
    const current = (data.batches || []).find((b) => b.run_id === data.current_run);
    tabMeta.textContent = current
      ? current.label + ' · ' + current.requests + ' 条请求'
      : '这个项目还没有批次';
  }
  // 项目里的 scope_json 读不动时（坏数据），页面照常打开，但要把那句话显示出来。
  const warnings = data.warnings || [];
  if (warnings.length > 0) {
    const box = $('scope-warnings');
    if (box) {
      clear(box);
      for (const w of warnings) box.appendChild(el('div', 'notice is-warn', w));
    }
  }
}

// loadScope 是所有页面共用的第一步：范围条的数据。
async function loadScope() {
  const params = new URLSearchParams();
  const run = queryParam('run');
  const project = queryParam('project');
  if (run) params.set('run', run);
  if (project) params.set('project', project);
  const qs = params.toString();
  const data = await getJSON('/api/scope' + (qs ? '?' + qs : ''));
  renderScopeBar(data);
  return data;
}

// runQuery 是页面调 API 时用的查询串：只带当前批次（不带动展示用的 project）。
function runQuery() {
  const run = queryParam('run');
  return run ? '?run=' + encodeURIComponent(run) : '';
}
// ------------------------------------------------------------------ 抽屉
// ensureDrawer 造一个"请求详情"抽屉（两个页面共用：请求记录与漏洞发现）。
//
// 它由 JS 造而不是写在两张页面里，是因为抽屉的结构与填法必须只有一份：两处各写一遍，
// 一处改了列名另一处不改，会得到"同一份证据在两页里显示不同"。
function ensureDrawer() {
  let drawer = $('drawer');
  if (drawer) return drawer;
  const overlay = el('div', 'overlay');
  overlay.id = 'drawer-overlay';
  overlay.addEventListener('click', closeDrawer);
  document.body.appendChild(overlay);

  drawer = el('aside', 'drawer');
  drawer.id = 'drawer';
  drawer.setAttribute('aria-hidden', 'true');
  drawer.setAttribute('aria-label', '请求详情');

  const head = el('div', 'drawer-head');
  const title = el('span', 'drawer-title');
  title.id = 'drawer-title';
  head.appendChild(title);
  head.appendChild(el('span', 'spacer'));
  const close = el('button', 'btn', '关闭');
  close.type = 'button';
  close.addEventListener('click', closeDrawer);
  head.appendChild(close);
  drawer.appendChild(head);

  const body = el('div', 'drawer-body');
  body.id = 'drawer-body';
  drawer.appendChild(body);

  const foot = el('div', 'drawer-foot');
  foot.id = 'drawer-foot';
  drawer.appendChild(foot);
  document.body.appendChild(drawer);
  return drawer;
}

function closeDrawer() {
  const drawer = $('drawer');
  const overlay = $('drawer-overlay');
  if (drawer) {
    drawer.className = 'drawer';
    drawer.setAttribute('aria-hidden', 'true');
  }
  if (overlay) overlay.className = 'overlay';
  for (const row of document.querySelectorAll('tr.is-selected')) row.className = '';
}

function openDrawer(id) {
  const drawer = ensureDrawer();
  const overlay = $('drawer-overlay');
  drawer.className = 'drawer is-open';
  drawer.setAttribute('aria-hidden', 'false');
  if (overlay) overlay.className = 'overlay is-open';
  loadRequestDetail(id);
}

// section 是抽屉里的小节：一个标题 + 一个容器。
function section(title) {
  const wrap = el('div', 'drawer-section');
  wrap.appendChild(el('h3', '', title));
  return wrap;
}

// messageBlock 渲染一段报文原文；值为 null 时写明"没有抓到"，不是留空。
function messageBlock(value, note) {
  const wrap = el('div');
  if (note) wrap.appendChild(el('p', 'message-note', note));
  if (value === null || value === undefined) {
    wrap.appendChild(el('pre', 'message is-empty', '（没有抓到：库里这一列是 NULL，不是空字符串）'));
    return wrap;
  }
  if (value === '') {
    wrap.appendChild(el('pre', 'message is-empty', '（抓到了，内容是空的：0 字节）'));
    return wrap;
  }
  wrap.appendChild(el('pre', 'message', value));
  return wrap;
}

// loadRequestDetail 取一条请求的全量证据并填进抽屉。
async function loadRequestDetail(id) {
  const body = $('drawer-body');
  const title = $('drawer-title');
  const foot = $('drawer-foot');
  if (!body) return;
  clear(body);
  if (title) title.textContent = '请求 #' + id;
  if (foot) foot.textContent = '加载中…';
  let data;
  try {
    data = await getJSON('/api/requests/' + encodeURIComponent(id));
  } catch (err) {
    body.appendChild(el('div', 'notice is-error', '请求详情加载失败：' + err.message));
    if (foot) foot.textContent = '';
    return;
  }
  const req = data.request;
  if (!req) {
    body.appendChild(el('div', 'notice is-error', '服务端没有返回 request 对象'));
    if (foot) foot.textContent = '';
    return;
  }
  if (title) title.textContent = '请求 #' + req.id + ' · ' + req.method + ' ' + req.host_key + req.path;

  const summary = section('概要');
  const kv = el('dl', 'kv');
  const pairs = [
    ['主机', req.host_key],
    ['方法', req.method],
    ['路径', req.path],
    ['来源', req.source],
    ['命中次数', req.hit_count],
    ['首次看到', req.first_seen_text],
    ['最近看到', req.last_seen_text],
    ['raw_ref', req.raw_ref]
  ];
  for (const pair of pairs) {
    kv.appendChild(el('dt', '', pair[0]));
    kv.appendChild(el('dd', '', pair[1]));
  }
  summary.appendChild(kv);
  body.appendChild(summary);

  const requestSection = section('请求');
  requestSection.appendChild(messageBlock(req.request_line, '请求行（url_raw = ' + req.url_raw + '）'));
  requestSection.appendChild(messageBlock(req.req_headers, '请求头'));
  const reqBodyNote = req.req_body_bytes > 0
    ? '请求体（' + req.req_body_bytes + ' 字节' + (req.req_body_is_utf8 ? '' : '，不是合法 UTF-8，按字节解码显示') + '）'
    : '请求体';
  requestSection.appendChild(messageBlock(req.req_body, reqBodyNote));
  body.appendChild(requestSection);

  const responseSection = section('响应');
  const statusLine = req.resp_status === 0
    ? '没有抓到响应（resp_status = 0 是"没抓到"的哨兵，不是状态码 0）'
    : '状态 ' + req.resp_status_text;
  responseSection.appendChild(el('p', 'message-note', statusLine));
  responseSection.appendChild(messageBlock(req.resp_headers, '响应头'));
  const respBodyNote = req.resp_body_bytes > 0
    ? '响应体（' + req.resp_body_bytes + ' 字节' + (req.resp_body_is_utf8 ? '' : '，不是合法 UTF-8，按字节解码显示') + '）'
    : '响应体';
  responseSection.appendChild(messageBlock(req.resp_body, respBodyNote));
  body.appendChild(responseSection);

  const findingsSection = section('这条请求产生的结论');
  const list = data.findings || [];
  if (list.length === 0) {
    findingsSection.appendChild(el('div', 'notice is-quiet',
      '这条请求还没有任何结论：在「请求记录」页选一条请求、选一个分析器，点「分析」。'));
  } else {
    const table = el('table', 'grid');
    const thead = el('thead');
    const headRow = el('tr');
    for (const h of ['ID', '严重度', '标题', '判定', '来源', '规则出处']) headRow.appendChild(el('th', '', h));
    thead.appendChild(headRow);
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
    findingsSection.appendChild(table);
  }
  body.appendChild(findingsSection);

  if (foot) {
    foot.textContent = '证据来自库里的 request 行（raw_ref=' + req.raw_ref
      + '：本 build 不归档外部原始报文，所以这一格是常量，不是一条能翻到原文的路径）';
  }
}
// ------------------------------------------------------------------ 页面：请求记录
// bootRequests 覆盖三件事：导入面板、请求列表（可按主机筛选）、以及每行的详情/分析。
async function bootRequests() {
  const rows = $('rows');
  const status = $('list-status');
  const analyzerSelect = $('analyzer');
  const filterBox = $('filter-note');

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

  // 主机筛选：资产侦察页跳过来时带 ?host=，这里是它的落点。
  const host = queryParam('host');
  if (filterBox && host) {
    const note = el('div', 'notice');
    note.appendChild(el('strong', '', '只看主机 ' + host));
    const all = el('a', '', '显示全部请求');
    all.href = '/requests' + (queryParam('run') ? '?run=' + encodeURIComponent(queryParam('run')) : '');
    note.appendChild(all);
    filterBox.appendChild(note);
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
      data = await postJSON('/api/analyze', { request_id: id, analyzer: analyzer });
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
  }

  async function load() {
    setStatus(status, '加载中…', false);
    let data;
    try {
      const params = [];
      if (queryParam('run')) params.push('run=' + encodeURIComponent(queryParam('run')));
      if (host) params.push('host=' + encodeURIComponent(host));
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
    clear(rows);
    if (data.items.length === 0) {
      emptyRow(rows, 8, '这个批次里还没有请求',
        '把 Burp / Yakit 复制出来的原始请求，或一条 curl 命令，粘进上面的导入框。');
    }
    for (const it of data.items) {
      const tr = el('tr', 'is-clickable');
      tr.appendChild(el('td', 'num', it.id));
      tr.appendChild(el('td', 'mono-cell', it.method));
      tr.appendChild(el('td', 'mono-cell truncate', it.host));
      tr.appendChild(el('td', 'mono-cell truncate', it.path));
      // 状态列用服务端给的显示形态：没抓到响应是 "—"，不是 0。
      const statusCell = el('td', 'num');
      statusCell.appendChild(el('span', it.status === 0 ? 'status-absent' : '', it.status_text));
      tr.appendChild(statusCell);
      tr.appendChild(el('td', 'num', it.hits));
      tr.appendChild(el('td', 'mono-cell', it.last_seen_text));
      const actions = el('td');
      const detail = el('button', 'btn-link', '详情');
      detail.type = 'button';
      detail.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openDrawer(it.id);
      });
      const analyze = el('button', 'btn-link', '分析');
      analyze.type = 'button';
      analyze.addEventListener('click', async (ev) => {
        ev.stopPropagation();
        await analyzeRequest(it.id);
      });
      actions.appendChild(detail);
      const sep = el('span', '', ' · ');
      actions.appendChild(sep);
      actions.appendChild(analyze);
      tr.appendChild(actions);
      tr.addEventListener('click', () => openDrawer(it.id));
      rows.appendChild(tr);
    }
    setStatus(status, describeList(data, '请求'), false);
  }

  $('reload').addEventListener('click', load);
  $('import-go').addEventListener('click', async () => {
    const raw = $('import-raw').value;
    const out = $('import-out');
    if (raw.trim() === '') {
      out.textContent = '导入失败：导入框是空的';
      return;
    }
    const payload = { raw: raw };
    const respStatus = $('import-status').value.trim();
    if (respStatus !== '') payload.resp_status = Number(respStatus);
    const respBody = $('import-body').value;
    if (respBody !== '') payload.resp_body = respBody;
    out.textContent = '导入中…';
    let data;
    try {
      data = await postJSON('/api/import', payload);
    } catch (err) {
      out.textContent = '导入失败：' + err.message;
      return;
    }
    if (!data || typeof data.request_id !== 'number') {
      out.textContent = '导入失败：响应里没有 request_id，无法判断这条记录是否落库';
      return;
    }
    out.textContent = '已导入 request ' + data.request_id + '（' + data.parser + ' 解析器，run ' + data.run_id
      + (data.merged ? '，合并到已有请求' : '，新建一行') + '）';
    await load();
  });

  await load();
}
// ------------------------------------------------------------------ 页面：漏洞发现
async function bootFindings() {
  const rows = $('rows');
  const status = $('list-status');
  async function load() {
    setStatus(status, '加载中…', false);
    let data;
    try {
      data = await getJSON('/api/findings' + runQuery());
    } catch (err) {
      clear(rows);
      emptyRow(rows, 7, '发现列表加载失败', err.message);
      setStatus(status, '发现列表加载失败：' + err.message, true);
      return;
    }
    if (!Array.isArray(data.items)) {
      clear(rows);
      setStatus(status, '发现列表加载失败：响应里没有 items 数组', true);
      return;
    }
    clear(rows);
    if (data.items.length === 0) {
      emptyRow(rows, 7, '这个批次里还没有结论',
        '结论是分析器产出的：在「请求记录」页选一条请求、选一个分析器，点「分析」。');
    }
    for (const it of data.items) {
      const tr = el('tr', 'is-clickable');
      tr.appendChild(el('td', 'num', it.id));
      const reqCell = el('td', 'num');
      const link = el('button', 'btn-link', '#' + it.request_id);
      link.type = 'button';
      link.title = '打开这条请求的证据抽屉';
      link.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openDrawer(it.request_id);
      });
      reqCell.appendChild(link);
      tr.appendChild(reqCell);
      const sevCell = el('td');
      sevCell.appendChild(severityBadge(it.severity, it.severity_label));
      tr.appendChild(sevCell);
      tr.appendChild(el('td', 'truncate', it.title));
      // 来源：分析器 + 置信度合成一列。
      //
      // 上一版这里是「判定」列，五行全是 suspected——一列从来不会变的值占着位置，只会让人以为
      // 它能变（判定链 finding_event 在本 build 里没有写入者）。判定状态等有写路径时再回来，
      // 现在这一列换成每行都真的不同的东西：谁报的、多确定。
      const srcCell = el('td', 'mono-cell');
      srcCell.appendChild(el('span', '', it.analyzer));
      srcCell.appendChild(el('span', 'src-sep', ' · '));
      srcCell.appendChild(el('span', 'num', it.confidence));
      srcCell.title = '分析器 ' + it.analyzer + '，置信度 ' + it.confidence + '（0–100）';
      tr.appendChild(srcCell);
      // 规则出处：Detail 里的规则名与位置。规则本身写在 Go 代码里（还没有 YAML 规则库），
      // 所以这一格是"能翻到哪段代码"的线索，不是一条点得开的链接。
      tr.appendChild(el('td', 'mono-cell truncate', it.detail));
      tr.appendChild(el('td', 'mono-cell truncate', it.host_key + it.path));
      tr.addEventListener('click', () => openDrawer(it.request_id));
      rows.appendChild(tr);
    }
    setStatus(status, describeList(data, '发现'), false);
  }
  $('reload').addEventListener('click', load);
  await load();
}

// ------------------------------------------------------------------ 页面：资产侦察
async function bootRecon() {
  const rows = $('rows');
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  let data;
  try {
    data = await getJSON('/api/hosts' + runQuery());
  } catch (err) {
    clear(rows);
    emptyRow(rows, 3, '主机清单加载失败', err.message);
    setStatus(status, '主机清单加载失败：' + err.message, true);
    return;
  }
  if (!Array.isArray(data.items)) {
    clear(rows);
    setStatus(status, '主机清单加载失败：响应里没有 items 数组', true);
    return;
  }
  clear(rows);
  let totalRequests = 0;
  for (const it of data.items) totalRequests += it.requests;
  if (data.items.length === 0) {
    emptyRow(rows, 3, '这个批次里还没有主机',
      '主机是从请求记录里推导出来的：先导入请求，这里才会有行。');
  }
  for (const it of data.items) {
    const tr = el('tr');
    tr.appendChild(el('td', 'mono-cell', it.host_key));
    tr.appendChild(el('td', 'num', it.requests));
    const actions = el('td');
    const link = el('a', '', '看这台的请求');
    const run = queryParam('run');
    link.href = '/requests?host=' + encodeURIComponent(it.host_key) + (run ? '&run=' + encodeURIComponent(run) : '');
    actions.appendChild(link);
    tr.appendChild(actions);
    rows.appendChild(tr);
  }
  setStatus(status, data.run_id === 0
    ? '这个项目里还没有任何批次。'
    : '共 ' + data.items.length + ' 台主机 / ' + totalRequests + ' 条请求（批次 ' + data.run_id + '）', false);
}

// ------------------------------------------------------------------ 页面：项目概览
async function bootOverview() {
  const stats = $('stats');
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  const load = async (url) => {
    try {
      return await getJSON(url);
    } catch (err) {
      throw new Error(url + '：' + err.message);
    }
  };
  let requests, hosts, findings;
  try {
    requests = await load('/api/requests' + runQuery());
    hosts = await load('/api/hosts' + runQuery());
    findings = await load('/api/findings' + runQuery());
  } catch (err) {
    clear(stats);
    stats.appendChild(el('div', 'notice is-error', '概览数据加载失败：' + err.message));
    setStatus(status, '概览数据加载失败：' + err.message, true);
    return;
  }
  const critical = findings.items.filter((f) => String(f.severity).toLowerCase() === 'critical').length;
  const high = findings.items.filter((f) => String(f.severity).toLowerCase() === 'high').length;
  const cards = [
    ['请求', requests.total, '这个批次里入库的 HTTP 事务'],
    ['主机', hosts.total, '按 host_key 聚合'],
    ['发现', findings.total, '分析器产出的结论'],
    ['高危及以上', critical + high, '已加载的 ' + findings.items.length + ' 条里数出来的']
  ];
  clear(stats);
  for (const card of cards) {
    const box = el('div', 'stat');
    box.appendChild(el('div', 'stat-label', card[0]));
    box.appendChild(el('div', 'stat-value', card[1]));
    box.appendChild(el('div', 'stat-note', card[2]));
    stats.appendChild(box);
  }
  const truncated = requests.truncated || findings.truncated;
  setStatus(status, '统计口径：批次 ' + requests.run_id
    + (truncated ? '；列表被上限截断，前两张卡片的数字是总数（来自服务端的 total）' : ''), false);
}
// ------------------------------------------------------------------ 页面：报告导出
async function bootReport() {
  const frame = $('preview');
  const status = $('report-status');
  const mcpBox = $('mcp');
  const download = $('download');
  const note = $('time-note');
  if (download) download.href = '/api/report.md' + runQuery();
  let data;
  try {
    data = await getJSON('/api/report' + runQuery());
  } catch (err) {
    setStatus(status, '报告渲染失败：' + err.message, true);
    return;
  }
  // 预览是一份完整的 HTML 文档（带自己的样式），塞进 sandbox="" 的 iframe：报告正文里每一个字
  // 都可能来自被扫目标，所以它既不能拼进本页 DOM，也不能在 iframe 里执行脚本。
  //
  // 这里不直接 `frame.srcdoc = data.html`：字段缺失时那样会把字符串 "undefined" 渲染出来，
  // 而它会显示成一个没有样式的衬线文本页——看起来像"报告没有样式"，其实是"响应里没有 html"。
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
  if (mcpBox) {
    clear(mcpBox);
    const grid = el('div', 'mcp-grid');
    grid.appendChild(el('div', 'mcp-key', '启动命令'));
    const cmd = el('div');
    cmd.appendChild(el('code', '', data.mcp.command));
    grid.appendChild(cmd);
    grid.appendChild(el('div', 'mcp-key', '传输'));
    grid.appendChild(el('div', '', data.mcp.transport + '（标准输入/输出，不开端口）'));
    grid.appendChild(el('div', 'mcp-key', '工具'));
    const tools = el('div', 'tool-list');
    for (const name of data.mcp.tools) tools.appendChild(el('code', '', name));
    grid.appendChild(tools);
    mcpBox.appendChild(grid);
    mcpBox.appendChild(el('p', 'message-note',
      '客户端里把 ' + data.mcp.command + ' 配成 stdio 服务即可；协议帧走 stdout，诊断走 stderr。'));
  }
}

// ------------------------------------------------------------------ 页面：项目管理 / 插件管理 / 目标范围
async function bootProjects() {
  const rows = $('rows');
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  let data;
  try {
    data = await getJSON('/api/scope');
  } catch (err) {
    clear(rows);
    emptyRow(rows, 5, '项目清单加载失败', err.message);
    setStatus(status, '项目清单加载失败：' + err.message, true);
    return;
  }
  clear(rows);
  for (const p of data.projects) {
    const tr = el('tr');
    tr.appendChild(el('td', 'num', p.id));
    tr.appendChild(el('td', '', p.name));
    tr.appendChild(el('td', 'mono-cell', p.status));
    tr.appendChild(el('td', 'num', p.batches));
    tr.appendChild(el('td', 'mono-cell', p.created_at_text));
    rows.appendChild(tr);
  }
  if (data.projects.length === 0) {
    emptyRow(rows, 5, '库里一个项目都没有',
      '正常启动时 migrate 会建出「默认项目」；这个库可能被外部改过。');
  }
  setStatus(status, '共 ' + data.projects.length + ' 个项目', false);
}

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
      return;
    }
    for (const name of data.items) {
      const row = el('div', 'notice is-quiet');
      row.appendChild(el('code', '', name));
      row.appendChild(document.createTextNode(' —— 内置，Go 代码实现（internal/analyzer），不是 YAML 声明。'));
      box.appendChild(row);
    }
    setStatus(status, '已注册 ' + data.items.length + ' 个分析器', false);
  } catch (err) {
    clear(box);
    box.appendChild(el('div', 'notice is-error', '分析器清单加载失败：' + err.message));
    setStatus(status, '分析器清单加载失败：' + err.message, true);
  }
}

async function bootScope() {
  const raw = $('scope-json');
  const authBox = $('scope-auth');
  const status = $('list-status');
  setStatus(status, '加载中…', false);
  let data;
  try {
    data = await getJSON('/api/scope' + runQuery());
  } catch (err) {
    setStatus(status, '范围数据加载失败：' + err.message, true);
    return;
  }
  if (raw) raw.textContent = data.scope_json === '' ? '（空字符串）' : data.scope_json;
  if (authBox) {
    clear(authBox);
    if (data.authorization) {
      authBox.appendChild(el('p', '', '授权截止日：' + data.authorization.until
        + '（从今天算起还有 ' + data.authorization.days_left + ' 天）'));
    } else {
      authBox.appendChild(el('p', '',
        '这个项目的 scope_json 里没有 authorized_until，所以范围条上不显示「授权剩 N 天」。'));
    }
  }
  setStatus(status, '项目 #' + data.current_project + ' · ' + data.batches.length + ' 个批次', false);
}

// ------------------------------------------------------------------ 启动
// boot 按 data-page 派发。页面自己不带一行脚本：所有逻辑在这里，按页面名分派。
const PAGES = {
  requests: bootRequests,
  findings: bootFindings,
  recon: bootRecon,
  overview: bootOverview,
  report: bootReport,
  projects: bootProjects,
  plugins: bootPlugins,
  scope: bootScope
};

async function boot() {
  renderChrome();
  // 范围条先失败不算致命：页面内容照样能加载，但要把这句话说出来。
  try {
    await loadScope();
  } catch (err) {
    const slot = $('auth-slot');
    if (slot) slot.appendChild(el('span', 'auth-pill is-expired', '范围条加载失败：' + err.message));
  }
  const page = document.body.getAttribute('data-page');
  const run = PAGES[page];
  if (run) {
    try {
      await run();
    } catch (err) {
      setStatus($('list-status'), '页面初始化失败：' + err.message, true);
    }
  }
}

document.addEventListener('DOMContentLoaded', boot);