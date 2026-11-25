'use strict';
// ===========================================================================
// 模块：流程库（/kb/playbook）
// 所有者：流程库 - 负责人
//
// 规矩（详见 docs/dev/parallel-development.md）：
//   - 只改本文件与 module-playbook.css；不改 app.js / app.css / kb.html / 别的模块文件；
//   - 不启动自己的服务（共享环境见 scripts/dev-env.ps1）；
//   - 只用 window.VHK 暴露的共享设施，不直接摸 app.js 的内部变量；
//   - 每次网络请求都要在 try/catch 里，并先看 res.ok（VHK.getJSON 内部已经查了 res.ok）；
//   - 只用 textContent 写文本，不许 innerHTML（静态守卫会扫这个文件）。
//
// 本文件的进度：**列表层骨架**（规格刀 0/1 的读侧第一步）。
//   - 三个页签：概览 / 思路 / 编排；
//   - 概览：流程总数 / 节点总数 / 待审阅 / 待处理；
//   - 思路、编排：卡片列表 + 新建入口。
//
// 还没做的（不许假装有）：
//   - 辐射图与横向 DAG 的渲染（刀 1）；本版点卡片只展开右侧摘要，不画图；
//   - 新建的**写入**：知识库目前没有条目写接口（/api/kb/* 只有 GET 与字典的写口），
//     所以「新建」只给模板与目标路径，不假装能保存；
//   - 待审阅的来源（项目回灌提议）在规格 §6 整章暂停，这里恒为 0 并写明原因。
// ===========================================================================
(function () {
  // ---------------------------------------------------------------- 常量
  const TAB_OVERVIEW = 'overview';
  const TAB_THEORY = 'theory';
  const TAB_WORKFLOW = 'workflow';

  const TABS = [
    { key: TAB_OVERVIEW, label: '概览' },
    { key: TAB_THEORY, label: '思路' },
    { key: TAB_WORKFLOW, label: '编排' },
  ];

  const STANCE_TEXT = { theory: '思路', workflow: '编排' };

  // 新建面板里给出的**文件模板**。它们必须和 Go 侧校验（规格 V-1…V-9）是同一份形状，
  // 否则用户照着模板建出来的文件会被校验器拒掉——那种失败最难查，因为模板是我们给的。
  const TEMPLATES = {
    theory: {
      title: '思路（theory）',
      body: [
        '---json',
        '{',
        '  "schema": 1,',
        '  "id": "playbook/<slug>",',
        '  "kind": "playbook",',
        '  "title": "<名称>",',
        '  "summary": "<一句话：它回答什么问题>",',
        '  "stance": "theory",',
        '  "nodes": [',
        '    { "id": "root", "title": "<第一阶段>", "description": "<为什么它在流程里>" },',
        '    { "id": "child", "title": "<检查项>", "parent": "root" }',
        '  ],',
        '  "status": "draft"',
        '}',
        '---',
        '# <名称>',
        '',
      ].join('\n'),
    },
    workflow: {
      title: '编排（workflow）',
      body: [
        '---json',
        '{',
        '  "schema": 1,',
        '  "id": "playbook/<slug>",',
        '  "kind": "playbook",',
        '  "title": "<名称>",',
        '  "summary": "<一句话：给它什么、它稳定产出什么>",',
        '  "stance": "workflow",',
        '  "entry_node": "start",',
        '  "params": [',
        '    { "name": "target", "type": "text", "required": true, "description": "<目标>" }',
        '  ],',
        '  "nodes": [',
        '    { "id": "start", "title": "<第一步>" },',
        '    { "id": "next", "title": "<第二步>" }',
        '  ],',
        '  "edges": [ { "from": "start", "to": "next" } ],',
        '  "success_criteria": [ "<怎么算这一步成功>" ],',
        '  "status": "draft"',
        '}',
        '---',
        '# <名称>',
        '',
      ].join('\n'),
    },
  };

  // ---------------------------------------------------------------- 小工具
  function isDebugMount() {
    return new URLSearchParams(location.search).get('pbdebug') === '1';
  }

  function div(cls, text) {
    const n = document.createElement('div');
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function span(cls, text) {
    const n = document.createElement('span');
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  function button(cls, text) {
    const n = document.createElement('button');
    n.type = 'button';
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }

  // 状态徽标：与字典库书架页同一套词（在用 / 草稿 / 已过时），不另造一套。
  function statusChip(status) {
    const map = { active: ['pb-st-active', '在用'], draft: ['pb-st-draft', '草稿'],
      deprecated: ['pb-st-old', '已过时'] };
    const pair = map[status] || ['pb-st-draft', status || '未知'];
    return span('pb-st ' + pair[0], pair[1]);
  }

  // ---------------------------------------------------------------- 数据
  //
  // 为什么是 N+1 次请求：列表接口 /api/kb/entries 的 kbListItem **不含 stance**
  // （只有 id/标题/摘要/状态/标签这些）。要分「思路」和「编排」两栏，只能逐条取详情。
  // 条目数小（几十条）时这个代价可以接受；一旦超过 200 条就要请 Go 侧在列表里补 stance。
  // 这条限制写在代码里，不是疏忽。
  async function loadEntries(vhk) {
    // 参数形状照共享壳的 listQuery()：服务端两个开关 include_draft / include_old 是独立的，
    // 没有 status=all 这种写法——传 status=all 会被当成字面值过滤，一条都不匹配。
    const list = await vhk.getJSON(
      '/api/kb/entries?kind=playbook&include_draft=1&include_old=1');
    const items = Array.isArray(list.items) ? list.items : [];

    const details = await Promise.all(items.map(async (it) => {
      try {
        const d = await vhk.getJSON('/api/kb/entry?id=' + encodeURIComponent(it.id));
        return { item: it, header: d.header || {}, ok: true };
      } catch (err) {
        // 单条读失败不能把整页拖垮：这条挂在「待处理」里，其余照常显示。
        return { item: it, header: {}, ok: false, error: String(err && err.message || err) };
      }
    }));
    return { items, details, list };
  }

  function summarize(list, details) {
    let nodes = 0;
    let theory = 0;
    let workflow = 0;
    let unknown = 0;
    for (const d of details) {
      const ns = Array.isArray(d.header.nodes) ? d.header.nodes : [];
      nodes += ns.length;
      const st = d.header.stance;
      if (st === 'theory') theory++;
      else if (st === 'workflow') workflow++;
      else unknown++;
    }
    const badFiles = Array.isArray(list.errors) ? list.errors.length : 0;
    return {
      total: details.length,
      nodes,
      theory,
      workflow,
      unknown,
      badFiles,
      // 异常节点：这里只统计"读不出来"与"stance 认不出"。真正的节点级校验
      // （V-1…V-9）在 Go 侧，尚未实现——不在这里重写一遍，否则就是第二份校验。
      abnormal: unknown + details.filter((d) => !d.ok).length,
    };
  }

  // ---------------------------------------------------------------- 面板骨架
  function buildPanel(vhk) {
    const root = div('pb');

    // ---- 页签
    const bar = div('pb-tabs');
    bar.setAttribute('role', 'tablist');
    const tabBtns = new Map();
    for (const t of TABS) {
      const b = button('pb-tab', t.label);
      b.setAttribute('role', 'tab');
      b.setAttribute('data-pb-tab', t.key);
      b.addEventListener('click', () => selectTab(t.key));
      tabBtns.set(t.key, b);
      bar.appendChild(b);
    }
    const barFill = span('pb-fill');
    bar.appendChild(barFill);
    const barNote = span('pb-tabnote');
    bar.appendChild(barNote);
    root.appendChild(bar);

    // ---- 三个面板
    const panels = new Map();
    for (const t of TABS) {
      const p = div('pb-panel');
      p.setAttribute('data-pb-panel', t.key);
      p.hidden = t.key !== TAB_OVERVIEW;
      panels.set(t.key, p);
      root.appendChild(p);
    }

    // ---- 概览：四项统计
    const statsHost = div('pb-stats');
    panels.get(TAB_OVERVIEW).appendChild(statsHost);

    // ---- 概览：说明与待处理
    const overviewTail = div('pb-overview-tail');
    panels.get(TAB_OVERVIEW).appendChild(overviewTail);

    // ---- 思路 / 编排：列表
    for (const stance of ['theory', 'workflow']) {
      const p = panels.get(stance);
      const tools = div('pb-tools');

      const filters = div('pb-seg');
      const filterBtns = [];
      for (const [key, label] of [['all', '全部'], ['active', '在用'], ['draft', '草稿'],
        ['deprecated', '已过时']]) {
        const b = button('pb-segbtn', label);
        b.setAttribute('data-filter', key);
        if (key === 'all') b.classList.add('is-on');
        b.addEventListener('click', () => {
          for (const o of filterBtns) o.classList.remove('is-on');
          b.classList.add('is-on');
          renderList(stance, key);
        });
        filterBtns.push(b);
        filters.appendChild(b);
      }
      tools.appendChild(filters);

      const toolsFill = span('pb-fill');
      tools.appendChild(toolsFill);

      const add = button('pb-btn pb-btn-primary', '+ 新建' + STANCE_TEXT[stance]);
      add.addEventListener('click', () => openNew(stance));
      tools.appendChild(add);

      p.appendChild(tools);

      const cards = div('pb-cards');
      p.appendChild(cards);

      const foot = div('pb-listnote');
      p.appendChild(foot);
    }

    // ---- 新建面板（默认隐藏）
    const newHost = div('pb-new');
    newHost.hidden = true;
    root.appendChild(newHost);

    return {
      root, bar, tabBtns, panels, statsHost, overviewTail, newHost, barNote,
    };
  }

  // ---------------------------------------------------------------- 渲染：概览
  function renderStats(ui, s) {
    const host = ui.statsHost;
    while (host.firstChild) host.removeChild(host.firstChild);

    const cards = [
      { k: '流程总数', v: String(s.total), s: '思路 ' + s.theory + ' · 编排 ' + s.workflow },
      { k: '节点总数', v: String(s.nodes), s: s.total ? '平均 ' + Math.round(s.nodes / s.total) + ' 个 / 条' : '—' },
      {
        k: '待审阅', v: '0',
        s: '项目回灌提议：机制暂停中，恒为 0',
        warn: false,
        title: '规格 §6「复制到项目」整章暂停，schema v3 冻结。没有回灌机制就没有待审阅项，这个 0 是真的 0，不是没算。',
      },
      {
        k: '待处理', v: String(s.badFiles + s.abnormal),
        s: '坏文件 ' + s.badFiles + ' · 异常节点 ' + s.abnormal,
        warn: (s.badFiles + s.abnormal) > 0,
      },
    ];

    for (const c of cards) {
      const box = div('pb-stat');
      box.appendChild(div('pb-stat-k', c.k));
      const v = div('pb-stat-v', c.v);
      if (c.warn) v.classList.add('is-warn');
      if (c.title) box.title = c.title;
      box.appendChild(v);
      box.appendChild(div('pb-stat-s', c.s));
      host.appendChild(box);
    }
  }

  function renderOverviewTail(ui, s, details) {
    const host = ui.overviewTail;
    while (host.firstChild) host.removeChild(host.firstChild);

    const card = div('pb-card');
    const h = div('pb-card-h');
    h.appendChild(span('pb-card-t', '待处理'));
    h.appendChild(span('pb-card-sub', '坏文件不进书架 · 异常节点照常显示并标红'));
    card.appendChild(h);

    const pad = div('pb-card-pad');
    const rows = [];
    for (const d of details) {
      if (!d.ok) {
        rows.push(['坏文件', d.item.title || d.item.id, d.error || '读不出来']);
      } else if (!d.header.stance) {
        rows.push(['异常节点', d.item.title || d.item.id, '没有 stance 字段（规格 V-1）']);
      }
    }
    if (!rows.length) {
      pad.appendChild(div('pb-empty-line', '没有坏文件，也没有认不出形状的条目。'));
    } else {
      for (const [tag, name, why] of rows) {
        const r = div('pb-row');
        r.appendChild(span('pb-tag pb-tag-bad', tag));
        r.appendChild(span('pb-row-name', name));
        r.appendChild(span('pb-row-why', why));
        pad.appendChild(r);
      }
    }
    card.appendChild(pad);
    host.appendChild(card);

    const honest = div('pb-honest');
    honest.appendChild(span('pb-honest-b', '节点级校验未接。'));
    honest.appendChild(document.createTextNode(
      ' V-1…V-9 的硬错与 W-1…W-6 的软错在 Go 侧尚未实现，所以上面只统计「读不出来」'
      + '与「认不出形状」，不在这里重写一遍校验——那会变成第二份真相。'));
    host.appendChild(honest);
  }

  // ---------------------------------------------------------------- 渲染：列表
  let CURRENT = null; // { vhk, ui, details, summary, filter: {theory, workflow} }

  function renderList(stance, filter) {
    if (!CURRENT) return;
    CURRENT.filter[stance] = filter || CURRENT.filter[stance] || 'all';

    const ui = CURRENT.ui;
    const panel = ui.panels.get(stance);
    const cards = panel.querySelector('.pb-cards');
    const foot = panel.querySelector('.pb-listnote');
    while (cards.firstChild) cards.removeChild(cards.firstChild);

    const all = CURRENT.details.filter((d) => d.header.stance === stance);
    const shown = all.filter((d) => {
      const f = CURRENT.filter[stance];
      if (f === 'all') return true;
      // 三个状态各自是一条：`draft` 只留草稿，`deprecated` 只留已过时，
      // 不能把"非在用"都塞进某个桶里——那会让「已过时」的条目混进「草稿」计数。
      return (d.item.status || 'active') === f;
    });

    // 计数写在分段按钮上：让「全部 4 / 在用 3 / 草稿 1」是算出来的，不是写死的。
    const segBtns = panel.querySelectorAll('.pb-segbtn');
    const labels = { all: '全部', active: '在用', draft: '草稿', deprecated: '已过时' };
    for (const b of segBtns) {
      const k = b.getAttribute('data-filter');
      let n = 0;
      for (const d of all) {
        const st = d.item.status || 'active';
        if (k === 'all' || st === k) n++;
      }
      b.textContent = labels[k] + ' ' + n;
    }

    if (!shown.length) {
      const empty = div('pb-empty');
      empty.appendChild(div('pb-empty-big', '◌'));
      empty.appendChild(div('pb-empty-t',
        all.length ? '这个筛选下没有条目。' : '这条书架上还没有' + STANCE_TEXT[stance] + '。'));
      if (!all.length) {
        const b = button('pb-btn pb-btn-primary', '+ 新建' + STANCE_TEXT[stance]);
        b.addEventListener('click', () => openNew(stance));
        empty.appendChild(b);
      }
      cards.appendChild(empty);
    } else {
      for (const d of shown) cards.appendChild(buildCard(d, stance));
    }

    // 列表末尾的虚线「新建」卡：与 mockup 的位置一致，用户扫到底就能建。
    const nc = div('pb-newcard');
    nc.appendChild(div('pb-newcard-plus', '+'));
    nc.appendChild(div('pb-newcard-t', '新建' + STANCE_TEXT[stance]));
    nc.appendChild(div('pb-newcard-d', stance === 'theory'
      ? '树形、无先后、项目里不可执行' : '有入口、有连线、需要起始参数'));
    nc.addEventListener('click', () => openNew(stance));
    cards.appendChild(nc);

    while (foot.firstChild) foot.removeChild(foot.firstChild);
    foot.textContent = '显示 ' + shown.length + ' / 共 ' + all.length + ' 条'
      + (all.length !== CURRENT.summary[stance] ? '' : '');
  }

  function buildCard(d, stance) {
    const c = div('pb-fcard');
    c.setAttribute('data-entry', d.item.id);

    const hd = div('pb-fcard-hd');
    hd.appendChild(span('pb-fcard-nm', d.item.title || d.item.id));
    hd.appendChild(statusChip(d.item.status));
    c.appendChild(hd);

    const sm = div('pb-fcard-sm', d.item.summary || '（没有写简介）');
    c.appendChild(sm);

    const meta = div('pb-fcard-meta');
    const ns = Array.isArray(d.header.nodes) ? d.header.nodes.length : 0;
    const es = Array.isArray(d.header.edges) ? d.header.edges.length : 0;
    meta.appendChild(span('pb-chip', ns + ' 个节点'));
    if (stance === 'workflow') {
      meta.appendChild(span('pb-chip', es + ' 条连线'));
      const ps = Array.isArray(d.header.params) ? d.header.params.length : 0;
      meta.appendChild(span('pb-chip', ps + ' 个参数'));
    } else {
      const kids = new Set();
      for (const n of (d.header.nodes || [])) if (n && n.parent) kids.add(n.parent);
      meta.appendChild(span('pb-chip', kids.size + ' 个有子项'));
    }
    for (const t of (d.item.tags || [])) meta.appendChild(span('pb-chip', t));
    c.appendChild(meta);

    const ft = div('pb-fcard-ft');
    ft.appendChild(span('pb-num', d.item.updated_at || '—'));
    const fill = span('pb-fill');
    ft.appendChild(fill);
    const go = span('pb-fcard-go', '看详情 →');
    ft.appendChild(go);
    c.appendChild(ft);

    c.addEventListener('click', () => showDetail(d, stance));
    return c;
  }

  // 详情：本版不画图（刀 1 才画），只把**文件的真实内容**摊开，让人能核对。
  function showDetail(d, stance) {
    if (!CURRENT) return;
    const ui = CURRENT.ui;
    const panel = ui.panels.get(stance);
    const cards = panel.querySelector('.pb-cards');
    for (const o of cards.querySelectorAll('.pb-fcard')) o.classList.remove('is-on');
    const mine = cards.querySelector('[data-entry="' + cssEscape(d.item.id) + '"]');
    if (mine) mine.classList.add('is-on');

    const foot = panel.querySelector('.pb-listnote');
    while (foot.firstChild) foot.removeChild(foot.firstChild);

    const box = div('pb-detail');
    const h = div('pb-detail-h');
    h.appendChild(span('pb-detail-t', d.item.title || d.item.id));
    h.appendChild(span('pb-detail-sub', d.item.id));
    const x = button('pb-x', '×');
    x.title = '收起';
    x.addEventListener('click', () => {
      box.hidden = true;
      while (foot.firstChild) foot.removeChild(foot.firstChild);
      foot.textContent = '';
      if (mine) mine.classList.remove('is-on');
    });
    h.appendChild(x);
    box.appendChild(h);

    const kb = div('pb-kv');
    const kv = (k, v) => {
      kb.appendChild(div('pb-kv-k', k));
      const val = div('pb-kv-v', v === undefined || v === null || v === '' ? '—' : String(v));
      kb.appendChild(val);
    };
    kv('形状', STANCE_TEXT[d.header.stance] + '（' + d.header.stance + '）');
    kv('状态', d.item.status || 'active');
    kv('节点数', (d.header.nodes || []).length);
    if (stance === 'workflow') {
      kv('入口节点', d.header.entry_node || '（缺）');
      kv('连线数', (d.header.edges || []).length);
      kv('成功标准', (d.header.success_criteria || []).join('；') || '（缺）');
      kv('起始参数', (d.header.params || []).map((p) => p.name).join(', ') || '（缺）');
    }
    kv('文件', d.item.path || '—');
    box.appendChild(kb);

    const nodesH = div('pb-detail-sec', '节点（按文件顺序，不是执行顺序）');
    box.appendChild(nodesH);
    const nl = div('pb-nodelist');
    for (const n of (d.header.nodes || [])) {
      const r = div('pb-noderow');
      r.appendChild(span('pb-nodeid', n.id || '?'));
      r.appendChild(span('pb-nodetitle', n.title || '（无标题）'));
      if (n.parent) r.appendChild(span('pb-nodeparent', '← ' + n.parent));
      nl.appendChild(r);
    }
    if (!(d.header.nodes || []).length) nl.appendChild(div('pb-empty-line', '没有节点。'));
    box.appendChild(nl);

    const honest = div('pb-honest');
    honest.appendChild(span('pb-honest-b', '这一版不画图，也没有「运行」。'));
    honest.appendChild(document.createTextNode(
      ' 辐射图与横向 DAG 在刀 1；执行层未落地（进程、超时、范围闸门都没有）。'
      + '思路在项目里不可执行——它只能照着做、打勾、批注。'));
    box.appendChild(honest);

    panel.appendChild(box);
  }

  function cssEscape(s) {
    // 只用于拼 [data-entry="..."]；id 形如 playbook/<slug>，转义双引号与反斜杠就够。
    return String(s).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  }

  // ---------------------------------------------------------------- 新建
  function openNew(stance) {
    if (!CURRENT) return;
    const ui = CURRENT.ui;
    const host = ui.newHost;
    while (host.firstChild) host.removeChild(host.firstChild);

    const box = div('pb-newbox');
    const h = div('pb-detail-h');
    h.appendChild(span('pb-detail-t', '新建' + STANCE_TEXT[stance]));
    const fill = span('pb-fill');
    h.appendChild(fill);
    const x = button('pb-x', '×');
    x.title = '关闭';
    x.addEventListener('click', () => { host.hidden = true; });
    h.appendChild(x);
    box.appendChild(h);

    const body = div('pb-newbody');

    // 第一件要说的事：现在存不进去。不说这句，用户会填完表单才发现白填。
    const warn = div('pb-warn');
    warn.appendChild(span('pb-warn-b', '这一版还不能保存。'));
    warn.appendChild(document.createTextNode(
      ' 知识库目前没有条目写入接口（/api/kb/* 只有读口与字典的写口），'
      + '所以下面是「照着建文件」的路子，不是表单。写入接口做好之后这段会换成真正的新建对话框。'));
    body.appendChild(warn);

    const pathLine = div('pb-kv');
    pathLine.appendChild(div('pb-kv-k', '目标路径'));
    pathLine.appendChild(div('pb-kv-v pb-mono',
      '数据目录 / entries / playbook / <slug>.md'));
    body.appendChild(pathLine);

    const tpl = TEMPLATES[stance];
    const tplH = div('pb-detail-sec', tpl.title + ' 文件模板（头是 JSON，正文是 Markdown）');
    body.appendChild(tplH);

    const pre = document.createElement('pre');
    pre.className = 'pb-pre';
    pre.textContent = tpl.body;
    body.appendChild(pre);

    const acts = div('pb-newacts');
    const copy = button('pb-btn pb-btn-primary', '复制模板');
    copy.addEventListener('click', async () => {
      try {
        await vhkCopy(tpl.body);
        copy.textContent = '已复制';
        setTimeout(() => { copy.textContent = '复制模板'; }, 1500);
      } catch (err) {
        copy.textContent = '复制失败：' + String(err && err.message || err);
      }
    });
    acts.appendChild(copy);

    const close = button('pb-btn', '关闭');
    close.addEventListener('click', () => { host.hidden = true; });
    acts.appendChild(close);
    body.appendChild(acts);

    box.appendChild(body);
    host.appendChild(box);
    host.hidden = false;
    host.scrollIntoView({ block: 'nearest' });
  }

  async function vhkCopy(text) {
    // 优先用共享的 copyText（它处理了 navigator.clipboard 在非 https 下不可用的情况）。
    if (window.VHK && typeof window.VHK.copyText === 'function') {
      return window.VHK.copyText(text);
    }
    throw new Error('共享设施里没有 copyText');
  }

  // ---------------------------------------------------------------- 页签切换
  function selectTab(key) {
    if (!CURRENT) return;
    const ui = CURRENT.ui;
    for (const [k, b] of ui.tabBtns) b.classList.toggle('is-on', k === key);
    for (const [k, p] of ui.panels) p.hidden = k !== key;
    ui.newHost.hidden = true;
    CURRENT.tab = key;
  }

  // ---------------------------------------------------------------- 挂载
  window.VHK.registerModule({
    name: 'playbook',
    page: 'kb',
    shelf: 'playbook',
    async setup(ctx) {
      const vhk = ctx.vhk;

      const ui = buildPanel(vhk);
      CURRENT = {
        vhk, ui,
        details: [],
        summary: { theory: 0, workflow: 0 },
        filter: { theory: 'all', workflow: 'all' },
        tab: TAB_OVERVIEW,
      };
      selectTab(TAB_OVERVIEW);

      const host = document.getElementById('kb-playbook-panel');
      if (host) {
        host.appendChild(ui.root);
      } else if (isDebugMount()) {
        // 共享壳还没加容器时的自测入口：?pbdebug=1
        // 只在显式加了参数时生效，默认绝不和通用条目列表抢位置。
        mountDebug(ui.root);
      } else {
        // 容器还没加：不挂到页面上（否则通用条目列表旁边会多出一块）。
        // 把面板挂到 window 上，供 lead 落完共享改动后核对，也方便我在控制台里手查。
        window.__pbPanel = ui.root;
        return;
      }

      await refresh(ui, vhk);
    },
  });

  function mountDebug(root) {
    const main = document.querySelector('main .main') || document.querySelector('main');
    if (!main) return;
    // 调试模式下把通用条目列表藏起来，模拟容器接好之后的样子。
    for (const id of ['kb-shelf-tools', 'kb-list']) {
      const n = document.getElementById(id);
      if (n) n.style.display = 'none';
    }
    const notice = div('pb-debug-note',
      '调试挂载（?pbdebug=1）：共享壳的容器还没接。这一块默认不会出现在页面上。');
    root.appendChild(notice);
    main.appendChild(root);
  }

  async function refresh(ui, vhk) {
    const empty = () => {
      while (ui.statsHost.firstChild) ui.statsHost.removeChild(ui.statsHost.firstChild);
    };
    empty();
    ui.statsHost.appendChild(div('pb-loading', '正在读知识库…'));

    let data;
    try {
      data = await loadEntries(vhk);
    } catch (err) {
      empty();
      const e = div('pb-error');
      e.appendChild(span('pb-error-b', '读不出来：'));
      e.appendChild(document.createTextNode(String(err && err.message || err)));
      const retry = button('pb-btn', '重试');
      retry.addEventListener('click', () => { refresh(ui, vhk); });
      e.appendChild(retry);
      ui.statsHost.appendChild(e);
      return;
    }

    const s = summarize(data.list, data.details);
    CURRENT.details = data.details;
    CURRENT.summary = { theory: s.theory, workflow: s.workflow };

    renderStats(ui, s);
    renderOverviewTail(ui, s, data.details);
    renderList('theory', CURRENT.filter.theory);
    renderList('workflow', CURRENT.filter.workflow);

    // 页签上带计数：让「概览 / 思路 4 / 编排 3」是算出来的。
    ui.tabBtns.get(TAB_THEORY).textContent = '思路 ' + s.theory;
    ui.tabBtns.get(TAB_WORKFLOW).textContent = '编排 ' + s.workflow;
    ui.barNote.textContent = '共 ' + s.total + ' 条 · 扫描于 '
      + ((data.list && data.list.scanned_at) || '—');
  }
})();
