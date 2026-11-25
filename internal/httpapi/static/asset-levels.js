/* 资产层级图 —— 四列 tidy 布局 + 悬浮详情面板
 *
 * 这一份是从设计稿 docs/design/asset-graph-panel.html 落到生产端的实现。
 * 设计稿用示例数据；这里接真实 /api/assets 的 hosts。
 *
 * # 为什么单独一个文件，而不是塞进 app.js
 *
 * 图上要的东西（布局、弹簧、拖拽、面板）自成一套，和 app.js 里那些渲染表格/卡片的
 * 函数没有交集。放在一个文件里会让本来就很大的 app.js 再长 700 行，而且改图的时候
 * 整份文件都在 diff 里，和别人同时改动容易互相踩。
 *
 * # 稳态与拖拽
 *
 * 稳态永远是列式 tidy 布局算出的 (hx, hy)，**拖拽不改它们**：
 *   位置 = (hx, hy) + 所在子树根的位移 (fx, fy) + 临时跟随偏移 (ox, oy)
 * 所以松手后能精确回到原位；拖动顶层节点是平移整张图，平移量保留。
 */
(function () {
  'use strict';

  // ---- 列定义 -------------------------------------------------------------
  // 四列与设计稿一致：组织 / 根域名 / 子域名 / 主机·IP。
  // 生产端目前只有「根域名 → 子域名(host_key)」两层真实数据：
  //   组织   —— 还没有归属模型
  //   主机/IP —— 需要主动探测才知道 IP
  // 这两列不画假节点，而是画一条虚线轨 + "未推导"，否则空白会被读成
  // "探过了但为空"（这是这个页面最容易犯的误报）。
  // 层级是四层：组织 / 根域名 / 子域名·主机 / 主机·IP。
  // **不画列标题、不画列轨** —— 列的位置本身就是语义，和设计稿一致。
  // 空列（组织、主机·IP）没有数据时也不留标记：宁可图上少两层，
  // 也不要在图上念一遍"未推导"，那属于面板里要说的事。
  const COL_N = 4;
  // TOP_PAD 原来是给顶部列标题留的位置，标题删掉后收小一点（46 -> 26）。
  const COL_GAP = 240, COL_X0 = 150, LEAF_GAP = 62, TOP_PAD = 26;

  const ANIM = { springK: 0.16, damp: 0.60, maxStep: 6, pushRatio: 0.42, pushLimit: 5, passes: 3 };

  // 没有"公司级组织"那个唯一根，顶层是若干并列的根域名。
  // 所以位移不能是一个全局 FLOOR —— 那样拖一个域名会把三个域名一起拖走
  // （用户实测就是这个现象）。改成每个根节点各自持有 (fx, fy)：
  // 拖动根域名只平移它自己那棵子树，其它根域名原地不动。
  const DRAG = {
    node: null, mode: '', grabbing: false, moved: false,
    sx: 0, sy: 0, gx: 0, gy: 0, dx: 0, dy: 0,
  };
  // 跟随关系是**结构的**，不是几何的。
  //
  // 早先按距离衰减（半径 380、最近处跟 86%），结果四台主机同列只隔 62px，
  // 拖一台另外三台各被带走 66% 的位移，看着就是"整组一起跑"。兄弟节点之间
  // 本来就没有跟随关系，只有父子有。现在只有被拖节点**自己的子孙**跟随；
  // 同列拥挤时由布局的推挤让位，那是另一回事（有上限、只在上方/下方让开）。
  const DRAG_DESC_FOLLOW = 0.6;   // 子孙跟随自己位移的比例
  const DRAG_K = 0.14, DRAG_DAMP = 0.80, DRAG_MIN_PX = 3;

  const FOCUS_SCALE = 1.9;

  // ---- 模块状态 -----------------------------------------------------------
  let box = null;          // #graph-body
  let svg = null, viewport = null, gEdges = null, gNodes = null, gCols = null;
  let modal = null, mLine = null, mDot = null, mPanel = null, mTabs = null, mPages = null;
  let emptyNote = null;
  // 用户自己平移或缩放过之后，就不再自动取景，免得抢他的视野
  let userMovedView = false;
  let mHost = null, mKind = null, mTotal = null;

  let all = [];            // 扁平节点表
  let roots = [];
  let edgeEls = [], edgeFor = [];
  let hostByKey = {};      // host_key -> AssetHost
  let rootOf = {};         // host_key -> 根域名
  let dirty = true, animating = false, stillFrames = 0;
  let raf = 0, resizeTimer = 0;
  let viewTween = null, viewBefore = null;

  const view = { tx: 0, ty: 0, s: 1 };
  let panning = null, suppressClick = false, dragEndedAt = 0;
  const DRAG_QUIET_MS = 250;

  const MODAL = {
    open: false, nodeId: null, specs: [], pages: [],
    tab: 0, activeF: 0, reveal: 0, revealTarget: 0, pendingCleanup: false,
    anchor: { x: 0, y: 0 },
  };
  const PAGE_STEP = 7.5, PAGE_SCALE = 0.055, PAGE_FADE = 0.32;
  const NODE_GAP = 118;

  // ---- 小工具 -------------------------------------------------------------
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }

  function mk(tag, attrs) {
    const n = document.createElementNS('http://www.w3.org/2000/svg', tag);
    if (attrs) for (const k in attrs) n.setAttribute(k, String(attrs[k]));
    return n;
  }

  function easeOutCubic(p) { return 1 - Math.pow(1 - p, 3); }

  // 一个节点属于哪棵子树：往上走到没有父节点为止。
  function rootNodeOf(n) {
    let r = n;
    while (r.parent) r = r.parent;
    return r;
  }

  // 稳定位 = 列式布局 (hx, hy) + **所在子树根**的位移
  function restX(n) { const r = rootNodeOf(n); return n.hx + (r.fx || 0); }
  function restY(n) { const r = rootNodeOf(n); return n.hy + (r.fy || 0); }

  // 顶层节点（根域名）拖动 = 平移它自己这棵子树，位移保留；
  // 其余节点拖动 = 拉一下、邻居跟一小段、松手弹回。
  // 判据是"有没有父节点"，不是列号：三个根域名都该有根的性质。
  function dragModeOf(n) {
    if (!n) return '';
    return n.parent ? 'node' : 'root';
  }

  // n 是不是 anc 的子孙（沿父链往上找）
  function isDescendantOf(n, anc) {
    let p = n.parent;
    while (p) { if (p === anc) return true; p = p.parent; }
    return false;
  }

  // ---- 从 hosts 建树 ------------------------------------------------------
  // host_key 拆成 根域名 + 子域名：
  //   app.acme.example -> acme.example / app.acme.example
  //   example.com      -> example.com（自己就是根域，没有子域层）
  function hostParts(key) {
    const labels = String(key).split('.').filter(Boolean);
    if (labels.length <= 2) return { root: key, sub: '' };
    return { root: labels.slice(-2).join('.'), sub: key };
  }

  function buildTree(hosts) {
    hostByKey = {};
    rootOf = {};
    all = [];
    roots = [];

    const byRoot = new Map();
    for (const h of hosts) {
      hostByKey[h.host_key] = h;
      const p = hostParts(h.host_key);
      rootOf[h.host_key] = p.root;
      if (!byRoot.has(p.root)) byRoot.set(p.root, []);
      byRoot.get(p.root).push({ host: h, sub: p.sub });
    }

    for (const [rootKey, items] of byRoot) {
      const rootNode = {
        id: 'r:' + rootKey, kind: 'root', col: 1, label: rootKey,
        sub: items.length + ' 台主机', hostKey: '', children: [], parent: null,
        collapsed: false, x: 0, y: 0, hx: 0, hy: 0, vx: 0, vy: 0,
        ox: 0, oy: 0, ovx: 0, ovy: 0, fs: 1, birth: 0, vis: true,
        requests: 0, high: 0,
        // 这棵子树的位移（只有根节点用；子节点通过 rootNodeOf 取到它）
        fx: 0, fy: 0,
      };
      all.push(rootNode);
      roots.push(rootNode);
      // 根域的请求/高危合计，用于面板与半径
      let rReq = 0, rHigh = 0;

      for (const it of items) {
        rReq += it.host.requests || 0;
        rHigh += it.host.high || 0;
        if (it.sub) {
          const hn = {
            id: 'h:' + it.host.host_key, kind: 'host', col: 2,
            label: it.host.host_key, sub: '主机',
            hostKey: it.host.host_key,
            children: [], parent: rootNode,
            x: 0, y: 0, hx: 0, hy: 0, vx: 0, vy: 0,
            ox: 0, oy: 0, ovx: 0, ovy: 0, fs: 1, birth: 0, vis: true,
            requests: it.host.requests || 0, high: it.host.high || 0,
          };
          rootNode.children.push(hn);
          all.push(hn);
        } else {
          // 根域自己就是主机：不造一个重复节点，把它记在根节点上
          rootNode.hostKey = it.host.host_key;
          rootNode.kind = 'root';
          rootNode.sub = '根域名 · 主机';
        }
      }
      rootNode.requests = rReq;
      rootNode.high = rHigh;
      if (!rootNode.children.length) rootNode.sub = '根域名 · 主机';
    }
  }

  // ---- tidy 布局：一行一片叶子，父节点落在子节点的中位 ------------------
  function computeTargets() {
    const vis = all.filter((n) => n.vis);
    if (!vis.length) return;
    let row = 0;
    const rowOf = {};

    function assignRows(n) {
      const kids = n.collapsed ? [] : n.children.filter((c) => c.vis);
      if (kids.length === 0) { rowOf[n.id] = row; row += 1; return; }
      for (const c of kids) assignRows(c);
      rowOf[n.id] = (rowOf[kids[0].id] + rowOf[kids[kids.length - 1].id]) / 2;
    }
    // 每棵根域子树各自连续排行
    for (const r of roots) if (r.vis) assignRows(r);

    for (const n of vis) {
      n.hx = COL_X0 + n.col * COL_GAP;
      n.hy = TOP_PAD + (rowOf[n.id] || 0) * LEAF_GAP;
    }
  }

  function refreshStructure() {
    for (const n of all) n.wasVis = n.vis === true;
    for (const n of all) {
      const v = !n.parent || (n.parent.vis && !n.parent.collapsed);
      n.vis = v;
      if (v && !n.wasVis) { n.birth = performance.now(); }
    }
    computeTargets();
    syncEdges();
    animating = true; stillFrames = 0;
    dirty = true;
  }

  function syncEdges() {
    const need = all.filter((n) => n.vis && n.parent && n.parent.vis);
    while (edgeEls.length < need.length) {
      const line = mk('line', { class: 'ag-edge' });
      gEdges.appendChild(line);
      edgeEls.push(line);
    }
    for (let i = 0; i < edgeEls.length; i++) {
      const n = need[i];
      if (!n) { edgeEls[i].setAttribute('visibility', 'hidden'); continue; }
      edgeEls[i].setAttribute('visibility', 'visible');
      const lit = n.high > 0;
      edgeEls[i].setAttribute('class', 'ag-edge' + (lit ? ' has-high' : ''));
    }
    edgeFor = need;
  }

  // ---- 弹簧动画 ----------------------------------------------------------
  function animate() {
    const V = all.filter((n) => n.vis);
    let moving = false;
    const dn = DRAG.node;
    const ripple = (dn && DRAG.mode === 'node');

    if (ripple) {
      DRAG.dx = dn.x - restX(dn);
      DRAG.dy = dn.y - restY(dn);
    } else { DRAG.dx = 0; DRAG.dy = 0; }

    for (const n of V) {
      if (n === dn && DRAG.grabbing) { n.vx = 0; n.vy = 0; continue; }

      // 跟随偏移：拖中间节点时邻居被带走一段；松手后收回 0
      if (n === dn) {
        n.ox = 0; n.oy = 0; n.ovx = 0; n.ovy = 0;
      } else if (ripple && isDescendantOf(n, dn)) {
        // 只有"自己的孩子"跟着走；同列的兄弟不跟随
        const w = DRAG_DESC_FOLLOW;
        const tx = DRAG.dx * w, ty = DRAG.dy * w;
        const ex = tx - n.ox, ey = ty - n.oy;
        if (Math.abs(ex) > 0.1 || Math.abs(n.ovx) > 0.1) moving = true;
        if (Math.abs(ey) > 0.1 || Math.abs(n.ovy) > 0.1) moving = true;
        n.ovx = (n.ovx + ex * DRAG_K) * DRAG_DAMP;
        n.ovy = (n.ovy + ey * DRAG_K) * DRAG_DAMP;
        n.ox += n.ovx; n.oy += n.ovy;
      } else {
        const ex = -n.ox, ey = -n.oy;
        if (Math.abs(ex) > 0.1 || Math.abs(n.ovx) > 0.1) moving = true;
        if (Math.abs(ey) > 0.1 || Math.abs(n.ovy) > 0.1) moving = true;
        n.ovx = (n.ovx + ex * DRAG_K) * DRAG_DAMP;
        n.ovy = (n.ovy + ey * DRAG_K) * DRAG_DAMP;
        n.ox += n.ovx; n.oy += n.ovy;
      }

      const tx = (restX(n) + n.ox) - n.x;
      const ty = (restY(n) + n.oy) - n.y;
      if (Math.abs(tx) > 0.12 || Math.abs(n.vx) > 0.12) moving = true;
      if (Math.abs(ty) > 0.12 || Math.abs(n.vy) > 0.12) moving = true;
      n.vx = Math.max(-ANIM.maxStep, Math.min(ANIM.maxStep, (n.vx + tx * ANIM.springK) * ANIM.damp));
      n.vy = Math.max(-ANIM.maxStep, Math.min(ANIM.maxStep, (n.vy + ty * ANIM.springK) * ANIM.damp));
      n.x += n.vx; n.y += n.vy;
    }

    // 同列最小间隔推挤：只在结构变化（折叠/展开）导致间距不足时起作用。
    //
    // 被拖的那个节点**始终**排除在外，不只是按住期间。松手后它要回到自己的
    // 落点，路上必然和原来的兄弟短兵相接；若让它参与推挤，推挤会把它顶在
    // "离目标正好一格"的位置——那里也是一个平衡点（间距恰好等于 LEAF_GAP），
    // 于是它永远回不去（实测停在 62px 外）。兄弟也不必为它让位：
    // 用户要的是"拖哪台只有哪台动"。
    const EPS = 0.05;
    for (let pass = 0; pass < ANIM.passes; pass++) {
      for (let c = 0; c < COL_N; c++) {
        const col = V.filter((n) => n.col === c && !(n === dn));
        if (col.length < 2) continue;
        col.sort((a, b) => a.y - b.y);
        for (let i = 0; i + 1 < col.length; i++) {
          const a = col[i], b = col[i + 1];
          const gap = b.y - a.y;
          if (gap >= LEAF_GAP - EPS) continue;
          const push = Math.min(ANIM.pushLimit, (LEAF_GAP - gap) * ANIM.pushRatio);
          if (push > 0.02) moving = true;
          a.y -= push / 2; b.y += push / 2;
          a.vy *= 0.5; b.vy *= 0.5;
        }
      }
    }

    if (dn && DRAG.mode === 'node' && !DRAG.grabbing
        && Math.abs(DRAG.dx) < 0.4 && Math.abs(DRAG.dy) < 0.4) {
      DRAG.node = null;
    }
    if (DRAG.grabbing) moving = true;

    if (!moving) { if (++stillFrames > 3) animating = false; } else stillFrames = 0;
  }

  // ---- 渲染 --------------------------------------------------------------
  function radiusOf(n) {
    if (n.col === 1) return 11;
    return 7;
  }

  // 注意：这个"画一帧"的函数**不能**叫 render —— 文件末尾对外的入口也叫
  // render(hosts)，同名声明后者覆盖前者，tick 里的 render() 就会递归调到入口
  // 自己，栈直接爆掉（实测报 Maximum call stack size exceeded）。
  function drawFrame() {
    const now = performance.now();

    for (let i = 0; i < edgeFor.length; i++) {
      const n = edgeFor[i], line = edgeEls[i], p = n.parent;
      line.setAttribute('x1', (p.x + p.ox).toFixed(1));
      line.setAttribute('y1', (p.y + p.oy).toFixed(1));
      line.setAttribute('x2', (n.x + n.ox).toFixed(1));
      line.setAttribute('y2', (n.y + n.oy).toFixed(1));
    }

    for (const n of all) {
      const g = n.g;
      if (!g) continue;
      if (!n.vis) { if (!n.hid) { g.classList.add('hidden'); n.hid = true; } continue; }
      if (n.hid) { g.classList.remove('hidden'); n.hid = false; }

      let sc = 1;
      if (n.birth) {
        const age = (now - n.birth) / 1000;
        if (age < 0.32) sc = 0.72 + 0.28 * (1 - (1 - age / 0.32) * (1 - age / 0.32));
        else n.birth = 0;
      }
      if (n.fs !== 1) sc *= n.fs;
      g.setAttribute('transform',
        'translate(' + (n.x + n.ox).toFixed(1) + ',' + (n.y + n.oy).toFixed(1) + ')'
        + (sc !== 1 ? ' scale(' + sc.toFixed(3) + ')' : ''));

      // 标出当前聚焦的节点（连线的起点就是它），样式与自动化验证都用这个 class
      const isFocus = (n.id === MODAL.nodeId);
      if (isFocus !== !!n.focused) { n.focused = isFocus; g.classList.toggle('is-focus', isFocus); }

      const r = radiusOf(n);
      n.circle.setAttribute('r', r.toFixed(1));
      n.lbl.setAttribute('y', -(r + 6));
      n.subEl.setAttribute('y', -(r + 17));

      if (n.toggle) {
        n.toggle.setAttribute('y', r + 3);
        n.toggle.textContent = n.collapsed ? '+' + n.children.length : '−';
      }
    }
    dirty = false;
  }

  function buildNodes() {
    gNodes.innerHTML = '';
    for (const n of all) {
      // is-host 只给**真正代表一台主机**的节点（子域名主机，以及"根域即主机"的那种）。
      // 别按列号判断：根域名 acme.example 自己不主机，标上 is-host 会让
      // render-check 报出来的主机数虚高。
      const g = mk('g', {
        class: 'ag-node is-' + n.kind + (n.high > 0 ? ' has-high' : '')
          + (n.hostKey ? ' is-host' : '') + (n.children.length ? ' has-kids' : ''),
      });
      g.dataset.id = n.id;

      const hit = mk('circle', { r: 22, class: 'ag-hit' });
      const circle = mk('circle', { r: radiusOf(n), class: 'ag-dot' });
      const lbl = mk('text', { class: 'ag-label' + (n.col === 1 ? ' is-host' : ''), 'text-anchor': 'middle' });
      lbl.textContent = n.label;
      const subEl = mk('text', { class: 'ag-sub', 'text-anchor': 'middle' });
      subEl.textContent = n.sub || '';

      g.appendChild(hit); g.appendChild(circle);
      g.appendChild(lbl); g.appendChild(subEl);

      if (n.children.length) {
        const tg = mk('text', { class: 'ag-toggle', 'text-anchor': 'middle' });
        tg.addEventListener('click', (ev) => {
          ev.stopPropagation();
          n.collapsed = !n.collapsed;
          refreshStructure();
        });
        g.appendChild(tg);
        n.toggle = tg;
      } else {
        n.toggle = null;
      }

      g.addEventListener('click', (ev) => {
        ev.stopPropagation();
        if (performance.now() - dragEndedAt < DRAG_QUIET_MS) return;
        onNodeClick(n);
      });

      gNodes.appendChild(g);
      n.g = g; n.circle = circle; n.lbl = lbl; n.subEl = subEl; n.hid = false;
    }
  }

  // ---- 自动取景：把内容摆到画面中心 --------------------------------------
  //
  // 坐标一律用 DOM 实测，别自己推：svg 是 box 的 flex 子项，带着 padding，
  // 手推很容易漏掉那几个像素，表现出来就是"看着还是偏"。
  function contentBounds() {
    const V = all.filter((n) => n.vis);
    if (!V.length) return null;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    for (const n of V) {
      const r = radiusOf(n);
      // 标签在节点上方居中，宽度按字符数估（等宽字体，11~12px）
      const halfW = Math.max(r + 4, (n.label.length * 6.4) / 2);
      minX = Math.min(minX, n.hx - halfW);
      maxX = Math.max(maxX, n.hx + halfW);
      minY = Math.min(minY, n.hy - r - 28);   // 上面还有两行小字
      maxY = Math.max(maxY, n.hy + r + 16);
    }
    return { minX: minX, minY: minY, maxX: maxX, maxY: maxY };
  }

  function fitView() {
    const b = contentBounds();
    if (!b || !box || !svg) return;
    const boxR = box.getBoundingClientRect();
    const svgR = svg.getBoundingClientRect();
    if (!boxR.width || !boxR.height) return;

    const PAD = 44;
    const bw = Math.max(1, b.maxX - b.minX);
    const bh = Math.max(1, b.maxY - b.minY);
    const availW = Math.max(80, boxR.width - PAD * 2 - (svgR.left - boxR.left));
    const availH = Math.max(80, boxR.height - PAD * 2 - (svgR.top - boxR.top));

    // 只缩小不放大：节点少的时候放大反而显得字糊、间距怪
    let s = Math.min(availW / bw, availH / bh, 1);
    s = Math.max(0.35, s);

    // 局部坐标 → box 坐标的换算：
    //   boxX = (svgR.left - boxR.left) + view.tx + localX * s
    // 要让内容中心落到 box 中心，就是
    //   view.tx = boxR.width/2 - insetX - cx * s
    // insetX/insetY 是 svg 相对 box 的偏移（box 有 padding），漏掉它就会偏几个像素。
    const insetX = svgR.left - boxR.left;
    const insetY = svgR.top - boxR.top;
    const cx = (b.minX + b.maxX) / 2;
    const cy = (b.minY + b.maxY) / 2;
    view.s = s;
    view.tx = boxR.width / 2 - insetX - cx * s;
    view.ty = boxR.height / 2 - insetY - cy * s;
    applyView();
  }

  // ---- 视图变换 ----------------------------------------------------------
  function applyView() {
    viewport.setAttribute('transform',
      'translate(' + view.tx + ',' + view.ty + ') scale(' + view.s + ')');
  }

  function toLocal(evt) {
    const m = svg.getScreenCTM();
    if (!m) return { x: 0, y: 0 };
    const p = new DOMPoint(evt.clientX, evt.clientY).matrixTransform(m.inverse());
    return { x: (p.x - view.tx) / view.s, y: (p.y - view.ty) / view.s };
  }

  // ---- 主循环 ------------------------------------------------------------
  function tick(now) {
    let busy = false;
    if (animating) { animate(); busy = true; }

    // 面板开合
    if (MODAL.reveal !== MODAL.revealTarget) {
      const d = MODAL.revealTarget - MODAL.reveal;
      if (Math.abs(d) > 0.004) { MODAL.reveal += d * 0.22; poseModal(); busy = true; }
      else { MODAL.reveal = MODAL.revealTarget; poseModal(); busy = true; }
    }
    if (MODAL.pendingCleanup && MODAL.reveal <= 0.001) {
      MODAL.pendingCleanup = false;
      mPages.innerHTML = '';
      MODAL.pages = [];
      mTabs.innerHTML = '';
    }

    // 叠页旋转
    if (MODAL.pages.length) {
      const d = MODAL.tab - MODAL.activeF;
      if (Math.abs(d) > 0.0015) { MODAL.activeF += d * 0.20; posePages(); busy = true; }
      else if (MODAL.activeF !== MODAL.tab) { MODAL.activeF = MODAL.tab; posePages(); busy = true; }
    }

    // 节点悬停放大（选中的那个放大更明显）
    for (const n of all) {
      if (!n.g) continue;
      const target = (n.id === MODAL.nodeId) ? FOCUS_SCALE : 1;
      const d = target - n.fs;
      if (Math.abs(d) > 0.004) { n.fs += d * 0.20; busy = true; }
      else if (n.fs !== target) { n.fs = target; busy = true; }
    }

    if (viewTween) {
      if (!viewTween.start) viewTween.start = now;
      const p = Math.min(1, (now - viewTween.start) / viewTween.dur);
      const e = easeOutCubic(p);
      view.tx = viewTween.from.tx + (viewTween.to.tx - viewTween.from.tx) * e;
      view.ty = viewTween.from.ty + (viewTween.to.ty - viewTween.from.ty) * e;
      view.s = viewTween.from.s + (viewTween.to.s - viewTween.from.s) * e;
      applyView();
      if (p >= 1) viewTween = null;
      busy = true;
    }

    // 面板开着且有东西在动时，连线每帧都要跟着重新定位
    if (MODAL.open && busy) poseModal();

    if (busy) dirty = true;
    if (dirty) drawFrame();
    raf = requestAnimationFrame(tick);
  }

  // ---- 悬浮面板 ----------------------------------------------------------
  function panelBox() {
    const pr = mPanel.getBoundingClientRect();
    const br = box.getBoundingClientRect();
    return {
      left: pr.left - br.left, top: pr.top - br.top,
      width: pr.width, height: pr.height,
    };
  }

  // 连线必须接在**节点本身**上。
  // 早先这里用的是打开面板时算好的一个固定锚点（画布中线），
  // 节点被视野补间挪走之后两者就对不上了——画面上就是"线悬在半空"。
  // 现在每帧实测 circle 的屏幕位置，节点动到哪线就跟到哪。
  function poseModal() {
    const rev = MODAL.reveal;
    const pb = panelBox();
    let x0 = MODAL.anchor.x + 14;
    let ay = MODAL.anchor.y;
    const n = MODAL.nodeId ? all.find((x) => x.id === MODAL.nodeId) : null;
    if (n && n.circle) {
      const br = box.getBoundingClientRect();
      const c = n.circle.getBoundingClientRect();
      x0 = (c.left + c.width / 2 - br.left) + (c.width / 2) + 8;
      ay = c.top + c.height / 2 - br.top;
    }
    const x1 = pb.left - 1;
    const len = Math.max(0, (x1 - x0) * rev);
    mLine.style.left = x0 + 'px';
    mLine.style.top = ay + 'px';
    mLine.style.width = len + 'px';
    mLine.style.opacity = String(Math.min(1, rev * 1.4));
    mDot.style.left = (x0 + len) + 'px';
    mDot.style.top = ay + 'px';
    mDot.style.opacity = String(Math.min(1, rev * 1.4));
  }

  function posePages() {
    const a = MODAL.activeF;
    for (let i = 0; i < MODAL.pages.length; i++) {
      const pg = MODAL.pages[i];
      const d = i - a, ad = Math.abs(d);
      const ang = d * PAGE_STEP;
      const sc = Math.max(0.90, 1 - ad * PAGE_SCALE);
      const op = Math.max(0.18, 1 - ad * PAGE_FADE);
      const push = -Math.min(ad, 3) * 9;
      pg.style.transform = 'translateX(' + push.toFixed(1) + 'px) rotate('
        + ang.toFixed(2) + 'deg) scale(' + sc.toFixed(3) + ')';
      pg.style.opacity = op.toFixed(3);
      pg.style.zIndex = String(60 - Math.round(ad * 10));
      pg.classList.toggle('front', ad < 0.5);
    }
  }

  function buildTabs() {
    mTabs.innerHTML = '';
    MODAL.specs.forEach((spec, i) => {
      const b = document.createElement('button');
      b.className = 'al-tab' + (i === MODAL.tab ? ' on' : '');
      const ti = el('span', 'al-ti', String(i + 1).padStart(2, '0'));
      const tt = el('span', '', spec.short || spec.t);
      const tn = el('span', 'al-tn', spec.n || '');
      b.appendChild(ti); b.appendChild(tt); b.appendChild(tn);
      b.addEventListener('click', (ev) => { ev.stopPropagation(); goTab(i); });
      mTabs.appendChild(b);
    });
  }

  function buildPages() {
    mPages.innerHTML = '';
    MODAL.pages = [];
    MODAL.specs.forEach((spec) => {
      const pg = el('div', 'al-page');
      if (spec.build) spec.build(pg);
      mPages.appendChild(pg);
      MODAL.pages.push(pg);
    });
  }

  function goTab(i) {
    const n = MODAL.specs.length;
    if (!n) return;
    MODAL.tab = ((i % n) + n) % n;
    const tabs = mTabs.children;
    for (let k = 0; k < tabs.length; k++) tabs[k].classList.toggle('on', k === MODAL.tab);
  }

  function stepPage(dir) { goTab(MODAL.tab + dir); }

  function onNodeClick(n) {
    if (MODAL.open && MODAL.nodeId === n.id) { closeModal(); return; }
    if (n.children.length === 0 && !n.hostKey) {
      // 没有子节点也不是主机：没有可看的东西
    }
    openModal(n);
  }

  function openModal(n) {
    if (MODAL.open && MODAL.nodeId === n.id) return;
    if (MODAL.open) closeModal(true);

    MODAL.open = true;
    MODAL.nodeId = n.id;
    MODAL.tab = 0;
    MODAL.activeF = 0;
    MODAL.reveal = 0;
    MODAL.revealTarget = 1;
    MODAL.pendingCleanup = false;
    MODAL.specs = specsFor(n);

    mHost.textContent = n.label;
    mKind.textContent = n.col === 1 ? '根域名' : '主机';
    mTotal.textContent = summaryLine(n);

    buildTabs();
    buildPages();
    modal.classList.add('on');

    // 视野：把聚焦节点送到面板左侧
    if (!viewBefore) viewBefore = { tx: view.tx, ty: view.ty, s: view.s };
    const pb = panelBox();
    MODAL.anchor = { x: pb.left - NODE_GAP, y: Math.round(box.clientHeight * 0.5) };
    const s = view.s;
    // 坐标换算只走一套参考系：
    //   节点在屏幕上的位置 = svgRect.left + view.tx + n.x * s
    // 目标是让它落在 box 内的 (ax, ay)，于是
    //   tx = boxRect.left + ax - svgRect.left - n.x * s
    // 早先写成 (anchor.x - br.left - n.x * s)，而 anchor.x 本身已经是
    // "相对 box"的坐标，等于把 br.left 减了两次——节点会被推到左边几百像素，
    // 和锚点对不上。
    const boxR = box.getBoundingClientRect();
    const svgR = svg.getBoundingClientRect();
    const ax = MODAL.anchor.x, ay = MODAL.anchor.y;
    viewTween = {
      start: 0, dur: 520,
      from: { tx: view.tx, ty: view.ty, s: view.s },
      to: {
        tx: (boxR.left + ax) - svgR.left - n.x * s,
        ty: (boxR.top + ay) - svgR.top - n.y * s,
        s: s,
      },
    };

    poseModal();
    posePages();
  }

  function closeModal(instant) {
    if (!MODAL.open) return;
    MODAL.open = false;
    MODAL.nodeId = null;
    modal.classList.remove('on');
    if (viewBefore) {
      viewTween = { start: 0, dur: 520, from: { tx: view.tx, ty: view.ty, s: view.s }, to: viewBefore };
      viewBefore = null;
    }
    if (instant) { MODAL.reveal = 0; MODAL.revealTarget = 0; poseModal(); return; }
    MODAL.revealTarget = 0;
    MODAL.pendingCleanup = true;
  }

  function summaryLine(n) {
    if (n.hostKey) {
      const h = hostByKey[n.hostKey];
      if (!h) return '';
      return (h.endpoints ? h.endpoints.length : 0) + ' 端点 · ' + h.requests + ' 请求';
    }
    const eps = endpointsUnder(n);
    return eps.length + ' 端点 · ' + n.requests + ' 请求';
  }

  function endpointsUnder(n) {
    const out = [];
    const hostNodes = n.children.length ? n.children : [n];
    for (const hn of hostNodes) {
      const h = hostByKey[hn.hostKey || ''];
      if (!h) continue;
      for (const ep of (h.endpoints || [])) out.push({ host: hn, ep: ep, h: h });
    }
    return out;
  }

  // ---- 面板内容（全部来自真实数据，缺的显式说"未采集"） -------------------
  function specsFor(n) {
    const isRoot = n.col === 1;
    const h = n.hostKey ? hostByKey[n.hostKey] : null;
    const eps = endpointsUnder(n);
    const highs = eps.filter((x) => (x.ep.high || 0) > 0);

    return [
      { t: '概览', short: '概览', n: isRoot ? (n.children.length || 1) + ' 台' : '主机',
        build: (b) => buildOverview(b, n, h, eps) },
      { t: '端点', short: '端点', n: eps.length + ' 个',
        build: (b) => buildEndpoints(b, eps) },
      { t: '参数', short: '参数', n: paramKeysOf(eps).length + ' 个',
        build: (b) => buildParams(b, eps) },
      { t: '高危', short: '高危', n: highs.length + ' 个',
        build: (b) => buildHighs(b, highs) },
    ];
  }

  function kv(list) {
    const wrap = el('div', 'al-kv');
    for (const [k, v] of list) {
      wrap.appendChild(el('div', 'al-k', k));
      wrap.appendChild(el('div', 'al-v', v));
    }
    return wrap;
  }

  // 根域名节点没有自己的 schemes/statuses —— 那些字段在每台主机上。
  // 这里按子主机聚合，否则根域名面板会是一排"—"，看着像"没采到"，
  // 其实数据就在下面几台主机里。
  function aggregate(n, h) {
    if (h) {
      return {
        schemes: (h.schemes || []).slice(),
        statuses: (h.statuses || []).slice(),
        first: h.first_seen || '',
        last: h.last_seen || '',
      };
    }
    const schemes = new Set(), statuses = new Set();
    let first = '', last = '';
    for (const c of (n.children || [])) {
      const ch = hostByKey[c.hostKey];
      if (!ch) continue;
      for (const s of (ch.schemes || [])) schemes.add(s);
      // 0 = 没拿到响应（不是 HTTP 状态 0）。和明细表的约定保持一致，显示成 —
      for (const s of (ch.statuses || [])) statuses.add(s === 0 ? '—' : s);
      if (ch.first_seen && (!first || ch.first_seen < first)) first = ch.first_seen;
      if (ch.last_seen && (!last || ch.last_seen > last)) last = ch.last_seen;
    }
    return { schemes: [...schemes], statuses: [...statuses], first: first, last: last };
  }

  function buildOverview(boxEl, n, h, eps) {
    const agg = aggregate(n, h);
    const rows = [
      ['层级', n.col === 1 ? '根域名' : '子域名'],
      ['归属根域名', rootOf[n.hostKey] || n.label],
      ['主机', h ? h.host_key : (n.children || []).map((c) => c.hostKey).join('、')],
      ['请求数', String(h ? h.requests : n.requests)],
      ['端点数', String(eps.length)],
      ['高危端点', String(eps.filter((x) => (x.ep.high || 0) > 0).length)],
      ['协议', agg.schemes.length ? agg.schemes.join(' / ') : '—'],
      ['状态码', agg.statuses.length ? agg.statuses.join(' / ') : '—'],
      ['首次发现', agg.first || '—'],
      ['最近活动', agg.last || '—'],
    ];
    boxEl.appendChild(kv(rows));

    boxEl.appendChild(el('div', 'al-sec', '还没采到的层级'));
    const miss = el('div', 'al-miss');
    miss.appendChild(el('p', '', '组织归属、主机 IP、端口服务、指纹 / WAF 目前都没有数据。'));
    miss.appendChild(el('p', '', '它们需要主动探测或在项目里配置归属模型，这里不画假值。'));
    boxEl.appendChild(miss);
  }

  function buildEndpoints(boxEl, eps) {
    if (!eps.length) {
      boxEl.appendChild(el('p', 'al-empty', '这台主机还没有端点。'));
      return;
    }
    const tb = el('div', 'al-eps');
    for (const x of eps) {
      const row = el('div', 'al-ep');
      row.appendChild(el('span', 'al-ep-m mono', x.ep.method));
      row.appendChild(el('span', 'al-ep-path mono', x.ep.path || '/'));
      const meta = [x.ep.scheme || '', '状态 ' + (x.ep.status === 0 ? '—' : x.ep.status),
        x.ep.requests + ' 条'];
      row.appendChild(el('span', 'al-ep-meta', meta.join(' · ')));
      if ((x.ep.high || 0) > 0) row.appendChild(el('span', 'al-badge hot', '高危 ' + x.ep.high));
      tb.appendChild(row);
    }
    boxEl.appendChild(tb);
  }

  function paramKeysOf(eps) {
    const set = new Set();
    for (const x of eps) for (const k of (x.ep.param_keys || [])) set.add(k);
    return [...set];
  }

  function buildParams(boxEl, eps) {
    const keys = paramKeysOf(eps);
    if (!keys.length) {
      boxEl.appendChild(el('p', 'al-empty',
        '没有记录到查询参数名。抓到的请求里没有带 query_keys，所以这一层是空的——不是"探过但没有"。'));
      return;
    }
    const tb = el('div', 'al-params');
    for (const k of keys) {
      const row = el('div', 'al-param');
      row.appendChild(el('span', 'al-param-k mono', k));
      const on = eps.filter((x) => (x.ep.param_keys || []).indexOf(k) >= 0);
      row.appendChild(el('span', 'al-param-n', on.length + ' 个端点'));
      tb.appendChild(row);
    }
    boxEl.appendChild(tb);
  }

  function buildHighs(boxEl, highs) {
    if (!highs.length) {
      boxEl.appendChild(el('p', 'al-empty', '这台主机上没有高危发现。'));
      return;
    }
    const tb = el('div', 'al-eps');
    for (const x of highs) {
      const row = el('div', 'al-ep');
      row.appendChild(el('span', 'al-ep-path mono', x.ep.path || '/'));
      row.appendChild(el('span', 'al-ep-meta', x.ep.method + ' · 状态 ' + x.ep.status));
      row.appendChild(el('span', 'al-badge hot', '高危 ' + x.ep.high));
      tb.appendChild(row);
    }
    boxEl.appendChild(tb);
  }

  // ---- 指针 --------------------------------------------------------------
  function nodeUnder(ev) {
    const gEl = ev.target.closest ? ev.target.closest('.ag-node') : null;
    if (!gEl || gEl.classList.contains('hidden')) return null;
    return all.find((x) => x.id === gEl.dataset.id) || null;
  }

  function onPointerDown(ev) {
    if (ev.button !== 0) return;
    const n = nodeUnder(ev);
    if (n) {
      const p = toLocal(ev);
      DRAG.node = n;
      DRAG.mode = dragModeOf(n);
      DRAG.grabbing = true;
      DRAG.moved = false;
      DRAG.sx = p.x; DRAG.sy = p.y;
      DRAG.gx = p.x - (n.x + n.ox);
      DRAG.gy = p.y - (n.y + n.oy);
      svg.classList.add('is-dragging');
      // 不能 setPointerCapture(svg)：捕获会把随后的 click 目标改成 svg，
      // 节点上的 click 就收不到（表现是"点节点打不开面板"）。踩过两次。
      animating = true; stillFrames = 0;
      return;
    }
    panning = { sx: ev.clientX, sy: ev.clientY, tx: view.tx, ty: view.ty, moved: false };
    svg.classList.add('is-panning');
    try { svg.setPointerCapture(ev.pointerId); } catch (e) {}
  }

  function onPointerMove(ev) {
    if (DRAG.grabbing && DRAG.node) {
      const p = toLocal(ev);
      if (!DRAG.moved && Math.hypot(p.x - DRAG.sx, p.y - DRAG.sy) > DRAG_MIN_PX) {
        DRAG.moved = true;
      }
      const nx = p.x - DRAG.gx, ny = p.y - DRAG.gy;
      DRAG.node.x = nx - DRAG.node.ox;
      DRAG.node.y = ny - DRAG.node.oy;
      DRAG.node.vx = 0; DRAG.node.vy = 0;
      if (DRAG.mode === 'root') {
        // 根域名：只改它自己这棵子树的位移。它的子孙 rest 位置跟着变，
        // 于是整棵子树保持相对布局一起走，别的根域名一概不动。
        DRAG.node.fx = nx - DRAG.node.hx;
        DRAG.node.fy = ny - DRAG.node.hy;
      }
      animating = true; stillFrames = 0; dirty = true;
      return;
    }
    if (!panning) return;
    const dx = ev.clientX - panning.sx, dy = ev.clientY - panning.sy;
    if (Math.abs(dx) + Math.abs(dy) > 3) { panning.moved = true; userMovedView = true; }
    view.tx = panning.tx + dx;
    view.ty = panning.ty + dy;
    applyView();
  }

  function onPointerUp() {
    if (DRAG.grabbing) {
      DRAG.grabbing = false;
      if (DRAG.moved) dragEndedAt = performance.now();
      svg.classList.remove('is-dragging');
      animating = true; stillFrames = 0;
      if (DRAG.mode === 'root') { DRAG.node = null; DRAG.mode = ''; }
      return;
    }
    const wasPan = !!(panning && panning.moved);
    suppressClick = wasPan;
    if (wasPan) dragEndedAt = performance.now();
    panning = null;
    svg.classList.remove('is-panning');
  }

  function onWheel(ev) {
    if (MODAL.open) return;
    ev.preventDefault();
    const p = toLocal(ev);
    const oldS = view.s;
    const next = Math.min(3, Math.max(0.3, view.s * (ev.deltaY < 0 ? 1.12 : 1 / 1.12)));
    if (next === oldS) return;
    view.tx = p.x - (p.x - view.tx) * (next / oldS);
    view.ty = p.y - (p.y - view.ty) * (next / oldS);
    view.s = next;
    userMovedView = true;
    applyView();
  }

  function onKey(ev) {
    if (!MODAL.open) return;
    if (ev.key === 'Escape') { ev.preventDefault(); closeModal(); return; }
    if (ev.key === 'ArrowRight' || ev.key === 'ArrowDown') { ev.preventDefault(); stepPage(1); }
    else if (ev.key === 'ArrowLeft' || ev.key === 'ArrowUp') { ev.preventDefault(); stepPage(-1); }
  }

  // ---- 入口 --------------------------------------------------------------
  function clearAll() {
    if (raf) { cancelAnimationFrame(raf); raf = 0; }
    if (resizeTimer) { clearTimeout(resizeTimer); resizeTimer = 0; }
    for (const n of all) { n.g = null; }
    all = []; roots = []; edgeEls = []; edgeFor = []; emptyNote = null;
    hostByKey = {}; rootOf = {};

    DRAG.node = null; DRAG.mode = ''; DRAG.grabbing = false;
    view.tx = 0; view.ty = 0; view.s = 1;
    userMovedView = false;
    viewTween = null; viewBefore = null;
    MODAL.open = false; MODAL.nodeId = null; MODAL.pages = []; MODAL.specs = [];
    MODAL.reveal = 0; MODAL.revealTarget = 0;
    if (box) box.innerHTML = '';
  }

  function render(hosts) {
    const host = box || (box = document.getElementById('graph-body'));
    if (!host) return;

    clearAll();
    box = host;
    box.classList.add('al-wrap');

    const W = Math.max(360, box.clientWidth || 900);
    const H = Math.max(240, box.clientHeight || 520);

    svg = mk('svg', { class: 'asset-graph', width: W, height: H });
    viewport = mk('g');
    gCols = mk('g', { class: 'ag-cols' });
    gEdges = mk('g', { class: 'ag-edges' });
    gNodes = mk('g', { class: 'ag-nodes' });
    viewport.appendChild(gCols);
    viewport.appendChild(gEdges);
    viewport.appendChild(gNodes);
    svg.appendChild(viewport);
    box.appendChild(svg);

    buildTree(hosts || []);
    // 初始状态：根域名全部展开，子主机可见。
    // 别写成 vis = !n.parent —— 那会把子节点全判成隐藏，图上一台主机都看不到。
    for (const n of all) { n.vis = true; n.collapsed = false; }
    computeTargets();
    for (const n of all) {
      n.x = n.hx; n.y = n.hy;
      n.vx = 0; n.vy = 0; n.fs = 1;
      n.ox = 0; n.oy = 0; n.ovx = 0; n.ovy = 0;
      n.fx = 0; n.fy = 0;
    }

    buildNodes();
    syncEdges();

    // 空状态：一台主机都没有时说清楚为什么
    if (!all.length) {
      emptyNote = mk('text', { x: W / 2, y: H / 2, class: 'ag-empty', 'text-anchor': 'middle' });
      emptyNote.textContent = '还没有主机。抓或导入一条请求之后，这里会出现 根域名 → 子域名 → 主机。';
      gCols.appendChild(emptyNote);
    }

    // ---- 面板骨架 ----
    modal = el('div', 'al-modal');
    mLine = el('div', 'al-line');
    mDot = el('div', 'al-dot');
    mPanel = el('div', 'al-panel');
    const mh = el('div', 'al-h');
    mKind = el('span', 'al-kicker', '主机');
    mHost = el('span', 'al-host', '—');
    const sp = el('span', 'al-spacer');
    mTotal = el('span', 'al-total', '');
    const mx = el('button', 'al-x', '×');
    mx.title = '关闭（也可点空白处 / ESC）';
    mx.addEventListener('click', (ev) => { ev.stopPropagation(); closeModal(); });
    mh.appendChild(mKind); mh.appendChild(mHost); mh.appendChild(sp);
    mh.appendChild(mTotal); mh.appendChild(mx);
    mTabs = el('div', 'al-tabs');
    mPages = el('div', 'al-pages');
    mPanel.appendChild(mh); mPanel.appendChild(mTabs); mPanel.appendChild(mPages);
    modal.appendChild(mLine); modal.appendChild(mDot); modal.appendChild(mPanel);
    box.appendChild(modal);

    svg.addEventListener('pointerdown', onPointerDown);
    svg.addEventListener('pointermove', onPointerMove);
    svg.addEventListener('pointerup', onPointerUp);
    svg.addEventListener('click', (ev) => {
      if (suppressClick) { suppressClick = false; return; }
      if (performance.now() - dragEndedAt < DRAG_QUIET_MS) return;
      if (ev.target.closest && ev.target.closest('.ag-node')) return;
      if (MODAL.open) closeModal();
    });
    svg.addEventListener('wheel', onWheel, { passive: false });
    document.addEventListener('keydown', onKey);

    window.addEventListener('resize', () => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        resizeTimer = 0;
        if (!box || !svg) return;
        const w2 = Math.max(360, box.clientWidth || 900);
        const h2 = Math.max(240, box.clientHeight || 520);
        svg.setAttribute('width', w2);
        svg.setAttribute('height', h2);
        if (emptyNote) { emptyNote.setAttribute('x', w2 / 2); emptyNote.setAttribute('y', h2 / 2); }
        if (!userMovedView) fitView();
        if (MODAL.open) poseModal();
      }, 160);
    });

    fitView();
    drawFrame();
    requestAnimationFrame(tick);
  }

  window.AssetLevels = { render: render };

  // 供 render-check 之类的门禁确认这份实现真的装上了
  window.AssetLevels.implementation = 'asset-levels';
})();