'use strict';
// ===========================================================================
// 模块：资产视图（/p/{id}/recon）
// 所有者：资产视图 - 负责人
//
// 本文件从 app.js 的 `bootRecon()` 整段搬来（2026-11-26 模块拆分）：
//   资产页四视图（层级图 / 层级树 / 站点卡片 / 明细表）+ 右栏层级链 + 端点小工具。
// 层级图本身的绘图实现仍在 asset-levels.js / asset-levels.css（本模块的图形组件）。
//
// 迁移原则：**只搬不改**。搬迁那一次提交的 diff 必须是纯移动，页面像素零变化
// （拆分前后各拍 6 张基准截图对比，见提交正文）。任何"顺手改一下"都会让
// 「搬坏了」和「改坏了」混在一起，验收时分不清。
//
// 规矩（详见 docs/dev/parallel-development.md）：
//   - 只改 module-assets.* 与 asset-levels.*；不改 app.js / app.css / 别的模块文件；
//   - 不启动自己的服务（共享环境见 scripts/dev-env.ps1）；
//   - 新代码只用 window.VHK 暴露的共享设施；搬迁那一版先用 vhk 传进来的同名函数，
//     保证行为与搬迁前逐字一致，之后要收口再单独改；
//   - 每次网络请求都要在 try/catch 里，并先看 res.ok；
//   - 只用 textContent 写文本，不许 innerHTML（静态守卫会扫这个文件）。
// ===========================================================================
(function () {
  // 四个视图的地址名。顺序就是页签顺序。
  const ASSET_VIEWS = ['graph', 'tree', 'cards', 'table'];

  // 图片版面的懒加载与「本次访问」的视图状态都不落在这里：视图由 ?view= 决定，
  // 无状态，刷新即复原——这一点搬迁前就是这样，不改。

  function assetView(queryParam) {
    const v = queryParam('view');
    return ASSET_VIEWS.indexOf(v) >= 0 ? v : 'graph';
  }

  // buildAssets 把整段逻辑装进一个闭包，注入共享设施。这样模块内部的函数名
  // （renderAssetTree 等）不会污染全局——搬迁前它们挂在 window 上，属于历史形态。
  function buildAssets(vhk) {
    const {
      $, el, clear, setStatus, setText, emptyRow, getJSON,
      projectPath, apiQuery, queryParam,
    } = vhk;

    async function bootRecon() {
      const status = $('list-status');
      const view = assetView(queryParam);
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

    // ---------------------------------------------------------------- 资产：层级图
    // 画图实现在 static/asset-levels.js，那是独立文件（理由见那边的头注释）。
    // 这里只做一层薄适配：把 hosts 交过去。
    //
    // 脚本没加载成功时**必须报错**，不能安静地留一张空图 —— 那会被看成
    // "这个项目没有资产"，而真相是资源没到。这两种情况必须能区分。
    function renderAssetGraph(hosts) {
      const box = $('graph-body');
      if (!box) return;
      if (!window.AssetLevels || typeof window.AssetLevels.render !== 'function') {
        clear(box);
        box.appendChild(el('p', 'msg-note is-error',
          '层级图脚本没有加载成功（/static/asset-levels.js）。'
          + '这张图因此画不出来——但这不代表项目里没有资产数据。'));
        return;
      }
      window.AssetLevels.render(hosts);
    }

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

    return { bootRecon };
  }

  window.VHK.registerModule({
    name: 'assets',
    page: 'recon',
    // 整页归本模块：app.js 的 PAGES 里没有 recon 项了。
    // 这是模块拆分的第一个完整样本——搬迁时「纯移动、零视觉变化」是硬要求，
    // 因为资产视图是用户已经渲染很久的界面（2026-11-26 用户指令）。
    ownsPage: true,
    async setup(ctx) {
      await buildAssets(ctx.vhk).bootRecon();
    }
  });
})();