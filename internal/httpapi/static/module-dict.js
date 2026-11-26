'use strict';
// ===========================================================================
// 模块：字典库（/kb/dictionary）
// 所有者：字典模块会话
//
// 规矩（详见 docs/dev/parallel-development.md）：
//   - 只改本文件与 module-dict.css；不改 app.js / app.css / 别的模块文件；
//   - 不启动自己的服务（共享环境见 scripts/dev-env.ps1）；
//   - 只用 window.VHK 暴露的共享设施，不直接摸 app.js 的内部变量；
//   - 每次网络请求都要在 try/catch 里，并先看 res.ok；
//   - 只用 textContent 写文本，不许 innerHTML（静态守卫会扫这个文件）。
//
// 本模块的 setup 在 app.js 的 bootKb() 画完字典页骨架之后运行，适合做增量：
// 新面板、新交互、把某一块的数据源换掉。等整页迁完后，再把 app.js 里的旧分支删掉。
// ===========================================================================
(function () {
  const vhk = window.VHK;

  // 第一刀搬迁（2026-11-26）：本段原在 app.js 的 bootKb 附近，是字典页签的工具面板
  // （导出 / 生成 / 统计）与「勾选哪些值」的状态。模块脚本先于 DOMContentLoaded 执行完，
  // 所以函数在文件顶层就挂到 window.VHK.dict 上，bootKb 在可见性循环之后同步调用它们。
  // selectedValueIDs 还给第三刀才搬的值表勾选列用（app.js 里那三行经由命名空间读写），
  // 等值表搬完再收成 add/remove 函数。

  // ---------------------------------------------------------------- 字典库的模块页签与工具面板
  //
  // 手册里字典管理工具是六件事：导入 / 管理 / 导出 / 变型 / 生成 / 收集；另有大纲里的"统计"。
  // 前两件是主界面（值表 + 导入对话框），其余几件在这里。
  //
  // # 为什么页签要自己管显隐
  //
  // `#kb-dict-bar` 与 `#kb-values-panel` 是"值"这一个模块的工具栏和表格。它们在 bootKb 的
  // 可见性循环里按 `isDict` 显示；但页签切到"导出"时必须把它们藏起来——否则页面上会同时
  // 出现导出面板和值表，人以为两个都在工作。所以页签在循环之后再纠正一次显隐。
  // selectedValueIDs 是词条页当前勾选的值。放在模块级而不是 bootKb 的闭包里：bootKb 每次
  // 进知识中心都会重跑，放在里面等于"换个页签勾选就没了"。
  const selectedValueIDs = new Set();

  // exportCollected 把勾选拼成 `ids=1,2,3`；没勾就是空串（= 导出当前筛选的全部）。
  function exportCollected() {
    return Array.from(selectedValueIDs).join(',');
  }

  // syncSelectAll 让两个"全选"盒子反映当前页的真实状态（全勾 / 半勾 / 全不勾）。
  // 两个盒子（表头里一个、工具栏里一个）必须同步：它们控制同一件事。
  function syncSelectAll() {
    const rows = document.querySelectorAll('#kb-value-rows input[type="checkbox"]');
    let checked = 0;
    for (const b of rows) if (b.checked) checked++;
    for (const id of ['kb-value-all', 'kb-value-all-bar']) {
      const box = document.getElementById(id);
      if (!box) continue;
      box.checked = rows.length > 0 && checked === rows.length;
      box.indeterminate = checked > 0 && checked < rows.length;
    }
    // 导出按钮自己说清范围：勾了几条就写几条。否则人点开对话框才知道导的是哪一批。
    const expBtn = document.getElementById('kb-value-export');
    if (expBtn) {
      expBtn.textContent = selectedValueIDs.size > 0
        ? '导出 ' + selectedValueIDs.size + ' 条（已选）'
        : '导出';
    }
  }

  function bootDictTools() {
    const tabs = document.getElementById('kb-dict-tabs');
    const bar = document.getElementById('kb-dict-bar');
    const valuePanel = document.getElementById('kb-values-panel');
    const panels = {
      variant: document.getElementById('kb-panel-variant'),
      generate: document.getElementById('kb-panel-generate'),
      collect: document.getElementById('kb-panel-collect'),
      stats: document.getElementById('kb-panel-stats'),
    };
    // 首屏给概览：它是唯一回答"这个库现在什么样"的一屏。
    let current = 'stats';
    if (!tabs) return { applyTab() {} };
    // 这个外壳的 HTML 是静态的，bootKb 每次进知识中心都会重跑一遍。没有这道缓存，
    // 每进一次就给每个按钮多挂一个监听——导出会被点一次下载两份。
    if (dictToolsCache) return dictToolsCache;

    const buttons = Array.from(tabs.querySelectorAll('[data-dict-tab]'));

    // applyTab 是**唯一**决定"哪一块可见"的地方。
    function applyTab() {
      for (const b of buttons) b.classList.toggle('is-on', b.dataset.dictTab === current);
      if (bar) bar.hidden = current !== 'values';
      if (valuePanel) valuePanel.hidden = current !== 'values';
      for (const name of Object.keys(panels)) {
        if (panels[name]) panels[name].hidden = name !== current;
      }
    }

    // ---------------------------------------------------------------- 导出
    //
    // 导出产出的是一份**值文件**：一行一个值，能再被本产品导入回来。所以这里不提供
    // CSV/表头/备注列——那些都会被 import 当成值的一部分，导出一份、导回来两份。
    const exportState = { cats: [], tags: [], text: '', eol: 'lf' };

    function fillExportPickers(options) {
      const catBox = document.getElementById('kb-export-cats');
      const tagBox = document.getElementById('kb-export-tags');
      if (catBox && !catBox.dataset.filled) {
        for (const name of options.categories || []) {
          catBox.appendChild(checkRow('export-cat', name, false));
        }
        catBox.dataset.filled = '1';
      }
      if (tagBox && !tagBox.dataset.filled) {
        const names = options.tags || [];
        if (names.length === 0) {
          tagBox.appendChild(vhk.el('span', 'msg-note', '池里还没有标签'));
        }
        for (const name of names) tagBox.appendChild(checkRow('export-tag', name, false));
        tagBox.dataset.filled = '1';
      }
    }

    function checkRow(kind, name, checked) {
      const row = vhk.el('label', 'cat-pick');
      const box = vhk.el('input', '');
      box.type = 'checkbox';
      box.checked = !!checked;
      box.dataset.kind = kind;
      box.value = name;
      row.appendChild(box);
      row.appendChild(vhk.el('span', '', name));
      return row;
    }

    function checkedValues(kind) {
      const out = [];
      for (const b of document.querySelectorAll('input[data-kind="' + kind + '"]')) {
        if (b.checked) out.push(b.value);
      }
      return out;
    }

    function exportQuery(preview) {
      const q = new URLSearchParams();
      const cats = checkedValues('export-cat');
      const tags = checkedValues('export-tag');
      if (cats.length) q.set('categories', cats.join(','));
      if (tags.length) q.set('tags', tags.join(','));
      // 勾了就只导勾的；没勾导当前筛选的全部。两者都受同一套分类/标签/搜索约束——
      // "我只勾了三条"不该绕开用户眼前的筛选，导出一批他在列表上看不见的值。
      const picked = exportCollected();
      if (picked) q.set('ids', picked);
      q.set('line_ending', exportState.eol);
      if (preview) q.set('preview', '1');
      return q.toString();
    }

    async function runExportPreview() {
      const summary = document.getElementById('kb-export-summary');
      const body = document.getElementById('kb-export-body');
      if (summary) summary.textContent = '正在算…';
      let res;
      try {
        res = await vhk.getJSON('/api/kb/dict/export?' + exportQuery(true));
      } catch (err) {
        if (summary) summary.textContent = '导出失败：' + (err.serverError || err.message);
        return;
      }
      exportState.text = res.text || '';
      const lines = [];
      lines.push(res.count + ' 条值');
      if (res.bytes) lines.push(bytesLabel(res.bytes));
      lines.push(res.line_ending === 'crlf' ? 'CRLF' : 'LF');
      if (res.truncated) lines.push('还有更多（预览只取前 200 条）');
      if (summary) summary.textContent = lines.join(' · ');
      if (body) body.textContent = res.text || '（没有符合条件的值）';
    }

    async function runExportDownload() {
      const a = document.createElement('a');
      a.href = '/api/kb/dict/export/file?' + exportQuery(false);
      a.rel = 'noopener';
      document.body.appendChild(a);
      a.click();
      a.remove();
    }

    // ---------------------------------------------------------------- 生成
    //
    // 生成只算值（后端不写库）。真正的入库仍走导入：所以这里给"复制内容"，让作者把结果交给
    // 导入对话框，或者自己落成值文件。**故意**没有"直接入库"按钮：那会生成出一条没有来源的
    // 值，而"重复"的口径立刻失效。
    const genState = { meta: null, text: '' };

    async function ensureGenMeta() {
      if (genState.meta) return genState.meta;
      genState.meta = await vhk.getJSON('/api/kb/dict/generate/meta');
      return genState.meta;
    }

    function genField(labelText, control) {
      const row = vhk.el('div', 'kb-panel-row');
      row.appendChild(vhk.el('span', 'kb-panel-label', labelText));
      row.appendChild(control);
      return row;
    }

    function textInput(id, value, placeholder, width) {
      const i = vhk.el('input', 'input w-narrow');
      i.id = id;
      i.type = 'text';
      i.value = value || '';
      i.placeholder = placeholder || '';
      i.autocomplete = 'off';
      if (width) i.style.width = width;
      return i;
    }

    async function renderGenForm() {
      const box = document.getElementById('kb-gen-form');
      const kind = document.getElementById('kb-gen-kind');
      if (!box || !kind) return;
      const meta = await ensureGenMeta();
      box.textContent = '';
      if (kind.value === 'brute') {
        const sel = vhk.el('select', 'input w-narrow');
        sel.id = 'kb-gen-charset';
        // 显示中文名，值是英文短名：短名会出现在 URL 与建议文件名里，中文名只给人看。
        const labels = {
          lower: '小写字母 a–z',
          upper: '大写字母 A–Z',
          digits: '数字 0–9',
          lower_digits: '小写字母 + 数字',
          alnum: '大小写字母 + 数字',
          symbols: '常见符号',
        };
        for (const name of meta.charsets || []) {
          const o = vhk.el('option', '', labels[name] || name);
          o.value = name;
          sel.appendChild(o);
        }
        sel.value = 'digits';
        const min = textInput('kb-gen-min', '1', '1', '60px');
        const max = textInput('kb-gen-max', '3', '3', '60px');
        box.appendChild(genField('字符集', sel));
        box.appendChild(genField('最短', min));
        box.appendChild(genField('最长', max));
        box.appendChild(genField('前缀', textInput('kb-gen-prefix', '', '可留空')));
        box.appendChild(genField('后缀', textInput('kb-gen-suffix', '', '可留空')));
        const note = vhk.el('p', 'msg-note', '上限 ' + meta.max_values + ' 条；到顶会写明"还有没生成的"。');
        box.appendChild(note);
      } else if (kind.value === 'idcard') {
        box.appendChild(genField('行政区划', textInput('kb-gen-regions', '110101', '6 位，逗号分隔')));
        box.appendChild(genField('出生起', textInput('kb-gen-bfrom', '19900101', 'YYYYMMDD')));
        box.appendChild(genField('出生止', textInput('kb-gen-bto', '19900103', 'YYYYMMDD')));
        box.appendChild(genField('顺序码', textInput('kb-gen-seq', '1-5', '如 1-5')));
        const note = vhk.el('p', 'msg-note',
          '校验位按 GB 11643 算出，所以产出的号码是能通过校验的；不通过校验的号会被任何校验环节挡掉。');
        box.appendChild(note);
      } else {
        const bases = vhk.el('textarea', 'input');
        bases.id = 'kb-gen-bases';
        bases.rows = 3;
        bases.value = 'zhangsan\nzhang.san';
        bases.style.width = '320px';
        box.appendChild(genField('基础词', bases));
        const rules = vhk.el('div', 'cat-picker');
        rules.id = 'kb-gen-rules';
        for (const name of meta.rules || []) rules.appendChild(checkRow('gen-rule', name, name === 'digit'));
        const rr = vhk.el('div', 'kb-panel-row');
        rr.appendChild(vhk.el('span', 'kb-panel-label', '规则'));
        rr.appendChild(rules);
        box.appendChild(rr);
        box.appendChild(vhk.el('p', 'msg-note',
          '规则会叠加（乘法）：4 条规则 ≈ 上千条。产出去重会写明丢了几条，绝不静默。'));
      }
    }

    function buildGenRequest() {
      const kind = document.getElementById('kb-gen-kind').value;
      const val = (id) => {
        const n = document.getElementById(id);
        return n ? n.value.trim() : '';
      };
      if (kind === 'brute') {
        return {
          kind: 'brute',
          brute: {
            charset: val('kb-gen-charset'),
            min_len: parseInt(val('kb-gen-min'), 10) || 1,
            max_len: parseInt(val('kb-gen-max'), 10) || 1,
            prefix: val('kb-gen-prefix'),
            suffix: val('kb-gen-suffix'),
          },
        };
      }
      if (kind === 'idcard') {
        const seq = val('kb-gen-seq').split('-');
        return {
          kind: 'idcard',
          idcard: {
            regions: val('kb-gen-regions').split(/[,，]/).map((x) => x.trim()).filter(Boolean),
            birth_from: val('kb-gen-bfrom'),
            birth_to: val('kb-gen-bto'),
            seq_from: parseInt(seq[0], 10) || 0,
            seq_to: parseInt(seq[1] !== undefined ? seq[1] : seq[0], 10) || 0,
          },
        };
      }
      const rules = [];
      for (const b of document.querySelectorAll('input[data-kind="gen-rule"]')) {
        if (b.checked) rules.push(b.value);
      }
      const basesNode = document.getElementById('kb-gen-bases');
      return {
        kind: 'social',
        social: {
          bases: (basesNode ? basesNode.value : '').split('\n').map((x) => x.trim()).filter(Boolean),
          rules,
        },
      };
    }

    async function runGenerate() {
      const summary = document.getElementById('kb-gen-summary');
      const body = document.getElementById('kb-gen-body');
      if (summary) summary.textContent = '正在生成…';
      let res;
      try {
        res = await vhk.postJSON('/api/kb/dict/generate', buildGenRequest());
      } catch (err) {
        if (summary) summary.textContent = '生成失败：' + (err.serverError || err.message);
        return;
      }
      genState.text = (res.values || []).join('\n');
      const parts = [res.count + ' 条'];
      if (res.note) parts.push(res.note);
      if (res.dropped > 0) parts.push('去重丢掉 ' + res.dropped + ' 条');
      if (summary) summary.textContent = parts.join(' · ');
      const shown = (res.values || []).slice(0, 300);
      const more = (res.values || []).length - shown.length;
      if (body) {
        body.textContent = shown.length
          ? shown.join('\n') + (more > 0 ? '\n…（还有 ' + more + ' 条，复制会复制全部）' : '')
          : '（没有生成任何值）';
      }
    }

    // ---------------------------------------------------------------- 统计

    async function renderStats() {
      const kpis = document.getElementById('kb-kpis');
      if (!kpis) return;
      let st;
      try {
        st = await vhk.getJSON('/api/kb/dict/stats');
      } catch (err) {
        kpis.textContent = '统计失败：' + (err.serverError || err.message);
        return;
      }

      const total = st.values || 0;
      // 未分类 = 总数 − 已归类。**不能**拿 8 个分类之和去减：一条词条可以归两个分类，
      // 那会让差值算成负数。这两个数都是"多少条词条"，相减才成立。
      const uncat = Math.max(0, total - (st.categorized || 0));
      const untagged = Math.max(0, total - (st.tagged || 0));

      // 小工具都定义在这一个闭包里：跨闭包取会抛 ReferenceError，而它发生在渲染途中，
      // 症状不是报错，是"某张卡凭空消失"（我在统计页踩过一次，靠截图才发现）。
      const kpiCard = (name, big, sub, cls) => {
        const box = vhk.el('div', 'kpi' + (cls ? ' ' + cls : ''));
        box.appendChild(vhk.el('div', 'k', name));
        box.appendChild(vhk.el('div', 'v' + (cls === 'alert' ? ' amber' : ''), big));
        box.appendChild(vhk.el('div', 'sub', sub || ''));
        return box;
      };
      const distRow = (name, n, ratio, opts) => {
        const o = opts || {};
        const row = vhk.el('div', 'drow' + (n === 0 ? ' zero' : '') + (o.uncat ? ' uncat' : ''));
        const nm = vhk.el('span', 'nm');
        nm.appendChild(document.createTextNode(name));
        if (n === 0 && o.showEmpty) nm.appendChild(vhk.el('span', 'tag-empty', '空'));
        row.appendChild(nm);
        const bar = vhk.el('span', 'bar');
        const fill = vhk.el('i', '');
        fill.style.width = Math.round(Math.max(0, Math.min(1, ratio)) * 100) + '%';
        bar.appendChild(fill);
        row.appendChild(bar);
        row.appendChild(vhk.el('span', 'num', String(n)));
        return row;
      };
      // 对账行：柱子加起来不等于总数时，这一行负责解释差值去了哪里。没有它，读者会以为
      // 有数丢了；有了它，"未分类"就不是一句附带说明，而是图的一部分。
      const reconLine = (parts) => {
        const line = vhk.el('div', 'recon');
        for (const part of parts) {
          if (typeof part === 'string') line.appendChild(document.createTextNode(part));
          else line.appendChild(vhk.el('b', '', String(part)));
        }
        return line;
      };

      // ---- 四块 KPI
      kpis.textContent = '';
      kpis.appendChild(kpiCard('词条总数', String(total), '单池 · 全局唯一'));
      kpis.appendChild(kpiCard('收录关系', String(st.sources || 0),
        '来自 ' + (st.files || 0) + ' 份值文件 / ' + (st.batches || 0) + ' 个批次'));
      kpis.appendChild(kpiCard('被多份收录', String(st.hinted || 0), '同一文件里写两遍不算'));
      // 未分类是**自己的一个数**，不是"已归类"的补集：把它写成"已归类 7/17"会把"还没归"
      // 说成"进度没走完"，而归类是作者的一个决定，不是一个完成度。
      kpis.appendChild(kpiCard('未分类', String(uncat), '归不归类是决定，不是完成度', 'alert'));

      // ---- 分类分布
      const catBox = document.getElementById('kb-dist-cat');
      if (catBox) {
        catBox.textContent = '';
        const cats = st.by_category || [];
        const maxCat = Math.max(1, ...cats.map((c) => c.count));
        const list = vhk.el('div', 'dist');
        for (const c of cats) list.appendChild(distRow(c.name, c.count, c.count / maxCat, { showEmpty: true }));
        catBox.appendChild(list);
        catBox.appendChild(vhk.el('div', 'dist-gap'));
        const unc = vhk.el('div', 'dist');
        unc.appendChild(distRow('未分类', uncat, uncat / maxCat, { uncat: true }));
        catBox.appendChild(unc);
        const sum = cats.reduce((a, c) => a + c.count, 0);
        catBox.appendChild(reconLine(['8 个分类合计 ', sum, ' · 未分类 ', uncat, ' · 合计 ', total]));
      }

      // ---- 权重分布
      const wBox = document.getElementById('kb-dist-weight');
      if (wBox) {
        wBox.textContent = '';
        const buckets = st.weight_buckets || [];
        const maxB = Math.max(1, ...buckets.map((b) => b.count));
        const list = vhk.el('div', 'dist');
        for (const b of buckets) list.appendChild(distRow(b.label, b.count, b.count / maxB, { showEmpty: true }));
        wBox.appendChild(list);
        wBox.appendChild(reconLine(['权重 = 10·重复/(重复+20) + 90·命中/(命中+20)　合计 ', total]));
        wBox.appendChild(vhk.el('div', 'note',
          '还没有任何词条有实战命中：所有命中都是 0，所以现在的权重只由「重复」决定，'
          + '最高不到 10 分（100 分里的 10）。命中项空着不是算法坏了，是还没人往库里记战果。'));
      }

      // ---- 标签
      const tagBox = document.getElementById('kb-tags-card');
      if (tagBox) {
        tagBox.textContent = '';
        const tags = st.top_tags || [];
        if (tags.length) {
          const chips = vhk.el('div', 'chips');
          for (const t of tags) {
            const chip = vhk.el('span', 'chip');
            chip.appendChild(document.createTextNode(t.name));
            chip.appendChild(vhk.el('b', '', String(t.count)));
            chips.appendChild(chip);
          }
          tagBox.appendChild(chips);
          tagBox.appendChild(vhk.el('div', 'dist-gap'));
        } else {
          tagBox.appendChild(vhk.el('div', 'note', '池里还没有标签。'));
        }
        const list = vhk.el('div', 'dist');
        list.appendChild(distRow('没有标签', untagged, total ? untagged / total : 0, { uncat: true }));
        tagBox.appendChild(list);
        const tagTotal = tags.reduce((a, t) => a + t.count, 0);
        tagBox.appendChild(reconLine(['标签合计 ', tagTotal, ' 次，分属 ', st.tagged || 0,
          ' 条词条　·　没有标签 ', untagged, ' 条']));
      }
    }

    function statRow(label, n, ratio) {
      const row = vhk.el('div', 'kb-stat-row');
      row.appendChild(vhk.el('span', '', String(label)));
      row.appendChild(vhk.el('span', 'n', String(n)));
      if (typeof ratio === 'number') {
        const barWrap = vhk.el('div', 'kb-stat-bar');
        const fill = vhk.el('i', '');
        fill.style.width = Math.round(Math.max(0, Math.min(1, ratio)) * 100) + '%';
        barWrap.appendChild(fill);
        row.appendChild(barWrap);
      }
      return row;
    }

    function bytesLabel(n) {
      const units = ['B', 'KB', 'MB'];
      let v = n;
      let i = 0;
      while (v >= 1024 && i < units.length - 1) {
        v /= 1024;
        i += 1;
      }
      return (i === 0 ? String(v) : v.toFixed(1)) + ' ' + units[i];
    }

    // ---------------------------------------------------------------- 装配
    const inited = {};
    async function activate(name) {
      if (name === 'export' && !inited.export) {
        inited.export = true;
        // 分类/标签选项从值接口拿：那是唯一知道"池里有哪些标签"的地方。
        try {
          const page = await vhk.getJSON('/api/kb/values?limit=1');
          fillExportPickers({ categories: page.category_options, tags: page.tag_options });
        } catch { /* 拿不到就留空，预览按钮仍可用 */ }
      }
      if (name === 'generate' && !inited.generate) {
        inited.generate = true;
        await renderGenForm();
      }
      if (name === 'stats' && !inited.stats) {
        inited.stats = true;
        await renderStats();
      }
    }

    for (const b of buttons) {
      b.addEventListener('click', () => {
        current = b.dataset.dictTab;
        applyTab();
        activate(current);
      });
    }

    // ---------------------------------------------------------------- 导出对话框
    //
    // 导出不是第六个页签，而是词条页上的一个动作：导出的永远是"眼前这批"。所以它是一层
    // 覆盖而不是一个页面——开着它的时候底下的表格还在，人能看到自己在导出什么。
    function openExport() {
      const dlg = document.getElementById('kb-export-dlg');
      const scrim = document.getElementById('kb-export-scrim');
      if (!dlg) return;
      const scope = document.getElementById('kb-export-scope');
      const picked = selectedValueIDs.size;
      if (scope) {
        scope.textContent = picked > 0
          ? '范围：已勾选的 ' + picked + ' 条'
          : '范围：当前筛选的全部';
      }
      dlg.hidden = false;
      if (scrim) scrim.hidden = false;
      runExportPreview();
    }

    function closeExport() {
      const dlg = document.getElementById('kb-export-dlg');
      const scrim = document.getElementById('kb-export-scrim');
      if (dlg) dlg.hidden = true;
      if (scrim) scrim.hidden = true;
    }

    const eol = document.getElementById('kb-export-eol');
    if (eol) eol.addEventListener('change', () => { exportState.eol = eol.value; });
    const ep = document.getElementById('kb-export-preview');
    if (ep) ep.addEventListener('click', runExportPreview);
    const ed = document.getElementById('kb-export-download');
    if (ed) ed.addEventListener('click', runExportDownload);
    const ec = document.getElementById('kb-export-copy');
    if (ec) {
      ec.addEventListener('click', () => vhk.copyText(exportState.text).then((ok) => {
        const s = document.getElementById('kb-export-summary');
        if (s && ok) s.textContent = '已复制到剪贴板';
      }));
    }

    const genKind = document.getElementById('kb-gen-kind');
    if (genKind) genKind.addEventListener('change', () => { renderGenForm(); });
    const genRun = document.getElementById('kb-gen-run');
    if (genRun) genRun.addEventListener('click', runGenerate);
    const genCopy = document.getElementById('kb-gen-copy');
    if (genCopy) {
      genCopy.addEventListener('click', () => vhk.copyText(genState.text).then((ok) => {
        const s = document.getElementById('kb-gen-summary');
        if (s && ok) s.textContent = '已复制到剪贴板';
      }));
    }

    const exportOpenBtn = document.getElementById('kb-value-export');
    if (exportOpenBtn) exportOpenBtn.addEventListener('click', openExport);
    // 生成页也走同一个对话框：导出是一个动作，范围不同而已。
    const genExportBtn = document.getElementById('kb-gen-export');
    if (genExportBtn) genExportBtn.addEventListener('click', openExport);
    const exportCloseBtn = document.getElementById('kb-export-close');
    if (exportCloseBtn) exportCloseBtn.addEventListener('click', closeExport);
    const exportScrim = document.getElementById('kb-export-scrim');
    if (exportScrim) exportScrim.addEventListener('click', closeExport);

    // 两个全选盒子控制同一件事：**这一页**的勾选。全库导出走"一个都不勾"那条路。
    for (const id of ['kb-value-all', 'kb-value-all-bar']) {
      const box = document.getElementById(id);
      if (!box) continue;
      box.addEventListener('change', () => {
        if (!box.checked) selectedValueIDs.clear();
        for (const b of document.querySelectorAll('#kb-value-rows input[type="checkbox"]')) {
          b.checked = box.checked;
          const tr = b.closest('tr');
          if (box.checked && tr && tr.dataset.valueId) selectedValueIDs.add(Number(tr.dataset.valueId));
        }
        syncSelectAll();
      });
    }

    const statsReload = document.getElementById('kb-stats-reload');
    if (statsReload) statsReload.addEventListener('click', () => { renderStats(); });

    applyTab();
    activate(current);
    dictToolsCache = { applyTab, openExport };
    return dictToolsCache;
  }

  // dictToolsCache 见 bootDictTools 里的说明（防止重复挂监听）。
  let dictToolsCache = null;

  // ---------------------------------------------------------------- 第二刀：标签与关联值弹层
  //
  // 本段原在 app.js 末尾，2026-11-26 第二刀整体搬到这里：标签弹层（chipPopover 一族）、
  // 关联值弹层（assocPopover 一族）与 chipCell 的渲染。函数体逐字保留，只改了两处——
  // 加 2 格缩进（本文件整体在一个 IIFE 里）、把 app.js 的顶层名字换成 vhk.xxx。
  //
  // placePopover 没有搬过来：bootKb 的词表筛选面板（openVocabFilter）也在用它，它是唯一的
  // 共享点，留在 app.js 并经 window.VHK.placePopover 暴露（本段里写作 vhk.placePopover）。

  // chipVariant 由**名字**决定样式，不按出现顺序。
  //
  // 按顺序分配的话，同一个标签会因为这一页里别的标签多少而换颜色——颜色就不再是
  // "这是哪一类"的线索，只是噪声。用 FNV-1a 取模：同名永远同值，跨次刷新也一致。
  function chipVariant(name) {
    let h = 2166136261;
    const s = String(name);
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h % 6;
  }

  // MAX_CHIPS 是一格里最多平铺几个标签。
  //
  // 超出的折成 `+N`：一行里塞满标签会把「词条」「权重」挤得没法扫视，而标签本来就是
  // 次要信息——想看全部的人点一下就有。
  const MAX_CHIPS = 2;

  function makeChip(name, kind) {
    const chip = vhk.el('span', 'vchip ' + kind + ' v' + chipVariant(name), String(name));
    chip.title = (kind === 'cat' ? '分类：' : '标签：') + name;
    return chip;
  }

  // 标签弹层。整个页面只允许存在一个，所以状态放在模块级。
  let chipPopover = null;

  function closeChipPopover() {
    if (chipPopover) {
      chipPopover.remove();
      chipPopover = null;
    }
    document.removeEventListener('click', closeChipPopover);
    document.removeEventListener('keydown', onChipPopoverKey);
  }

  function onChipPopoverKey(ev) {
    if (ev.key === 'Escape') closeChipPopover();
  }

  // openChipPopover 在锚点旁边弹出全部标签。
  //
  // 定位用 fixed + 视口坐标：表格在可滚动容器里，absolute 会被裁掉。下方放不下就翻到上方，
  // 左右各自夹住，保证不被窗口边缘截断。
  function openChipPopover(anchor, names, kind) {
    closeChipPopover();
    const box = vhk.el('div', 'chip-pop');
    box.appendChild(vhk.el('div', 'chip-pop-h',
      (kind === 'cat' ? '分类' : '标签') + ' · 全部 ' + names.length + ' 个'));
    const body = vhk.el('div', 'chip-pop-body');
    for (const n of names) body.appendChild(makeChip(n, kind));
    box.appendChild(body);
    document.body.appendChild(box);
    chipPopover = box;

    if (!vhk.placePopover(box, anchor)) {
      closeChipPopover();
      return;
    }

    // 延到下一轮再挂"点外面关闭"，否则这次点击自己就把它关掉了。
    setTimeout(() => document.addEventListener('click', closeChipPopover), 0);
    document.addEventListener('keydown', onChipPopoverKey);
  }

  // openAssocPopover 列出这个值的全部关联值。
  //
  // 与 openChipPopover 共用定位逻辑，但内容不同：关联值是**词条**，不是标签，所以不用
  // .vchip 那套彩色框——那是给分类/标签的分组识别用的，套在值上会让人误读成标签。
  let assocPopover = null;

  function closeAssocPopover() {
    if (assocPopover) {
      assocPopover.remove();
      assocPopover = null;
    }
    document.removeEventListener('click', closeAssocPopover);
    document.removeEventListener('keydown', onAssocPopoverKey);
  }

  function onAssocPopoverKey(ev) {
    if (ev.key === 'Escape') closeAssocPopover();
  }

  function openAssocPopover(anchor, names) {
    closeAssocPopover();
    const box = vhk.el('div', 'chip-pop assoc-pop');
    box.appendChild(vhk.el('div', 'chip-pop-h', '关联值 · 全部 ' + names.length + ' 个'));
    const body = vhk.el('div', 'assoc-pop-body');
    for (const n of names) body.appendChild(vhk.el('div', 'assoc-pop-item', String(n)));
    box.appendChild(body);
    document.body.appendChild(box);
    assocPopover = box;

    if (!vhk.placePopover(box, anchor)) {
      closeAssocPopover();
      return;
    }

    setTimeout(() => document.addEventListener('click', closeAssocPopover), 0);
    document.addEventListener('keydown', onAssocPopoverKey);
  }

  // chipCell 把一组分类或标签渲染成一格；空就给破折号，不留空格子。
  function chipCell(names, kind) {
    const td = vhk.el('td', 'chip-cell');
    const list = Array.isArray(names) ? names : [];
    if (!list.length) {
      td.appendChild(vhk.el('span', 'dull', '—'));
      return td;
    }
    for (const n of list.slice(0, MAX_CHIPS)) td.appendChild(makeChip(n, kind));
    const rest = list.length - MAX_CHIPS;
    if (rest > 0) {
      const more = vhk.el('button', 'vchip more', '+' + rest);
      more.type = 'button';
      more.title = '还有 ' + rest + ' 个' + (kind === 'cat' ? '分类' : '标签') + '，点击查看全部';
      // 不要冒泡：点这一格不该顺带打开右侧详情。
      more.addEventListener('click', (ev) => {
        ev.stopPropagation();
        openChipPopover(more, list, kind);
      });
      td.appendChild(more);
    }
    return td;
  }

  // 顶层挂载：脚本加载时（bootKb 之前）就位。不要覆盖 window.VHK 上已有的成员。
  window.VHK.dict = window.VHK.dict || {};
  window.VHK.dict.bootTools = bootDictTools;
  window.VHK.dict.syncSelectAll = syncSelectAll;
  window.VHK.dict.selectedValueIDs = selectedValueIDs;
  // 第二刀的入口：bootKb() 的 renderValues() 渲染值表时同步调用（关联值 +N 按钮、分类/标签列）。
  window.VHK.dict.chipCell = chipCell;
  window.VHK.dict.openAssocPopover = openAssocPopover;

  window.VHK.registerModule({
    name: 'dict',
    page: 'kb',
    shelf: 'dictionary',
    async setup(ctx) {
      // ctx.vhk 是共享设施（$ / el / getJSON / setStatus ...）。
      // 页签工具面板与勾选/导出状态已在第一刀搬到本文件顶层（挂到 window.VHK.dict）；
      // 值表与导入仍在 app.js 的 bootKb()（第三刀）。新功能请加在本函数里，或在本文件里
      // 定义函数后从这里调用。
      void ctx;
    }
  });
})();
