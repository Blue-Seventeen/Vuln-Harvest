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
  // selectedValueIDs 从第三刀起是本文件的私有状态：值表勾选列的读写（renderValues）也搬进来了，
  // app.js 里零引用，所以它不再挂到 window.VHK.dict 上——一个可变集合不该长期当接口用。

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

  // ---------------------------------------------------------------- 第三刀：值表整层（2026-11-26）
  //
  // 本段原在 app.js 的 bootKb() 闭包里（值表状态 + 渲染 + 排序 + 筛选 + 值详情 + 删除 + 导入 +
  // 值区事件接线，约 1150 行），第三刀整体搬到这里。
  //
  // 函数体逐字保留，只有两类适配：
  //   - 仍在 app.js 的顶层共享名字改成 vhk.xxx——el / $ / clear / setStatus / emptyRow / kvGrid /
  //     getJSON / postJSON / placePopover / createModal / openDrawer。裸调用会被
  //     TestModuleFilesDoNotUseBareShellIdentifiers 抓红：那条守卫是"今天能跑、app.js 一重构就
  //     在点击时静默 ReferenceError"这条隐形通道的机械保险。
  //   - 值详情的四个落点别名在模块里重新取一次（见下）：那一组原来是 bootKb 的局部变量，
  //     模块拿不到闭包。
  //
  // 为什么这些能在模块顶层跑：kb.html 的脚本是 defer，模块顶层在 DOMContentLoaded（bootKb）之前、
  // 但在 DOM 解析之后执行，所以下面 $('kb-value-*') / $('kb-word-dlg-*') 拿到的都是已经存在的
  // 静态节点——与 bootKb 里取的是同一批元素，只是取的时间早了一步。
  //
  // 首屏取数**不在这里**：它仍在 app.js 的 load() 里（字典书架那一段），只把调用点改成
  // window.VHK.dict.loadValues()，于是"先摘要、再值表"的顺序与搬之前完全一致。
  //
  // selectedValueIDs 本刀之后只剩本文件在用（原来那三处在 renderValues 里，一起搬过来了），
  // 所以它从 window.VHK.dict 上撤下来了：不长期暴露一个可变集合。

  // ---- 值详情的落点（原 bootKb 的 useWordDlg / detailBody 一组别名）
  //
  // 模块只会在字典书架加载（registerModule 的 shelf: 'dictionary'），所以这里与原来的
  // `isDict && !!wordDlgBody` 等价：isDict 恒为真。
  // 壳层（app.js 的 loadDetail / fillEmptyDrawer）另有一份同名的别名给其余书架用，
  // 两份各自持有自己的节点，互不影响。
  // 下面的 else 分支（退回全局抽屉）必须留着：它是弹窗缺失时唯一的退路。
  const wordDlg = vhk.$('kb-word-dlg');
  const wordDlgBody = vhk.$('kb-word-dlg-body');
  const useWordDlg = !!wordDlgBody;
  const detailBody = useWordDlg ? wordDlgBody : vhk.$('kb-detail-body');
  const detailHead = useWordDlg ? vhk.$('kb-word-dlg-head') : vhk.$('kb-detail-head');
  const detailId = useWordDlg ? vhk.$('kb-word-dlg-id') : vhk.$('kb-detail-id');
  const detailFoot = useWordDlg ? vhk.$('kb-word-dlg-foot') : vhk.$('kb-detail-foot');
  // 'view' = 只看；'edit' = 连编辑表单一起出。查看与编辑共用一个弹窗，因为内容是同一份，
  // 分两套只会让字段名、格式、关联列表各写一遍然后慢慢跑偏。
  let wordDlgMode = 'view';
  // 排序回执：只在"回到默认"这一步出现，下一次用户主动选排序时清掉。
  let sortNotice = '';

  // ---------------------------------------------------------------- 字典的值（第二层）
  //
  // 字典与别的书架不是同一个形状：书架页先列"有哪些字典"，选中一份之后才是"这份字典里有哪些值"。
  // 值不在文件里（spec §3、D12），它有独立的表、搜索、排序、分页与导入入口。
  //
  // 状态分开管：selectEntry（左表选中哪个条目）与 selectedValue（值表里选中哪个值）。
  // 两者都从地址读一次（#<entry> 与 #<entry>/<valueID>），于是链接可以指到具体一个值。
  const valueBar = vhk.$('kb-dict-bar');
  const valuePanel = vhk.$('kb-values-panel');
  const valueRows = vhk.$('kb-value-rows');
  const valueStatus = vhk.$('kb-value-statusline');
  const valueState = vhk.$('kb-value-state');
  const valueSearch = vhk.$('kb-value-search');
  const valueSort = vhk.$('kb-value-sort');
  // 分类/标签的筛选入口在表头的漏斗上（见 openVocabFilter），不在这里。

  // dictEntry 在这个版本里**不再表示"选中的字典"**——字典库没有条目了（spec §17.5 J）。
  // 它是"按哪个导入批次筛"，空字符串 = 看整个值池（默认就是这个）。
  // 传空串给 /api/kb/values 会返回全池，所以它不再是一个"必须选点什么"的前置条件。
  let dictEntry = '';
  let valueOffset = 0;
  let valueQuery = '';
  let valueSortKey = 'weight';
  // null = 交给服务端按排序键决定（权重类倒序、值/原始顺序正序）；true/false = 用户明确反过来了。
  let valueDesc = null;
  // 表头漏斗的筛选状态：**多选**，空数组 = 不限。
  // 数据层一直支持多选（kb.DictFilter.Categories / Tags，导出在用），此前只是没有入口。
  const valueFilter = { category: [], tag: [] };
  let valuePage = null;
  let valueRule = null;

  // vWeightText 把权重写成人能读的一位小数：整数会让"1 次命中"和"0 次"看起来一样。
  function vWeightText(w) {
    const n = Number(w);
    if (!Number.isFinite(n)) return '—';
    return Number.isInteger(n) ? String(n) : n.toFixed(1);
  }

  // ---------------------------------------------------------------- 表头排序
  //
  // 三态循环：**第一下正序 → 第二下逆序 → 第三下回到默认排序**。
  //
  // "默认排序"指页面打开时那个顺序（权重、方向由服务端决定），不是"我点它之前那一个"。
  // 后者听起来更聪明，但它要求人记住一段只有自己知道的点击历史，点错三下也说不清回到了哪。
  //
  // 四种状态要分清，写成一个链式 if 很容易漏掉其中一条：
  //   (别的列)      → 换到这一列，正序
  //   (这一列, 默认) → 正序
  //   (这一列, 正序) → 逆序
  //   (这一列, 逆序) → 回默认
  // 少了第二条，在默认状态下点权重会什么都不发生——而"点了没反应"是最难自己发现的那类 bug。
  function effectiveDesc(key, desc) {
    if (desc !== null && desc !== undefined) return !!desc;
    // 与服务端 descByDefault 一致：计数类从多到少，文本类从少到多。
    // 两处不一致的后果是"默认状态下箭头朝上、数据却是倒序的"——箭头撒谎比没有箭头更糟。
    return key === 'weight' || key === 'hint' || key === 'success' || key === 'index';
  }

  const SORT_LABEL = { weight: '权重', hint: '重复', success: '命中', value: '词条', index: '入库顺序' };

  // 一条规则：**▲▼ = 你选了这个排序，⇅ = 你没选**。默认态一律是 ⇅。
  //
  // 这条规则改过三次，三次的理由都留着：
  //
  //   ① 最初：默认态画实心 ▼（因为数据确实是按权重倒序的）。问题是三列在初始状态
  //      长得不一样，用户直接问"为什么权重那个和别的不一样"。
  //   ② 然后：默认态画空心 ▽ 并把颜色压暗。空心在 9px 下是个小点，压暗之后
  //      "正在排序的列"比"没排序的列"(ink-3) 还淡，看起来像禁用。
  //   ③ 现在：默认态就是 ⇅。
  //
  // 为什么 ③ 才对：默认顺序**不是**"用户按权重排了序"，它只是列表的静止状态。
  // ⇅ 说的是"这一列上没有你的排序意图"——这是关于**交互**的事实，不是关于数据顺序的
  // 断言，所以即使此刻列表恰好按权重倒序，⇅ 也没撒谎。"当前是什么顺序"由状态行说明。
  //
  // 顺带的好处：第三下从 ▼ 变回 ⇅，字形与颜色一起变，第三下终于天然可见，
  // 不再需要靠颜色差异去补救。
  const ARROW_GLYPH = { up: '▲', down: '▼', off: '⇅' };

  function renderSortHeaders() {
    const ths = document.querySelectorAll('#kb-values-panel thead th.sortable');
    for (const th of ths) {
      const btn = th.querySelector('.th-sort');
      if (!btn) continue;
      const key = btn.dataset.sort;
      const active = valueSortKey === key;
      const desc = effectiveDesc(key, valueDesc);
      // 默认 = 用户没在这个键上做过选择（valueDesc 还是 null）。
      const isDefault = active && (valueDesc === null || valueDesc === undefined);
      const arrow = btn.querySelector('.th-arrow');
      // 只有"用户选的排序"才画三角；默认态与未排序列一样是 ⇅。
      const chosen = active && !isDefault;
      if (arrow) {
        arrow.textContent = chosen
          ? (desc ? ARROW_GLYPH.down : ARROW_GLYPH.up)
          : ARROW_GLYPH.off;
      }
      btn.title = chosen
        ? '当前按这一列' + (desc ? '倒序' : '正序') + '；再点一次' + (desc ? '回到默认顺序' : '改为倒序')
        : (isDefault ? '当前是默认顺序；点一下按这一列正序' : '点一下正序、两下逆序、三下回到默认顺序');
      // aria-sort 在默认态仍报真实方向（列表确实按它倒序排），只是视觉上不给三角。
      // 屏幕阅读器与视觉在这里有意不一致——见上面那段：⇅ 描述交互意图，不描述数据顺序。
      th.setAttribute('aria-sort', active ? (desc ? 'descending' : 'ascending') : 'none');
      th.classList.toggle('is-sorted', chosen);
      th.classList.toggle('is-default', isDefault);
    }
    // 下拉框只表示"按哪一列"，方向交给箭头和「反序」。表头改列时同步过去，
    // 否则同一个状态被两个控件各说一套，迟早互相矛盾。
    if (valueSort && valueSort.value !== valueSortKey) {
      const has = Array.prototype.some.call(valueSort.options, (o) => o.value === valueSortKey);
      if (has) valueSort.value = valueSortKey;
    }
  }

  function cycleHeaderSort(key) {
    if (valueSortKey !== key) {
      valueSortKey = key;
      valueDesc = false;                       // 第一下：正序
    } else if (valueDesc === null || valueDesc === undefined) {
      valueDesc = false;                       // 默认 → 正序
    } else if (valueDesc === false) {
      valueDesc = true;                        // 第二下：逆序
    } else {
      // 第三下：回默认。键与方向**一起**复位——只复位方向会把你看的那一列留在别的键上，
      // 看起来像"没恢复"。
      valueSortKey = 'weight';
      valueDesc = null;
      // 回执要写在状态行里而不是只改箭头：默认就是权重倒序时，行序与前一步完全相同，
      // 光靠表格是看不出"刚发生了什么"的。
      sortNotice = '刚回到默认顺序';
    }
    if (valueDesc !== null) sortNotice = '';
    valueOffset = 0;
    renderSortHeaders();
    loadValues();
  }

  // renderValueState 写"这份字典的入库状态"。三种话必须分得清，否则作者不知道该干什么：
  //   never_imported → 还没导入，给导入按钮；
  //   in_sync        → 已入库，显示条数；
  //   都不是         → 库里是旧的（文件变了），提示重新导入。
  function renderValueState() {
    if (!valueState) return;
    vhk.clear(valueState);
    const st = valuePage && valuePage.state;
    if (valuePage && valuePage.problem) {
      valueState.appendChild(vhk.el('div', 'notice is-error', '字典库打不开：' + valuePage.problem));
      return;
    }
    if (!st) return;
    if (st.note) {
      valueState.appendChild(vhk.el('div', 'notice is-warn', st.note));
      return;
    }
    if (st.never_imported) {
      valueState.appendChild(vhk.el('div', 'notice is-warn',
        '这份字典的值还没入库（库里有 0 条，文件里有 ' + st.file_values + ' 条）。点右下角「导入值文件」。'));
      return;
    }
    if (st.in_sync) {
      valueState.appendChild(vhk.el('div', 'msg-note',
        '库里 ' + st.db_values + ' 条值，与文件一致（' + String(st.db_hash).slice(0, 12) + '…）。'));
      return;
    }
    valueState.appendChild(vhk.el('div', 'notice is-warn',
      '库里的 ' + st.db_values + ' 条与文件里的 ' + st.file_values + ' 条不一致（文件改过了），需要重新导入。'));
  }

  // opButton 画操作列里的一个小按钮。
  //
  // 三个动作都 stopPropagation：点"删除"绝不该顺带打开详情弹窗——一个会删数据的按钮，
  // 它的点击只应该做一件事。
  function opButton(label, kind, it) {
    const b = vhk.el('button', 'op-btn' + (kind === 'del' ? ' op-del' : ''), label);
    b.type = 'button';
    b.addEventListener('click', (ev) => {
      ev.stopPropagation();
      if (kind === 'del') openDeleteValue(it);
      else loadValueDetail(it.id, kind);
    });
    return b;
  }

  function openWordDlg() {
    if (wordDlg) wordDlg.hidden = false;
    const sc = vhk.$('kb-word-scrim');
    if (sc) sc.hidden = false;
  }

  function closeWordDlg() {
    if (wordDlg) wordDlg.hidden = true;
    const sc = vhk.$('kb-word-scrim');
    if (sc) sc.hidden = true;
  }

  // 弹窗的关闭方式：按钮 / 点遮罩 / Esc。三种都要有——只给一种，人会以为它卡住了。
  {
    const wc = document.getElementById('kb-word-dlg-close');
    if (wc) wc.addEventListener('click', closeWordDlg);
    const ws = document.getElementById('kb-word-scrim');
    if (ws) ws.addEventListener('click', closeWordDlg);
    const dc = document.getElementById('kb-del-cancel');
    if (dc) dc.addEventListener('click', closeDeleteValue);
    const ds = document.getElementById('kb-del-scrim');
    if (ds) ds.addEventListener('click', closeDeleteValue);
    const dk = document.getElementById('kb-del-confirm');
    if (dk) dk.addEventListener('click', confirmDeleteValue);
    document.addEventListener('keydown', (ev) => {
      if (ev.key !== 'Escape') return;
      const del = document.getElementById('kb-del-dlg');
      if (del && !del.hidden) { closeDeleteValue(); return; }
      const word = document.getElementById('kb-word-dlg');
      if (word && !word.hidden) closeWordDlg();
    });
  }


  // ------------------------------------------------ 删除一个值
  //
  // 单独一个确认弹窗，不用 window.confirm：原生 confirm 会阻塞浏览器，在门禁的 CDP 会话里
  // 直接把整轮跑挂住；而且它没法说清"下次导入会把它带回来"这种后果。
  let pendingDelete = null;

  function openDeleteValue(it) {
    pendingDelete = it;
    const dlg = vhk.$('kb-del-dlg');
    const sc = vhk.$('kb-del-scrim');
    const name = vhk.$('kb-del-name');
    const note = vhk.$('kb-del-note');
    if (!dlg || !note) return;
    if (name) name.textContent = String(it.value);

    const files = Number(it.hint_count) || 0;
    const bits = [];
    if (files > 0) {
      // 这句话必须说：值池是从文件导进来的，删库里的行不等于删文件里的行。
      bits.push('它被 ' + files + ' 个值文件收录。删掉的是**库里的这一行**，'
        + '下次导入这些文件它会重新出现——要它彻底消失，得去改值文件。');
    } else {
      bits.push('它不属于任何值文件（孤儿值），删掉就是彻底删掉。');
    }
    const rels = Array.isArray(it.associations) ? it.associations.length : 0;
    if (rels > 0) bits.push(rels + ' 条关联会一起解除。');
    bits.push('这个动作不能撤销。');
    note.textContent = bits.join('');

    dlg.hidden = false;
    if (sc) sc.hidden = false;
  }

  function closeDeleteValue() {
    pendingDelete = null;
    const dlg = vhk.$('kb-del-dlg');
    const sc = vhk.$('kb-del-scrim');
    if (dlg) dlg.hidden = true;
    if (sc) sc.hidden = true;
  }

  async function confirmDeleteValue() {
    if (!pendingDelete) return;
    const target = pendingDelete;
    const btn = vhk.$('kb-del-confirm');
    const note = vhk.$('kb-del-note');
    if (btn) btn.disabled = true;
    if (note) note.textContent = '删除中…';
    try {
      await vhk.postJSON('/api/kb/dict/value', { value_id: target.id, remove: true });
      closeDeleteValue();
      // 弹窗里正在看的如果正是这一条，要一起关掉，否则关着一个已经不存在的东西。
      closeWordDlg();
      await loadValues();
      vhk.setStatus(valueStatus, '已删除「' + target.value + '」');
    } catch (err) {
      if (note) note.textContent = '删除失败：' + err.message;
      if (btn) btn.disabled = false;
    }
  }

  // renderValues 画值表。列的顺序回答"先试哪个"，所以权重在最前。
  function renderValues() {
    if (!valueRows) return;
    vhk.clear(valueRows);
    const items = (valuePage && Array.isArray(valuePage.items)) ? valuePage.items : [];
    if (!items.length) {
      if (hasValueFilter()) {
        vhk.emptyRow(valueRows, 9, '当前筛选没有匹配的值', '放宽关键词，或点表头的漏斗清掉分类 / 标签筛选。');
      } else if (valuePage && valuePage.all_values === 0) {
        vhk.emptyRow(valueRows, 9, '还没有任何值',
          '点上方「导入值文件」，选一个值文件导进来（会先给你看一遍再写）。');
      } else {
        vhk.emptyRow(valueRows, 9, '没有可显示的值', '刷新一次再试。');
      }
    }
    for (const it of items) {
      const tr = vhk.el('tr', 'is-clickable');
      tr.setAttribute('data-value-id', String(it.id));
      tr.tabIndex = 0;
      tr.setAttribute('role', 'button');
      const vCell = vhk.el('td', 'mono-cell');
      const vText = vhk.el('span', 'ellipsis', String(it.value));
      vText.title = String(it.value);
      vCell.appendChild(vText);
      // 关联值：跟在词条后面的小元素。**有关联才画**——一个恒定的占位符会让"没关联"
      // 和"关联是空的"看起来一样，那比不显示更糟。
      //
      // 多个关联只平铺第一个，其余折成 +N（和标签列同一个套路）。这不是省事：一个密码值
      // 可能同时配 admin/root/whoami，全铺开会把"词条"这一列撑得没法扫视。想看全部的人
      // 点一下就有——而"只显示一个且不告诉你有几个"才是真的丢信息。
      const rels = Array.isArray(it.associations) ? it.associations
        : (it.top_association ? [it.top_association] : []);
      if (rels.length) {
        const rel = vhk.el('span', 'assoc', String(rels[0]));
        rel.title = rels.length > 1
          ? '关联值：' + rels.join('、') + '（共 ' + rels.length + ' 个）'
          : '关联值：' + rels[0];
        vCell.appendChild(rel);
        const rest = rels.length - 1;
        if (rest > 0) {
          const more = vhk.el('button', 'assoc-more', '+' + rest);
          more.type = 'button';
          more.title = '还有 ' + rest + ' 个关联值，点击查看全部';
          // 不要冒泡：点这个按钮不该顺带打开右侧详情。
          more.addEventListener('click', (ev) => {
            ev.stopPropagation();
            openAssocPopover(more, rels);
          });
          vCell.appendChild(more);
        }
      }
      tr.dataset.valueId = String(it.id);
      const ckCell = vhk.el('td', 'ck');
      const ck = vhk.el('input', '');
      ck.type = 'checkbox';
      ck.checked = selectedValueIDs.has(it.id);
      // 勾选不该顺带打开详情：点这一格的人是在选"要导出哪几条"。
      ck.addEventListener('click', (ev) => ev.stopPropagation());
      ck.addEventListener('change', () => {
        if (ck.checked) selectedValueIDs.add(it.id);
        else selectedValueIDs.delete(it.id);
        syncSelectAll();
      });
      ckCell.appendChild(ck);
      tr.appendChild(ckCell);
      tr.appendChild(vCell);
      tr.appendChild(vhk.el('td', 'num mono-cell', vWeightText(it.weight)));
      // 重复 = **被几个值文件收录**（同一文件里写多遍只算一次）。
      // 2026-11-21 起它取代了原来的"收录"列：两个数含义重叠，摆两列只会让人问"到底差在哪"。
      tr.appendChild(vhk.el('td', 'num mono-cell', String(it.hint_count)));
      tr.appendChild(vhk.el('td', 'num mono-cell', String(it.success_count)));
      // 分类与标签**分两列**。它们是两种东西：分类是 8 个词的封闭词表，回答"这是什么"；
      // 标签是开放词表，回答"它有什么特点"。挤在一格里，读者分不清哪个是哪个，
      // 也没法各算各的（筛选与统计都是分开的，展示却混着）。
      tr.appendChild(chipCell(it.categories, 'cat'));
      tr.appendChild(chipCell(it.tags, 'tag'));
      // 备注用裁剪器而不是裸文本：这张表是 table-layout:fixed，长备注不裁就会画到
      // 操作列上（实测那条"最常用的后台入口（原版作者分 80）"比列宽多 50px）。
      // title 同时是门禁的要求——被截掉的部分必须能靠悬停看到，否则等于丢了。
      const cmCell = vhk.el('td', '');
      const cmText = String(it.comment || '');
      if (cmText) {
        const cm = vhk.el('span', 'ellipsis cell-clip', cmText);
        cm.title = cmText;
        cmCell.appendChild(cm);
      } else {
        cmCell.appendChild(vhk.el('span', 'dull', '—'));
      }
      tr.appendChild(cmCell);
      // 操作列。三个动作各自 stopPropagation：点"删除"不该顺带打开详情弹窗。
      //
      // 行的整体点击仍然保留（点空白处 = 查看），因为"点一行看它是什么"是最自然的动作；
      // 但删除**绝不能**藏在这种大范围命中里——它只出现在一个明确的按钮上。
      const opsCell = vhk.el('td', 'ops');
      opsCell.appendChild(opButton('查看', 'view', it, pick));
      opsCell.appendChild(opButton('编辑', 'edit', it, pick));
      opsCell.appendChild(opButton('删除', 'del', it, pick));
      tr.appendChild(opsCell);
      function pick() { loadValueDetail(it.id, 'view'); }
      tr.addEventListener('click', pick);
      tr.addEventListener('keydown', (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); pick(); }
      });
      valueRows.appendChild(tr);
    }

    if (valueStatus) {
      const total = (valuePage && typeof valuePage.total === 'number') ? valuePage.total : items.length;
      const all = (valuePage && typeof valuePage.all_values === 'number') ? valuePage.all_values : items.length;
      const tabCount = document.getElementById('kb-tab-count');
      if (tabCount) tabCount.textContent = String(all);
      const limit = (valuePage && valuePage.limit) || items.length;
      const offset = (valuePage && valuePage.offset) || 0;
      const parts = ['显示 ' + items.length + ' 条（第 ' + (offset + 1) + '–' + (offset + items.length) + '）'];
      parts.push(hasValueFilter()
        ? '筛选后 ' + total + ' / 全份 ' + all
        : '全份 ' + all);
      if (valuePage && valuePage.orphans > 0) {
        parts.push('另有 ' + valuePage.orphans + ' 条值不属于任何值文件');
      }
      // 顺序写进状态行。表头在默认态一律是 ⇅，所以"列表当前是什么顺序"这件事
      // **只有**状态行知道——它必须说清楚，否则读者看到一张按权重倒序、却没有任何
      // 箭头标记的表，会以为顺序是随机的。
      const sortDefault = valueDesc === null || valueDesc === undefined;
      const sortName = SORT_LABEL[valueSortKey] || valueSortKey;
      const sortDir = effectiveDesc(valueSortKey, valueDesc) ? '从高到低' : '从低到高';
      parts.push((sortDefault ? '默认顺序：' : '排序：') + sortName + sortDir);
      // 回执只用一次就清掉。不清的话，它会在之后每一次刷新（换分类、翻页、记命中）
      // 都挂在状态行里——那时早就不是"刚"了。
      if (sortNotice) {
        parts.push(sortNotice);
        sortNotice = '';
      }
      if (valueRule) {
        // 公式是「两项各有预算，n/(n+半程) 逐次递减」（2026-11-22 起）。旧版读的是
        // hit_per / hit_cap / success_per / success_cap，那四个键已经不存在——不改这几行，
        // 页面上会印出「权重规则 vundefined：重复 ×undefined 上限 undefined」。
        parts.push('权重规则 v' + valueRule.rule_version +
          '：收录封顶 10 分（半程 ' + (valueRule.hint_half || 20) + ' 份）' +
          ' · 命中 90 分（半程 ' + (valueRule.success_half || 20) + ' 次）' +
          ' · 命中项半衰期 ' + (valueRule.decay_half_life_days || 180) + ' 天');
      }
      valueStatus.textContent = parts.join(' · ');
    }
    // 表头是"当前排序 / 当前筛选"的唯一显示处，所以它必须跟着每次渲染刷新：
    // 排序箭头、漏斗的选中态与 aria-expanded 都在这里。
    renderSortHeaders();
    renderFilterHeaders();
  }

  // loadValues 拉一页值。dictEntry 为空时就是"看整个池"——这正是字典书架的默认视图。
  // hitAgeText 把 last_hit_at 说成人话，并算出衰减系数。
  //
  // 两件事分开给：天数解释"多久"，系数解释"掉了多少分"。只给天数，用户得自己心算 180 天
  // 半衰；只给系数，又看不出这是昨天还是去年。
  //
  // 按 UTC 解析（库里存的是 UTC），用本地时区显示。
  function hitAgeText(lastHitAt, rule) {
    if (!lastHitAt) return '从未记录命中（衰减不参与）';
    const t = Date.parse(lastHitAt);
    if (Number.isNaN(t)) return lastHitAt + '（时间格式无法解析，按未命中处理）';
    const days = Math.max(0, (Date.now() - t) / 86400000);
    const half = (rule && rule.decay_half_life_days) || 180;
    const decay = Math.pow(0.5, days / half);
    const when = days < 1
      ? Math.round(days * 24) + ' 小时前'
      : (days < 60 ? Math.round(days) + ' 天前' : (days / 30).toFixed(1) + ' 个月前');
    return when + '（衰减系数 ' + decay.toFixed(3) + '）';
  }

  async function loadValues() {
    const p = new URLSearchParams();
    if (dictEntry) p.set('file', dictEntry);
    p.set('sort', valueSortKey);
    p.set('limit', '50');
    p.set('offset', String(valueOffset));
    if (valueQuery) p.set('query', valueQuery);
    // 多选各用逗号拼一个参数。空数组不发参数（发了 `categories=` 会得到一个空条件）。
    if (valueFilter.category.length) p.set('categories', valueFilter.category.join(','));
    if (valueFilter.tag.length) p.set('tags', valueFilter.tag.join(','));
    if (valueDesc !== null) p.set('desc', valueDesc ? '1' : '0');
    let data;
    try {
      data = await vhk.getJSON('/api/kb/values?' + p.toString());
    } catch (err) {
      if (valueStatus) valueStatus.textContent = '值列表加载失败：' + err.message;
      if (valueRows) {
        vhk.clear(valueRows);
        vhk.emptyRow(valueRows, 9, '值列表加载失败', err.message);
      }
      return;
    }
    valuePage = data;
    valueRule = data.weight_rule || null;
    const rev = vhk.$('kb-value-reverse');
    if (rev) {
      rev.textContent = data.desc ? '从高到低' : '从低到高';
      rev.setAttribute('aria-pressed', data.desc ? 'true' : 'false');
    }
    renderValues();
    renderValueState();
  }

  // categoryPicker 渲染"从封闭词表里勾"的分类选择器。
  //
  // 为什么不是输入框：分类是封闭词表（8 个），自由输入只会产生两种结果——拼错被后端拒绝，
  // 或者拼出一个近义词（`凭据·账号` 少个空格）被当成新词。前者是白跑一趟，后者正是封闭词表
  // 要防的事。勾选让"可选项"和"合法项"变成同一件事。
  //
  // 标签不这样做：标签是开放的，输入即创建才对。
  function categoryPicker(selected) {
    const chosen = new Set(selected || []);
    const wrap = vhk.el('div', 'cat-picker');
    wrap.setAttribute('role', 'group');
    wrap.setAttribute('aria-label', '分类（可多选）');
    const boxes = [];
    for (const name of (valuePage && valuePage.category_options) || []) {
      const row = vhk.el('label', 'cat-pick');
      const box = vhk.el('input', '');
      box.type = 'checkbox';
      box.value = name;
      box.checked = chosen.has(name);
      row.appendChild(box);
      row.appendChild(vhk.el('span', '', name));
      wrap.appendChild(row);
      boxes.push(box);
    }
    return {
      root: wrap,
      values: () => boxes.filter((b) => b.checked).map((b) => b.value),
      set: (list) => {
        const want = new Set(list || []);
        for (const b of boxes) b.checked = want.has(b.value);
      },
    };
  }

  // ------------------------------------------------ 表头漏斗：分类 / 标签筛选
  //
  // 一个漏斗只管**它所在的那一列**。此前这两个筛选是工具栏上的两个下拉，现在挪到表头上：
  // 筛的是哪一列，入口就在哪一列旁边。同一个状态摆两个控件，迟早一个说着另一个的状态。
  //
  // **单选改多选**：数据层一直支持多选（kb.DictFilter.Categories / Tags，导出在用），
  // 只是此前没有入口。勾两个分类 = "任一个是"，这正是漏斗该有的行为。
  const FILTER_KIND = {
    category: { label: '分类', vocab: 'category_options', empty: '库里还没有分类。' },
    tag: { label: '标签', vocab: 'tag_options', empty: '库里还没有标签（标签由编辑词条时输入产生）。' }
  };

  function hasValueFilter() {
    return !!valueQuery || valueFilter.category.length > 0 || valueFilter.tag.length > 0;
  }

  // 选项来自**服务端的全池词表**，不是这一页的值：一页 50 行只带得到它们自己的分类，
  // 用户想筛的分类大概率不在这一页，于是面板看起来"永远只有三个选项"，而库里其实有二十个。
  function filterVocab(kind) {
    const spec = FILTER_KIND[kind];
    const list = valuePage && valuePage[spec.vocab];
    return Array.isArray(list) ? list : [];
  }

  function renderFilterHeaders() {
    for (const btn of document.querySelectorAll('#kb-values-panel .th-filter')) {
      const kind = btn.dataset.filter;
      if (!FILTER_KIND[kind]) continue;
      const chosen = valueFilter[kind] || [];
      const active = chosen.length > 0;
      const th = btn.closest('th');
      if (th) th.classList.toggle('is-filtered', active);
      btn.setAttribute('aria-expanded', active ? 'true' : 'false');
      // 漏斗本身不显示"选了什么"，所以 title 必须写清楚——否则挂了筛选的人只能靠
      // 状态行的"筛选后 N / 全份 M"猜是哪一列在筛。
      btn.title = active
        ? FILTER_KIND[kind].label + '筛选：' + chosen.join('、') + '（点一下修改）'
        : '按' + FILTER_KIND[kind].label + '筛选（可多选）';
    }
  }

  let vocabPopover = null;

  function closeVocabFilter() {
    if (vocabPopover) {
      vocabPopover.remove();
      vocabPopover = null;
    }
    document.removeEventListener('click', onVocabDocClick);
    document.removeEventListener('keydown', onVocabFilterKey);
    renderFilterHeaders();
  }

  // 点面板**里面**不该关闭面板：勾选是连续的，关一次就要重开一次。
  function onVocabDocClick(ev) {
    if (vocabPopover && vocabPopover.contains(ev.target)) return;
    closeVocabFilter();
  }

  function onVocabFilterKey(ev) {
    if (ev.key === 'Escape') closeVocabFilter();
  }

  // renderVocabBody 画（或重画）面板的标题栏与选项列表。
  //
  // **每次状态变了都要重画**，不能只在打开时画一次：
  //   - 「不限」按钮的存在与否取决于"这一列当前有没有筛选"，勾第一个之后它必须出现；
  //   - 勾选态与 valueFilter 必须是同一份真相，一处变了另一处不跟，面板就会显示错的勾。
  // 只重建 head/body 两段，不整块重建面板——整块重建会丢滚动位置。
  function renderVocabBody(box, kind) {
    const spec = FILTER_KIND[kind];
    const vocab = filterVocab(kind);
    const chosen = valueFilter[kind] || [];

    for (const old of box.querySelectorAll('.chip-pop-h, .vocab-pop-body')) old.remove();

    const head = vhk.el('div', 'chip-pop-h');
    head.appendChild(vhk.el('span', '', spec.label + '筛选'));
    if (chosen.length) {
      const clear = vhk.el('button', 'vocab-clear', '不限');
      clear.type = 'button';
      clear.addEventListener('click', (ev) => {
        ev.stopPropagation();
        valueFilter[kind] = [];
        valueOffset = 0;
        renderVocabBody(box, kind);
        renderFilterHeaders();
        loadValues();
      });
      head.appendChild(clear);
    }
    box.appendChild(head);

    const body = vhk.el('div', 'chip-pop-body vocab-pop-body');
    if (!vocab.length) {
      body.appendChild(vhk.el('div', 'msg-note', spec.empty));
    }
    for (const name of vocab) {
      const row = vhk.el('label', 'vocab-row');
      const cb = vhk.el('input', '');
      cb.type = 'checkbox';
      cb.value = name;
      cb.checked = chosen.includes(name);
      cb.addEventListener('change', (ev) => {
        // 勾选不该冒泡到"点外面关闭"的监听上：连勾几个是常态，
        // 每勾一次面板就关掉的话这个功能没法用。
        ev.stopPropagation();
        const cur = new Set(valueFilter[kind] || []);
        if (cb.checked) cur.add(name);
        else cur.delete(name);
        valueFilter[kind] = [...cur];
        valueOffset = 0;
        // 立即生效，面板不关。
        renderVocabBody(box, kind);
        renderFilterHeaders();
        loadValues();
      });
      row.appendChild(cb);
      row.appendChild(vhk.el('span', 'vocab-name', name));
      body.appendChild(row);
    }
    box.appendChild(body);
  }

  function openVocabFilter(kind, anchor) {
    // 再点同一个漏斗 = 收起。
    const wasOpen = !!vocabPopover && vocabPopover.dataset.kind === kind;
    closeVocabFilter();
    if (wasOpen) return;

    const box = vhk.el('div', 'chip-pop vocab-pop');
    box.dataset.kind = kind;

    renderVocabBody(box, kind);
    document.body.appendChild(box);
    vocabPopover = box;
    if (!vhk.placePopover(box, anchor)) {
      closeVocabFilter();
      return;
    }
    renderFilterHeaders();
    // 延到下一轮再挂"点外面关闭"，否则这次点击自己就把它关掉了。
    setTimeout(() => document.addEventListener('click', onVocabDocClick), 0);
    document.addEventListener('keydown', onVocabFilterKey);
  }


  // loadValueDetail 画右栏：这一行值的全部事实 + 双向关联。
  //
  // 右栏与"条目详情"共用同一个抽屉：两者的形状一样（标题 + 字段 + 一段说明），分成两套
  // 只会让打开/关闭、焦点回归、Esc 这些行为各写一遍。
  // mode: 'view' 只看，'edit' 连编辑表单一起出。**不传就沿用当前模式**——记完命中、存完
  // 备注之后要重画同一个弹窗，那时候再传一次模式只会把"编辑中"悄悄变回"只看"。
  async function loadValueDetail(id, mode) {
    if (mode) wordDlgMode = mode;
    if (detailId) detailId.textContent = '值 #' + id;
    if (detailBody) {
      vhk.clear(detailBody);
      detailBody.appendChild(vhk.el('div', 'detail-empty', '加载中…'));
    }
    let data;
    try {
      data = await vhk.getJSON('/api/kb/value?id=' + encodeURIComponent(id));
    } catch (err) {
      if (detailBody) {
        vhk.clear(detailBody);
        detailBody.appendChild(vhk.el('div', 'notice is-error', '这个值读不动：' + err.message));
      }
      return;
    }
    if (detailHead) {
      vhk.clear(detailHead);
      detailHead.appendChild(vhk.el('div', 'detail-title', String(data.value)));
      const bits = ['权重 ' + vWeightText(data.weight)];
      bits.push(data.hint_count > 0 ? '被 ' + data.hint_count + ' 个值文件收录' : '不属于任何值文件');
      detailHead.appendChild(vhk.el('div', 'detail-sub', bits.join(' · ')));
    }
    vhk.clear(detailBody);

    const rule = data.weight_rule || {};
    detailBody.appendChild(vhk.el('div', 'sub-h', '这个值'));
    detailBody.appendChild(vhk.kvGrid([
      ['值', String(data.value)],
      ['算出来的权重', vWeightText(data.weight)],
      ['字典里重复', String(data.hint_count) + ' 次'],
      ['实战命中', String(data.success_count) + ' 次'],
      // 衰减必须是可见的：只显示次数，用户会以为"打中过就永远是那个分"。
      ['最后命中', hitAgeText(data.last_hit_at, rule)],
      ['被几个值文件收录', String(data.hint_count)],
      ['分类', (data.categories || []).length ? data.categories.join('、') : '—'],
      ['标签', (data.tags || []).length ? data.tags.join('、') : '—'],
      ['备注', data.comment || '—'],
      ['权重规则', 'v' + (rule.rule_version || 3) +
        '：收录 10 分封顶（半程 ' + (rule.hint_half || 20) + ' 份）' +
        '，命中 90 分（半程 ' + (rule.success_half || 20) + ' 次）' +
        '，命中项半衰期 ' + (rule.decay_half_life_days || 180) + ' 天']
    ]));

    // 记录一次实战命中。这是权重里那 90 分**唯一的来源**：在它之前 success_count 在产品里
    // 没有任何写入点，所以权重实际只由"被几份文件收录"决定、最高不到 10 分（100 分里的 10）。
    //
    // 每次点都 +1，不做"已命中过就不能再点"的限制：同一个值在两个目标上打中两次是两件事。
    // 复用 kb-edit-row 的样式，不为一个按钮新增一条 CSS。
    detailBody.appendChild(vhk.el('div', 'sub-h', '实战战绩'));
    const hitRow = vhk.el('div', 'kb-edit-row');
    const hitBtn = vhk.el('button', 'btn btn-primary', '记一次命中');
    hitBtn.type = 'button';
    const hitNote = vhk.el('span', 'msg-note', '');
    hitRow.appendChild(hitBtn);
    hitRow.appendChild(hitNote);
    detailBody.appendChild(hitRow);
    hitBtn.addEventListener('click', async () => {
      hitBtn.disabled = true;
      hitNote.textContent = '记录中…';
      try {
        await vhk.postJSON('/api/kb/dict/hit', { value_id: data.id, delta: 1 });
        // 两个都要重拉：列表里的"命中"列与权重列都变了，只刷抽屉会让人以为没生效。
        await loadValues();
        await loadValueDetail(data.id);
      } catch (err) {
        hitNote.textContent = '记录失败：' + err.message;
        hitBtn.disabled = false;
      }
    });

    // 编辑表单只在「编辑」模式出现。查看模式下这几个字段已经在上面那个 kvGrid 里
    // 以只读的形式给过了——两种模式看到的值必须一致，所以它们共用同一个 data。
    if (wordDlgMode === 'edit') {
    // 编辑区：这三个字段原先只有表、没有写入口，页面上永远是空。现在能改。
    detailBody.appendChild(vhk.el('div', 'sub-h', '编辑这个值'));
    const form = vhk.el('div', 'kb-edit');

    const commentRow = vhk.el('label', 'kb-edit-row');
    commentRow.appendChild(vhk.el('span', 'kb-edit-label', '备注'));
    const commentInput = vhk.el('input', 'input');
    commentInput.type = 'text';
    commentInput.maxLength = 500;
    commentInput.value = data.comment || '';
    commentInput.placeholder = '这个值从哪来 / 什么时候用';
    commentRow.appendChild(commentInput);
    form.appendChild(commentRow);

    const catRow = vhk.el('div', 'kb-edit-row');
    catRow.appendChild(vhk.el('span', 'kb-edit-label', '分类'));
    const catInput = categoryPicker(data.categories);
    catRow.appendChild(catInput.root);
    form.appendChild(catRow);

    const tagRow = vhk.el('label', 'kb-edit-row');
    tagRow.appendChild(vhk.el('span', 'kb-edit-label', '标签'));
    const tagInput = vhk.el('input', 'input');
    tagInput.type = 'text';
    tagInput.value = (data.tags || []).join('、');
    tagInput.placeholder = '用顿号或逗号分隔，如：后台路径、敏感信息';
    tagRow.appendChild(tagInput);
    form.appendChild(tagRow);

    const saveRow = vhk.el('div', 'kb-edit-row');
    const saveBtn = vhk.el('button', 'btn btn-primary', '保存');
    saveBtn.type = 'button';
    const editNote = vhk.el('span', 'msg-note', '');
    saveRow.appendChild(saveBtn);
    saveRow.appendChild(editNote);
    form.appendChild(saveRow);
    detailBody.appendChild(form);

    // splitVocab 按顿号/逗号/换行切，去掉空项。中文输入法打出来的都是顿号，只认逗号等于
    // 让一半人写的分类被当成一个长名字。
    const splitVocab = (raw) => String(raw).split(/[、,，\n]/).map((x) => x.trim()).filter(Boolean);

    saveBtn.addEventListener('click', async () => {
      const body = {
        value_id: data.id,
        comment: commentInput.value,
        categories: catInput.values(),
        tags: splitVocab(tagInput.value)
      };
      saveBtn.disabled = true;
      editNote.textContent = '保存中…';
      try {
        await vhk.postJSON('/api/kb/dict/value', body);
        editNote.textContent = '已保存';
        await loadValues();
        await loadValueDetail(data.id);
      } catch (err) {
        editNote.textContent = '保存失败：' + err.message;
        saveBtn.disabled = false;
      }
    });

    }

    const assoc = Array.isArray(data.associations) ? data.associations : [];
    // 来源：这个值从哪几份字典进来、在那份字典第几行、出现几次。
    // 单池之下这是解释 hint_count 的唯一线索（跨字典累加），不显示读者会看不懂那个数。
    const srcList = Array.isArray(data.sources) ? data.sources : [];
    detailBody.appendChild(vhk.el('div', 'sub-h', '来自哪些文件'));
    if (!srcList.length) {
      detailBody.appendChild(vhk.el('div', 'msg-note',
        '这个值不属于任何导入批次（孤儿值）。它可能是手工加的，也可能是某份值文件被删掉了。'));
    } else {
      const ul = vhk.el('ul', 'kb-assoc');
      for (const src of srcList) {
        ul.appendChild(vhk.el('li', '', src.import_path + ' · 第 ' + (src.sort_index + 1) +
            ' 行' + (src.occurrences > 1 ? '，出现 ' + src.occurrences + ' 次' : '')));
      }
      detailBody.appendChild(ul);
    }

    detailBody.appendChild(vhk.el('div', 'sub-h', '关联值（配套值）'));
    if (!assoc.length) {
      detailBody.appendChild(vhk.el('div', 'msg-note',
        '这个值还没有配关联。典型用法：admin 配上 123456，扫描时一组一组地试。'));
    } else {
      const ul = vhk.el('ul', 'kb-assoc');
      for (const a of assoc) {
        const other = a.value_id === data.id ? a.associated_value : a.value;
        const otherId = a.value_id === data.id ? a.associated_id : a.value_id;
        const dir = a.value_id === data.id ? '→' : '←';
        const li = vhk.el('li', 'kb-assoc-row');
        li.appendChild(vhk.el('span', '', dir + ' ' + other + (a.comment ? '（' + a.comment + '）' : '')));
        const del = vhk.el('button', 'btn btn-quiet kb-assoc-del', '解除');
        del.type = 'button';
        del.addEventListener('click', async () => {
          del.disabled = true;
          try {
            await vhk.postJSON('/api/kb/dict/association', {
              value_id: data.id, associated_id: otherId, remove: true
            });
            await loadValueDetail(data.id);
          } catch (err) {
            del.disabled = false;
            vhk.setStatus(valueStatus, '解除关联失败：' + err.message, true);
          }
        });
        li.appendChild(del);
        ul.appendChild(li);
      }
      detailBody.appendChild(ul);
    }

    // 连一个新关联：填**另一个值的 id**。用 id 而不是名字，是因为值可能重复出现在不同字典里，
    // 而"和哪个值配对"必须是确定的某一个。
    // 新增关联：填**值本身**，不填 id。
    //
    // id 是存储细节——页面上只有一处看得到，而且重新导入之后会变。人记住的是 admin。
    // 值不存在时后端会新建一条，而新建的值没有来源文件（统计里算孤儿值），
    // 所以结果要说明白，不能让它悄悄多出一条。
    const linkRow = vhk.el('div', 'kb-edit-row');
    linkRow.appendChild(vhk.el('span', 'kb-edit-label', '关联一个值'));
    const linkInput = vhk.el('input', 'input');
    linkInput.type = 'text';
    linkInput.placeholder = '填值，例如 admin（没有就新建）';
    linkRow.appendChild(linkInput);
    const linkBtn = vhk.el('button', 'btn', '建立关联');
    linkBtn.type = 'button';
    linkBtn.addEventListener('click', async () => {
      const other = String(linkInput.value || '').trim();
      if (!other) {
        vhk.setStatus(valueStatus, '填一个要关联的值，例如 admin', true);
        return;
      }
      if (other === String(data.value)) {
        vhk.setStatus(valueStatus, '不能和一个值自己关联', true);
        return;
      }
      linkBtn.disabled = true;
      try {
        const res = await vhk.postJSON('/api/kb/dict/association', {
          value_id: data.id, associated_value: other
        });
        await loadValueDetail(data.id);
        vhk.setStatus(valueStatus, res && res.created
          ? '已新建「' + other + '」并关联。注意：新建的值没有来源文件，统计里会算作孤儿值。'
          : '已关联到已有的「' + other + '」');
      } catch (err) {
        linkBtn.disabled = false;
        vhk.setStatus(valueStatus, '建立关联失败：' + err.message, true);
      }
    });
    linkRow.appendChild(linkBtn);
    detailBody.appendChild(linkRow);

    if (detailFoot) {
      detailFoot.textContent = '值以数据库为源（kb.db），一份 KB 只有一个值池：'
        + '在这里改的备注 / 分类 / 标签是**全局**的，所有收录这个值的文件都会看到。'
        + '（id ' + data.id + '）';
    }
    // 弹窗的标题与脚注：查看/编辑两种模式要让人一眼知道自己在哪一种里。
    const dlgTitle = vhk.$('kb-word-dlg-title');
    if (dlgTitle) dlgTitle.textContent = wordDlgMode === 'edit' ? '编辑词条' : '词条详情';
    const sideTitle = vhk.$('kb-side-title');
    if (sideTitle) sideTitle.textContent = '值详情';
    if (useWordDlg) openWordDlg();
    else vhk.openDrawer();
  }

  // importValues 走"填表 → 先看一遍 → 确认导入"。
  //
  // 为什么是一张表而不是一步到位：归一化会改变字节（GBK→UTF-8、CRLF→LF），还可能把 2000 条
  // 读成 40 条。"先看一遍"让作者在写库之前看到真实条数与前几个值。写库那一步带
  // expected_values_sha256，预览与写盘之间文件被改过会被拒（不是"写最新的"）。
  //
  // 分类/标签在同一张表里：字典库没有条目，"这批值什么时候用"只能靠它们表达。导完再逐个值
  // 手工打，几千个值是不可能的。
  function openImportModal(trigger) {
    if (document.getElementById('kb-import-modal')) return;
    const file = vhk.el('input', 'input');
    file.id = 'kb-import-file';
    file.type = 'text';
    file.autocomplete = 'off';
    file.placeholder = 'dictionaries/top-common/values.txt';

    // 分类用勾选（封闭词表 8 个），不再自由输入——见 categoryPicker 的注释。
    const cats = categoryPicker(null);
    cats.root.id = 'kb-import-category';

    const tags = vhk.el('input', 'input');
    tags.id = 'kb-import-tag';
    tags.type = 'text';
    tags.autocomplete = 'off';
    tags.placeholder = '可爆破, 常见（逗号分隔，可留空）';

    const previewBox = vhk.el('div', 'msg-note');
    previewBox.id = 'kb-import-preview';

    const field = (labelText, control) => {
      const wrap = vhk.el('label', 'modal-field');
      wrap.appendChild(vhk.el('span', 'modal-field-label', labelText));
      wrap.appendChild(control);
      return wrap;
    };

    // splitList 把"a, b，c"切成 ['a','b','c']。中文逗号也认：用户会按输入法给的样子写。
    const splitList = (raw) => String(raw || '')
      .split(/[,，、]/)
      .map((x) => x.trim())
      .filter((x) => x !== '');

    let previewedHash = '';
    let previewedFile = '';

    const modal = vhk.createModal({
      scrimId: 'kb-import-scrim', dialogId: 'kb-import-modal', titleId: 'kb-import-title',
      title: '导入值文件',
      cancelId: 'kb-import-cancel', primaryId: 'kb-import-do', errorId: 'kb-import-note',
      primaryLabel: '确认导入', busyLabel: '导入中…',
      primaryDisabled: () => file.value.trim() === '' || previewedHash === '',
      initialFocus: file, returnFocus: trigger,
      renderBody(body) {
        body.appendChild(field('值文件（相对知识库目录）*', file));
        body.appendChild(vhk.el('p', 'msg-note',
          '例：dictionaries/top-common/values.txt。路径必须落在知识库目录里面。'));
        const catField = vhk.el('div', 'modal-field');
        catField.appendChild(vhk.el('span', 'modal-field-label', '分类（可多选，可留空）'));
        catField.appendChild(cats.root);
        body.appendChild(catField);
        body.appendChild(vhk.el('p', 'msg-note',
          '这批值「属于什么」：只能从这 8 个里选。分类是封闭词表——它回答"这是什么"，像类型系统；'
          + '要表达"怎么用 / 有什么特别"，用标签。'));
        body.appendChild(field('标签（逗号分隔，可留空）', tags));
        body.appendChild(vhk.el('p', 'msg-note',
          '这批值「怎么用」：可爆破 / 常见 / 敏感。分类回答它是什么，标签回答什么时候拿它出来。'));
        body.appendChild(previewBox);
      },
      onPrimary: async ({ setBusy, setError, finish }) => {
        const rel = file.value.trim();
        if (rel === '') {
          setError('先填值文件路径');
          return;
        }
        if (previewedHash === '' || previewedFile !== rel) {
          setError('先点「看一遍」（文件路径改过之后要重新看）');
          return;
        }
        setBusy(true);
        setError('');
        let result;
        try {
          result = await vhk.postJSON('/api/kb/dict/import', {
            file: rel,
            expected_values_sha256: previewedHash,
            categories: cats.values(),
            tags: splitList(tags.value)
          });
        } catch (err) {
          setBusy(false);
          setError(err.status === 409
            ? '文件在预览之后被改过了，请重新「看一遍」'
            : (err.serverError || err.message));
          return;
        }
        const o = result.outcome || {};
        valueOffset = 0;
        await loadValues();
        vhk.setStatus(valueStatus,
          '导入完成：新增 ' + (o.inserted || 0) + '，删除 ' + (o.removed || 0) +
          '，保留 ' + (o.kept || 0) + (o.no_op ? '（与库里一致，没有改动）' : '') + '。', false);
        renderValueState();
        finish();
      },
    });

    // "看一遍"：纯读，不写库。它把预览结果写进弹窗，并把哈希记下来给"确认导入"用。
    const check = vhk.el('button', 'btn', '先看一遍');
    check.id = 'kb-import-check';
    check.type = 'button';
    const actions = modal.dialog.querySelector('.modal-actions');
    if (actions) actions.insertBefore(check, actions.lastChild);

    const setPreview = (text, isErr) => {
      previewBox.textContent = text;
      previewBox.classList.toggle('is-error', !!isErr);
    };

    check.addEventListener('click', async () => {
      const rel = file.value.trim();
      setPreview('读取中…', false);
      previewedHash = '';
      previewedFile = '';
      let preview;
      try {
        // 分类要一起发：归到路径类的那批值会被去掉前导斜杠，而**值本身变了**。
        // 不带分类的预览会显示一批不会被入库的样子，作者核对的就是错的东西。
        preview = await vhk.postJSON('/api/kb/dict/preview',
          { file: rel, categories: cats.values() });
      } catch (err) {
        setPreview('预览失败：' + (err.serverError || err.message), true);
        modal.refreshPrimary();
        return;
      }
      if (preview.problem) {
        setPreview('这个文件不能导入：' + preview.problem, true);
        modal.refreshPrimary();
        return;
      }
      previewedHash = preview.values_sha256;
      previewedFile = rel;
      const lines = [
        '文件：' + preview.path,
        '编码：' + preview.encoding + '　换行：' + preview.line_terminator +
          (preview.bom_removed ? '（有 BOM，已去掉）' : ''),
        '值：' + preview.values + ' 条　空行：' + preview.blank_lines +
          '　重复值：' + preview.duplicate_lines,
      ];
      if (preview.warning) lines.unshift('⚠ ' + preview.warning, '');
      // 规则改值这件事必须显眼：它是本项目唯一会改值的地方。
      const slash = preview.path_slash || {};
      if (slash.applied && slash.changed > 0) {
        lines.push('', '路径规则：' + slash.changed + ' 个值去掉了前导斜杠'
          + (slash.merged > 0 ? '，另有 ' + slash.merged + ' 组撞成同一个值' : '')
          + '（斜杠属于 URL 模板，不属于词）');
        for (const c of (slash.changes || []).slice(0, 5)) {
          lines.push('  ' + c.from + ' → ' + c.to);
        }
        if ((slash.changes || []).length > 5) {
          lines.push('  …还有 ' + (slash.changed - 5) + ' 条');
        }
      } else if (slash.applied && slash.changed === 0) {
        lines.push('', '路径规则：这批值已经是规范形状（没有前导斜杠）。');
      }
      if (preview.sample && preview.sample.length) {
        lines.push('', '前几个值：');
        for (const v of preview.sample.slice(0, 8)) lines.push('  ' + v);
      }
      setPreview(lines.join('\n'), false);
      modal.refreshPrimary();
    });
    return modal;
  }

  if (vhk.kbShelf() === 'dictionary') {
    let vTimer = null;
    if (valueSearch) {
      valueSearch.addEventListener('input', () => {
        valueQuery = valueSearch.value.trim();
        valueOffset = 0;
        if (vTimer) clearTimeout(vTimer);
        vTimer = setTimeout(loadValues, 180);
      });
    }
    if (valueSort) {
      valueSort.addEventListener('change', () => {
        valueSortKey = valueSort.value;
        // 换排序键时把方向交回给服务端的默认值（权重类倒序、值/原始顺序正序）。
        // 不清掉的话，用户上一次点过"反序"会让新排序键也用反向，看起来像默认方向错了。
        valueDesc = null;
        valueOffset = 0;
        loadValues();
      });
    }
    // 表头按钮。用事件委托而不是逐个 addEventListener：表头是静态的，但委托让"以后再加
    // 一个可排序列"变成只改 HTML 的一件事，不必再回来补一行 JS。
    const valueThead = document.querySelector('#kb-values-panel thead');
    if (valueThead) {
      valueThead.addEventListener('click', (ev) => {
        const btn = ev.target.closest ? ev.target.closest('.th-sort') : null;
        if (!btn || !btn.dataset.sort) return;
        cycleHeaderSort(btn.dataset.sort);
      });
    }

    const reverse = vhk.$('kb-value-reverse');
    if (reverse) {
      reverse.addEventListener('click', () => {
        valueDesc = !(valuePage && valuePage.desc);
        valueOffset = 0;
        loadValues();
      });
    }
    // 表头漏斗：用事件委托，以后再加一个可筛列只改 HTML，不必回来补 JS。
    const valueTheadF = document.querySelector('#kb-values-panel thead');
    if (valueTheadF) {
      valueTheadF.addEventListener('click', (ev) => {
        const btn = ev.target.closest ? ev.target.closest('.th-filter') : null;
        if (!btn || !btn.dataset.filter) return;
        ev.stopPropagation();
        openVocabFilter(btn.dataset.filter, btn);
      });
    }
    const prev = vhk.$('kb-value-prev');
    const next = vhk.$('kb-value-next');
    if (prev) {
      prev.addEventListener('click', () => {
        valueOffset = Math.max(0, valueOffset - 50);
        loadValues();
      });
    }
    if (next) {
      next.addEventListener('click', () => {
        const total = (valuePage && typeof valuePage.total === 'number') ? valuePage.total : 0;
        if (valueOffset + 50 < total) {
          valueOffset += 50;
          loadValues();
        }
      });
    }
    const imp = (vhk.$('kb-value-import') || vhk.$('kb-value-import-top'));
    if (imp) imp.addEventListener('click', () => openImportModal(imp));
  }

  // 顶层挂载：脚本加载时（bootKb 之前）就位。不要覆盖 window.VHK 上已有的成员。
  window.VHK.dict = window.VHK.dict || {};
  window.VHK.dict.bootTools = bootDictTools;
  // syncSelectAll 原来给 app.js 的值表勾选列用；第三刀之后勾选列（renderValues）也搬进来了，
  // 两处调用点都在本文件里，不再需要命名空间。导出保留只是为了不缩小已有契约面。
  window.VHK.dict.syncSelectAll = syncSelectAll;
  // 第三刀的入口：**首屏取数仍在 app.js 的 load() 里**（那是全页唯一的首屏取数点），
  // 它把调用点改成 window.VHK.dict.loadValues()，于是"先摘要、再值表"的顺序与搬之前一致。
  // 其余 12 处引用（11 次直接调用 + 1 次 search 防抖的 setTimeout 回调）都在本文件里，裸调。
  window.VHK.dict.loadValues = loadValues;
  // 第二刀挂出来的两个渲染入口。第三刀之后 renderValues 也在本文件里，app.js 不再调用它们；
  // 保留导出是为了不改变已有契约面（外部没有任何调用者，删掉也不影响行为）。
  window.VHK.dict.chipCell = chipCell;
  window.VHK.dict.openAssocPopover = openAssocPopover;

  window.VHK.registerModule({
    name: 'dict',
    page: 'kb',
    shelf: 'dictionary',
    async setup(ctx) {
      // ctx.vhk 是共享设施（$ / el / getJSON / setStatus ...）。
      // 页签工具面板与勾选/导出状态已在第一刀搬到本文件顶层（挂到 window.VHK.dict）；
      // 标签/关联值弹层在第二刀；**值表整层（渲染 / 排序 / 筛选 / 详情 / 删除 / 导入 / 事件接线）
      // 在第三刀**，也在本文件顶层。新功能请加在本函数里，或在本文件里定义函数后从这里调用。
      void ctx;
    }
  });
})();
