/* ============================================================================
   ui-audit-probe.js —— scripts/ui-audit.mjs 注入到页面里的那一半。
   ----------------------------------------------------------------------------
   这个文件不是独立程序：ui-audit.mjs 把它整段读出来，在 CDP 的 Runtime.evaluate
   里拼上一句 __vhkAudit(opts) 执行，返回一个纯 JSON 对象。

   它只做测量，不修任何东西，也不知道"什么样的界面是对的"——阈值、豁免名单全部
   由调用方通过 opts 传进来，这样脚本改阈值时不需要动这个文件。

   量四件事（每一项都对应 scripts/README.md 里的一条验收）：
     1. 对比度：WCAG 2.1 AA 的 4.5:1（大字号 3:1）；
     2. 截断：overflow:hidden / text-overflow:ellipsis 把文字切掉了；
     3. 左边缘对齐：main 的内容左边缘、标题、面板、表格必须落在同一条 x 上；
     4. 页面级横向滚动；外加 reduced-motion 规则与字号下限的信息。

   两条**刻意的豁免**，都在报告里写明，不许再悄悄加：
     - 渐变字（background-clip:text + color:transparent）：浏览器算出来的 color 是
       transparent，量不出"字面上的渐变"，强行量只会得到 1.04 这种假阳性。
       这属于"测不了"，不属于"不合格"，所以跳过并计入 skippedGradientText。
     - 视觉隐藏元素（rect ≤ 2×2，即 .sr-only 那一类）：它们本来就不显示，也不存在
       可读性问题；把它们算成违规只会逼人删掉无障碍标签。
   ========================================================================== */

globalThis.__vhkAudit = function (opts) {
  'use strict';

  var CFG = opts || {};
  var MIN_FONT = typeof CFG.minFontSize === 'number' ? CFG.minFontSize : 11;
  var ALIGN_EPS = typeof CFG.alignEpsilon === 'number' ? CFG.alignEpsilon : 0.5;
  var HIDDEN_MAX = 2; // rect 宽或高 ≤ 2px 视为视觉隐藏（.sr-only 的 1×1 就在这里）
  var ROOT_SURFACE = [7, 6, 16]; // body 的实色底 #070610，用作没有背景色时的后备

  // ---------------------------------------------------------------- 颜色工具

  // parseColor 认 rgb()/rgba() 与 color(srgb r g b / a) 两种序列化形态。
  // Chromium 对色板变量求值后返回的是前一种；后者出现在 color-mix() 之类新语法上，
  // 认不出来时返回 null（调用方按"没声明背景"处理，不猜）。
  function parseColor(str) {
    if (!str) return null;
    var s = String(str).trim();
    var m = /^rgba?\(([^)]*)\)$/i.exec(s);
    if (m) {
      var parts = m[1].split(/[\s,/]+/).filter(function (x) { return x !== ''; });
      if (parts.length < 3) return null;
      var r = parseFloat(parts[0]), g = parseFloat(parts[1]), b = parseFloat(parts[2]);
      var a = parts.length > 3 ? parseFloat(parts[3]) : 1;
      if (isNaN(r) || isNaN(g) || isNaN(b)) return null;
      return [r, g, b, isNaN(a) ? 1 : a];
    }
    m = /^color\(srgb\s+([^)]*)\)$/i.exec(s);
    if (m) {
      var p2 = m[1].split(/[\s,/]+/).filter(function (x) { return x !== ''; });
      if (p2.length < 3) return null;
      return [parseFloat(p2[0]) * 255, parseFloat(p2[1]) * 255, parseFloat(p2[2]) * 255,
        p2.length > 3 ? parseFloat(p2[3]) : 1];
    }
    return null;
  }

  // 相对亮度：WCAG 2.1 的定义（sRGB 分量反伽马后加权求和）。
  function relLum(rgb) {
    var a = [rgb[0], rgb[1], rgb[2]].map(function (v) {
      v = v / 255;
      return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
    });
    return 0.2126 * a[0] + 0.7152 * a[1] + 0.0722 * a[2];
  }

  function contrast(a, b) {
    var la = relLum(a), lb = relLum(b);
    var hi = Math.max(la, lb), lo = Math.min(la, lb);
    return (hi + 0.05) / (lo + 0.05);
  }

  // backdropOf 把元素身后所有 background-color 按 alpha 合成，得到字真正压在上面的那个色。
  // 只合成 background-color：background-image（渐变、噪点）测不出来，见文件头的说明。
  function backdropOf(el) {
    var layers = [];
    var node = el;
    while (node && node.nodeType === 1) {
      var cs = getComputedStyle(node);
      var c = parseColor(cs.backgroundColor);
      if (c && c[3] > 0) {
        layers.push(c);
        if (c[3] >= 0.999) break;
      }
      node = node.parentElement;
    }
    var out = ROOT_SURFACE.slice();
    for (var i = layers.length - 1; i >= 0; i--) {
      var L = layers[i], a = L[3];
      out = [
        L[0] * a + out[0] * (1 - a),
        L[1] * a + out[1] * (1 - a),
        L[2] * a + out[2] * (1 - a)
      ];
    }
    return out;
  }

  function rgbStr(c) {
    return 'rgb(' + Math.round(c[0]) + ', ' + Math.round(c[1]) + ', ' + Math.round(c[2]) + ')';
  }

  // ---------------------------------------------------------------- DOM 工具

  function cssPath(el) {
    if (!el || el.nodeType !== 1) return '';
    var parts = [];
    var node = el;
    for (var depth = 0; node && node.nodeType === 1 && depth < 4; depth++) {
      var tag = node.tagName.toLowerCase();
      var id = node.getAttribute && node.getAttribute('id');
      var cls = (node.className && typeof node.className === 'string')
        ? node.className.trim().split(/\s+/).filter(Boolean).slice(0, 3)
        : [];
      var piece = tag + (id ? '#' + id : '') + (cls.length ? '.' + cls.join('.') : '');
      parts.unshift(piece);
      if (id) break; // id 已经唯一，不再往上叠
      node = node.parentElement;
    }
    return parts.join(' > ');
  }

  // directText 取元素自己（不含子元素）的文本：只有它才真正由这个元素的 color 绘制。
  function directText(el) {
    var out = '';
    for (var i = 0; i < el.childNodes.length; i++) {
      var n = el.childNodes[i];
      if (n.nodeType === 3) out += n.nodeValue;
    }
    return out.replace(/\s+/g, ' ').trim();
  }

  function isRendered(el, cs, rect) {
    if (!rect) rect = el.getBoundingClientRect();
    if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') return false;
    if (parseFloat(cs.opacity || '1') === 0) return false;
    if (rect.width <= HIDDEN_MAX || rect.height <= HIDDEN_MAX) return false;
    return true;
  }

  // isGradientText：background-clip:text 的元素，字面由背景渐变绘制，color 是透明的。
  // 这一类量不出真实对比度（见文件头）。
  function isGradientText(cs) {
    var clip = cs.webkitBackgroundClip || cs.backgroundClip || '';
    if (clip === 'text') return true;
    var fill = cs.webkitTextFillColor;
    if (fill && /transparent|rgba\(0, 0, 0, 0\)/.test(fill)) return true;
    var c = parseColor(cs.color);
    return !!c && c[3] === 0;
  }

  // SVG <text> 用 fill 上色，不用 color；用 color 量它会量到继承来的无关颜色。
  function isSvgText(el) {
    return el.tagName && el.tagName.toLowerCase() === 'text' && !!el.ownerSVGElement;
  }

  function paintColor(el, cs) {
    if (isSvgText(el)) {
      var f = parseColor(cs.fill);
      if (f) return f;
    }
    return parseColor(cs.color);
  }

  var all = document.querySelectorAll('*');
  var violations = [];
  var skippedGradientText = [];
  var hiddenSkipped = 0;
  var checked = 0;
  var fontTooSmall = [];
  var fontSizes = [];

  // ------------------------------------------------------------ 1. 对比度 / 字号

  for (var i = 0; i < all.length; i++) {
    var el = all[i];
    if (el.tagName === 'SCRIPT' || el.tagName === 'STYLE' || el.tagName === 'TITLE') continue;

    var text = directText(el);
    if (!text) continue;

    var cs = getComputedStyle(el);
    var rect = el.getBoundingClientRect();
    if (!isRendered(el, cs, rect)) { hiddenSkipped++; continue; }

    if (isGradientText(cs)) {
      if (skippedGradientText.length < 20) {
        skippedGradientText.push({ selector: cssPath(el), text: text.slice(0, 40), why: 'background-clip:text（渐变字），亮度由背景渐变决定，量不出' });
      }
      continue;
    }

    var fg = paintColor(el, cs);
    if (!fg) continue;
    var bg = backdropOf(el);
    var cr = contrast(fg, bg);

    // 大字号放宽到 3:1：WCAG 的"large scale"是 ≥24px，或 ≥18.66px 且粗体（700+）。
    // SVG 文字的 CSS 字号会被 viewBox 缩放，用实际渲染高度更诚实。
    var size = isSvgText(el) ? Math.max(rect.height, 1) : parseFloat(cs.fontSize) || 0;
    var weight = parseInt(cs.fontWeight, 10) || 400;
    var large = size >= 24 || (size >= 18.66 && weight >= 700);
    var need = large ? 3 : 4.5;

    checked++;
    if (!isSvgText(el)) fontSizes.push(size);

    if (cr + 1e-9 < need) {
      violations.push({
        type: 'contrast',
        selector: cssPath(el),
        text: text.slice(0, 48),
        ratio: Math.round(cr * 100) / 100,
        need: need,
        fontSize: Math.round(size * 10) / 10,
        fontWeight: weight,
        color: rgbStr(fg),
        backdrop: rgbStr(bg),
        why: (large ? '大字号' : '正文') + '需 ' + need + ':1'
      });
    }

    if (!isSvgText(el) && size > 0 && size + 1e-9 < MIN_FONT) {
      fontTooSmall.push({
        selector: cssPath(el),
        text: text.slice(0, 40),
        fontSize: Math.round(size * 10) / 10
      });
    }
  }

  // ------------------------------------------------------------ 2. 截断 / 溢出

  var clipped = [];
  for (var j = 0; j < all.length; j++) {
    var cel = all[j];
    if (cel === document.documentElement || cel === document.body) continue;
    var ccs = getComputedStyle(cel);
    var crect = cel.getBoundingClientRect();
    if (!isRendered(cel, ccs, crect)) continue;

    var clips = (ccs.overflowX === 'hidden' || ccs.textOverflow === 'ellipsis');
    if (!clips) continue;
    if (!(cel.clientWidth > 0)) continue;
    if (cel.scrollWidth <= cel.clientWidth + 2) continue;

    // 截断本身不是错，**没有解释的**截断才是错：设计里"可以缩的列"必须同时挂 title，
    // 否则用户看不到被切掉的那半句（见 app.css .ellipsis 的注释）。
    var explained = !!(cel.getAttribute('title') || cel.getAttribute('aria-label') ||
      cel.closest('[title]'));
    if (explained) continue;

    clipped.push({
      type: 'clipping',
      selector: cssPath(cel),
      text: directText(cel).slice(0, 40) || String(cel.textContent || '').trim().slice(0, 40),
      scrollWidth: cel.scrollWidth,
      clientWidth: cel.clientWidth,
      why: '文字被切掉了，且元素没有 title / aria-label 解释切掉的部分'
    });
  }
  for (var c = 0; c < clipped.length; c++) violations.push(clipped[c]);

  // ------------------------------------------------------------ 3. 左边缘对齐

  var landmarkSelectors = [
    'main h1',
    'main > section:first-of-type > .sec-h',
    'main > .hero',
    'main > .tl',
    'main > .net',
    'main > .matrix',
    'main > .tablewrap',
    'main table',
    'main > details.panel',
    'main > .panel',
    'main > .boundary',
    'main > .empty-state',
    'main > .report-shell',
    'main > .statusline'
  ];
  var landmarks = {};
  var seen = [];
  var main = document.querySelector('main');
  var values = [];
  if (main) {
    var mcs = getComputedStyle(main);
    var mrect = main.getBoundingClientRect();
    var contentLeft = mrect.left + (parseFloat(mcs.borderLeftWidth) || 0) + (parseFloat(mcs.paddingLeft) || 0);
    landmarks['main:content-left'] = Math.round(contentLeft * 100) / 100;
    values.push({ sel: 'main:content-left', left: contentLeft });
  }
  for (var k = 0; k < landmarkSelectors.length; k++) {
    var node = document.querySelector(landmarkSelectors[k]);
    if (!node) continue;
    if (seen.indexOf(node) >= 0) continue;
    /* 跳过**没渲染**的元素。
     *
     * querySelector 取的是 DOM 里第一个匹配，而页面上可能有藏着的那一个：字典书架把条目表
     * 藏起来之后，`main table` 取到的就是它——一个 hidden 元素的 rect 是 0x0，于是量出
     * "main table 左边缘 0px"，报一次假的不对齐。量一个看不见的东西没有意义。 */
    var nr = node.getBoundingClientRect();
    if (nr.width === 0 && nr.height === 0) continue;
    if (getComputedStyle(node).visibility === 'hidden') continue;
    /* 落在多列网格（.cols）里的元素不算页级对齐基准：它按定义只占一列，左边缘不可能等于
     * 内容左边缘。字典库的导入队列表就是这样——它是右栏那张卡里的表，按定稿的版式就该
     * 在右半边，量的结果必然是"错位"。 */
    if (node.closest && node.closest('.cols')) continue;
    seen.push(node);
    var l = nr.left;
    var key = landmarkSelectors[k];
    landmarks[key] = Math.round(l * 100) / 100;
    values.push({ sel: key, left: l });
  }
  var align = { landmarks: landmarks, spread: 0, violation: null };
  if (values.length > 1) {
    var min = values[0], max = values[0];
    for (var v = 1; v < values.length; v++) {
      if (values[v].left < min.left) min = values[v];
      if (values[v].left > max.left) max = values[v];
    }
    align.spread = Math.round((max.left - min.left) * 100) / 100;
    align.min = { sel: min.sel, left: Math.round(min.left * 100) / 100 };
    align.max = { sel: max.sel, left: Math.round(max.left * 100) / 100 };
    if (max.left - min.left > ALIGN_EPS) {
      align.violation = {
        type: 'alignment',
        selector: max.sel + ' vs ' + min.sel,
        text: min.sel + ' 左边缘 ' + Math.round(min.left * 100) / 100 + 'px，' + max.sel + ' 左边缘 ' + Math.round(max.left * 100) / 100 + 'px',
        spread: align.spread,
        why: '必须落在同一条 x 上（容差 ' + ALIGN_EPS + 'px）'
      };
      violations.push(align.violation);
    }
  }

  // 左右边距相等：main 的内容区到它自己边框盒的左右距离必须一样。
  // 用 padding+border 量，不去找"最宽的子元素"——那量出来的永远是 0/0（子元素本来就铺满
  // 内容区），等于没测。
  var symmetry = null;
  if (main) {
    var mcs2 = getComputedStyle(main);
    var padL = (parseFloat(mcs2.borderLeftWidth) || 0) + (parseFloat(mcs2.paddingLeft) || 0);
    var padR = (parseFloat(mcs2.borderRightWidth) || 0) + (parseFloat(mcs2.paddingRight) || 0);
    symmetry = {
      element: cssPath(main),
      leftInset: Math.round(padL * 100) / 100,
      rightInset: Math.round(padR * 100) / 100
    };
    if (Math.abs(padL - padR) > ALIGN_EPS) {
      violations.push({
        type: 'alignment',
        selector: cssPath(main),
        text: '左侧留白 ' + symmetry.leftInset + 'px，右侧留白 ' + symmetry.rightInset + 'px',
        why: '左右边距必须相等（容差 ' + ALIGN_EPS + 'px）'
      });
    }
  }

  // ------------------------------------------------------------ 4. 横向滚动 / reduced-motion

  var hscroll = {
    docScrollWidth: document.documentElement.scrollWidth,
    bodyScrollWidth: document.body ? document.body.scrollWidth : 0,
    innerWidth: window.innerWidth,
    clientWidth: document.documentElement.clientWidth
  };
  if (hscroll.docScrollWidth > hscroll.innerWidth + ALIGN_EPS) {
    violations.push({
      type: 'horizontal-scroll',
      selector: 'documentElement',
      text: '文档宽 ' + hscroll.docScrollWidth + 'px > 视口 ' + hscroll.innerWidth + 'px',
      why: '页面级不允许横向滚动（面板内部滚动是允许的）'
    });
  }

  function scanReducedMotion(rules, hit) {
    for (var r = 0; r < rules.length; r++) {
      var rule = rules[r];
      var cond = rule.conditionText || '';
      if (rule.cssRules && cond && /prefers-reduced-motion/i.test(cond)) hit.push(cond);
      if (rule.cssRules && rule.cssRules.length) scanReducedMotion(rule.cssRules, hit);
    }
  }
  var mediaQueries = [];
  var sheets = document.styleSheets || [];
  for (var s = 0; s < sheets.length; s++) {
    try {
      scanReducedMotion(sheets[s].cssRules || [], mediaQueries);
    } catch (e) {
      /* 跨域样式表读不到 cssRules：静默跳过，存在性检查会在下文报"没找到"。 */
    }
  }
  var motion = { mediaQueries: mediaQueries };

  // 只有在调用方已经把 prefers-reduced-motion 模拟成 reduce 时才做这一步：
  // 断言"降级之后确实没有动画在跑"，否则 @media 块只是写在纸上。
  if (CFG.motionEmulated) {
    var stillAnimating = [];
    for (var a = 0; a < all.length; a++) {
      var ael = all[a];
      var acs = getComputedStyle(ael);
      var anim = acs.animationName;
      var tprop = acs.transitionProperty;
      var tdur = acs.transitionDuration;
      var hasAnim = anim && anim !== 'none';
      var hasTrans = tprop && tprop !== 'none' && tdur && !/^0s(, 0s)*$/.test(tdur);
      if (hasAnim || hasTrans) {
        if (stillAnimating.length < 10) {
          stillAnimating.push({ selector: cssPath(ael), animationName: anim, transitionProperty: tprop, transitionDuration: tdur });
        }
      }
    }
    motion.stillAnimating = stillAnimating;
    motion.violation = stillAnimating.length > 0 ? {
      type: 'reduced-motion',
      selector: stillAnimating[0].selector,
      text: stillAnimating.length + ' 个元素在 prefers-reduced-motion: reduce 下仍在动画/过渡',
      why: '降级媒体查询必须真的关掉动画'
    } : null;
    if (motion.violation) violations.push(motion.violation);
  }

  // prefers-reduced-motion 的存在性：一条都没有 = 违规（这是"支持降级"的机械证据）。
  if (mediaQueries.length === 0) {
    violations.push({
      type: 'reduced-motion',
      selector: 'document.styleSheets',
      text: '样式表里没有任何 prefers-reduced-motion 媒体查询',
      why: '必须声明动效降级'
    });
  }

  // ------------------------------------------------------------ 5. 字号下限（信息 + 违规）

  for (var f = 0; f < fontTooSmall.length; f++) {
    violations.push({
      type: 'font-size',
      selector: fontTooSmall[f].selector,
      text: fontTooSmall[f].text,
      fontSize: fontTooSmall[f].fontSize,
      why: '文字不得小于 ' + MIN_FONT + 'px（9.5px 起的小字既难读，也逼着人去压暗颜色）'
    });
  }

  var minFont = fontSizes.length ? Math.min.apply(null, fontSizes) : null;

  return {
    url: location.pathname + location.search,
    title: document.title,
    checkedTextElements: checked,
    hiddenSkipped: hiddenSkipped,
    skippedGradientText: skippedGradientText,
    minFontSize: minFont ? Math.round(minFont * 10) / 10 : null,
    alignment: align,
    paddingSymmetry: symmetry,
    horizontalScroll: hscroll,
    reducedMotion: motion,
    violations: violations,
    counts: {
      contrast: violations.filter(function (x) { return x.type === 'contrast'; }).length,
      clipping: violations.filter(function (x) { return x.type === 'clipping'; }).length,
      alignment: violations.filter(function (x) { return x.type === 'alignment'; }).length,
      horizontalScroll: violations.filter(function (x) { return x.type === 'horizontal-scroll'; }).length,
      reducedMotion: violations.filter(function (x) { return x.type === 'reduced-motion'; }).length,
      fontSize: violations.filter(function (x) { return x.type === 'font-size'; }).length,
      total: violations.length
    }
  };
};
