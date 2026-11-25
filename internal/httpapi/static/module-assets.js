'use strict';
// ===========================================================================
// 模块：资产视图（/p/{id}/recon）
// 所有者：资产模块会话
//
// 层级图本身在 asset-levels.js / asset-levels.css（那是本模块的图形组件，已独立成文件）。
// 本文件是资产页的**页面级**增量：视图切换、卡片墙、明细表等页面行为以后从 app.js 搬到这里。
//
// 规矩（详见 docs/dev/parallel-development.md）：
//   - 只改 module-assets.* 与 asset-levels.*；不改 app.js / app.css / 别的模块文件；
//   - 不启动自己的服务（共享环境见 scripts/dev-env.ps1）；
//   - 只用 window.VHK 暴露的共享设施；
//   - 每次网络请求都要在 try/catch 里，并先看 res.ok；
//   - 只用 textContent 写文本，不许 innerHTML（静态守卫会扫这个文件）。
// ===========================================================================
(function () {
  window.VHK.registerModule({
    name: 'assets',
    page: 'recon',
    async setup(ctx) {
      // ctx.vhk 是共享设施（$ / el / getJSON / setStatus ...）。
      // 资产页的旧实现在 app.js 的 bootRecon()；层级图在 window.AssetLevels。
      void ctx;
    }
  });
})();
