'use strict';
// ===========================================================================
// 模块：流程库（/kb/playbook）
// 所有者：流程模块会话
//
// 规矩（详见 docs/dev/parallel-development.md）：
//   - 只改本文件与 module-playbook.css；不改 app.js / app.css / 别的模块文件；
//   - 不启动自己的服务（共享环境见 scripts/dev-env.ps1）；
//   - 只用 window.VHK 暴露的共享设施；
//   - 每次网络请求都要在 try/catch 里，并先看 res.ok；
//   - 只用 textContent 写文本，不许 innerHTML（静态守卫会扫这个文件）。
//
// 本模块的 setup 在 app.js 的 bootKb() 画完知识中心骨架之后运行。
// 流程库是知识中心的第五个书架：旧实现没有专门的流程界面，所以这里是新界面的落点。
// ===========================================================================
(function () {
  window.VHK.registerModule({
    name: 'playbook',
    page: 'kb',
    shelf: 'playbook',
    async setup(ctx) {
      // ctx.vhk 是共享设施（$ / el / getJSON / setStatus ...）。
      // 先把「概览 / 思路 / 编排」的容器建出来，再按 docs/superpowers/specs/2026-11-25-playbook.md
      // 的刀 0/1 接数据。执行器未落地前，页面上不许出现「运行」按钮。
      void ctx;
    }
  });
})();
