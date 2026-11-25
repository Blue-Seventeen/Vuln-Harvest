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
  window.VHK.registerModule({
    name: 'dict',
    page: 'kb',
    shelf: 'dictionary',
    async setup(ctx) {
      // ctx.vhk 是共享设施（$ / el / getJSON / setStatus ...）。
      // 现在这里还是空的：字典页的旧实现在 app.js 的 bootKb()。
      // 新功能请加在本函数里，或在本文件里定义函数后从这里调用。
      void ctx;
    }
  });
})();

