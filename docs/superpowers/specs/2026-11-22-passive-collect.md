# 被动收集（Passive Collection）规格

> 状态：**已开工**。2026-11-22。
>
> 本文是 `/p/{id}/overview` 的「功能模块」区与被动代理的规格。链路与证书三个前置事实是
> **实测**得来的（2026-11-21 23:46–00:23，日志在 `G:\Hack3rX-Harness\tmp\vhk-probe\`），
> 不是推断。

---

## 0. 已确认的决策

| # | 决策 | 依据 |
|---|---|---|
| P1 | VHK **自带** MITM 代理，不依赖 Yakit/BP 解密 | 用户 2026-11-21 选 A |
| P2 | 监听默认只绑 `127.0.0.1`；可开"允许局域网"，开时红字警告端口无鉴权 | Q2 默认值，用户未反对 |
| P3 | 入库后**默认自动跑内置分析器**（纯本地扫描，不发包），可关 | Q3 默认值 |
| P4 | 同一时刻**只有一个**监听器，绑到开启时所在的项目 | Q5 默认值 |
| P5 | 证书：检测 / 一键安装 / 一键卸载；只删 Subject 含 `Vuln-Harvest` 的证书 | 用户 2026-11-21 明确要求 |

### 0.1 三个实测事实（决定了实现形状）

| 事实 | 证据 | 后果 |
|---|---|---|
| Yakit 对 `http://` 目标发明文 absolute-form | `GET http://clients2.google.com/… HTTP/1.1` | 明文路径零证书即可入库 |
| Yakit 对 `https://` 目标先 `CONNECT` 再 TLS | `CONNECT baidu.com:443` → `0x16 03 01`（SNI=baidu.com） | 必须 MITM，不能透传 |
| **Yakit 不校验上游证书** | 用一张不存在的假 CA 握手 14 次全成功，且握手后都发了 HTTP | 链路 2 **不需要**给 Yakit 装证书 |

另外两个实现约束来自同一批日志：

- `CONNECT` 到 **80** 端口时隧道里是**明文**（`CONNECT clients2.google.com:80` 后跟明文 GET）→
  隧道内必须**嗅探首字节**（`0x16` = TLS，字母 = 明文），不能按端口猜。
- 有一批连接**不带 CONNECT 直接发 TLS**（SNI 是真实目标）→ 也要按 TLS 目标处理。
- 客户端的 ALPN 同时提供 `h2` 与 `http/1.1` → 我们**只声明 `http/1.1`**，否则协商出 h2 后帧层解不开。

---

## 1. 不变式（每条都有可执行检查）

| # | 不变式 | 检查 |
|---|---|---|
| I-C1 | 被动抓到的每一条请求都经 `pipeline.Ingest` 入库，**不新增第二条写路径** | `internal/httpapi/reads_test.go` 的写侧名单包含 `internal/collect/proxy.go`；采集只调 `Sink.Capture` → `pipeline.Ingest` |
| I-C2 | 代理**只监听回环地址**，除非显式开启局域网 | 单测：`Start` 收到 `0.0.0.0` 时返回明确错误；UI 开关单独确认 |
| I-C3 | 请求与响应**逐字节**入库（响应走 `_b64` 通道） | 单测：带非 UTF-8 字节的响应体入库后与原始字节相同 |
| I-C4 | 停止/重启后**不留监听端口**、不留半写事务 | 单测：`Start`→`Stop`→`Start` 三次后端口可再次绑定；入库失败时该连接不写库 |
| I-C5 | 目标证书**不校验**（渗透目标常自签/过期），且这一条写在界面上 | 代码里 `InsecureSkipVerify: true` 带注释；页面卡片上有说明 |
| I-C6 | 抓不到 / 解码不了的东西**显式计数**，不静默丢 | 状态里返回 `errors` 计数与最近一条错误原因 |

---

## 2. 失败路径表

| 场景 | 用户可见 | 内部处理 | 验证方式 |
|---|---|---|---|
| 端口被占用 | 卡片变红，写"端口 8090 被占用：<系统原文>" | 启动失败即回滚，不留 goroutine | 先占端口再 Start |
| 未指定项目 / 项目已删 | 409 + "项目不存在" | 不启动 | 删项目后 Start |
| 目标不可达 | 该条请求不出现在记录里，`errors++`，卡片显示最近原因 | 连接超时 10s，显式错误 | 指向 127.0.0.1:1 |
| 目标是证书固定的站 | MITM 失败，`errors++` 并记录 SNI | 不重试、不降级为透传（降级会让人以为抓到了） | 不主动造，文档写明 |
| 客户端发来非 HTTP 非 TLS 字节 | 记录一条"无法识别"的计数 | 关闭该连接 | 手发 `\x00` |
| 库写失败（磁盘满/锁） | 卡片显示写入错误计数与原文 | 该请求不入库，连接照常返回给客户端 | 只读库 |
| CA 生成失败 | 卡片显示原因，代理**不启动**（没有证书无法 MITM） | 不降级为明文-only | 只读数据目录 |

---

## 3. 接口契约

### 3.1 `GET /api/collect/status`

```json
{
  "running": true,
  "listen": "127.0.0.1:8090",
  "project_id": 1,
  "project_name": "默认项目",
  "started_at": "2026-11-22T10:20:00+08:00",
  "stats": {"seen": 128, "stored": 126, "merged": 37, "errors": 2, "last_error": "…", "last_at": "…"},
  "ca": {"present": true, "fingerprint_sha1": "…", "subject": "CN=Vuln-Harvest Local CA", "installed_user": true, "installed_machine": false, "install_state": "installed|missing|unknown", "path": "<data>/ca/ca.crt"},
  "lan": false
}
```

`install_state` 是**三态**：注册表与证书存储枚举一致才给 `installed`/`missing`，不一致给 `unknown`
（`certutil -store` 的退出码恒为 0，实测过，不能用作判据）。

### 3.2 写接口

| 方法 | 路径 | 作用 | 失败码 |
|---|---|---|---|
| POST | `/api/collect/start` | `{project_id, addr?, lan?}` 启动 | 409 已在跑 / 404 项目不存在 / 422 地址非法 |
| POST | `/api/collect/stop` | 停止 | 409 没在跑 |
| POST | `/api/collect/ca/install` | 装当前用户根存储 | 500 + `certutil` 原文 |
| POST | `/api/collect/ca/uninstall` | 按指纹精确删 | 404 没装 / 500 + 原文 |
| GET | `/api/collect/ca.crt` | 下载证书（`application/x-x509-ca-cert`） | 404 未生成 |

### 3.3 入库形状

`pipeline.IngestInput{Raw: <=请求原始字节>, RespStatus, RespHeadersB64, RespBodyB64, ProjectID, Source: "proxy"}`。
`source` 用 `proxy`（不是 `import`），报告里能看出这条是哪来的。

---

## 4. 验收标准

| # | 结论 | 怎么验 | 判据 |
|---|---|---|---|
| A1 | 界面能开启被动收集 | 概览页点「开启」 | 卡片显示地址与运行状态，`/api/collect/status` 的 `running=true` |
| A2 | Yakit 指过来能抓到 | Yakit 下游代理填 `127.0.0.1:8090`，访问一个 http 站 | 请求记录页出现 1 条 `source=proxy` |
| A3 | HTTPS 也能抓到 | 同上访问 https 站 | 记录里有该站 URL，响应体非空 |
| A4 | 重复请求按 C2 合并 | 同一请求打两次 | 第二次 `merged=true`，记录数不增 |
| A5 | 停止后端口释放 | 停止后 `netstat` 查端口 | 端口不再 LISTEN |
| A6 | 证书能检测/装/卸 | 点安装→刷新→显示已安装→点卸载→显示未安装 | 三态正确，且卸载后注册表键消失 |
| A7 | 门禁全绿 | `go test ./... -count=1` + `scripts/ui-audit` | 0 失败 / 0 违规 |

---

## 5. 不做什么（明确排除）

- 不做主动扫描/发包（代理只转发**客户端已经决定要发**的请求）
- 不做 SOCKS5（只做 HTTP 代理语义；SOCKS 是另一个协议族）
- 不做 WebSocket 帧级解析（升级请求按普通请求记录，之后透传）
- 不做 h2 服务端（ALPN 只给 `http/1.1`）
- 不做脚本执行、不做流量改写（只读观察者）
- 不自动给**浏览器/手机**装证书（只能用户点按钮）
