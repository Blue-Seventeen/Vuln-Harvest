# 发布与敏感信息规则

这个仓库会公开。**提交进 git 的东西等于已经公开**——推到远端之后，即使下一次提交删掉了，
它仍然留在历史里，`git log -p` 就能看到。所以"先提交、以后再清理"这条路不存在。

下面每一条都是在**编辑文件之前**要过的判断，不是发布前才想起来做的检查。

---

## 一、绝对不允许进仓库的内容

| 类别 | 具体例子 | 为什么 |
|---|---|---|
| **凭据** | 密码、API Key、Token、Cookie、Session、SSH 私钥、证书私钥、数据库连接串 | 一旦公开即视为已泄漏，必须轮换 |
| **真实目标数据** | 渗透测试的扫描结果、抓包原文、资产清单、客户域名与 IP、漏洞报告正文 | 这可能是**别人的数据**，泄漏后果不由我们承担得起 |
| **客户与人员信息** | 客户名、联系人、邮箱、手机号、内网主机名、内部系统地址 | 同上 |
| **本机与内部路径** | `C:\Users\<名字>\...`、`G:\<内部目录>\...`、内部工具目录、内部日志目录 | 暴露开发者机器布局与内部工作流 |
| **内部资料** | 第三方版权材料、内部讨论稿、设计样稿原文件 | 版权与授权未澄清前不发布 |

**允许**进仓库的"看起来像密钥"的东西：测试夹具里的**假**样本。判据是它必须是明显不可用的
占位（`AKIAIOSFODNN7EXAMPLE` 这类官方示例、`MIIE...` 这种截断的、`example.com` 域名、
`t0ken` 这种。**不能用真实密钥充当测试数据**）。

## 二、提交前的检查（每次都做）

```powershell
# 1. 看这一次到底要提交什么。不看清就不提交。
git status --porcelain=v1
git diff --cached --stat

# 2. 扫这次改动里有没有敏感特征
git diff --cached | Select-String -Pattern `
  'BEGIN [A-Z ]*PRIVATE KEY','ghp_','github_pat_','AKIA[0-9A-Z]{16}','sk-[A-Za-z0-9]{20,}',`
  'xox[baprs]-','(?i)password\s*[:=]','(?i)bearer\s+\S{10,}','[A-Za-z]:\\Users\\'

# 3. 扫全部已跟踪文件（不是只看这次改动）
git grep -n -I -E 'BEGIN [A-Z ]*PRIVATE KEY|ghp_|github_pat_|AKIA[0-9A-Z]{16}' -- .

# 4. 扫全部历史（删掉的东西仍在历史里）
git log --all -p | Select-String -Pattern 'BEGIN [A-Z ]*PRIVATE KEY','ghp_','AKIA[0-9A-Z]{16}'
```

第 4 条会慢，但**只在首次公开、或怀疑曾经提交过密钥时**需要跑一次全量；日常用 1–3 就够。

## 三、发现已经提交了敏感信息怎么办

1. **先假设它已泄漏，立刻轮换**（改密码、吊销 Key、换 Token）。清理历史排在这一步之后。
2. 如果**还没推送**：`git reset` 或 `git commit --amend` 改掉即可，历史没出去。
3. 如果**已经推送**：轮换之后才谈清理历史（`git filter-repo`），并且要知道——任何人在这之前
   克隆过、GitHub 的缓存与 fork 都可能有副本。**清理历史不能替代轮换。**

## 四、本仓库的具体约定

- `.gitignore` 已忽略：`data/`（运行数据与数据库）、`vhk.exe`、`*.db`、`mockups/`（设计样稿）、
  `doc/Hack3rX Fuzz Armory — 字典管理工具/`（第三方材料）、`.superpowers/`（本地工作目录）。<!-- secret-scan: allow —— 本行是在**声明**要忽略它，扫描器不该当成泄漏 -->
- 演示/脚本里的路径一律走参数或环境变量（如 `VHK_DEMO_DATA`），**不写死内部目录**。
- 测试夹具里的密钥样本必须是明显的假值，并且注释里说明它是假的。

## 五、自动化：本仓已接入 pre-commit 扫描

`scripts/secret-scan.mjs` + `.githooks/pre-commit`，在 `git commit` 时扫**暂存区**。

**克隆之后必须跑一次**，否则守卫在你这台机器上根本不存在：

```powershell
pwsh -File scripts/install-hooks.ps1
```

它执行 `git config core.hooksPath .githooks`，装完立刻跑一次全量扫描确认能用。

- 手动全量：`node scripts/secret-scan.mjs --all`
- 手动只扫暂存区：`node scripts/secret-scan.mjs --staged`
- 误报豁免：在命中行或**上一行**写 `secret-scan: allow`，并说明理由
- `node` 不在时钩子**显式失败**（不是静默放行）；确要跳过用 `git commit --no-verify`

为什么不用 gitleaks：本仓最常泄漏的不是云凭据，而是**本机路径与内部目录名**，那些不在
gitleaks 的规则表里。两者不冲突，将来可以叠加。

### 这个守卫自己验证过（故障注入）

| 样本 | 期望 | 实测 |
|---|---|---|
| 真换行的 PEM 私钥正文 | 拦 | ✅ 拦下 |
| `password = ***`（明文口令赋值） | 拦 | ✅ 拦下 |
| `postgres://…口令…@主机/…`（带口令连接串） | 拦 | ✅ 拦下 |
| `C:\Users\<用户名>\work` | 拦 | ✅ 拦下 |
| `ghp_…`（GitHub 令牌） | 拦 | ✅ 拦下 |
| `AKIAIOSFODNN7EXAMPLE`（AWS 官方示例） | 放 | ✅ 放行 |
| 截断的 PEM 头 `-----BEGIN RSA PRIVATE KEY-----\nMIIE...` | 放 | ✅ 放行 |
| `example.com` / `Bearer t0ken` | 放 | ✅ 放行 |
| **真实执行 `git commit`** | 被拦 | ✅ exit 1，未产生提交 |

第一版的私钥规则**永远不可能命中**：扫描器按行匹配，而 PEM 的头与正文天然分属两行，
`\n` 从不出现在单行里。规则写得再对，只要跑不到就是零——这是故障注入发现的，不是读代码
发现的。
