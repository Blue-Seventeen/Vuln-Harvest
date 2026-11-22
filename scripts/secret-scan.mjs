// 提交前敏感信息扫描。默认扫**暂存区**（pre-commit 用），也能扫全量已跟踪文件。
//
// 用法：
//   node scripts/secret-scan.mjs            扫暂存区（已 git add 的内容）
//   node scripts/secret-scan.mjs --all      扫全部已跟踪文件
//
// 为什么自己写而不直接上 gitleaks：本仓最常泄漏的不是云凭据，而是**本机路径与内部目录**
// （`G:\内部目录`、`.superpowers`），那些 gitleaks 的规则表不管。真要接 gitleaks 也可以，
// 两者不冲突——但"要装个二进制才生效"的守卫，在没装的人那里等于没有。
//
// 判据是"这条字符串能不能直接拿去用"。测试夹具里的假样本（AWS 官方示例键、截断的 PEM 头、
// example.com）必须放过，否则守卫会因为一堆假阳性被关掉——那比没有守卫更坏。

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const args = new Set(process.argv.slice(2));
const scanAll = args.has('--all');

const RULES = [
  {
    id: 'private-key-body',
    // 光有 PEM 头不算：测试夹具里到处是截断的假头。要求后面真跟着一段 base64。
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{60,}/,
    why: '私钥正文',
    // 这条必须跨行匹配：PEM 的头和第 2 行正文天然不在同一行。按行扫描的话它**永远**不会命中
    // ——我第一版就是这样，反向验证时才发现这条规则是死的。
    crossLine: true,
  },
  { id: 'github-token', re: /ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}/, why: 'GitHub 令牌' },
  // AWS 文档里的示例键必须放过，否则每次都会撞上一次假阳性。
  { id: 'aws-key', re: /AKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}/, why: 'AWS Access Key' },
  { id: 'slack-token', re: /xox[baprs]-[A-Za-z0-9-]{10,}/, why: 'Slack 令牌' },
  { id: 'sk-token', re: /\bsk-[A-Za-z0-9]{32,}/, why: '模型服务密钥' },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}/, why: 'JWT' },
  {
    id: 'inline-credential',
    re: /\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key)\b\s*[:=]\s*["'][^"'\s]{6,}["']/i,
    why: '明文口令/密钥',
  },
  { id: 'bearer-token', re: /bearer\s+[A-Za-z0-9._-]{20,}/i, why: 'Bearer 令牌' },
  {
    id: 'connection-string',
    re: /\b(mongodb|postgres(?:ql)?|mysql|redis|amqp):\/\/[^\s"'@/]+:[^\s"'@]+@/i,
    why: '带口令的连接串',
  },
  // 下面两类是这个仓库真正容易漏的：本机路径与内部目录名。
  {
    id: 'user-home-path',
    re: /[A-Za-z]:\\{1,2}Users\\{1,2}[A-Za-z0-9_.-]{2,}|\/home\/[a-z0-9_-]{2,}\/|\/Users\/[A-Za-z0-9_.-]{2,}\//,
    why: '本机用户目录',
  },
  // secret-scan: allow —— 下面这条规则的字面量必须包含要匹配的串，不是泄漏（自指豁免）
  { id: 'internal-path', re: /Hack3rX-Harness|\.superpowers[\\/]/, why: '内部工作目录' },
];

// 允许的假样本。每一条都要能说清"为什么它不可用"。
const ALLOW = [
  /AKIAIOSFODNN7EXAMPLE/, // AWS 文档里的示例键
  /\bexample\.(com|test|org)\b/,
  /\bt0ken\b/,
];
// 行内豁免：这一行或上一行写了 secret-scan: allow，就跳过这一行。
const LINE_ALLOW = /secret-scan:\s*allow/;

// 明显不是文本的文件不扫：扫描器不该去猜二进制。
const SKIP_EXT = /\.(png|jpg|jpeg|gif|webp|ico|pdf|zip|gz|7z|exe|dll|so|dylib|db|sqlite|woff2?|ttf|mp4)$/i;

function git(...a) {
  return execFileSync('git', a, { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
}

function listFiles() {
  if (scanAll) {
    return git('ls-files').split('\n').filter(Boolean);
  }
  // ACM = 新增/复制/修改。删掉的文件没有内容可扫。
  return git('diff', '--cached', '--name-only', '--diff-filter=ACM').split('\n').filter(Boolean);
}

function readStaged(path) {
  // 读**索引里的版本**而不是工作区：pre-commit 时两者可能不同，扫的必须是即将进库的那份。
  return scanAll ? readFileSync(path, 'utf8') : git('show', ':' + path);
}

function mask(s) {
  const t = s.replace(/\s+/g, ' ');
  if (t.length <= 12) return t;
  return t.slice(0, 8) + '…(' + t.length + ' 字符)';
}

const files = listFiles();
const hits = [];
let scanned = 0;

for (const path of files) {
  if (SKIP_EXT.test(path)) continue;
  let text;
  try {
    text = readStaged(path);
  } catch {
    continue; // 二进制或读不出来
  }
  if (text.includes('\u0000')) continue;
  scanned++;

  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (LINE_ALLOW.test(line) || (i > 0 && LINE_ALLOW.test(lines[i - 1]))) continue;
    for (const rule of RULES) {
      // crossLine 的规则把"本行 + 下一行"并起来测，其余仍只看本行。
      const subject = rule.crossLine ? line + '\n' + (lines[i + 1] || '') : line;
      const m = rule.re.exec(subject);
      if (!m) continue;
      if (ALLOW.some((a) => a.test(m[0]))) continue;
      hits.push({ path, line: i + 1, rule: rule.id, why: rule.why, sample: mask(m[0]) });
    }
  }
}

if (hits.length === 0) {
  console.log(`[secret-scan] ${scanAll ? '全量' : '暂存区'} ${scanned} 个文件，未发现敏感信息`);
  process.exit(0);
}

console.error('');
console.error('[secret-scan] 发现 ' + hits.length + ' 处可疑内容，已阻止提交：');
console.error('');
for (const h of hits) {
  console.error('  ' + h.path + ':' + h.line + '  ' + h.why + '  ' + h.sample);
}
console.error('');
console.error('处理方式：');
console.error('  1. 真的凭据 → 先轮换（改密码 / 吊销 Key），再从文件里删掉；');
console.error('  2. 测试夹具 → 换成明显不可用的假值（如 AWS 官方的 AKIAIOSFODNN7EXAMPLE）；');
console.error('  3. 确实是误报 → 在该行或上一行加注释 secret-scan: allow，并说明理由。');
console.error('');
console.error('规则见 SECURITY.md。注意：已经推送到远端的内容无法"删掉"，只能轮换。');
process.exit(1);
