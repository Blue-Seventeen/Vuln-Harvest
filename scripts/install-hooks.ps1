# 安装本仓的 git hook（提交前敏感信息扫描）。
#
# 用法：pwsh -File scripts/install-hooks.ps1
#
# 为什么要有这个脚本：.git/hooks 不随仓库分发，core.hooksPath 也不会自动生效。
# 克隆之后必须跑一次，否则守卫在你这台机器上不存在——而"我这儿没报错"是最危险的错觉。

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
try {
    if (-not (Test-Path '.githooks/pre-commit')) {
        throw "找不到 .githooks/pre-commit，无法安装"
    }

    git config core.hooksPath .githooks
    if ($LASTEXITCODE -ne 0) {
        throw "git config core.hooksPath 失败"
    }

    # 索引里带上可执行位：Windows 上 git 通常不看它，POSIX 上钩子必须可执行才跑。
    git update-index --add --chmod=+x .githooks/pre-commit 2>$null | Out-Null

    Write-Host "已安装：core.hooksPath = .githooks" -ForegroundColor Green
    Write-Host "  生效范围：本仓库（不是全局）"
    Write-Host "  验证方式：node scripts/secret-scan.mjs --all"

    # 立刻跑一次全量，确认它在这个环境里真的能工作，而不是等到下次提交才发现。
    Write-Host ""
    Write-Host "正在跑一次全量扫描……"
    node scripts/secret-scan.mjs --all
    if ($LASTEXITCODE -ne 0) {
        Write-Host ""
        Write-Host "全量扫描发现问题（见上）。钩子已装好，但请先处理这些问题。" -ForegroundColor Yellow
        exit 1
    }
} finally {
    Pop-Location
}
