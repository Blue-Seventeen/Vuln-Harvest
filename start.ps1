#Requires -Version 5.1
<#
    Vuln-Harvest 点击启动脚本

    用法：
        双击 start.cmd                                    默认：源码运行 + 自动开浏览器
        start.cmd -Port 9000                              换端口（被占用时也会自动顺延）
        start.cmd -NoBrowser                              只起服务，不开浏览器
        start.cmd -UseExe                                 强制用 vhk.exe 而不是 go run

    设计上的三处取舍，写在这里免得以后被"简化"掉：

    1. 优先 go run（源码运行）。改了代码双击就生效，不必先 build。
       go build 只要 2.4 秒，但"改完忘了 build"是真实会发生的事故，
       而它表现为"我的修改没生效"，排查成本远高于这 2 秒。

    2. 源码运行时必须把 VHK_DATA_DIR 指到 <仓库>\data。
       go run 的二进制在 %TEMP%\go-build…\ 里，程序据此推导的数据目录会落进临时目录，
       而 go run 退出时会删掉整个临时目录——不设它，一次导入、停止、再启动就是空库。
       两种运行方式共用同一个 data/，不会出现"两个库"。

    3. 收尾必须杀进程树（taskkill /T）。
       go run 会派生一个孙子进程（真正的服务进程）。只杀 go 本身，
       关掉窗口后那个孙子还占着端口，下次启动就会莫名"端口被占用"。

    注意：本文件必须保存为 **UTF-8 带 BOM**。
    PowerShell 5.1 在 zh-CN 上按 GBK 读取无 BOM 的 .ps1，中文会变成乱码。
#>
[CmdletBinding()]
param(
    [int]$Port = 8080,
    [switch]$NoBrowser,
    [switch]$UseExe,
    [string]$DataDir
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$total = 4
function Step([int]$n, [string]$title, [string]$detail) {
    Write-Host ('[{0}/{1}] {2,-12} {3}' -f $n, $total, $title, $detail)
}
function Fail([string]$message) {
    Write-Host ''
    Write-Host ('  [失败] ' + $message) -ForegroundColor Red
    Write-Host ''
    exit 1
}

Write-Host ''
Write-Host '  Vuln-Harvest 本地工作台' -ForegroundColor Cyan
Write-Host '  ----------------------------------------'
Write-Host ''

# ---------- 1. 选择运行方式 ----------
$goCmd = $null
if (-not $UseExe) {
    $goCmd = Get-Command go -ErrorAction SilentlyContinue
}
$exePath = Join-Path $root 'vhk.exe'

if ($goCmd) {
    $mode = 'source'
    Step 1 '运行方式' '源码运行（go run）'
} elseif (Test-Path $exePath) {
    $mode = 'exe'
    Step 1 '运行方式' '使用 vhk.exe（未找到 go）'
} else {
    Step 1 '运行方式' '无'
    Fail @'
找不到 go，也找不到 vhk.exe。
要么安装 Go 并确保 go 在 PATH 里，要么先执行一次：
    go build -o vhk.exe ./cmd/vhk
'@
}

# ---------- 2. 数据目录 ----------
if (-not $DataDir) { $DataDir = Join-Path $root 'data' }
$DataDir = [System.IO.Path]::GetFullPath($DataDir)
try {
    if (-not (Test-Path $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null }
    $probe = Join-Path $DataDir ('.probe-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    [System.IO.File]::WriteAllText($probe, 'x')
    Remove-Item $probe -Force
} catch {
    Step 2 '数据目录' '不可用'
    Fail ('数据目录不可写：' + $DataDir + "`r`n  " + $_.Exception.Message)
}
Step 2 '数据目录' $DataDir

# ---------- 3. 选端口并启动 ----------
function Test-PortFree([int]$p) {
    $listener = $null
    try {
        $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, $p)
        $listener.Start()
        return $true
    } catch {
        return $false
    } finally {
        if ($listener) { try { $listener.Stop() } catch { } }
    }
}

$chosen = 0
for ($p = $Port; $p -lt ($Port + 10); $p++) {
    if (Test-PortFree $p) { $chosen = $p; break }
}
if ($chosen -eq 0) { Step 3 '选择端口' '无可用端口'; Fail ("$Port 到 $($Port + 9) 都被占用了。用 -Port 指定别的端口。") }
$portNote = if ($chosen -eq $Port) { "$Port 可用" } else { "$Port 被占用，改用 $chosen" }

$env:VHK_DATA_DIR = $DataDir

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.UseShellExecute = $false
$psi.WorkingDirectory = $root
if ($mode -eq 'source') {
    $psi.FileName = $goCmd.Source
    $psi.Arguments = 'run ./cmd/vhk serve -addr 127.0.0.1:' + $chosen
} else {
    $psi.FileName = $exePath
    $psi.Arguments = 'serve -addr 127.0.0.1:' + $chosen
}

try {
    $proc = [System.Diagnostics.Process]::Start($psi)
} catch {
    Step 3 '启动服务' '失败'
    Fail ('进程无法启动：' + $_.Exception.Message)
}

$url = 'http://127.0.0.1:' + $chosen + '/'
$ready = $false
for ($i = 0; $i -lt 80; $i++) {
    Start-Sleep -Milliseconds 400
    if ($proc.HasExited) { break }
    try {
        $r = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2
        if ($r.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
}

if (-not $ready) {
    Write-Host ''
    Write-Host ('  [失败] 服务没能就绪（端口 ' + $chosen + '）。') -ForegroundColor Red
    if ($proc.HasExited) {
        Write-Host ('  进程已退出，退出码 ' + $proc.ExitCode) -ForegroundColor Red
        Write-Host ''
        Write-Host '  上面那行报错来自服务进程本身。实测遇到过的两类：'
        Write-Host '    · 库是旧版本建的（报 predates schema v1 之类）'
        Write-Host '      把 data 目录整个改名保留（别删），再启动一次就会新建一个空库。'
        Write-Host '    · 库正被另一个进程占用'
        Write-Host '      先关掉那个窗口或进程；也可以换 -Port 再试。'
        Write-Host ''
        Write-Host '  本脚本不会替你删除或迁移任何数据：怎么处理由你决定。' -ForegroundColor Yellow
    } else {
        Write-Host '  进程还在跑，但没响应。可以关掉窗口重试。'
    }
    Write-Host ''
    try { & taskkill /PID $proc.Id /T /F 2>&1 | Out-Null } catch { }
    exit 1
}
Step 3 '启动服务' ('就绪，端口 ' + $chosen + '（' + $portNote + '）')

# ---------- 4. 打开浏览器 ----------
if ($NoBrowser) {
    Step 4 '打开浏览器' '已跳过（-NoBrowser）'
} else {
    try {
        $browse = New-Object System.Diagnostics.ProcessStartInfo
        $browse.FileName = $url
        $browse.UseShellExecute = $true
        [System.Diagnostics.Process]::Start($browse) | Out-Null
        Step 4 '打开浏览器' $url
    } catch {
        Step 4 '打开浏览器' ('失败，请手动访问 ' + $url)
    }
}

Write-Host ''
Write-Host ('  地址：    ' + $url) -ForegroundColor Green
Write-Host ('  数据目录：' + $DataDir)
Write-Host '  关闭本窗口或按 Ctrl+C 停止服务。'
Write-Host ''

try {
    Wait-Process -Id $proc.Id
} finally {
    if ($proc -and -not $proc.HasExited) {
        # /T 是重点：go run 派生出的真正服务进程是孙子进程，只杀父进程会留下它占着端口。
        try { & taskkill /PID $proc.Id /T /F 2>&1 | Out-Null } catch { }
    }
    Write-Host ''
    Write-Host '  服务已停止。数据仍在：' + $DataDir
    Write-Host ''
}
