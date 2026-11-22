# Start / stop / check the local demo server. Development helper, not product code.
#
# Why this exists, and what it learned the hard way:
#
# The server was started repeatedly during UI work. Every launch method that ties the
# process to the shell that started it lost the server: Start-Process children die with
# their PowerShell session, a `cmd /k` window dies with the window. Task Scheduler got
# killed by the environment (demo.log ended in ^C / exit -1073741510). WMI survived.
#
# Worse: nothing was ever cleaned up. Six "VHK demo" windows were left behind, five of
# them `pause` shells whose server had long exited, and they looked exactly like six
# running servers. So the rules here are mechanical, not judgement:
#
#   1. WMI launch (parent becomes WmiPrvSE) - the server does not belong to any shell.
#   2. `start` ALWAYS stops the previous instance first. Same command, no surprises.
#   3. `-Dev` serves pages/assets from disk so editing CSS/JS/HTML needs only a browser
#      refresh (see internal/httpapi/static_assets.go). This is what removes the
#      rebuild-restart-new-window cycle that produced those windows in the first place.
#   4. Cleanup ONLY touches processes this script can prove it started: the pid in
#      demo.pid, or a vhk whose command line names our exact port. Never match by
#      process name or by a wildcard over the command line - a careless
#      `--remote-debugging-port` wildcard once killed four Yakit browser processes and
#      eight DSH ones. That mistake is why rule 4 is worded this way.
#
# ASCII only, no BOM: Windows PowerShell 5.1 reads an UTF-8 ps1 without a BOM as GBK and
# turns any non-ASCII byte into a syntax error.
#
# Usage:
#   .\scripts\demo.ps1                 # same as status
#   .\scripts\demo.ps1 start           # embedded assets (release-shaped)
#   .\scripts\demo.ps1 start -Dev      # read static/ from disk: edit, then just refresh
#   .\scripts\demo.ps1 stop
#   .\scripts\demo.ps1 restart -Dev
#   .\scripts\demo.ps1 -Port 18081 start
param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'start', 'stop', 'restart')]
    [string]$Action = 'status',
    [int]$Port = 18080,
    [switch]$Dev
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'vhk.exe'
# 演示数据放仓库下的 data/（.gitignore 已忽略），可用 VHK_DEMO_DATA 覆盖。
# 这里不写内部工作目录：本脚本会随仓库公开。
$dataDir = $env:VHK_DEMO_DATA
if (-not $dataDir) { $dataDir = Join-Path $root 'data' }
$staticDir = Join-Path $root 'internal\httpapi\static'
$pidFile = Join-Path $env:TEMP 'vhk-demo.pid'
$logFile = Join-Path $env:TEMP 'vhk-demo.log'
$url = "http://127.0.0.1:$Port/"

function Get-DemoPid {
    if (-not (Test-Path $pidFile)) { return 0 }
    $raw = (Get-Content $pidFile -Raw).Trim()
    $n = 0
    if (-not [int]::TryParse($raw, [ref]$n)) { return 0 }
    if (Get-Process -Id $n -ErrorAction SilentlyContinue) { return $n }
    return 0
}

function Test-Port([int]$p) {
    return [bool](Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue)
}

function Test-Http([string]$u) {
    try {
        $r = Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 5
        return $r.StatusCode
    } catch {
        return 0
    }
}

# Stop exactly what this script can prove it started. Rule 4 in the header.
function Stop-Demo {
    $procId = Get-DemoPid
    if ($procId) {
        # /T because the stored pid is the launcher cmd and vhk is its child; stopping
        # only the launcher leaves a vhk still holding the port (measured).
        & cmd.exe /c "taskkill /PID $procId /T /F" 2>&1 | Out-Null
        Write-Host ('stopped pid ' + $procId + ' (whole tree)')
    }
    # Also catch an orphan on OUR port from an earlier run whose pid file was lost.
    # The match is on this exact port string, not a wildcard over the command line.
    $needle = '-addr 127.0.0.1:' + $Port
    foreach ($proc in (Get-CimInstance Win32_Process -Filter "Name='vhk.exe'" -ErrorAction SilentlyContinue)) {
        if ($proc.CommandLine -and $proc.CommandLine.Contains($needle)) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Host ('stopped pid ' + $proc.ProcessId + ' (found by exact port match)')
        }
    }
    if (Test-Path $pidFile) { Remove-Item $pidFile -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 700
}

function Show-Status {
    $procId = Get-DemoPid
    $listening = Test-Port $Port
    $code = Test-Http $url
    # Is this one in dev mode? Read it from the log rather than guessing: a stale log
    # would otherwise claim dev mode long after a release-mode restart.
    $mode = 'unknown'
    if (Test-Path $logFile) {
        $tail = Get-Content $logFile -Encoding UTF8 -Tail 40
        if ($tail -match 'static: DEV MODE') { $mode = 'DEV (assets read from disk)' } else { $mode = 'embedded' }
    }
    Write-Host ('pid file : ' + $(if ($procId) { $procId } else { '(none)' }))
    Write-Host ('process  : ' + $(if ($procId) { 'alive' } else { 'not running' }))
    Write-Host ('port ' + $Port + ' : ' + $(if ($listening) { 'LISTENING' } else { 'not listening' }))
    Write-Host ('http     : ' + $(if ($code) { "HTTP $code" } else { 'unreachable' }))
    Write-Host ('static   : ' + $mode)
    if ($listening -and $code) {
        Write-Host ''
        if (-not $procId) { Write-Host 'note: no pid file (not started by this script)' -ForegroundColor DarkYellow }
        Write-Host ('open: ' + $url + 'p/1/recon') -ForegroundColor Green
        return 0
    }
    Write-Host ''
    Write-Host 'not fully ready' -ForegroundColor Yellow
    if (Test-Path $logFile) {
        Write-Host '--- demo.log (last 10 lines) ---'
        Get-Content $logFile -Encoding UTF8 -Tail 10 | ForEach-Object { Write-Host ('  ' + $_) }
    }
    return 1
}

function Start-Demo {
    if (-not (Test-Path $exe)) { throw "no binary at $exe (build it first: go build -o vhk.exe ./cmd/vhk)" }
    if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Force -Path $dataDir | Out-Null }
    if ($Dev -and -not (Test-Path $staticDir)) { throw "no static dir at $staticDir" }

    # Rule 2: never stack a second instance. Whatever is on this port is ours by
    # definition (it is our port), so clear it before starting.
    Stop-Demo | Out-Null
    if (Test-Port $Port) {
        Write-Host ('port ' + $Port + ' is still in use by something this script did not start; use -Port')
        return 1
    }

    $devArg = ''
    if ($Dev) { $devArg = ' -dev-static "' + $staticDir + '"' }
    $cmd = 'cmd.exe /c "set VHK_DATA_DIR=' + $dataDir + '&& cd /d ' + $root + ' && ' +
        $exe + ' serve -addr 127.0.0.1:' + $Port + $devArg + ' >> ' + $logFile + ' 2>&1"'
    if (Test-Path $logFile) { Remove-Item $logFile -Force -ErrorAction SilentlyContinue }
    $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
    if ($res.ReturnValue -ne 0) { throw ('WMI Create failed with ' + $res.ReturnValue) }
    Set-Content -Path $pidFile -Value $res.ProcessId -Encoding ASCII
    Write-Host ('started (launcher pid ' + $res.ProcessId + '), waiting for an answer...')

    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 700
        if (Test-Http $url) {
            if ($Dev) {
                Write-Host 'DEV mode: editing .html/.css/.js needs only a browser refresh, no rebuild' -ForegroundColor Cyan
            }
            Write-Host ('ready: ' + $url) -ForegroundColor Green
            Write-Host ('open: ' + $url + 'p/1/recon')
            return 0
        }
    }
    Write-Host 'did not answer within ~10s' -ForegroundColor Yellow
    if (Test-Path $logFile) {
        Write-Host '--- demo.log ---'
        Get-Content $logFile -Encoding UTF8 | ForEach-Object { Write-Host ('  ' + $_) }
    }
    return 1
}

switch ($Action) {
    'status' { exit (Show-Status) }
    'stop' { Stop-Demo }
    'start' { exit (Start-Demo) }
    'restart' { exit (Start-Demo) }
}