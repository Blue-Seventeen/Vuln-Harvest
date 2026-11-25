# Shared development environment for parallel module work.
#
# One process, one port, one data directory. Every session (human or agent) uses the
# SAME environment; nobody starts a second server on another port.
#
# Why this exists:
#   - Three front-end modules were each starting their own `vhk serve` on their own
#     port with their own empty data directory. The dictionary page had values in one
#     environment, assets in another, playbook in a third. The user could not see the
#     whole product in one place.
#   - A shared environment must survive the agent session that started it, otherwise
#     the next command finds it dead. WMI launch is used for that reason (same lesson
#     as scripts/demo.ps1: Start-Process children die with their shell).
#
# Rules (mechanical, not advice):
#   1. `start` reuses a healthy instance instead of stacking a second one.
#   2. It refuses to take a port occupied by a process it did not start.
#   3. `stop` only kills the pid it recorded, or a vhk whose command line names BOTH
#      this exact port and this repository's .dev-env binary. Never match by process
#      name or a wildcard over the command line.
#   4. Static files are served from disk (-dev-static), so CSS/JS/HTML edits appear on
#      browser refresh. Go changes need `restart` (it rebuilds).
#   5. Data lives in .dev-env/data (git-ignored), seeded by scripts/dev-seed.mjs.
#      It is NOT the repository's data/ directory: your real local data stays untouched.
#
# Usage:
#   pwsh -File scripts/dev-env.ps1 status
#   pwsh -File scripts/dev-env.ps1 start
#   pwsh -File scripts/dev-env.ps1 restart
#   pwsh -File scripts/dev-env.ps1 stop
#   pwsh -File scripts/dev-env.ps1 start -Port 18080 -Rebuild
#
# ASCII only: Windows PowerShell 5.1 reads a UTF-8 .ps1 without a BOM as GBK.
param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'start', 'stop', 'restart')]
    [string]$Action = 'status',
    [int]$Port = 18080,
    [switch]$Rebuild,
    [switch]$NoSeed
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$stateDir = Join-Path $root '.dev-env'
$dataDir = Join-Path $stateDir 'data'
$bin = Join-Path $stateDir 'vhk.exe'
$logFile = Join-Path $stateDir 'serve.log'
$pidFile = Join-Path $stateDir 'serve.pid'
$staticDir = Join-Path $root 'internal\httpapi\static'
$seedScript = Join-Path $root 'scripts\dev-seed.mjs'
$url = 'http://127.0.0.1:' + $Port

function Test-Port([int]$p) {
    return [bool](Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue)
}

function Get-Meta {
    try {
        return Invoke-RestMethod -Uri ($url + '/api/meta') -TimeoutSec 3
    } catch {
        return $null
    }
}

function Test-Ours {
    $meta = Get-Meta
    if (-not $meta -or -not $meta.data_dir) { return $false }
    $a = [System.IO.Path]::GetFullPath([string]$meta.data_dir).TrimEnd('\')
    $b = [System.IO.Path]::GetFullPath($dataDir).TrimEnd('\')
    return ($a -ieq $b)
}

function Get-EnvPid {
    if (-not (Test-Path $pidFile)) { return 0 }
    $raw = (Get-Content $pidFile -Raw).Trim()
    $n = 0
    if (-not [int]::TryParse($raw, [ref]$n)) { return 0 }
    if (Get-Process -Id $n -ErrorAction SilentlyContinue) { return $n }
    return 0
}

function Stop-Env {
    $procId = Get-EnvPid
    if ($procId) {
        & cmd.exe /c "taskkill /PID $procId /T /F" 2>&1 | Out-Null
        Write-Host ('stopped pid ' + $procId + ' (whole tree)')
    }
    # Orphan from an earlier run whose pid file was lost. Match on the exact port AND
    # the .dev-env binary path: a different session's server on the same port is not ours.
    $needlePort = '-addr 127.0.0.1:' + $Port
    foreach ($proc in (Get-CimInstance Win32_Process -Filter "Name='vhk.exe'" -ErrorAction SilentlyContinue)) {
        if (-not $proc.CommandLine) { continue }
        if ($proc.CommandLine.Contains($needlePort) -and $proc.CommandLine.Contains('.dev-env')) {
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Host ('stopped pid ' + $proc.ProcessId + ' (exact port + .dev-env binary)')
        }
    }
    if (Test-Path $pidFile) { Remove-Item $pidFile -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 700
}

function Build-IfNeeded {
    $need = $Rebuild -or (-not (Test-Path $bin))
    if (-not $need -and (Test-Path $bin)) {
        $binTime = (Get-Item $bin).LastWriteTimeUtc
        $sources = @()
        foreach ($p in @((Join-Path $root 'cmd'), (Join-Path $root 'internal'))) {
            if (Test-Path $p) { $sources += Get-ChildItem -Path $p -Recurse -File -Filter *.go }
        }
        foreach ($p in @((Join-Path $root 'go.mod'), (Join-Path $root 'go.sum'))) {
            if (Test-Path $p) { $sources += Get-Item $p }
        }
        foreach ($f in $sources) {
            if ($f.LastWriteTimeUtc -gt $binTime) { $need = $true; break }
        }
    }
    if (-not $need) { return }
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { throw 'go is not on PATH; cannot build the shared environment binary' }
    New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
    Write-Host 'building .dev-env/vhk.exe ...'
    & $go.Source build -o $bin ./cmd/vhk
    if ($LASTEXITCODE -ne 0) { throw ('go build failed with exit code ' + $LASTEXITCODE) }
}

function Invoke-Seed {
    if ($NoSeed) { return }
    $node = Get-Command node -ErrorAction SilentlyContinue
    if (-not $node) {
        Write-Host 'warning: node not found; shared data was not seeded' -ForegroundColor Yellow
        return
    }
    Write-Host 'seeding shared data ...'
    & $node.Source $seedScript --base $url --data-dir $dataDir
    if ($LASTEXITCODE -ne 0) {
        Write-Host ('warning: seed script exited ' + $LASTEXITCODE + ' (environment is up, data may be incomplete)') -ForegroundColor Yellow
    }
}

function Show-StrayServers {
    # Every other vhk serve process is a stray environment: a module session started it
    # itself instead of using this script. List them by exact command line; never kill.
    $strays = @()
    foreach ($proc in (Get-CimInstance Win32_Process -Filter "Name='vhk.exe'" -ErrorAction SilentlyContinue)) {
        if (-not $proc.CommandLine) { continue }
        if ($proc.CommandLine.Contains('.dev-env')) { continue }
        if ($proc.CommandLine -notmatch '\bserve\b') { continue }
        $strays += $proc
    }
    if ($strays.Count -eq 0) { return }
    Write-Host ''
    Write-Host ('WARNING: ' + $strays.Count + ' other vhk serve process(es) found - these are separate environments:') -ForegroundColor Yellow
    foreach ($proc in $strays) {
        $port = 'unknown'
        $m = [regex]::Match([string]$proc.CommandLine, '-addr\s+127\.0\.0\.1:(\d+)')
        if ($m.Success) { $port = $m.Groups[1].Value }
        Write-Host ('  pid ' + $proc.ProcessId + '  port ' + $port + '  ' + $proc.CommandLine)
    }
    Write-Host 'Use `dev-env.ps1 stop` or close those sessions; do not point modules at them.' -ForegroundColor Yellow
}

function Show-Status {
    $procId = Get-EnvPid
    $listening = Test-Port $Port
    $meta = Get-Meta
    Write-Host ('state dir : ' + $stateDir)
    Write-Host ('data dir  : ' + $dataDir)
    Write-Host ('binary    : ' + $bin + ' (' + $(if (Test-Path $bin) { 'present' } else { 'missing' }) + ')')
    Write-Host ('pid file  : ' + $(if ($procId) { $procId } else { '(none)' }))
    Write-Host ('port ' + $Port + ' : ' + $(if ($listening) { 'LISTENING' } else { 'not listening' }))
    Write-Host ('http      : ' + $(if ($meta) { 'HTTP OK' } else { 'unreachable' }))
    if ($meta) {
        Write-Host ('version   : ' + $meta.version + ' / schema ' + $meta.schema_version)
        Write-Host ('serving   : ' + $meta.data_dir)
        if (-not (Test-Ours)) {
            Write-Host 'WARNING: the server on this port is NOT the shared .dev-env instance' -ForegroundColor Yellow
        }
    }
    Show-StrayServers
    if ($listening -and $meta) {
        Write-Host ''
        Write-Host ('open: ' + $url + '/projects') -ForegroundColor Green
        $node = Get-Command node -ErrorAction SilentlyContinue
        if ($node) { & $node.Source $seedScript --base $url --data-dir $dataDir --status }
        return 0
    }
    if (Test-Path $logFile) {
        Write-Host '--- serve.log (last 12 lines) ---'
        Get-Content $logFile -Encoding UTF8 -Tail 12 | ForEach-Object { Write-Host ('  ' + $_) }
    }
    return 1
}

function Start-Env {
    New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
    New-Item -ItemType Directory -Force -Path $dataDir | Out-Null

    # Rule 1: reuse a healthy shared instance. This is what makes "all sessions use one
    # environment" true even when every session runs `start` before touching the UI.
    if ((Test-Port $Port) -and (Test-Ours)) {
        Write-Host ('already running, reusing: ' + $url) -ForegroundColor Green
        Invoke-Seed
        return 0
    }
    # Rule 2: never take a port we do not own.
    if (Test-Port $Port) {
        Write-Host ('port ' + $Port + ' is occupied by a process this script did not start.') -ForegroundColor Red
        Write-Host 'Pick another port with -Port, or stop that process first. It was not touched.' -ForegroundColor Yellow
        return 1
    }

    Build-IfNeeded
    if (-not (Test-Path $staticDir)) { throw ('missing static dir: ' + $staticDir) }

    # Rule 4: dev-static. -dev-static is loopback-only by design (see cmd/vhk).
    $cmd = 'cmd.exe /c "set "VHK_DATA_DIR=' + $dataDir + '"&& cd /d "' + $root + '" && "' +
        $bin + '" serve -addr 127.0.0.1:' + $Port + ' -dev-static "' + $staticDir + '" >> "' +
        $logFile + '" 2>&1"'
    if (Test-Path $logFile) { Remove-Item $logFile -Force -ErrorAction SilentlyContinue }
    $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
    if ($res.ReturnValue -ne 0) { throw ('WMI Create failed with ' + $res.ReturnValue) }
    Set-Content -Path $pidFile -Value $res.ProcessId -Encoding ASCII
    Write-Host ('starting shared environment (launcher pid ' + $res.ProcessId + ') ...')

    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if (Test-Ours) {
            Write-Host ('ready: ' + $url) -ForegroundColor Green
            Write-Host 'DEV mode: CSS/JS/HTML edits need only a browser refresh; Go edits need restart' -ForegroundColor Cyan
            Invoke-Seed
            Write-Host ('open: ' + $url + '/projects') -ForegroundColor Green
            return 0
        }
    }
    Write-Host 'did not answer within ~20s' -ForegroundColor Yellow
    if (Test-Path $logFile) {
        Write-Host '--- serve.log ---'
        Get-Content $logFile -Encoding UTF8 | ForEach-Object { Write-Host ('  ' + $_) }
    }
    return 1
}

switch ($Action) {
    'status' { exit (Show-Status) }
    'stop' { Stop-Env }
    'start' { exit (Start-Env) }
    'restart' {
        Stop-Env
        $Rebuild = $true
        exit (Start-Env)
    }
}
