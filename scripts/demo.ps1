# Start / stop / check the local demo server. Development helper, not product code.
#
# Why this exists: the server was started twice from a `cmd /k` window and twice it
# was gone by the time it was needed, with the browser only saying "connection
# refused". Three things are pinned down here:
#
#   1. Launch through WMI (parent becomes WmiPrvSE), so the process does NOT belong
#      to the shell that started it. A child started with Start-Process dies with
#      its PowerShell session - that was the first failure.
#   2. All output goes to demo.log, so a failed start says why.
#   3. `status` answers three separate questions: process alive? port listening?
#      HTTP answering? They fail independently and the fix differs.
#
# ASCII only: this runs under Windows PowerShell 5.1, which reads a UTF-8 file
# without a BOM as GBK and turns any non-ASCII byte into a syntax error.
#
# Usage:
#   .\scripts\demo.ps1                 # same as status
#   .\scripts\demo.ps1 start
#   .\scripts\demo.ps1 stop
#   .\scripts\demo.ps1 restart
#   .\scripts\demo.ps1 -Port 18081 start
param(
    [Parameter(Position = 0)]
    [ValidateSet('status', 'start', 'stop', 'restart')]
    [string]$Action = 'status',
    [int]$Port = 18080
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'vhk.exe'
$dataDir = Join-Path $root '.superpowers\sdd\tmp\data'
$pidFile = Join-Path $root '.superpowers\sdd\tmp\demo.pid'
$logFile = Join-Path $root '.superpowers\sdd\tmp\demo.log'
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

function Show-Status {
    $procId = Get-DemoPid
    $listening = Test-Port $Port
    $code = Test-Http $url
    Write-Host ('pid file : ' + $(if ($procId) { $procId } else { '(none)' }))
    Write-Host ('process  : ' + $(if ($procId) { 'alive' } else { 'not running' }))
    Write-Host ('port ' + $Port + ' : ' + $(if ($listening) { 'LISTENING' } else { 'not listening' }))
    Write-Host ('http     : ' + $(if ($code) { "HTTP $code" } else { 'unreachable' }))
    # Ready means "port listening AND http answering". The pid file is a convenience:
    # a server started outside this script (by hand, by ui-audit, by another session)
    # answers perfectly well without one, and reporting it as broken would train
    # people to ignore this check.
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

function Stop-Demo {
    $procId = Get-DemoPid
    if ($procId) {
        # /T is required: the pid we store is the launcher cmd, and vhk is its CHILD.
        # Stopping only the launcher leaves a vhk behind that still holds the port -
        # measured: the next `start` then fails with "port 18080 is already in use".
        & cmd.exe /c "taskkill /PID $procId /T /F" 2>&1 | Out-Null
        Write-Host ('stopped pid ' + $procId + ' (whole tree)')
    } else {
        # The pid file can go missing; recognise "the one on this port" by its command line.
        foreach ($proc in Get-CimInstance Win32_Process -Filter "Name='vhk.exe'" -ErrorAction SilentlyContinue) {
            if ($proc.CommandLine -like "*-addr 127.0.0.1:$Port*") {
                Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
                Write-Host ('stopped pid ' + $proc.ProcessId + ' (found by command line)')
            }
        }
    }
    if (Test-Path $pidFile) { Remove-Item $pidFile -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 600
}

function Start-Demo {
    if (-not (Test-Path $exe)) { throw "no binary at $exe (build it first: go build -o vhk.exe ./cmd/vhk)" }
    if (-not (Test-Path $dataDir)) { New-Item -ItemType Directory -Force -Path $dataDir | Out-Null }
    if (Test-Port $Port) {
        Write-Host ('port ' + $Port + ' is already in use; use -Port for another one, or stop first')
        return 1
    }
    $cmd = 'cmd.exe /c "set VHK_DATA_DIR=' + $dataDir + '&& cd /d ' + $root + ' && ' +
        $exe + ' serve -addr 127.0.0.1:' + $Port + ' >> ' + $logFile + ' 2>&1"'
    # Clear the log on purpose: a leftover "listening on" line from the previous run
    # makes people believe this run came up too.
    if (Test-Path $logFile) { Remove-Item $logFile -Force -ErrorAction SilentlyContinue }
    $res = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd }
    if ($res.ReturnValue -ne 0) { throw ('WMI Create failed with ' + $res.ReturnValue) }
    # WMI hands back the cmd's pid; vhk is its child. Killing the launcher takes the tree.
    Set-Content -Path $pidFile -Value $res.ProcessId -Encoding ASCII
    Write-Host ('started (launcher pid ' + $res.ProcessId + '), waiting for an answer...')

    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 700
        if (Test-Http $url) {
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
    'restart' { Stop-Demo; exit (Start-Demo) }
}
