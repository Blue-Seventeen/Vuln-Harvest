# =============================================================================
#  scripts/ui-audit.ps1 -- entry point for the Vuln-Harvest UI gate.
#
#  This file is ASCII-only on purpose: Windows PowerShell 5.1 decodes a .ps1
#  without a BOM as ANSI, so non-ASCII text here would turn into mojibake (or a
#  parse error) depending on the machine's code page. Documentation lives in
#  scripts/README.md and in the header of scripts/ui-audit.mjs (UTF-8).
#
#  Usage:
#    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1
#    powershell -NoProfile -ExecutionPolicy Bypass -File scripts/ui-audit.ps1 --out ui-audit.json
#
#  Exit codes (identical to scripts/ui-audit.mjs):
#    0  clean: 0 violations, every check passed
#    1  violations found (contrast / clipping / alignment / horizontal scroll /
#       reduced-motion / font-size) -- the JSON on stdout says which
#    2  precondition failed: node missing, go missing, go build failed,
#       no Edge/Chrome, or `vhk serve` never answered
#    3  the measurement itself did not finish (timeout / internal error).
#       Never treat 3 as a pass.
#
#  stdout is always a single JSON document; the human summary goes to stderr.
# =============================================================================

$ErrorActionPreference = 'Stop'

$here = $PSScriptRoot
if (-not $here) { $here = Split-Path -Parent $MyInvocation.MyCommand.Path }
$engine = Join-Path $here 'ui-audit.mjs'

if (-not (Test-Path -LiteralPath $engine)) {
    [Console]::Error.WriteLine("[ui-audit] FAIL: cannot find $engine")
    exit 2
}

$node = Get-Command node -ErrorAction SilentlyContinue
if (-not $node) {
    [Console]::Error.WriteLine('[ui-audit] FAIL: node is not on PATH. The gate needs an LTS Node (>=22, for the built-in WebSocket the CDP client uses).')
    exit 2
}

& $node.Source $engine @args
exit $LASTEXITCODE
