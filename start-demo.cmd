@echo off
rem ============================================================
rem  Open the Vuln-Harvest demo, starting the server if needed.
rem
rem  Double-click this file. That is the whole instruction.
rem
rem  What it does, in order:
rem    1. probe 18080 and 18090 for an already-running Vuln-Harvest
rem       (/api/assets answering 200 proves it is ours, not just a
rem        program that happens to hold the port)
rem    2. if found -> open the browser at THAT port. No second server.
rem    3. if not     -> start one in this window, then open the browser.
rem
rem  Why probing comes first: earlier versions always tried to bind their
rem  own port, so when a server was already listening they died on
rem  "bind: Only one usage of each socket address" and the window closed
rem  before the message could be read - which looks exactly like "the
rem  link does not work".
rem
rem  Why a launcher at all: a server started by the development agent is
rem  torn down with the agent's session. One started from YOUR desktop
rem  keeps running until you close this window.
rem
rem  ASCII only, CRLF line endings: cmd.exe under cp936 mangles the rest.
rem ============================================================
setlocal EnableExtensions
cd /d "%~dp0"

set "PORT_LIST=18080 18090"
set "FOUND_PORT="

rem ---- 1. Anything already serving? ---------------------------------------------------
for %%P in (%PORT_LIST%) do (
  if not defined FOUND_PORT (
    powershell -NoProfile -Command "try { $r = Invoke-WebRequest -Uri 'http://127.0.0.1:%%P/api/assets' -UseBasicParsing -TimeoutSec 2; exit $(if ($r.StatusCode -eq 200) { 0 } else { 1 }) } catch { exit 1 }" >nul 2>&1
    if not errorlevel 1 (
      set "FOUND_PORT=%%P"
    )
  )
)

if defined FOUND_PORT (
  echo A Vuln-Harvest server is already running on port %FOUND_PORT%.
  echo Opening http://127.0.0.1:%FOUND_PORT%/p/1/recon - no second server started.
  echo.
  start "" "http://127.0.0.1:%FOUND_PORT%/p/1/recon"
  timeout /t 4 /nobreak >nul
  exit /b 0
)

rem ---- 2. Pick a port nobody is holding ----------------------------------------------
set "VHK_PORT="
for %%P in (%PORT_LIST%) do (
  if not defined VHK_PORT (
    netstat -ano -p tcp | findstr /r /c:"LISTENING" | findstr /c:":%%P " >nul 2>&1
    if errorlevel 1 (
      set "VHK_PORT=%%P"
    )
  )
)

if not defined VHK_PORT (
  echo Ports %PORT_LIST% are all in use by other programs.
  echo Close one of them, or set VHK_PORT to a free port before running this.
  echo.
  pause
  exit /b 1
)

if not exist "vhk.exe" (
  echo vhk.exe is missing - build it first:
  echo     go build -o vhk.exe ./cmd/vhk
  echo.
  pause
  exit /b 1
)

if not defined VHK_DATA_DIR set "VHK_DATA_DIR=%~dp0data"
if not defined VHK_STATIC   set "VHK_STATIC=%~dp0internal\httpapi\static"

if not exist "%VHK_DATA_DIR%" (
  echo WARNING: data directory not found at
  echo     %VHK_DATA_DIR%
  echo The server will start with an empty database.
  echo Set VHK_DATA_DIR before running this if that is not what you want.
  echo.
)

title Vuln-Harvest  %VHK_PORT%
echo Starting Vuln-Harvest on http://127.0.0.1:%VHK_PORT%/p/1/recon
echo Data dir: %VHK_DATA_DIR%
echo Static  : %VHK_STATIC%  [read from disk on every request]
echo.
echo Keep this window open. Close it (or press Ctrl+C) to stop the server.
echo.

rem ---- 3. Open the browser a couple of seconds later, without blocking the server ----
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start "" "http://127.0.0.1:%VHK_PORT%/p/1/recon""

"%~dp0vhk.exe" serve -addr 127.0.0.1:%VHK_PORT% -dev-static "%VHK_STATIC%"
set "RC=%ERRORLEVEL%"

echo.
echo ============================================================
echo  vhk serve exited with code %RC%
if "%RC%"=="-1073741510" echo  (that is Ctrl+C - a normal way to stop it)
echo  Port %VHK_PORT% is free again.
echo ============================================================
pause
endlocal