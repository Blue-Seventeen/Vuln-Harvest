@echo off
rem ============================================================
rem  Start the Vuln-Harvest demo server and open it in a browser.
rem
rem  Double-click this file. That is the whole instruction.
rem
rem  Why a double-click launcher exists: a server started by the
rem  development agent gets torn down together with that agent's
rem  session, so a URL handed over that way works for a few minutes
rem  and then dies. A process started from YOUR desktop session is
rem  not the agent's child and keeps running until you close the
rem  window.
rem
rem  -dev-static makes the server read HTML/CSS/JS from disk on every
rem  request, so a UI edit needs only a browser refresh. Drop that
rem  flag to serve the copy compiled into vhk.exe instead.
rem
rem  ASCII only, CRLF line endings: this runs under cmd.exe / cp936.
rem ============================================================
setlocal
cd /d "%~dp0"

if not exist "vhk.exe" (
  echo vhk.exe is missing - build it first:
  echo     go build -o vhk.exe ./cmd/vhk
  echo.
  pause
  exit /b 1
)

set "VHK_PORT=18080"
if defined VHK_DATA_DIR goto :datadir_set
set "VHK_DATA_DIR=%~dp0data"
:datadir_set
set "VHK_STATIC=%~dp0internal\httpapi\static"

if not exist "%VHK_DATA_DIR%" (
  echo WARNING: demo data is missing at
  echo     %VHK_DATA_DIR%
  echo The server will start with an empty database.
  echo Set VHK_DATA_DIR to point somewhere else if that is not what you want.
  echo.
)

title Vuln-Harvest demo 127.0.0.1:%VHK_PORT%
echo Starting Vuln-Harvest on http://127.0.0.1:%VHK_PORT%/
echo Data dir: %VHK_DATA_DIR%
echo Static  : %VHK_STATIC%  [read from disk on every request]
echo.
echo Keep this window open. Close it to stop the server.
echo.

rem Open the browser a moment later. /b keeps it in the background so it does not
rem steal the console; the server below stays in the foreground and owns this window.
start "" /b cmd /c "timeout /t 2 /nobreak >nul & start "" http://127.0.0.1:%VHK_PORT%/p/1/recon"

"%~dp0vhk.exe" serve -addr 127.0.0.1:%VHK_PORT% -dev-static "%VHK_STATIC%"
set "RC=%ERRORLEVEL%"

echo.
echo ============================================================
echo  vhk serve exited with code %RC%
echo  (0xC000013A / -1073741510 means Ctrl+C)
echo  Port %VHK_PORT% is free again.
echo ============================================================
pause
endlocal