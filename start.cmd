@echo off
rem ============================================================
rem  Vuln-Harvest launcher  (ASCII only on purpose)
rem
rem  This file exists only to bypass the PowerShell execution
rem  policy for a double-click. All logic and all Chinese text
rem  live in start.ps1, which is saved as UTF-8 *with* BOM so
rem  that PowerShell 5.1 parses it as UTF-8 instead of GBK.
rem
rem  Put Chinese in this .cmd and the console code page (936)
rem  will turn it into mojibake. Put logic here and it becomes
rem  unreadable. So: shell here, work there.
rem ============================================================
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [stopped] exit code %RC% -- the window stays open so you
    echo           can read the message above.
    echo.
    pause
)
endlocal
