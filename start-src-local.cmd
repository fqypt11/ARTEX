@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
set "ARTEX_RESTART_DELAY=1"
:run
"%~dp0artex.exe" %*
set "ARTEX_EXIT_CODE=!ERRORLEVEL!"
if "!ARTEX_EXIT_CODE!"=="0" exit /b 0
if "!ARTEX_EXIT_CODE!"=="75" (
  set "ARTEX_RESTART_DELAY=1"
  goto run
)
set /a ARTEX_RESTART_PINGS=ARTEX_RESTART_DELAY+1
ping -n !ARTEX_RESTART_PINGS! 127.0.0.1 >nul 2>&1
set /a ARTEX_RESTART_DELAY=ARTEX_RESTART_DELAY*2
if !ARTEX_RESTART_DELAY! gtr 60 set "ARTEX_RESTART_DELAY=60"
goto run
