@echo off
rem Shows what can still track you, then asks before turning Shield on.
setlocal
cd /d "%~dp0"
call "%~dp0CyberScan.cmd" shield
echo.
call "%~dp0CyberScan.cmd" shield --apply
pause
