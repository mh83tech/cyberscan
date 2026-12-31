@echo off
rem CyberScan for Windows 11 - double-click to scan, or run with a command:
rem   CyberScan.cmd scan | agents | shield | shield --apply | home | packages
rem   CyberScan.cmd check C:\path\to\skill | guard install | watch daily | undo
setlocal
cd /d "%~dp0"
if exist "%~dp0python\python.exe" (
  "%~dp0python\python.exe" "%~dp0run_cyberscan.py" %*
) else (
  where py >nul 2>nul && (py -3 "%~dp0run_cyberscan.py" %*) || python "%~dp0run_cyberscan.py" %*
)
set "CODE=%ERRORLEVEL%"
if "%~1"=="" pause
exit /b %CODE%
