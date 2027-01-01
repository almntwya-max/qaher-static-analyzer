@echo off
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 qaher_static_analyzer.py --gui
) else (
  python qaher_static_analyzer.py --gui
)
pause
