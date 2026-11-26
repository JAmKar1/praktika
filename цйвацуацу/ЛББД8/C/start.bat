@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist python\python.exe (
  python\python.exe app.py
) else (
  py -3 app.py || python app.py
)
pause
