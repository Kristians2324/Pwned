@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "hibp_desktop_app\app.py"
) else (
    python "hibp_desktop_app\app.py"
)
