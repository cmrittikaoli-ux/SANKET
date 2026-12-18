@echo off
REM Opens the demo console (no terminal needed). Run setup_windows.bat once first.
cd /d "%~dp0"
if not exist .venv\Scripts\pythonw.exe (
    echo The .venv folder is missing. Run setup_windows.bat first.
    pause
    exit /b 1
)
start "" .venv\Scripts\pythonw.exe -m sanket console
