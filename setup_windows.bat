@echo off
REM One-time setup on Windows. Run from the project folder (double-click works too).
REM Needs Python 3.11 - 3.14 from python.org (tick "Add python.exe to PATH").
cd /d "%~dp0"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 -m venv .venv
) else (
    python -m venv .venv
)
if not exist .venv\Scripts\python.exe (
    echo Could not create the virtual environment. Is Python installed?
    pause
    exit /b 1
)
.venv\Scripts\python -m pip install --upgrade pip
.venv\Scripts\python -m pip install -r requirements.txt
if %errorlevel% neq 0 (
    echo Package installation failed. The internet is only needed for this one step.
    pause
    exit /b 1
)
.venv\Scripts\python -m sanket setup-demo
echo.
echo Setup done. Open this folder in VS Code, or follow README.md.
pause
