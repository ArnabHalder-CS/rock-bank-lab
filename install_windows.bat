@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo   ROCK BANK LAB 2.0 -- Windows Installer
echo ============================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.10+ was not found on PATH.
    echo Install Python 3.10 or newer from https://www.python.org/downloads/
    echo Ensure "Add Python to PATH" is checked during installation.
    exit /b 1
)

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
    echo [ERROR] Python 3.10 or newer is required.
    python --version
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] Creating local virtual environment in .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        exit /b 1
    )
) else (
    echo [1/4] Existing .venv detected. Reusing virtual environment.
)

echo [2/4] Installing required Python packages ...
".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed. Check your internet connection and retry.
    exit /b 1
)

if not exist ".env" if exist ".env.example" (
    echo [3/4] Creating default .env configuration from .env.example ...
    copy /Y ".env.example" ".env" >nul
) else (
    echo [3/4] Environment configuration ready.
)

echo [4/4] Initializing clean lab databases and platform signing secret ...
".venv\Scripts\python.exe" run_lab.py --init-only
if errorlevel 1 (
    echo [ERROR] Database initialization failed.
    exit /b 1
)

echo.
echo [SUCCESS] ROCK BANK LAB 2.0 installation is complete.
echo.
echo Next steps:
echo   1. Run start_lab.bat (or double-click start_lab.bat)
echo   2. Open http://127.0.0.1:8080 in your browser
echo   3. Run stop_lab.bat to stop all services when finished
echo.
endlocal
