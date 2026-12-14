@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo   ROCK BANK LAB 2.0 -- Windows Setup
echo ============================================================
echo.

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.10 or newer was not found on PATH.
    echo.
    echo How to fix in 1 minute:
    echo   1. Download Python from https://www.python.org/downloads/
    echo   2. On the first installer screen, CHECK "Add Python to PATH"
    echo   3. Click "Install Now", then run start_lab.bat again.
    echo.
    if not "%ROCK_NO_PAUSE%"=="1" pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] Creating local virtual environment in .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv virtual environment.
        if not "%ROCK_NO_PAUSE%"=="1" pause
        exit /b 1
    )
) else (
    echo [1/4] Existing .venv detected. Reusing virtual environment.
)

echo [2/4] Installing required Python packages ...
".venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Package installation failed. Check your internet connection and retry.
    if not "%ROCK_NO_PAUSE%"=="1" pause
    exit /b 1
)

if not exist ".env" if exist ".env.example" (
    echo [3/4] Creating default .env configuration ...
    copy /Y ".env.example" ".env" >nul
) else (
    echo [3/4] Environment configuration ready.
)

echo [4/4] Initializing clean lab databases ...
".venv\Scripts\python.exe" run_lab.py --init-only
if errorlevel 1 (
    echo [ERROR] Database initialization failed.
    if not "%ROCK_NO_PAUSE%"=="1" pause
    exit /b 1
)

echo.
echo [SUCCESS] ROCK BANK LAB 2.0 is ready!
echo Double-click start_lab.bat to open http://127.0.0.1:8080 in your browser.
echo.
if not "%ROCK_NO_PAUSE%"=="1" if "%ROCK_CALLED_FROM_START%"=="" pause
endlocal
