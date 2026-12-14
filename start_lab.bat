@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=.venv\Scripts\python.exe"
if not exist "%PY_EXE%" (
    echo [INFO] First run detected -- installing ROCK BANK LAB automatically...
    set "ROCK_CALLED_FROM_START=1"
    call install_windows.bat
    if errorlevel 1 exit /b 1
)

echo Launching ROCK BANK LAB 2.0 at http://127.0.0.1:8080 ...
"%PY_EXE%" run_lab.py --open
if errorlevel 1 (
    echo.
    echo [ERROR] Launcher exited unexpectedly. Check the message above.
    if not "%ROCK_NO_PAUSE%"=="1" pause
    exit /b 1
)
endlocal
