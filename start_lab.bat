@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=.venv\Scripts\python.exe"
if not exist "%PY_EXE%" (
    echo [INFO] .venv not found. Running install_windows.bat first...
    call install_windows.bat
    if errorlevel 1 exit /b 1
)

echo Launching ROCK BANK LAB 2.0 at http://127.0.0.1:8080 ...
"%PY_EXE%" run_lab.py --open
endlocal
