@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

call stop_lab.bat >nul 2>&1

if "%~1"=="--full" goto :full_reset

echo Resetting ROCK Bank target database only...
"%PY_EXE%" run_lab.py --reset-bank --no-start
echo [OK] Bank target reset complete. Academy progress preserved.
echo      Pass --full to also reset Academy progress.
goto :eof

:full_reset
echo Resetting ROCK Bank target AND Student Academy database...
"%PY_EXE%" run_lab.py --reset-bank --no-start
"%PY_EXE%" run_lab.py --reset-platform --no-start
echo [OK] Full factory reset complete.
endlocal
