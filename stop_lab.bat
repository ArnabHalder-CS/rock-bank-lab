@echo off
setlocal
cd /d "%~dp0"

if not exist ".rockbank.pids" goto :fallback

powershell -NoProfile -Command "$p = Get-Content '.rockbank.pids' | ConvertFrom-Json; foreach ($k in @('gateway_pid','platform_pid','bank_pid','launcher_pid')) { $id = $p.$k; if ($id) { Stop-Process -Id $id -Force -ErrorAction SilentlyContinue; Write-Output ('Stopped ' + $k + ' ' + $id) } }"
del /Q ".rockbank.pids" >nul 2>&1
echo [OK] ROCK BANK LAB services stopped.
goto :eof

:fallback
echo [INFO] No .rockbank.pids file found. Checking for running rockbank-platform processes...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -match 'run_lab\.py|gateway\.py|rockbank' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue; Write-Output ('Stopped PID ' + $_.ProcessId) }"
echo [OK] Cleanup complete.
endlocal
