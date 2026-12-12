# Windows Installation Guide — ROCK BANK LAB 2.0

## Prerequisites
- Windows 10 or Windows 11 (64-bit)
- **Python 3.10+** installed with **"Add Python to PATH"** enabled

## Automated Installation
1. Extract the downloaded `ROCK-BANK-LAB-v2.0.0-windows.zip` archive to a local folder (for example `C:\Labs\ROCK-BANK-LAB`).
2. Double-click `install_windows.bat` or run in PowerShell/Command Prompt:
   ```bat
   install_windows.bat
   ```
   This script automatically creates `.venv`, installs dependencies from `requirements.txt`, copies `.env.example` to `.env` if absent, and initializes fresh databases + a unique `.platform_secret`.

## Launching & Stopping
- **Start:** Double-click `start_lab.bat` (starts Bank `:5000`, Academy `:5001`, and Unified Gateway `:8080`, then opens `http://127.0.0.1:8080`).
- **Stop:** Run `stop_lab.bat` or press `Ctrl+C` in the launcher window.

## Resetting Lab State
- **Reset Bank Target Only (keeps Academy scores):**
  ```bat
  reset_lab.bat
  ```
- **Full Factory Reset (Bank + Academy DB):**
  ```bat
  reset_lab.bat --full
  ```
