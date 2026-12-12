# Troubleshooting Guide

## 1. Port 5000 or 5001 Already in Use
Override the default ports using environment variables:
```bash
# Windows PowerShell
$env:BANK_PORT="5050"; $env:PLATFORM_PORT="5051"; python run_lab.py

# Linux / macOS
BANK_PORT=5050 PLATFORM_PORT=5051 python3 run_lab.py
```
*(Remember to adjust the SSRF target URL in Objective #8 to match `BANK_PORT`.)*

## 2. Single-Use Bank Lab State Exhausted (`onboard` or `redeem-cashback`)
If `/onboard/a91f7e2c` says *"invalid or has already been used"* or `neha.kapoor` has already redeemed `WELCOME100`, reset only the bank target:
```bash
python run_lab.py --reset-bank
```
This restores fresh bank seed data without touching Academy accounts or scores.

## 3. SQLite `PermissionError` on Windows When Resetting
Stop both Flask servers (`Ctrl+C`) before running `--reset-bank` or `--reset-platform` so no open SQLite handle locks the `.db` file on Windows.

## 4. `ModuleNotFoundError: No module named 'flask'` (or `bcrypt`, `jwt`, `lxml`)
Ensure your virtual environment is activated and install dependencies:
```bash
pip install -r requirements.txt
```

## 5. `CSRF token missing` (400 Bad Request) on Platform Forms
If you cleared browser cookies or restarted `platform/app.py` without `.platform_secret`, refresh the page (`F5`) to obtain a fresh session and CSRF token before submitting.

## 6. Student Cannot Access `/instructor`
This is expected security behavior (`403 Forbidden`). Sign out and use `/instructor/login` with an instructor account (`instructor` / `Instructor@2026!`).
