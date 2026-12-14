# Windows Quick Setup Guide — ROCK BANK LAB 2.0

Follow these 4 simple steps to install and start the lab on Windows 10 or Windows 11.

---

## Step 1 — Install Python (Skip if you already have Python 3.10+)
1. Download Python from **https://www.python.org/downloads/**
2. Open the installer and **check the box at the bottom: `Add Python to PATH`** before clicking **Install Now**.

## Step 2 — Download & Extract the Windows ZIP
1. Download `ROCK-BANK-LAB-v2.0.0-windows.zip`:
   `https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-windows.zip`
2. Right-click the ZIP file → click **Extract All...** → extract it to a normal folder (for example `Desktop\ROCK-BANK-LAB`).

## Step 3 — Double-click `start_lab.bat`
1. Open the extracted `ROCK-BANK-LAB-v2.0.0` folder.
2. Double-click **`start_lab.bat`** *(if Windows SmartScreen pops up, click **More info → Run anyway**)*.
3. On your very first run, it automatically installs dependencies (~30–60 seconds) and opens your browser to:
   **`http://127.0.0.1:8080`**

*(Note: Keep that terminal window open while using the lab.)*

## Step 4 — Create Your Account & Start Practicing
1. Click **Create Account** on `http://127.0.0.1:8080`.
2. Open **Attack Box** from the top-right bar to launch the simulated **ROCK Bank** target.
3. Check **Solutions & Commands** in the left sidebar anytime if you get stuck.

---

### Stopping or Resetting
- **Stop all services:** Double-click **`stop_lab.bat`** (or press `Ctrl + C` in the launcher window).
- **Reset Bank target only (keeps your student account & points):** Double-click **`reset_lab.bat`**.
- **Full factory reset:** Run `reset_lab.bat --full` in Command Prompt / PowerShell.
