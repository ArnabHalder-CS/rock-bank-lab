# Linux Installation Guide — ROCK BANK LAB 2.0

> **Verification Notice:** These scripts are designed for Ubuntu 22.04/24.04 LTS and Kali Linux non-root execution. Always run inside a dedicated lab VM or non-root local user account.

## Prerequisites
- Python 3.10+, `python3-venv`, and `pip`
- On Debian/Ubuntu/Kali if `venv` is missing:
  ```bash
  sudo apt-get update && sudo apt-get install -y python3 python3-venv python3-pip
  ```

## Non-Root Installation
```bash
tar -xzf ROCK-BANK-LAB-v2.0.0-linux.tar.gz
cd ROCK-BANK-LAB-v2.0.0
chmod +x install_linux.sh start_lab.sh stop_lab.sh reset_lab.sh
./install_linux.sh
```

## Launching, Stopping, and Resetting
- **Start:** `./start_lab.sh` -> open `http://127.0.0.1:8080`
- **Stop:** Press `Ctrl+C` or run `./stop_lab.sh`
- **Reset Bank Target Only:** `./reset_lab.sh`
- **Full Factory Reset:** `./reset_lab.sh --full`
