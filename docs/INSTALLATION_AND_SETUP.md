# Installation & Setup Guide

## Prerequisites
- **Python:** 3.10+ (tested on Python 3.14.6)
- **OS:** Windows 10/11, Ubuntu 22.04/24.04 LTS, or macOS
- **Network:** Local-only (`127.0.0.1`) or isolated VirtualBox Host-Only network (`192.168.56.x`)

## 1. Create a Virtual Environment

### Windows (PowerShell)
```powershell
cd rockbank-platform
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Linux / macOS
```bash
cd rockbank-platform
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Configure Environment Variables (Optional)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Bind interface. Keep `127.0.0.1` on local hosts; use a Host-Only IP inside an isolated VM. |
| `BANK_PORT` | `5000` | Port for `bank/app.py`. |
| `PLATFORM_PORT` | `5001` | Port for `platform/app.py`. |
| `BANK_URL` | `http://127.0.0.1:5000` | URL shown in Academy links to launch the banking target. |
| `ROCKBANK_INSTRUCTOR_PASS` | `Instructor@2026!` | Seed password for `instructor` on first platform DB initialization. |
| `ROCKBANK_STUDENT_PASS` | `Student@2026!` | Seed password for `student.demo` on first platform DB initialization. |
| `PLATFORM_SECRET_KEY` | Auto-generated in `.platform_secret` | Flask session signing key for `platform/`. |

## 3. Start the Platform

```bash
python run_lab.py
```

Or run the two services in separate terminals:
```bash
# Terminal 1 (Vulnerable Bank)
cd bank && python app.py

# Terminal 2 (Student Academy & Instructor Panel)
cd platform && python app.py
```
