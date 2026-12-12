# ROCK BANK LAB

**Authorized Cybersecurity Training Platform** — an intentionally vulnerable Indian retail banking web application (`bank/`) paired with a hardened Student Academy & Instructor Administration Platform (`platform/`).

> **CRITICAL SAFETY WARNING:** The `bank/` application intentionally contains 20 classes of severe web security vulnerabilities (including SQLi, RCE via pickle deserialization, SSRF, XXE, arbitrary file upload traversal, XSS, and CSRF). **Never expose `bank/` to the public internet or untrusted networks.** Run only on `127.0.0.1` or inside an isolated Host-Only VirtualBox VM.

---

## Architecture Overview

| Component | Path | Default URL | Database | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Unified Gateway (Reverse Proxy)** | `gateway.py` | `http://127.0.0.1:8080` | `N/A` | Single unified entry point routing Academy & isolated `bank.*` host traffic. |
| **ROCK Bank Target** | `bank/` | `http://127.0.0.1:5000` | `bank/rockbank.db` | Intentionally vulnerable banking target (20 objectives). |
| **Student Academy & Instructor Panel** | `platform/` | `http://127.0.0.1:5001` | `platform/platform.db` | Hardened CyberLab 2.0 portal, career paths, leaderboard, CTF events, achievements, OAuth, and instructor controls. |
| **Docker Compose Stack** | `docker-compose.yml` | `http://127.0.0.1:8080` | Docker Volumes | Non-root containerized deployment with loopback port binding. |

Running `bank/` and `platform/` on **separate ports, separate cookie names, and separate SQLite databases** ensures Same-Origin Policy isolation so vulnerabilities inside the banking target cannot compromise student scores or instructor credentials.

---

## Quick Start (Windows & Linux)

### Windows
```bat
install_windows.bat
start_lab.bat
```

### Linux (Non-Root)
```bash
chmod +x install_linux.sh start_lab.sh stop_lab.sh reset_lab.sh
./install_linux.sh
./start_lab.sh
```

### macOS (Intel & Apple Silicon)
```bash
chmod +x install_macos.sh start_macos.sh stop_macos.sh reset_macos.sh
./install_macos.sh
./start_macos.sh
```

### Docker Compose
```bash
cp .env.example .env
docker compose up -d --build
```

### Manual / Custom Python Environment
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
pip install -r requirements.txt
python run_lab.py --init-only
python run_lab.py --open
```

Open:
- **Unified Entry Point (Recommended):** `http://127.0.0.1:8080`
- **Direct Academy & Instructor Portal:** `http://127.0.0.1:5001`
- **Direct ROCK Bank Target:** `http://127.0.0.1:5000` (or `http://bank.localhost:8080` via gateway)

*(Optional Google OAuth 2.0: copy `.env.example` to `.env` and set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI=http://127.0.0.1:8080/auth/google/callback`.)*

---

## Seed Credentials (Synthetic Lab Data Only)

### ROCK Bank (`http://127.0.0.1:5000`)
| Username | Password | Role | Account Masked |
| :--- | :--- | :--- | :--- |
| `arjun.mehta` | `Password@123` | `customer` | `XXXX-XXXX-4521` |
| `neha.kapoor` | `Password@456` | `customer` | `XXXX-XXXX-7788` |
| `admin` | `Adm1n@2024` | `admin` | `XXXX-XXXX-1001` |

Staff onboarding seed token: `/onboard/a91f7e2c` (single-use).

### Student Academy & Instructor Panel (`http://127.0.0.1:5001`)
| Username | Password | Role | Default Cohort |
| :--- | :--- | :--- | :--- |
| `student.demo` | `Student@2026!` | `student` | `ROCK2026` |
| `instructor` | `Instructor@2026!` | `instructor` | `N/A` |

> Set `ROCKBANK_INSTRUCTOR_PASS` and `ROCKBANK_STUDENT_PASS` environment variables before first startup in classroom/VM deployments.

---

## Resetting the Lab

- **Reset Bank target only** (preserves all Academy student accounts and scores):
  ```bash
  python run_lab.py --reset-bank
  # or directly inside bank/:
  python app.py --reset
  ```
- **Reset Academy platform DB** (wipes student accounts/scores back to seed state):
  ```bash
  python run_lab.py --reset-platform
  ```
- **Instructor soft reset** (via Web UI at `/instructor`): resets active student completions/scores while preserving user accounts, cohorts, and archived submission history.

---

## Documentation Index

### Student & General Documentation
- [Installation & Setup Guide](docs/INSTALLATION_AND_SETUP.md)
- [Windows Installation Guide](docs/student/WINDOWS_INSTALL.md)
- [Linux Installation Guide](docs/student/LINUX_INSTALL.md)
- [macOS Setup Guide](docs/student/MACOS_INSTALL.md)
- [Docker Setup Guide](docs/student/DOCKER_INSTALL.md)
- [First-Run & Google OAuth Guide](docs/student/FIRST_RUN_AND_OAUTH.md)
- [Student Lab Guide (20 Objectives)](docs/student/STUDENT_LAB_GUIDE.md)
- [Lab Usage Guide](docs/LAB_USAGE_GUIDE.md)
- [Lab Safety Policy](docs/student/LAB_SAFETY_POLICY.md)
- [Security & Responsible-Use Policy](SECURITY.md)
- [Security & Isolation Guide](docs/SECURITY_AND_ISOLATION.md)
- [Architecture Documentation](docs/ARCHITECTURE.md)
- [Database Documentation](docs/DATABASE.md)
- [Testing Instructions](docs/TESTING.md)
- [Troubleshooting Guide](docs/TROUBLESHOOTING.md)

### Instructor Documentation (Separated)
- [Instructor Administration Guide](docs/instructor/INSTRUCTOR_GUIDE.md)
- [Instructor Solutions (Confidential)](docs/instructor/INSTRUCTOR_SOLUTIONS.md)
