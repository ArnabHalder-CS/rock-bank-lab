# ROCK BANK LAB

<p align="center">
  <img src="docs/assets/hero-showcase.png" alt="BE A MASTERMIND — ROCK BANK LAB v2.0.0" width="760" />
</p>

<p align="center">
  <strong>BE A MASTERMIND — Offensive Security Training Platform &amp; Simulated Banking Target • v2.0.0</strong><br />
  <em>20 Vulnerabilities • One Banking Environment • Unlimited Learning</em>
</p>

<p align="center">
  <a href="https://github.com/ArnabHalder-CS/rock-bank-lab/releases/tag/v2.0.0"><img src="https://img.shields.io/badge/Release-v2.0.0-crimson?style=for-the-badge&logo=github" alt="Release v2.0.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License: MIT" /></a>
  <a href="#direct-downloads--platform-support"><img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux%20%7C%20Docker%20%7C%20macOS-8b5cf6?style=for-the-badge" alt="Platforms" /></a>
  <a href="#"><img src="https://img.shields.io/badge/Python-3.10%2B-ffd480?style=for-the-badge&logo=python" alt="Python 3.10+" /></a>
  <a href="#20-security-learning-objectives"><img src="https://img.shields.io/badge/Objectives-20%20Challenges-e11d48?style=for-the-badge" alt="20 Objectives" /></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/Scope-Localhost%20Isolated-4ade80?style=for-the-badge" alt="Localhost Isolated" /></a>
</p>

---

> **CRITICAL LAB SAFETY WARNING:** The `bank/` application intentionally contains **20 web application security vulnerabilities** (including SQL Injection, Pickle RCE, SSRF, XXE, Path Traversal, XSS, and CSRF). **Never expose `bank/` to the public internet or untrusted networks.** Run strictly on `127.0.0.1` or inside an isolated lab environment.

---

## Overview

**ROCK BANK LAB** (part of the **BE A MASTERMIND** training suite) is an educational, simulated Indian retail banking security environment built for hands-on application security testing, penetration-testing methodology, and secure-coding remediation.

Rather than isolated CTF toy puzzles, learners investigate realistic banking workflows — accounts, UPI/NEFT transfers, cards, loans, statements, staff onboarding, and audit APIs — paired with a hardened Student Academy & Instructor Administration platform behind a single local gateway:

1. **ROCK Bank Target (`bank/`)** — Intentionally vulnerable Flask + SQLite retail banking target containing 20 realistic vulnerability classes across 4 difficulty tiers.
2. **Student Academy (`platform/`)** — Hardened CyberLab portal featuring registration, offline login, optional Google OAuth 2.0, guided career paths, objective submission, scoring, leaderboards, CTF events, achievements, and remediation writeups.
3. **Instructor Administration (`/instructor`)** — Role-restricted cohort management, student analytics, CSV export, lab controls, and soft/hard reset tools.
4. **Unified Gateway (`gateway.py`)** — Reverse proxy routing Academy traffic and isolated `bank.localhost` host traffic cleanly through a single local address (`http://127.0.0.1:8080`).

> **Public Website Branch:** See the [`website`](https://github.com/ArnabHalder-CS/rock-bank-lab/tree/website) branch for the standalone **BE A MASTERMIND** showcase & download portal.  
> **Release Notes & Digests:** [`RELEASE_NOTES.md`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/tag/v2.0.0) · [`SECURITY.md`](SECURITY.md)

---

## Platform Architecture & Isolation

| Component | Path | Default URL | Database | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| **Unified Gateway** | `gateway.py` | `http://127.0.0.1:8080` | `—` | Single unified entry point routing Academy and isolated Bank target traffic |
| **ROCK Bank Target** | `bank/` | `http://127.0.0.1:5000` | `bank/rockbank.db` | Intentionally vulnerable banking target (20 objectives) |
| **Student Academy & Instructor** | `platform/` | `http://127.0.0.1:5001` | `platform/platform.db` | Hardened CyberLab dashboard, Attack Box launcher, progress & scoring |
| **Docker Compose Stack** | `docker-compose.yml` | `http://127.0.0.1:8080` | Named Volumes | Non-root containerized deployment bound exclusively to `127.0.0.1` |

Running `bank/` and `platform/` on **separate ports, separate cookie names, and separate SQLite databases** enforces Same-Origin Policy isolation so exploits inside the banking target cannot compromise student scores or instructor sessions.

---

## Direct Downloads & Platform Support

Download verified release archives directly from [**GitHub Releases `v2.0.0`**](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/tag/v2.0.0):

| Platform | Release Asset | Run Method | Status |
| :--- | :--- | :--- | :--- |
| **Windows 10 / 11** | [`ROCK-BANK-LAB-v2.0.0-windows.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-windows.zip) | Extract and run `install_windows.bat` then `start_lab.bat` | Verified on Windows |
| **Linux (Ubuntu / Kali)** | [`ROCK-BANK-LAB-v2.0.0-linux.tar.gz`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-linux.tar.gz) | Extract and run `./install_linux.sh` then `./start_lab.sh` | Package Ready |
| **Docker / Compose** | [`ROCK-BANK-LAB-v2.0.0-docker.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-docker.zip) | Configure `.env` and run `docker compose up -d --build` | Package Ready |
| **macOS (Intel & Silicon)** | [`ROCK-BANK-LAB-v2.0.0-macos.zip`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/ROCK-BANK-LAB-v2.0.0-macos.zip) | Extract and run `./install_macos.sh` then `./start_macos.sh` | Package Ready |

All archives include SHA-256 digests published in [`SHA256SUMS.txt`](https://github.com/ArnabHalder-CS/rock-bank-lab/releases/download/v2.0.0/SHA256SUMS.txt).

---

## Quick Start

### Option A — Platform Scripts

```powershell
# Windows
install_windows.bat
start_lab.bat
```

```bash
# Linux (Non-Root)
chmod +x install_linux.sh start_lab.sh stop_lab.sh reset_lab.sh
./install_linux.sh
./start_lab.sh
```

```bash
# macOS (Intel & Apple Silicon)
chmod +x install_macos.sh start_macos.sh stop_macos.sh reset_macos.sh
./install_macos.sh
./start_macos.sh
```

### Option B — Docker Compose

```bash
cp .env.example .env
docker compose up -d --build
```

### Option C — Manual Python Setup

```bash
git clone https://github.com/ArnabHalder-CS/rock-bank-lab.git
cd rock-bank-lab
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# Linux / macOS:      source .venv/bin/activate
pip install -r requirements.txt
python run_lab.py --init-only
python run_lab.py --open
```

Once running, open:
- **Unified Entry Point (Recommended):** `http://127.0.0.1:8080`
- **Direct Academy & Instructor Portal:** `http://127.0.0.1:5001`
- **Direct ROCK Bank Target:** `http://127.0.0.1:5000` *(or via Attack Box / `http://bank.localhost:8080`)*

*(Optional Google OAuth 2.0: copy `.env.example` to `.env` and set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI=http://127.0.0.1:8080/auth/google/callback`. Offline username/password login always remains active.)*

---

## 20 Security Learning Objectives

| Tier | Range | Vulnerability Classes |
| :--- | :--- | :--- |
| **Foundation** | `01 – 05` | SQL Injection · IDOR / BOLA · Broken Access Control · Privilege Escalation · Stored XSS |
| **Practitioner** | `06 – 10` | Reflected XSS · Cross-Site Request Forgery (CSRF) · Server-Side Request Forgery (SSRF) · Path Traversal · Weak Authentication |
| **Advanced** | `11 – 15` | Session Management Weakness · JWT Validation Weakness · Mass Assignment · Insecure File Upload · Race Condition |
| **Expert** | `16 – 20` | Rate Limiting Weakness · Open Redirect · XML External Entity (XXE) · Insecure Deserialization · Business Logic / Sensitive Data Exposure |

*(Flags, exploit walkthroughs, and solutions are intentionally omitted from this public repository.)*

---

## Seed Credentials & Lab Reset

### ROCK Bank Target (`http://127.0.0.1:5000`)

| Username | Password | Role | Account Masked |
| :--- | :--- | :--- | :--- |
| `arjun.mehta` | `Password@123` | `customer` | `XXXX-XXXX-4521` |
| `neha.kapoor` | `Password@456` | `customer` | `XXXX-XXXX-7788` |
| `admin` | `Adm1n@2024` | `admin` | `XXXX-XXXX-1001` |

### Student Academy & Instructor (`http://127.0.0.1:5001`)

| Username | Password | Role | Default Cohort |
| :--- | :--- | :--- | :--- |
| `student.demo` | `Student@2026!` | `student` | `ROCK2026` |
| `instructor` | `Instructor@2026!` | `instructor` | `N/A` |

> Set `ROCKBANK_INSTRUCTOR_PASS` and `ROCKBANK_STUDENT_PASS` in `.env` before first initialization in shared/classroom deployments.

### Resetting the Lab

```bash
# Reset Bank target only (keeps Academy accounts & scores intact)
python run_lab.py --reset-bank

# Reset Academy platform DB (restores clean seed database)
python run_lab.py --reset-platform
```

---

## Testing & Quality Assurance

Run the automated test suites for both the banking target and Academy platform:

```bash
# Banking target tests (or without pytest: python bank/tests/run_without_pytest.py)
python -m pytest bank/tests/test_rockbank.py -v

# Student Academy & gateway tests
python -m pytest platform/tests/test_platform.py -v
```

---

## Documentation Index

- **Installation & Guides:** [Main Setup Guide](docs/INSTALLATION_AND_SETUP.md) · [Windows](docs/student/WINDOWS_INSTALL.md) · [Linux](docs/student/LINUX_INSTALL.md) · [macOS](docs/student/MACOS_INSTALL.md) · [Docker](docs/student/DOCKER_INSTALL.md)
- **Usage & OAuth:** [First-Run & Google OAuth](docs/student/FIRST_RUN_AND_OAUTH.md) · [Student Lab Guide](docs/student/STUDENT_LAB_GUIDE.md) · [Lab Usage Guide](docs/LAB_USAGE_GUIDE.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- **Architecture & Security:** [Architecture](docs/ARCHITECTURE.md) · [Database Schema](docs/DATABASE.md) · [Security & Isolation](docs/SECURITY_AND_ISOLATION.md) · [Lab Safety Policy](docs/student/LAB_SAFETY_POLICY.md) · [Testing Guide](docs/TESTING.md)

---

## Security & Responsible Use Notice

- **Educational Purpose Only:** ROCK BANK LAB is built exclusively for authorized application security learning and secure-coding instruction.
- **Strict Network Isolation:** Never deploy this repository to public cloud infrastructure or expose `bank/` on external network interfaces.
- **No Real Financial Data:** All customer names, PANs, Aadhaar identifiers, IFSC codes, account balances, and transactions are 100% synthetic.

---

## License

This project is licensed under the [MIT License](LICENSE) — see the LICENSE file for details.
