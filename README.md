# BE A MASTERMIND — ROCK BANK LAB 2.0

<p align="center">
  <img src="platform/static/bam-brand.png" alt="BE A MASTERMIND (BAM) Shield Emblem" width="148" />
</p>

<p align="center">
  <strong>BE A MASTERMIND — Offensive Security Academy, VAPT Cyber Range &amp; Simulated Banking Target</strong><br />
  <em>Built by <a href="https://github.com/ArnabHalder-CS">Arnab Halder</a> · 20 Practical Vulnerabilities · 5 Verifiable Credentials · Live Cloud &amp; Local Range</em>
</p>

<p align="center">
  <a href="https://rockbank-academy.onrender.com/"><img src="https://img.shields.io/badge/Live%20Academy-rockbank--academy.onrender.com-F43F5E?style=for-the-badge" alt="Live Academy" /></a>
  <a href="https://be-a-mastermind.onrender.com/"><img src="https://img.shields.io/badge/Official%20Site-be--a--mastermind.onrender.com-38BDF8?style=for-the-badge" alt="Official Website" /></a>
  <a href="#20-security-learning-objectives"><img src="https://img.shields.io/badge/Objectives-20%20OWASP%20Labs-8B5CF6?style=for-the-badge" alt="20 Labs" /></a>
  <a href="#certification-center--public-verification"><img src="https://img.shields.io/badge/Credentials-5%20Verified%20Tracks-22C55E?style=for-the-badge" alt="5 Credentials" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-slate?style=for-the-badge" alt="MIT License" /></a>
</p>

---

> **SECURITY & LAB SAFETY BOUNDARY:** The `bank/` application intentionally simulates **20 web & API vulnerabilities** (SQLi, IDOR/BOLA, Stored/Reflected XSS, CSRF, SSRF, XXE, Pickle RCE, Path Traversal, Race Conditions, JWT flaws) strictly for authorized education inside `bank/` (local `127.0.0.1` or sandboxed `/bank`). Meanwhile, the Academy (`platform/`) is strictly hardened against session hijacking, CSRF, XSS, scanner probes, and credential stuffing.

---

## Live Deployment

- **Online Cyber Academy & Practice Range:** [`https://rockbank-academy.onrender.com/`](https://rockbank-academy.onrender.com/) (`main` branch via `wsgi_cloud.py`)
- **Public Portal & Landing Site:** [`https://be-a-mastermind.onrender.com/`](https://be-a-mastermind.onrender.com/) (`website` branch)
- **Support & Inquiries:** `beamastermind.l4b@gmail.com`

---

## What's Inside BE A MASTERMIND 2.0

### 1. Obsidian Cyber Academy (`platform/`)
- **Student-First Hands-On Workspace:** Personalized dashboard, daily activity & login streak matrix, 4 structured **Career Paths**, CTF events, milestones, and real-time leaderboards.
- **Profile & Progress Boost (`/profile`, `/u/<username>`):** 5-step `+1%` / `+20 pts` Profile Boost setup (Bio, Avatar, LinkedIn, GitHub, Instagram/Language), solved-only Vulnerability Log, and public Hacker profiles.
- **Anti-Cheat Solution Book (`/solutions`):** Concise walkthrough guides covering live endpoints and penetration-testing techniques for all 20 vulnerabilities while **hiding flags for unsolved challenges** until genuinely captured.
- **Social Community & Direct Messaging (`/community`, `/messages`):** Stories/Notes bar, achievement posts with likes/saves/comments, username search, mutual follow friend badges, and real-time direct messages.
- **Auth & Accounts:** Bcrypt password hashing, `student.demo` starter account, self-registration (`student` role enforced), and optional Google OAuth 2.0 safe account linking.

### 2. Simulated Banking Target (`bank/`)
- Realistic synthetic Indian retail banking platform featuring accounts, NEFT/UPI transfers, beneficiary management, virtual cards, loans, downloadable statements, audit APIs, and staff onboarding.
- Runs isolated under separate session cookies (`rockbank_platform_session` vs bank session), separate databases, and dedicated sandbox routing (`wsgi_cloud.py` `/bank` or local `gateway.py` `bank.localhost:8080`).

### 3. Certification Center & Public Verification (`/certificate`, `/verify`)

<p align="center">
  <img src="platform/static/badges/master.png" alt="BAM-VAPT Master" width="110" />
  <img src="platform/static/badges/soc.png" alt="BAM-SOC Analyst" width="110" />
  <img src="platform/static/badges/def.png" alt="BAM-DEF Defense" width="110" />
  <img src="platform/static/badges/jpt.png" alt="BAM-JPT Pentester" width="110" />
  <img src="platform/static/badges/api.png" alt="BAM-API AppSec" width="110" />
</p>

| Credential ID Prefix | Track Name | Scope |
| :--- | :--- | :--- |
| **`RBL-...`** (`BAM-VAPT`) | **Web Application VAPT Mastery** | All 20 OWASP Web & API Objectives |
| **`BAM-SOC-...`** | **SOC Analyst Path** | Threat Triage, Logs & Access Auditing |
| **`BAM-DEF-...`** | **Junior Web Defense Specialist Path** | Secure Coding, Session & AppSec Hardening |
| **`BAM-JPT-...`** | **Junior Penetration Tester Path** | Web Exploitation & Reconnaissance VAPT |
| **`BAM-API-...`** | **Application & API Security Engineer Path** | JWT, SSRF, XXE, Deserialization & Concurrency |

- **Automatic Issuance:** Solving the final lab of any Career Path or all 20 objectives automatically mints and registers the credential in PostgreSQL/SQLite.
- **Checklist & Preview Center:** Per-track live completion checklists (`✓` / `!`), explicit **Generate Certificate** action, and safe watermarked Layout Preview (`?preview=1`) before unlocking.
- **Verifiable Credentials (`1600×960` Canvas PNG/PDF):** Every issued credential embeds the student's full name, course title, **BE A MASTERMIND** Cybersecurity Academy seal, track-specific 3D crest, **Code-128B optical barcode** + **ISO-18004 QR code** (`platform/cert_codes.py`), and **HMAC-SHA256 signature** verifiable publicly at `/verify/<cert_code>`.

### 4. Academy Security Hardening (`platform/app.py`)
- **Session Hijacking & Fixation Defense:** 15-minute inactivity timeout, rolling session ID rotation, User-Agent session binding, logout replay revocation, `HttpOnly` + `SameSite=Lax` cookies, and global device sign-out.
- **Active WAF & Scanner Blocking:** Blocks automated attack/enumeration signatures (`Hydra`, `Acunetix`, `Nessus`, `Metasploit`, `sqlmap`, `nikto`, `dirbuster`, `gobuster`, `john`), credential-stuffing rate limiting, and secret/path probes (`.env`, `.git`, `.aws`, etc.).
- **Strict Headers:** Strict CSP (`default-src 'self'; script-src 'self'` with zero inline scripts), HSTS, `X-Frame-Options`, and CORS/CSRF protection.

---

## Architecture Overview

| Component | Entry Point | Role | Storage |
| :--- | :--- | :--- | :--- |
| **Cloud Dispatcher** | `wsgi_cloud.py` | Mounts Academy at `/` and sandboxed Bank Target at `/bank` for single-service cloud hosting | PostgreSQL (Neon) or SQLite (`db_compat.py`) |
| **Local Unified Gateway** | `gateway.py` | Local reverse proxy unifying Academy (`127.0.0.1:8080`) and Bank (`bank.localhost:8080`) | Proxies `:5001` & `:5000` |
| **Cyber Academy** | `platform/app.py` | Auth, 20 labs tracker, Solution Book, Community, DMs, Certification Center, `/verify` | `platform/platform.db` / `DATABASE_URL` |
| **ROCK Bank Target** | `bank/app.py` | Intentionally vulnerable retail banking app (20 objectives) | `bank/rockbank.db` |
| **Docker Stack** | `docker-compose.yml` | Multi-container local isolated range | Named volumes |

---

## 20 Security Learning Objectives

| Tier | Range | Vulnerability Classes |
| :--- | :--- | :--- |
| **Foundation** | `01 – 05` | SQL Injection · IDOR / BOLA · Broken Access Control · Privilege Escalation · Stored XSS |
| **Practitioner** | `06 – 10` | Reflected XSS · Cross-Site Request Forgery (CSRF) · Server-Side Request Forgery (SSRF) · Path Traversal · Weak Authentication |
| **Advanced** | `11 – 15` | Session Management Weakness · JWT Validation Weakness · Mass Assignment · Insecure File Upload · Race Condition |
| **Expert** | `16 – 20` | Rate Limiting Weakness · Open Redirect · XML External Entity (XXE) · Insecure Deserialization · Business Logic / Sensitive Data Exposure |

*(Actual exploit flags are never exposed in this README or in unsolved Academy UI views.)*

---

## Running Locally

### Option A — Python Virtual Environment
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

- **Academy Portal (Gateway):** `http://127.0.0.1:8080`
- **Direct Academy:** `http://127.0.0.1:5001`
- **Direct Bank Target:** `http://127.0.0.1:5000` (or `http://bank.localhost:8080`)

### Option B — Platform Helper Scripts & Docker
- **Windows:** `install_windows.bat` then `start_lab.bat` (`stop_lab.bat` / `reset_lab.bat`)
- **Linux:** `./install_linux.sh` then `./start_lab.sh` (`./stop_lab.sh` / `./reset_lab.sh`)
- **macOS:** `./install_macos.sh` then `./start_macos.sh` (`./stop_macos.sh` / `./reset_macos.sh`)
- **Docker:** `cp .env.example .env && docker compose up -d --build`

### Seed Credentials (Local Development)
- **Academy Student (`platform/`):** `student.demo` / `Student@2026!` *(override via `ROCKBANK_STUDENT_PASS`)*
- **Bank Target (`bank/`):** `arjun.mehta` / `Password@123`, `neha.kapoor` / `Password@456`, `admin` / `Adm1n@2024` *(100% synthetic test data)*

---

## Automated Verification Suites

Run both test suites to verify the Academy security controls, certificates, community features, and all 20 bank target labs:

```bash
# Student Academy, WAF, Session Defense & Certificate Tests (26 tests)
python -m pytest platform/tests/test_platform.py -v

# ROCK Bank Vulnerable Target Labs Suite (44 tests)
python -m pytest bank/tests/test_rockbank.py -v
```

---

## Documentation Index

- **Guides:** [Setup Guide](docs/INSTALLATION_AND_SETUP.md) · [Lab Usage](docs/LAB_USAGE_GUIDE.md) · [OAuth Setup](docs/student/FIRST_RUN_AND_OAUTH.md) · [Troubleshooting](docs/TROUBLESHOOTING.md)
- **Engineering:** [Architecture](docs/ARCHITECTURE.md) · [Database Schema](docs/DATABASE.md) · [Security & Isolation](docs/SECURITY_AND_ISOLATION.md) · [Testing Guide](docs/TESTING.md) · [Release Notes](RELEASE_NOTES.md)

---

## License

Licensed under the [MIT License](LICENSE). Built and maintained by **Arnab Halder** (`BE A MASTERMIND`).
