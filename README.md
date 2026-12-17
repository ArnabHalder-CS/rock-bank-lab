# BE A MASTERMIND — Multi-Range Cybersecurity Academy & Lab Platform

<p align="center">
  <img src="platform/static/bam-brand.png" alt="BE A MASTERMIND (BAM) Shield Emblem" width="148" />
</p>

<p align="center">
  <strong>BE A MASTERMIND — Multi-Range Cybersecurity Academy, VAPT Sandbox &amp; SOC Blue Team Platform</strong><br />
  <em>Built by <a href="https://github.com/ArnabHalder-CS">Arnab Halder</a> · 62 Hands-On Labs Across 4 Environments · Role &amp; Track Credentials · Live Cloud &amp; Local Range</em>
</p>

<p align="center">
  <a href="https://rockbank-academy.onrender.com/"><img src="https://img.shields.io/badge/Live%20Academy-rockbank--academy.onrender.com-F43F5E?style=for-the-badge" alt="Live Academy" /></a>
  <a href="https://be-a-mastermind.onrender.com/"><img src="https://img.shields.io/badge/Official%20Site-be--a--mastermind.onrender.com-38BDF8?style=for-the-badge" alt="Official Website" /></a>
  <a href="#20-security-learning-objectives"><img src="https://img.shields.io/badge/Labs-62%20Multi--Range%20Modules-8B5CF6?style=for-the-badge" alt="62 Multi-Range Labs" /></a>
  <a href="#certification-center--public-verification"><img src="https://img.shields.io/badge/Credentials-Book%20%2B%20Role%20Exams-22C55E?style=for-the-badge" alt="Verified Credentials" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-slate?style=for-the-badge" alt="MIT License" /></a>
</p>

---

> **SECURITY & LAB SAFETY BOUNDARY:** All vulnerable applications run strictly isolated for authorized security training: **ROCK Bank** (`bank/`, 20 Web/Auth labs), **CartKart Store** (`/shop/`, 14 E-Commerce labs including SSRF, CSRF, Race Condition, IDOR, XXE, Stored XSS, GraphQL & NoSQL), **NexusCorp Office** (`/corp/`, 20 SSO, SSTI, SAML, OAuth2, OWASP API & CI/DevOps labs), and **SOC Blue Team** (`/soc`, 8 Email Phishing, DMARC, Macro, WAF, DNS C2, K8s & IR modules). Meanwhile, the Academy core (`platform/`) enforces session-only auth, 15-min idle logout, UA hijack detection, CSRF/CSP, and active scanner blocking.

---

## Live Deployment

- **Online Cyber Academy & Practice Range:** [`https://rockbank-academy.onrender.com/`](https://rockbank-academy.onrender.com/) (`main` branch via `wsgi_cloud.py`)
- **Public Portal & Landing Site:** [`https://be-a-mastermind.onrender.com/`](https://be-a-mastermind.onrender.com/) (`website` branch)
- **Support & Inquiries:** `beamastermind.l4b@gmail.com`

---

## What's Inside BE A MASTERMIND 2.0

### 1. Obsidian Cyber Academy (`platform/`)
- **Book-First Unified Workspace:** Dynamic Academy-wide score, unified Milestone Ladder (`Initiate` -> `Mastermind`), daily green activity streak matrix, multi-range **Career Paths**, CTF events, and combined leaderboards across Red + Blue tracks.
- **4 Standalone Training Domains (`/targets`, `/labs`, `/books`):** **ROCK Bank** (20 Retail Banking labs), **CartKart Store** (14 standalone E-Commerce labs with SSRF, CSRF, Race Condition, IDOR, XXE, Stored XSS, GraphQL & NoSQL), **NexusCorp Workplace** (20 Enterprise SSO/SSTI/SAML/OAuth2/API/DevOps labs), and **SOC Blue Team** (8 Email Phishing, DMARC, Macro & Incident Triage modules).
- **TryHackMe-Style Solution Hub (`/solutions`):** Domain-tabbed walkthroughs (`ROCK Bank`, `CartKart Store`, `NexusCorp Office`, `SOC Blue Team`) kept cleanly separate from lab briefings so hints never spoil exploits.
- **60-Min Practical Proctored Exams (`/exams`):** Randomized per-attempt practical certification exams (`BAM-CPT` & `BAM-CSOC`) with 2 lifetime attempts, 7-day cooldown, Fullscreen + Webcam presence continuity monitoring.
- **Auth & Accounts:** Session-only auth cookies (cleared on browser exit), 15-min inactivity auto-logout, rolling SID rotation, Bcrypt password hashing, self-registration (`student` role enforced), and optional Google OAuth 2.0 safe account linking.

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
| **`RBL-...`** (`BAM-VAPT`) | **Web Application VAPT Mastery** | All 20 Core ROCK Bank Web & API Objectives |
| **`BAM-RTBK-...`** | **Red Team & Offensive VAPT Book** | All 54 Offensive Modules (Bank + CartKart + NexusCorp) |
| **`BAM-SOCBK-...`** | **SOC Blue Team & Phishing Defense Book** | All 8 Email Phishing, DMARC, DNS C2 & IR Modules |
| **`BAM-CPT-...`** | **Certified Web & API Penetration Tester** | 60-Min Proctored Black-Box VAPT Role Exam |
| **`BAM-CSOC-...`** | **Certified SOC Analyst & Responder** | 60-Min Proctored SOC Incident Response Role Exam |
| **`BAM-SOC-...`** | **SOC Analyst Path** | Threat Triage, Logs & Access Auditing |
| **`BAM-DEF-...`** | **Junior Web Defense Specialist Path** | Secure Coding, Session & AppSec Hardening |
| **`BAM-JPT-...`** | **Junior Penetration Tester Path** | Web Exploitation & Reconnaissance VAPT |
| **`BAM-API-...`** | **Application & API Security Engineer Path** | JWT, SSRF, XXE, Deserialization & Concurrency |

- **Automatic Issuance:** Solving the final lab of any Career Path, Specialization Book, or passing a 60-minute Role Exam automatically mints and registers the credential in PostgreSQL/SQLite.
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
| **Cyber Academy** | `platform/app.py` | Multi-range tracker (62 labs), Books Hub, SOC Phishing, Tabbed Solution Book, Role Exams, `/verify` | `platform/platform.db` / `DATABASE_URL` |
| **ROCK Bank + Multi-Targets** | `bank/app.py`, `targets_apps.py` | Standalone Banking (20), CartKart Store (14), NexusCorp Workplace (20), SOC Blue Team (8) | `bank/rockbank.db` / isolated state |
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
