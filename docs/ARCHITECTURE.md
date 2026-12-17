# Project Architecture

## Dual-Service Isolation Model

```text
  Student / Instructor Browser
       │
       ├──► http://127.0.0.1:5001  ──► platform/app.py (Hardened)
       │                                ├── platform.db / Postgres (bcrypt, cohorts, multi-range progress)
       │                                ├── Session-only Cookie: rockbank_platform_session (HttpOnly, SameSite=Lax)
       │                                ├── CSRF Token Validation + Strict CSP + L7 Flood Shield
       │                                └── Multi-Range Academy (CartKart /shop, NexusCorp /corp, SOC /soc, Role Exams)
       │
       └──► http://127.0.0.1:5000  ──► bank/app.py (Intentionally Vulnerable)
                                        ├── rockbank.db (MD5, accounts, tickets)
                                        ├── Cookie: session (unsigned Base64, intentional)
                                        └── 20 Banking Objectives (part of 62+ total Academy modules)
```

### Why Two Separate Services?
1. **Same-Origin Policy Protection:** Stored XSS (`/support`) and Reflected XSS (`/transactions`) inside `bank/` execute JavaScript in the `:5000` origin. Isolating the Academy and Instructor Panel on `:5001` prevents XSS payloads in the bank from reading Academy cookies or issuing authenticated requests against `/instructor/*`.
2. **Database Isolation:** Compromising `bank/rockbank.db` via SQL Injection or overwriting files via `bank/uploads/` traversal does not touch `platform/platform.db`.
3. **Non-Destructive Lab Reset:** Students or instructors can wipe and re-seed `bank/` (`--reset`) anytime without losing Academy accounts, cohorts, or lab scores.

## Folder Structure
- `bank/` — Vulnerable retail banking Flask app, Jinja templates (`20`), CSS/JS, and test suite (`tests/`).
- `platform/` — Secure Student Academy & Instructor Panel Flask app, `objectives.py`, templates (`17`), CSS, and security test suite (`tests/`).
- `docs/` — Technical, student, and instructor documentation.
- `vm/` — Linux provisioning scripts, `systemd` units, `Vagrantfile`, and VirtualBox OVA guide.
- `screenshots/` — Reference UI captures of the banking interface.
- `run_lab.py` — Unified cross-platform launcher.
