# Security & Responsible-Use Policy

## Educational Purpose & Intentional Vulnerabilities
**ROCK BANK LAB** (`bank/`) intentionally contains 20 web application security vulnerabilities (SQLi, IDOR, Broken Access Control, Privilege Escalation, XSS, CSRF, SSRF, Path Traversal, Weak Auth, Session Forgery, Weak JWT, Mass Assignment, Insecure Upload, Race Condition, Rate Limiting, Open Redirect, XXE, Pickle Deserialization, and Business Logic / Info Exposure) strictly for controlled cybersecurity education.

## Mandatory Deployment Boundaries
1. **Never expose `bank/` to the public internet** or untrusted corporate/campus LANs.
2. **Keep services isolated:** Always access `bank/` (`:5000` / `bank.localhost:8080`) on a separate origin from `platform/` (`:8080` / `:5001`).
3. **Use synthetic data only:** Never enter real personal, banking, or organizational credentials.
4. **Protect secrets & student data:** Never commit `.env`, `.platform_secret`, `*.db`, or OAuth client secrets to version control.

## Reporting Unintended Security Issues
If you discover an unintended vulnerability inside the **hardened Student Academy (`platform/`)**, **Unified Gateway (`gateway.py`)**, or cloud deployment, please report it via `beamastermind.l4b@gmail.com` or [GitHub Issues](https://github.com/ArnabHalder-CS/rock-bank-lab/issues) rather than exploiting it outside authorized lab scope.
