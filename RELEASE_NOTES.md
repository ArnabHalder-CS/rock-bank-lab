# ROCK BANK LAB v2.0.0 — Release Notes

**Release Date:** 2026-12-11

## Highlights
- **Unified Gateway Entry (`http://127.0.0.1:8080`):** Single local entry point routing CyberLab Academy (`:5001`) and isolated `bank.*` target traffic (`:5000`) with `ProxyFix` support for OAuth callbacks.
- **Windows One-Step Setup & Controls:** Added `install_windows.bat`, `start_lab.bat`, `stop_lab.bat`, `reset_lab.bat`, and `.env.example` with automatic `.env` loading and `--init-only` / `--open` launcher modes.
- **Linux Non-Root Setup Package:** Added `install_linux.sh`, `start_lab.sh`, `stop_lab.sh`, and `reset_lab.sh` alongside the Ubuntu 24.04 `vm/` Host-Only VirtualBox provisioning suite *(pending live Linux host verification)*.
- **Hardened Student Academy & Instructor Panel:** `bcrypt` credential hashing, CSRF protection, optional Google OAuth 2.0, career paths, achievements, leaderboard, cohort management, lab toggles, CSV progress export, and non-destructive progress resets.
- **20 Intentional Banking Vulnerabilities Preserved:** All 20 objectives across Foundation, Practitioner, Advanced, and Expert tiers remain verified in `bank/`.
- **Separated Documentation:** Separated student installation/lab documentation from confidential instructor materials.
