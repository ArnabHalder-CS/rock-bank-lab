# Lab Safety Policy — ROCK BANK LAB 2.0

ROCK BANK LAB intentionally contains 20 severe web application vulnerabilities inside `bank/` for hands-on cybersecurity education.

## Mandatory Safety Rules
1. **Local / Host-Only Execution Only:** Keep `HOST=127.0.0.1` on workstations or use an isolated VirtualBox Host-Only network (`192.168.56.x`). Never bind the vulnerable banking app to a public IP or untrusted Wi-Fi/LAN.
2. **No Real Personal or Banking Data:** All accounts, balances, IFSCs, and cards are synthetic. Never enter real passwords, real PII, or real financial numbers.
3. **Separate Target from Academy:** Always run `bank/` (`:5000`) and `platform/` (`:5001`) as isolated origins; never merge them into the same cookie jar or SQLite database.
4. **Authorized Scope Only:** Apply exploitation techniques strictly inside your own ROCK BANK LAB instance.
5. **Disposable Environments:** When testing file upload, XXE, or deserialization objectives, prefer a dedicated lab VM or snapshot.
