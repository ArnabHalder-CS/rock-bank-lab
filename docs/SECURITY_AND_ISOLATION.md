# Security & Isolation Guide

## Threat Model of ROCK BANK LAB

ROCK BANK LAB intentionally implements 20 critical security weaknesses inside `bank/` for authorized cybersecurity education. Those weaknesses include:
- **Remote Code Execution (RCE):** `pickle.loads()` on the `notif_prefs` cookie (`/notifications`).
- **Arbitrary File Write:** Unsanitized `f.filename` upload path joining (`/cards`).
- **Server-Side Request Forgery (SSRF):** Unfiltered `requests.get()` (`/loans`).
- **XML External Entity (XXE):** External entity & network resolution enabled (`/statements/import`).
- **SQL Injection, XSS, CSRF, Broken Access Control, Weak JWT, and Weak Hashing.**

## Mandatory Isolation Rules

1. **Never deploy `bank/` on the public internet** or on a bridged corporate/university LAN.
2. **Keep services separated:**
   - `bank/` (`:5000`) and `platform/` (`:5001`) run as separate processes on separate origins with distinct cookies and databases.
3. **VM & OS Confinement:**
   - Inside Linux/OVA deployments, run both services under a dedicated unprivileged `rockbank` system user (never `root`).
   - Use `systemd` sandboxing (`NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/opt/rockbank/bank /opt/rockbank/platform`) so file traversal/upload or deserialization labs cannot modify OS files.
   - Configure VirtualBox with **Host-Only Networking** (and no bridged/NAT port-forwarding to the internet).
4. **Platform Security Controls (`platform/`):**
   - `bcrypt` password hashing for all student and instructor credentials.
   - Per-session random CSRF tokens validated on every state-changing request.
   - `HttpOnly`, `SameSite=Lax` signed session cookies.
   - Parameterized SQLite queries (`?` placeholders) and Jinja2 autoescaping (`CSP` header enabled).
   - Server-side database role checks (`@instructor_required`) preventing horizontal or vertical privilege escalation.
5. **Test Isolation:**
   - All automated tests run inside `tempfile.mkdtemp` directories and target only `127.0.0.1` ephemeral servers.
