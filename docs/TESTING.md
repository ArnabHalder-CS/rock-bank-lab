# Testing Instructions

Both services have independent automated test suites that execute inside isolated temporary directories (`tempfile.mkdtemp`) so workspace databases are never modified.

## 1. Run Banking Target Suite (`bank/tests/test_rockbank.py`)

```bash
cd bank
python -m pytest -v tests/test_rockbank.py
```

### Offline / Fallback Runner (No `pytest` Required)
Works on Windows, Linux, and macOS:
```bash
cd bank
python tests/run_without_pytest.py
```

### What `test_rockbank.py` Verifies
- Schema creation, persistence across restarts, and explicit `reset_everything()` wipe.
- Normal banking workflows (registration, login, all 10 logged-in customer views, transfers, downloads, uploads, support tickets, notification preferences).
- Stability fixes (`/accounts/99999` returns 404, card suffix matches logged-in user, unknown forged cookie redirects cleanly).
- All **20 vulnerability objectives**, including:
  - **SSRF (`test_08_ssrf`)** against a real ephemeral localhost WSGI server (`/internal/credit-feed`).
  - **JWT (`test_12_jwt_weakness`)** verifying both `alg: none` forgery and weak HMAC secret (`rb_m0bile_2024`) re-signing.
  - **Race Condition (`test_15_race_condition_concurrent`)** using synchronized concurrent threads via `threading.Barrier` against a live threaded server.
  - **XXE (`test_18_xxe`)** using cross-platform `Path.as_uri()` `file://` resolution.
  - **XSS (`test_05`, `test_06`)** verifying raw unescaped DOM reflection/storage + flag emission *(note: actual browser JavaScript execution requires a browser)*.

## 2. Run Academy & Instructor Platform Suite (`platform/tests/test_platform.py`)

```bash
cd platform
python -m pytest -v tests/test_platform.py
```

### What `test_platform.py` Verifies
- Platform seeding (20 lab settings, default cohort, instructor, demo student), persistence, and reset.
- Student registration enforces `role='student'` (ignoring `role=instructor` tampering) and `bcrypt` password hashing.
- CSRF enforcement (`400` without token) and SQLi resistance on login.
- Flag validation, hint unlocking, duplicate submission protection, and 20/20 certificate generation.
- Strict `@instructor_required` authorization (`403 Forbidden` for students on all `/instructor/*` routes).
- Cohort creation, lab availability toggles, CSV report export, and non-destructive progress resets preserving accounts and history.
