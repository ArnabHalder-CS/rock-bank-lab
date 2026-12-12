# Database Documentation

ROCK BANK LAB maintains two completely separate SQLite databases.

---

## 1. Banking Target Database (`bank/rockbank.db`)

Initialized safely on startup by `ensure_schema_and_seed()` (creates tables only if missing and inserts seed rows only when `users` is empty).

### Tables
- `users(id, username UNIQUE, password_hash, role, display_name, bio, is_premium, daily_limit)` — Stores synthetic customers and bank admin with unsalted MD5 hashes (intentional).
- `accounts(id, user_id, number_masked, balance)` — Bank account balances and masked account numbers (`XXXX-XXXX-4521`, etc.).
- `transactions(id, account_id, description, amount, created_at)` — Ledger entries.
- `tickets(id, user_id, subject, body)` — Customer support tickets (raw HTML stored for Stored XSS).
- `redeemed(user_id, code)` — Cashback redemptions (lacks `UNIQUE(user_id, code)` for TOCTOU race condition).
- `onboarding_links(token PRIMARY KEY, intended_role, used)` — Staff onboarding invites (`a91f7e2c`).
- `login_attempts(username, ts)` — Login failure timestamps (audits brute force without throttling).
- `valid_sessions(cookie_value PRIMARY KEY, username, created_at)` — Tracks genuine logins so `/admin` can detect forged session cookies.

### Resetting `bank/rockbank.db`
```bash
python run_lab.py --reset-bank
```
Deletes `bank/rockbank.db` and runtime directories (`statements/`, `secrets_store/`, `uploads/`, `internal_feed/`) and re-creates fresh synthetic seed data.

---

## 2. Academy & Instructor Database (`platform/platform.db`)

Initialized safely on startup by `ensure_schema_and_seed()`.

### Tables
- `cohorts(id, name UNIQUE, code UNIQUE, description, created_at)` — Training batches (`ROCK2026` seeded by default).
- `platform_users(id, username UNIQUE, password_hash, full_name, email, role, cohort_id, is_active, created_at)` — Student and instructor accounts hashed with `bcrypt`.
- `lab_settings(slug PRIMARY KEY, is_active, updated_at)` — Per-lab availability toggle controlled by instructors.
- `student_completions(id, user_id, slug, points_awarded, completed_at, UNIQUE(user_id, slug))` — Current active lab completions and points.
- `submissions(id, user_id, slug, submitted_value, is_correct, points_awarded, is_archived, submitted_at)` — Complete submission audit trail (archived rather than deleted during instructor progress resets).
- `hint_unlocks(id, user_id, slug, hint_index, unlocked_at, UNIQUE(user_id, slug, hint_index))` — Tracks revealed hints per student.
- `reset_events(id, reset_by_user_id, scope, target_user_id, snapshot_json, created_at)` — Immutable JSON snapshots saved whenever an instructor resets student or cohort progress.

### Resetting `platform/platform.db`
- **Soft Progress Reset (Recommended):** Use `/instructor` or `/instructor/students/<id>` in the Instructor Panel. Clears active `student_completions` and `hint_unlocks` while preserving student accounts, cohorts, archived `submissions`, and `reset_events`.
- **Full Factory Reset:**
  ```bash
  python run_lab.py --reset-platform
  ```
