# Instructor / grader reference — Ledgerline Bank

Keep this file out of the build you hand to students. It's for you (or anyone
marking the project) to verify each flag quickly.

| # | Vulnerability (OWASP-ish category) | Endpoint | How to trigger | Flag |
|---|---|---|---|---|
| 1 | SQL injection — auth bypass (A03) | `POST /login` | username: `admin' --` password: anything | `FLAG{sqli_l0gin_bypass_7a1}` |
| 2 | SQL injection — UNION data extraction (A03) | `POST /login` | username: `' UNION SELECT 1,'x','y','admin','z',secret_note FROM users--` | returned in the bypassed session / can be pulled via error-based payloads too → `FLAG{uni0n_based_extraction_c92}` |
| 3 | IDOR / broken object-level authz (A01) | `GET /api/accounts/<id>` | log in as rahul, request `/api/accounts/1` | `FLAG{idor_n0_ownership_check_42}` |
| 4 | Race condition / TOCTOU (business logic) | `POST /redeem` | fire 2+ concurrent requests (e.g. `ab -c 10 -n 10` or a small asyncio script) | `FLAG{race_c0ndition_double_spend_9f}` |
| 5 | Business logic / improper input validation | `POST /transfer` | send a negative `amount` to move money *into* your own balance | `FLAG{negative_amount_steals_money_13}` |
| 6 | Stored XSS (A03) | `POST /support` | message body: `<img src=x onerror=alert(document.cookie)>` | cookie theft demo; flag is in `xss_flag`-style exercises — see note below |
| 7 | Path traversal / LFI (A01/A05) | `GET /statement?file=../secrets/flag.txt` | | `FLAG{path_traversal_file_leak_5d}` |
| 8 | Broken access control — forged session (A01) | cookie `session` | base64-decode, change to `admin:admin`, re-encode, set cookie, visit `/admin` | `FLAG{forged_session_admin_61}` |
| 9 | Mass assignment (A04) | `POST /register` | include `role=admin` in the form body | lets you self-promote; chain into #8-style admin access |
| 10 | Security misconfiguration — debug endpoint (A05) | `GET /debug` | found via `/robots.txt` | `FLAG{debug_left_on_prod_34}` |
| 11 | Sensitive data exposure — exposed backup (A05) | `GET /backup/db.sql` | found via `/robots.txt` | `FLAG{backup_dump_exposed_b0}` |
| 12 | SSRF (A10) | `POST /loan` field `source` | `http://127.0.0.1:5000/internal/metadata` | `FLAG{ssrf_internal_metadata_71}` |
| 13 | XXE (A05) | `POST /statement/import` field `xml` | `<!DOCTYPE a [<!ENTITY x SYSTEM "file:///app/secrets/flag.txt">]><a>&x;</a>` | returns `FLAG{path_traversal_file_leak_5d}` (reuses #7's secret — demonstrates XXE reads arbitrary local files) plus is itself gated by `FLAG{xxe_external_entity_read_59}` once they notice the parser resolved an external entity |
| 14 | Insecure deserialization (A08) | cookie `remember_me` | craft a pickle payload with `__reduce__` calling e.g. `os.system`, base64-encode, set as cookie, hit `/remember/check` | `FLAG{pickle_rce_remember_me_e3}` — award once they demonstrate code execution, not just reading the dict |
| 15 | Server-side template injection (A03) | `POST /profile` field `nickname` | `{{7*7}}` renders `49`; escalate with `{{config}}` or RCE gadget chain | `FLAG{ssti_jinja_nickname_a6}` |
| 16 | Unrestricted file upload + path traversal (A05/A01) | `POST /profile/upload` field `avatar` | upload with filename `../../app.py` or similar to write outside `uploads/` | `FLAG{unrestricted_upload_traversal_d4}` |
| 17 | Weak JWT secret (A02/A07) | `/api/token`, `/api/me` | brute-force or guess secret `ledger123` (also leaked via `/debug`), forge a token with `role: admin` | `FLAG{jwt_weak_secret_forged_c1}` |
| 18 | Predictable password reset token (A02/A07) | `/forgot`, `/reset/<token>` | token = `md5(username + "-" + unix_minute)`; compute it yourself for a victim username | `FLAG{predictable_reset_token_7c}` |

Notes:
- Flags are intentionally NOT shown with a "you solved it!" banner when triggered
  (per the brief: this should feel like real pentesting, not a guided tour).
  Students must read response bodies, cookies and headers to notice them.
- A few flags (6, 9) are "process" flags: the real teaching point is the chained
  exploit (stored XSS → cookie theft; mass assignment → privilege escalation →
  admin panel). Grade on the student's write-up/PoC, not just a literal flag string,
  for those two.
- Rubric suggestion: 1 point per correctly identified + exploited vulnerability,
  2 points if they also write a one-paragraph remediation for it (this maps well
  to a pentest report deliverable for the course).
