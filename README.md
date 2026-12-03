<div align="center">

# 🏦 LEDGERLINE BANK
### *A Deliberately Vulnerable Banking Application for Offensive Security Training*

![status](https://img.shields.io/badge/status-local--only-critical?style=for-the-badge)
![license](https://img.shields.io/badge/license-MIT%20%2B%20responsible--use-blue?style=for-the-badge)
![vulns](https://img.shields.io/badge/planted%20vulnerabilities-18-red?style=for-the-badge)
![stack](https://img.shields.io/badge/stack-Flask%20%2B%20SQLite-black?style=for-the-badge)
![purpose](https://img.shields.io/badge/purpose-education%20only-success?style=for-the-badge)

*A full-stack fake bank — SQL backend, loan desk, support chat, admin panel —*
*built to be broken. In the spirit of OWASP Juice Shop and DVWA, scoped to a*
*single realistic application rather than a grab-bag of puzzle rooms.*

</div>

---

## ⚠️ READ THIS FIRST

> This application is **intentionally insecure by design.** It contains working
> examples of SQL injection, remote-code-execution-capable deserialization,
> SSRF, XXE, and more. It is built for **local, authorized security training
> only.**
>
> - ✅ Run it on `127.0.0.1` or an isolated VM/container.
> - ✅ Attack it, break it, learn from it.
> - ❌ **Never** deploy it on a public server with no access control.
> - ❌ **Never** use anything you learn here against a system you don't own
>   or don't have written permission to test.

Full legal terms are in [**License & Responsible Use**](#-license--responsible-use--terms) below — please actually read that section once.

---

## 📖 Table of Contents

- [What this is](#-what-this-is)
- [Quick start](#-quick-start)
- [What's hidden inside](#-whats-hidden-inside-18-vulnerability-classes)
- [Repository layout](#-repository-layout)
- [Suggested workflow](#-suggested-workflow-for-your-pentest-report)
- [Pushing to your own GitHub](#-pushing-to-your-own-github-one-command)
- [Going live (optional, advanced)](#-optional--advanced-putting-it-on-a-live-url)
- [License & Responsible Use / Terms](#-license--responsible-use--terms)
- [Disclaimer](#-disclaimer)

---

## 🎯 What this is

A single realistic web application — not a collection of disconnected
challenge pages — themed as **Ledgerline Bank**: accounts, transfers, a loan
desk, a support chat, an admin panel, password reset, file uploads, a mobile
API with token auth. Underneath, it's backed by a real SQL (SQLite) database
holding customer records, balances, and PAN numbers, the way a real fintech
app would be structured.

**18 vulnerability classes** are planted across it, covering most of the
**OWASP Top 10** plus a few extras that most beginner labs skip: race
conditions, SSRF, XXE, insecure deserialization, and SSTI.

**The important design choice:** unlike Juice Shop, nothing here pops up a
"✅ Challenge Solved!" banner the moment you trigger a bug. Exploiting
something just gets you *data back* — a JSON field, a file, a cookie, a page
— and you have to actually read it and recognise what you're holding, the
same way a real pentest engagement works. `hints.md` gives you a nudge toward
*where* to look, never a payload.

---

## 🚀 Quick start

**Option A — plain Python**
```bash
pip install -r requirements.txt
python app.py
```
Open **http://127.0.0.1:5000**

**Option B — Docker (recommended for a lab/classroom)**
```bash
docker compose up --build
```
Same URL, fully isolated from your host filesystem.

**Seed logins:** `rahul / rahul123` · `priya / priya123`
Restarting the app resets the database to its original state.

---

## 🕵️ What's hidden inside (18 vulnerability classes)

<details>
<summary><b>Click to expand — spoiler warning if you're the one meant to find these yourself</b></summary>

| # | Category | Vibe |
|---|---|---|
| 1–2 | SQL Injection | login bypass **and** UNION-based data extraction |
| 3 | IDOR | read anyone's account by changing an ID |
| 4 | Race Condition | double-redeem a one-time promo code |
| 5 | Business Logic Flaw | negative transfer amounts move money the wrong way |
| 6 | Stored XSS | support chat renders messages unescaped |
| 7 | Path Traversal / LFI | statement download trusts a raw filename |
| 8 | Broken Access Control | session cookie is just base64, no signature |
| 9 | Mass Assignment | registration form trusts a client-supplied role |
| 10 | Security Misconfiguration | a debug endpoint left reachable |
| 11 | Sensitive Data Exposure | an unauthenticated DB backup file |
| 12 | SSRF | loan desk fetches any URL you give it |
| 13 | XXE | statement importer resolves external XML entities |
| 14 | Insecure Deserialization | "remember me" cookie is an unpickled blob |
| 15 | SSTI | profile nickname renders as a Jinja2 template |
| 16 | Unrestricted File Upload | avatar upload, no extension/path checks |
| 17 | Weak Secrets | JWT signed with a guessable key |
| 18 | Predictable Tokens | password-reset token is trivially computable |

</details>

Submit flags you find on `/scoreboard`. Stuck for a while? `hints.md` has one
nudge per vulnerability — read only the one you're stuck on.

---

## 🗂️ Repository layout

```
ledgerline/
├── app.py                    # the entire application (Flask + SQLite, single file)
├── requirements.txt
├── Dockerfile / docker-compose.yml
├── Procfile / render.yaml    # optional live-deploy config, see below
├── hints.md                  # nudges for students — no payloads, no flags
├── instructor-solutions.md   # full exploit + flag key — grader/instructor only
├── push_to_github.sh         # one-command push to a GitHub repo you create
├── LICENSE                   # MIT + responsible-use clause
└── .gitignore                # keeps bank.db / uploads / runtime files out of git
```

---

## 📋 Suggested workflow for your pentest report

1. **Recon** the site manually and with `curl` / Burp Suite — check every
   form, cookie, header, and the JS console.
2. Check `/robots.txt` early. "Disallowed" doesn't mean protected.
3. For every bug you find, write down: the endpoint, the request that
   triggers it, the flag, the real-world impact ("an attacker could drain
   any account"), and a one-line fix. **That write-up is your deliverable** —
   it's structured exactly like a professional pentest report.
4. Use `hints.md` only after you've genuinely tried for a while.

---

## 📤 Pushing to your own GitHub (one command)

1. On GitHub: **New repository** → name it → leave it **empty** (no
   README/license/gitignore — this folder already has its own).
2. From inside this folder:
   ```bash
   bash push_to_github.sh https://github.com/<you>/ledgerline-bank.git
   ```
   That's it — init, add, commit, branch, remote, and push, all in one go.

Anyone who wants to pentest it clones the repo and runs it **locally**,
exactly like DVWA or Juice Shop. No live server for you to maintain.

---

## 🌐 (Optional / advanced) Putting it on a live URL

This repo is built to run **locally by default**. That's intentional, not a
limitation — real vulnerable-lab projects are distributed this way because
some of their bugs (like this one's working deserialization RCE) are genuinely
dangerous to leave reachable by the whole internet.

If you ever want a *supervised* live demo for a specific audience,
`render.yaml`, `Procfile`, and an `ACCESS_CODE` gate (`/enter`) are already
wired into `app.py` — set the `ACCESS_CODE` environment variable, deploy, and
share the URL + code only with people you're actively demoing to. Suspend the
service when you're done. Treat it as an occasional, switched-on-purpose
thing, not the default way people reach this lab.

---

## ⚖️ License & Responsible Use / Terms

This project is released under the **MIT License**, with an **additional
responsible-use clause** — see [`LICENSE`](./LICENSE) for the full legal text.
In short:

| | |
|---|---|
| **You may** | use, copy, modify, and share this code for learning, teaching, and coursework. |
| **You must** | run it only on systems you own or a lab/classroom you control, and keep it off the public internet without an access gate. |
| **You must not** | use any technique or payload from this project against a system you don't own or don't have written authorization to test. |
| **No warranty** | provided "as is," for educational purposes — the authors accept no liability for misuse. |

This mirrors the terms under which DVWA, OWASP Juice Shop, and WebGoat are
distributed — a well-established, legitimate category of open-source project.

---

## 🛑 Disclaimer

Ledgerline Bank is **fictional**. All usernames, balances, PAN numbers, and
"bank" branding are placeholder data for a training exercise and do not
represent any real institution, customer, or financial record. Built for a
college cybersecurity course project — not a product, not financial software,
not for production use under any circumstances.

<div align="center">

*Happy hacking — responsibly. 🔐*

</div>
