"""
ROCK BANK LAB 2.0 -- Student Academy & Instructor Administration Platform.

Runs as a separate hardened Flask service (default port 5001, separate SQLite
database `platform.db`, separate cookie name `rockbank_platform_session`) and is
accessible behind the unified gateway (`gateway.py` on port 8080) or Nginx so
students enter through one unified platform while keeping the intentionally
vulnerable ROCK Bank target (`bank/app.py` on port 5000) isolated.
"""
import csv
import io
import os
import re
import hmac
import gzip
import json
import time
import hashlib
import ipaddress
import secrets
import smtplib
import sqlite3
import threading
from collections import OrderedDict, deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from functools import wraps
from urllib.parse import unquote_plus, urlencode, urlparse

import bcrypt
import requests as http_client
from werkzeug.middleware.proxy_fix import ProxyFix

from cert_codes import encode_code128b, encode_qr_matrix
from db_compat import INTEGRITY_ERRORS, get_pool_stats, is_postgres_enabled, open_platform_connection
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from objectives import (
    ACHIEVEMENTS,
    ACHIEVEMENTS_BY_SLUG,
    CAREER_PATHS,
    CAREER_PATHS_BY_SLUG,
    CATEGORIES,
    CTF_EVENTS,
    FLAGS,
    LAB_SOLUTIONS,
    OBJECTIVES,
    OBJECTIVES_BY_SLUG,
)
from books_siem import (
    ACADEMY_BOOKS,
    BOOKS_BY_SLUG,
    SIEM_LABS,
    SIEM_LABS_BY_SLUG,
    run_spl_query,
)
from exams import (
    EXAM_SPECS,
    EXAMS_BY_SLUG,
    EXAM_DURATION_SECONDS,
    RETRY_COOLDOWN_SECONDS,
    MAX_ATTEMPTS,
    PASS_PERCENT,
    generate_attempt_payload,
    evaluate_attempt_state,
)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

app.config.update(
    SESSION_COOKIE_NAME="rockbank_platform_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PLATFORM_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=28800,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    SEND_FILE_MAX_AGE_DEFAULT=86400,
)


def _load_or_create_secret():
    env_key = os.environ.get("PLATFORM_SECRET_KEY") or os.environ.get("PLATFORM_SECRET")
    if env_key:
        return env_key
    secret_file = os.path.abspath(os.environ.get("PLATFORM_SECRET_FILE", ".platform_secret"))
    if os.path.exists(secret_file):
        with open(secret_file, "r", encoding="utf-8") as fh:
            val = fh.read().strip()
            if len(val) >= 32:
                return val
    val = secrets.token_hex(32)
    with open(secret_file, "w", encoding="utf-8") as fh:
        fh.write(val)
    try:
        os.chmod(secret_file, 0o600)
    except OSError:
        pass
    return val


app.secret_key = _load_or_create_secret()

DB = os.environ.get("PLATFORM_DB", "platform.db")
DEFAULT_STUDENT_PASS = os.environ.get("ROCKBANK_STUDENT_PASS", "Student@2026!")
GOOGLE_OAUTH_ONLY_SENTINEL = "!GOOGLE_OAUTH_ONLY!"

MILESTONE_TIERS = [
    {"name": "Initiate", "min_pts": 0, "tag": "Getting Started", "badge_cls": "badge"},
    {"name": "Apprentice", "min_pts": 300, "tag": "Foundation Explorer", "badge_cls": "badge badge-blue"},
    {"name": "Security Analyst", "min_pts": 750, "tag": "Practitioner Tier", "badge_cls": "badge badge-ok"},
    {"name": "Penetration Tester", "min_pts": 1350, "tag": "Halfway Milestone", "badge_cls": "badge badge-warn"},
    {"name": "Offensive Specialist", "min_pts": 2000, "tag": "Advanced Tier", "badge_cls": "badge badge-orange"},
    {"name": "Mastermind", "min_pts": 2700, "tag": "All 20 Objectives Complete", "badge_cls": "badge badge-err"},
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS cohorts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    code TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS platform_users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('student', 'instructor')),
    cohort_id INTEGER REFERENCES cohorts(id),
    is_active INTEGER NOT NULL DEFAULT 1,
    auth_provider TEXT NOT NULL DEFAULT 'local',
    google_sub TEXT,
    avatar_url TEXT DEFAULT '',
    bio TEXT DEFAULT '',
    languages TEXT DEFAULT '',
    github_url TEXT DEFAULT '',
    linkedin_url TEXT DEFAULT '',
    instagram_url TEXT DEFAULT '',
    terms_accepted_at TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS lab_settings (
    slug TEXT PRIMARY KEY,
    is_active INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS student_completions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    slug TEXT NOT NULL,
    points_awarded INTEGER NOT NULL,
    completed_at TEXT NOT NULL,
    UNIQUE(user_id, slug)
);

CREATE TABLE IF NOT EXISTS submissions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    slug TEXT NOT NULL,
    submitted_value TEXT NOT NULL,
    is_correct INTEGER NOT NULL,
    points_awarded INTEGER NOT NULL DEFAULT 0,
    is_archived INTEGER NOT NULL DEFAULT 0,
    submitted_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hint_unlocks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    slug TEXT NOT NULL,
    hint_index INTEGER NOT NULL,
    unlocked_at TEXT NOT NULL,
    UNIQUE(user_id, slug, hint_index)
);

CREATE TABLE IF NOT EXISTS lesson_views (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    slug TEXT NOT NULL,
    viewed_at TEXT NOT NULL,
    UNIQUE(user_id, slug)
);

CREATE TABLE IF NOT EXISTS activity_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    event_type TEXT NOT NULL,
    target_slug TEXT DEFAULT '',
    duration_seconds INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS student_achievements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    badge_slug TEXT NOT NULL,
    earned_at TEXT NOT NULL,
    UNIQUE(user_id, badge_slug)
);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    level TEXT NOT NULL DEFAULT 'info',
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reset_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    reset_by_user_id INTEGER NOT NULL REFERENCES platform_users(id),
    scope TEXT NOT NULL,
    target_user_id INTEGER,
    snapshot_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS daily_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    activity_date TEXT NOT NULL,
    login_count INTEGER NOT NULL DEFAULT 0,
    actions_count INTEGER NOT NULL DEFAULT 0,
    points_earned INTEGER NOT NULL DEFAULT 0,
    UNIQUE(user_id, activity_date)
);

CREATE TABLE IF NOT EXISTS user_follows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    follower_id INTEGER NOT NULL REFERENCES platform_users(id),
    followed_id INTEGER NOT NULL REFERENCES platform_users(id),
    created_at TEXT NOT NULL,
    UNIQUE(follower_id, followed_id)
);

CREATE TABLE IF NOT EXISTS direct_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL REFERENCES platform_users(id),
    recipient_id INTEGER NOT NULL REFERENCES platform_users(id),
    body TEXT NOT NULL,
    is_read INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS support_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ticket_number TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    category TEXT NOT NULL,
    subject TEXT NOT NULL,
    message TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    email_sent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_code TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    track_slug TEXT NOT NULL DEFAULT 'master',
    credential_title TEXT NOT NULL DEFAULT '',
    track_badge TEXT NOT NULL DEFAULT 'BAM-VAPT',
    sig_hmac TEXT NOT NULL DEFAULT '',
    cert_style TEXT NOT NULL DEFAULT 'standard',
    proctored_badge TEXT NOT NULL DEFAULT '',
    full_name TEXT NOT NULL,
    username TEXT NOT NULL,
    cohort_name TEXT NOT NULL DEFAULT 'Independent',
    total_score INTEGER NOT NULL,
    max_score INTEGER NOT NULL,
    completed_count INTEGER NOT NULL,
    issued_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS siem_completions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    lab_slug TEXT NOT NULL,
    score_awarded INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT NOT NULL,
    UNIQUE(user_id, lab_slug)
);

CREATE TABLE IF NOT EXISTS target_completions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    lab_slug TEXT NOT NULL,
    score_awarded INTEGER NOT NULL DEFAULT 0,
    completed_at TEXT NOT NULL,
    UNIQUE(user_id, lab_slug)
);

CREATE TABLE IF NOT EXISTS exam_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    exam_slug TEXT NOT NULL,
    attempt_number INTEGER NOT NULL DEFAULT 1,
    attempt_seed TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    solved_stages_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    fail_reason TEXT NOT NULL DEFAULT '',
    score_pct INTEGER NOT NULL DEFAULT 0,
    proctored_mode TEXT NOT NULL DEFAULT 'plan-b',
    strikes_json TEXT NOT NULL DEFAULT '{}',
    camera_verified INTEGER NOT NULL DEFAULT 0,
    started_ts INTEGER NOT NULL,
    expires_ts INTEGER NOT NULL,
    completed_ts INTEGER NOT NULL DEFAULT 0,
    retry_after_ts INTEGER NOT NULL DEFAULT 0,
    locked_permanent INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exam_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id INTEGER NOT NULL REFERENCES exam_attempts(id),
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    event_type TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS platform_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sid TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    ua_hash TEXT NOT NULL,
    created_ts INTEGER NOT NULL,
    last_seen_ts INTEGER NOT NULL,
    expires_ts INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS social_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    kind TEXT NOT NULL DEFAULT 'post',
    category TEXT NOT NULL DEFAULT 'AppSec',
    title TEXT NOT NULL DEFAULT '',
    caption TEXT NOT NULL,
    card_theme TEXT NOT NULL DEFAULT 'crimson',
    lab_slug TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS social_likes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL REFERENCES social_posts(id),
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    created_at TEXT NOT NULL,
    UNIQUE(post_id, user_id)
);

CREATE TABLE IF NOT EXISTS social_comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL REFERENCES social_posts(id),
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS social_saves (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL REFERENCES social_posts(id),
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    created_at TEXT NOT NULL,
    UNIQUE(post_id, user_id)
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES platform_users(id),
    token_hash TEXT UNIQUE NOT NULL,
    expires_ts INTEGER NOT NULL,
    used_at TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    author_name TEXT NOT NULL,
    role_label TEXT NOT NULL DEFAULT 'Student Learner',
    rating INTEGER NOT NULL,
    review_text TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS referrals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    referrer_id INTEGER NOT NULL REFERENCES platform_users(id),
    referred_user_id INTEGER NOT NULL UNIQUE REFERENCES platform_users(id),
    referrer_bonus INTEGER NOT NULL DEFAULT 200,
    welcome_bonus INTEGER NOT NULL DEFAULT 100,
    created_at TEXT NOT NULL
);
"""


def utcnow():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def week_ago_str():
    return (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S UTC")


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    if not hashed or hashed == GOOGLE_OAUTH_ONLY_SENTINEL:
        return False
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False


def google_oauth_config():
    cid = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    csec = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
    redir = os.environ.get("GOOGLE_REDIRECT_URI", "").strip()
    return {
        "enabled": bool(cid and csec),
        "client_id": cid,
        "client_secret": csec,
        "redirect_uri": redir,
    }


def db():
    return open_platform_connection(DB)


def get_db():
    if "db" not in g:
        g.db = db()
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def _migrate_existing_columns(c):
    cols = {r["name"] for r in c.execute("PRAGMA table_info(platform_users)").fetchall()}
    for col, sql_def in (
        ("auth_provider", "TEXT NOT NULL DEFAULT 'local'"),
        ("google_sub", "TEXT"),
        ("avatar_url", "TEXT DEFAULT ''"),
        ("bio", "TEXT DEFAULT ''"),
        ("languages", "TEXT DEFAULT ''"),
        ("github_url", "TEXT DEFAULT ''"),
        ("linkedin_url", "TEXT DEFAULT ''"),
        ("instagram_url", "TEXT DEFAULT ''"),
        ("terms_accepted_at", "TEXT DEFAULT ''"),
    ):
        if col not in cols:
            c.execute(f"ALTER TABLE platform_users ADD COLUMN {col} {sql_def}")
            if col == "terms_accepted_at":
                c.execute(
                    "UPDATE platform_users SET terms_accepted_at = created_at WHERE COALESCE(terms_accepted_at, '') = ''"
                )
    c.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_platform_users_google_sub "
        "ON platform_users(google_sub) WHERE google_sub IS NOT NULL"
    )
    cert_cols = {r["name"] for r in c.execute("PRAGMA table_info(certificates)").fetchall()}
    for col, sql_def in (
        ("track_slug", "TEXT NOT NULL DEFAULT 'master'"),
        ("credential_title", "TEXT NOT NULL DEFAULT ''"),
        ("track_badge", "TEXT NOT NULL DEFAULT 'BAM-VAPT'"),
        ("sig_hmac", "TEXT NOT NULL DEFAULT ''"),
        ("cert_style", "TEXT NOT NULL DEFAULT 'standard'"),
        ("proctored_badge", "TEXT NOT NULL DEFAULT ''"),
    ):
        if col not in cert_cols:
            c.execute(f"ALTER TABLE certificates ADD COLUMN {col} {sql_def}")


DEFAULT_SHOWCASE_PASS = os.environ.get("ROCKBANK_SHOWCASE_PASS", "Mastermind#Arnab94!")


def _seed_showcase_account(c, default_cohort: int, now: str):
    """Seed a private completed presentation account (skipped automatically during pytest unless called)."""
    showcase_pw = os.environ.get("ROCKBANK_SHOWCASE_PASS", DEFAULT_SHOWCASE_PASS)
    uname = "arnab.showcase"
    row = c.execute("SELECT * FROM platform_users WHERE username = ?", (uname,)).fetchone()
    if not row:
        c.execute(
            "INSERT OR IGNORE INTO platform_users "
            "(username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, bio, languages, avatar_url, github_url, linkedin_url, terms_accepted_at, created_at) "
            "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?, 'Python, Bash, SQL, JavaScript', '/static/avatars/cipher.svg', 'https://github.com/ArnabHalder-CS', 'https://www.linkedin.com/in/arnabhalder04', ?, ?)",
            (
                uname,
                hash_password(showcase_pw),
                "Arnab Halder",
                "arnab.showcase@beamastermind.local",
                default_cohort,
                "BE A MASTERMIND Cyber Range Showcase -- All Offensive, Enterprise, E-Commerce & SOC Labs Verified.",
                now,
                now,
            ),
        )
        row = c.execute("SELECT * FROM platform_users WHERE username = ?", (uname,)).fetchone()
    if not row:
        return
    uid = row["id"]

    # Complete all 20 ROCK Bank objectives + views + achievements
    for obj in OBJECTIVES:
        c.execute(
            "INSERT OR IGNORE INTO lesson_views (user_id, slug, viewed_at) VALUES (?, ?, ?)",
            (uid, obj["slug"], now),
        )
        c.execute(
            "INSERT OR IGNORE INTO student_completions (user_id, slug, points_awarded, completed_at) VALUES (?, ?, ?, ?)",
            (uid, obj["slug"], obj["points"], now),
        )
    for ach in ACHIEVEMENTS:
        c.execute(
            "INSERT OR IGNORE INTO student_achievements (user_id, badge_slug, earned_at) VALUES (?, ?, ?)",
            (uid, ach["slug"], now),
        )

    # Complete all 28 CartKart + NexusCorp targets and 8 SOC Blue Team labs
    from targets_apps import TARGET_LABS
    for tlab in TARGET_LABS:
        c.execute(
            "INSERT OR IGNORE INTO target_completions (user_id, lab_slug, score_awarded, completed_at) VALUES (?, ?, ?, ?)",
            (uid, tlab["slug"], tlab["points"], now),
        )
    for slab in SIEM_LABS:
        c.execute(
            "INSERT OR IGNORE INTO siem_completions (user_id, lab_slug, score_awarded, completed_at) VALUES (?, ?, ?, ?)",
            (uid, slab["slug"], slab["points"], now),
        )

    # Record Passed Proctored Practical Exams (BAM-CPT & BAM-CSOC)
    now_ts = int(time.time())
    for ex_slug in ("cpt", "csoc"):
        already_ex = c.execute(
            "SELECT 1 FROM exam_attempts WHERE user_id = ? AND exam_slug = ? AND status = 'PASSED'",
            (uid, ex_slug),
        ).fetchone()
        if not already_ex:
            seed, payload = generate_attempt_payload(ex_slug, uid, 1)
            c.execute(
                "INSERT INTO exam_attempts "
                "(user_id, exam_slug, attempt_number, attempt_seed, payload_json, solved_stages_json, "
                "status, fail_reason, score_pct, proctored_mode, strikes_json, camera_verified, "
                "started_ts, expires_ts, completed_ts, retry_after_ts, locked_permanent, created_at) "
                "VALUES (?, ?, 1, ?, ?, ?, 'PASSED', ?, 100, 'proctored', ?, 1, ?, ?, ?, 0, 0, ?)",
                (
                    uid,
                    ex_slug,
                    seed,
                    json.dumps(payload),
                    json.dumps([st.get("id") for st in payload.get("stages", [])] or ["s1", "s2", "s3", "s4"]),
                    "Passed All 4 Stages (100%)",
                    '{"focus":0,"camera":0}',
                    now_ts - 1800,
                    now_ts + 1800,
                    now_ts - 120,
                    now,
                ),
            )

    # Seed 10-day green streak activity
    for day_off in range(10):
        d_str = (datetime.now(timezone.utc) - timedelta(days=day_off)).strftime("%Y-%m-%d")
        c.execute(
            "INSERT OR IGNORE INTO daily_activity (user_id, activity_date, login_count, actions_count, points_earned) VALUES (?, ?, 1, 8, 250)",
            (uid, d_str),
        )
    c.commit()


def ensure_schema_and_seed():
    now = utcnow()
    with closing(db()) as c:
        try:
            c.executescript(SCHEMA)
            _migrate_existing_columns(c)
            if c.execute("SELECT COUNT(*) n FROM cohorts").fetchone()["n"] == 0:
                c.execute(
                    "INSERT OR IGNORE INTO cohorts (name, code, description, created_at) VALUES (?, ?, ?, ?)",
                    ("Cohort 2026 -- Foundations", "ROCK2026", "Default cybersecurity lab cohort", now),
                )
            default_cohort = c.execute("SELECT id FROM cohorts ORDER BY id ASC LIMIT 1").fetchone()["id"]

            for obj in OBJECTIVES:
                c.execute(
                    "INSERT OR IGNORE INTO lab_settings (slug, is_active, updated_at) VALUES (?, 1, ?)",
                    (obj["slug"], now),
                )

            if c.execute("SELECT COUNT(*) n FROM platform_users WHERE role='student'").fetchone()["n"] == 0:
                cur = c.execute(
                    "INSERT OR IGNORE INTO platform_users (username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, terms_accepted_at, created_at) "
                    "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?, ?)",
                    ("student.demo", hash_password(DEFAULT_STUDENT_PASS), "Demo Student", "student.demo@rockbank.local", default_cohort, now, now),
                )
                if cur.lastrowid:
                    c.execute(
                        "INSERT INTO notifications (user_id, title, body, level, is_read, created_at) VALUES (?, ?, ?, 'info', 0, ?)",
                        (cur.lastrowid, "Welcome to ROCK BANK LAB", "Start with Beginner objectives or explore a Career Path.", now),
                    )

            if c.execute("SELECT COUNT(*) n FROM social_posts").fetchone()["n"] == 0:
                demo_row = c.execute("SELECT id FROM platform_users WHERE role='student' ORDER BY id ASC LIMIT 1").fetchone()
                if demo_row:
                    did = demo_row["id"]
                    starter_items = [
                        ("story", "Streak", "Live on BE A MASTERMIND", "Starting my multi-target cybersecurity range streak today!", "crimson", ""),
                        ("post", "Achievement", "Inside the BE A MASTERMIND Range", "Exploring Red Team (ROCK Bank, CartKart, NexusCorp) and Blue Team Phishing & Incident Defense!", "obsidian", "sql_injection"),
                        ("post", "Lab Tip", "Browser DevTools > F12 Pro Tip", "Inspect Cookies, hidden inputs, and Network headers directly in Chrome DevTools to spot Mass Assignment & Session issues fast.", "blue", "mass_assignment"),
                    ]
                    for kind, cat, title, caption, theme, slug in starter_items:
                        c.execute(
                            "INSERT INTO social_posts (user_id, kind, category, title, caption, card_theme, lab_slug, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (did, kind, cat, title, caption, theme, slug, now),
                        )
            c.commit()
            if "PYTEST_CURRENT_TEST" not in os.environ and os.environ.get("ROCKBANK_ENABLE_SHOWCASE", "1") == "1":
                _seed_showcase_account(c, default_cohort, now)
        except INTEGRITY_ERRORS:
            c.rollback()


def reset_platform_db():
    if not is_postgres_enabled() and os.path.exists(DB):
        os.remove(DB)
    ensure_schema_and_seed()


def get_csrf_token() -> str:
    tok = session.get("_csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf_token"] = tok
    return tok


_AUTH_FAILURES = {}
_REG_ATTEMPTS = {}
_RESET_ATTEMPTS = {}
_BANNED_IPS = {}
_SCAN_PROBES = {}
_SCAN_404 = {}
_HTTP_FLOOD_WINDOW = {}
_FLOOD_STRIKES = {}
_ALERT_COOLDOWN = {}
_OPS_LOCK = threading.Lock()
_OPS_STATS = {
    "started_at": time.time(),
    "requests_total": 0,
    "waf_blocks": 0,
    "flood_blocks": 0,
    "recent_events": deque(maxlen=40),
}
SCAN_BAN_SECONDS = int(os.environ.get("SCAN_BAN_SECONDS", "900"))
MAX_TRACKED_IPS = 5000
OPS_ALERT_COOLDOWN_SEC = int(os.environ.get("OPS_ALERT_COOLDOWN_SEC", "3600"))
_CRITICAL_SCANNER_UAS = (
    "hydra", "thc-hydra", "medusa", "ncrack", "patator",
    "sqlmap", "sqlninja", "nikto", "gobuster", "feroxbuster", "dirbuster",
    "dirb/", "wfuzz", "ffuf", "nuclei", "wpscan", "acunetix",
    "nessus", "openvas", "appscan", "qualys", "nexpose", "rapid7",
    "arachni", "w3af", "skipfish", "vega/", "netsparker", "havij",
    "metasploit", "msfconsole", "meterpreter", "commix", "xsstrike",
    "dalfox", "xsser", "katana", "subfinder", "zgrab", "masscan", "nmap",
)

_CLOUDFLARE_NETS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
        "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )
)
_QUEUE_LOCK = threading.Lock()
_QUEUE_STATE = {"active": 0, "admitted_total": 0, "queued_served": 0}
_QUEUE_TICKETS = OrderedDict()
MAX_QUEUE_SIZE = 4000
QUEUE_TICKET_TTL_SEC = 300
ADMIT_PASS_SEC = 600

_ATTACK_TOOL_UA_TOKENS = (
    "hydra", "thc-hydra", "medusa", "ncrack", "patator",
    "sqlmap", "sqlninja", "nikto", "gobuster", "feroxbuster", "dirbuster",
    "dirb/", "wfuzz", "ffuf", "nuclei", "wpscan", "acunetix",
    "nessus", "openvas", "appscan", "qualys", "nexpose", "rapid7",
    "arachni", "w3af", "skipfish", "vega/", "netsparker", "havij",
    "metasploit", "msfconsole", "meterpreter", "commix", "xsstrike",
    "dalfox", "xsser", "katana", "subfinder", "zgrab", "masscan", "nmap",
    "python-requests", "python-urllib", "go-http-client", "libwww-perl", "scrapy",
)
_EXPLOIT_PAYLOAD_PATTERNS = (
    "<script", "javascript:", "onerror=", "onload=", "union select", "union all select",
    "' or 1=1", "\" or 1=1", "' or '1'='1", "waitfor delay", "pg_sleep(", "benchmark(",
    "{{7*7}}", "${7*7}", "#{7*7}", "<!entity", "system \"file://", "cmd.exe", "/bin/sh", "/bin/bash",
)
_COMMON_WEAK_PASSWORDS = {
    "12345678", "123456789", "1234567890", "password", "password123",
    "qwerty123", "admin123", "admin@123", "letmein123", "welcome123",
}
_SENSITIVE_PATH_FRAGMENTS = (
    "/.env", "/.git", "/.platform_secret", "/.htaccess", "/.htpasswd",
    "/.ssh", "/.aws", "/wp-login", "/wp-admin", "/phpmyadmin",
    "/adminer", "/server-status", "/actuator", "/etc/passwd", "/proc/", "/../",
)
_SENSITIVE_EXTENSIONS = (
    ".db", ".sqlite", ".sqlite3", ".sql", ".bak", ".old",
    ".swp", ".pem", ".key", ".pfx", ".log", ".ini", ".yml", ".yaml",
)


def _is_ip_banned(ip: str) -> bool:
    exp = _BANNED_IPS.get(ip)
    if not exp:
        return False
    if time.time() >= exp:
        _BANNED_IPS.pop(ip, None)
        return False
    return True


def _prune_ip_bucket(bucket: dict):
    """Bound per-IP tracking tables against memory-exhaustion botnets using spoofed IPs."""
    if len(bucket) > MAX_TRACKED_IPS:
        drop_n = len(bucket) - MAX_TRACKED_IPS + 250
        for old_key in list(bucket.keys())[:drop_n]:
            bucket.pop(old_key, None)


def _record_security_event(kind: str, ip: str, path: str, detail: str):
    with _OPS_LOCK:
        if kind.startswith("flood"):
            _OPS_STATS["flood_blocks"] += 1
        else:
            _OPS_STATS["waf_blocks"] += 1
        _OPS_STATS["recent_events"].appendleft({
            "ts": utcnow(),
            "kind": kind,
            "ip": ip,
            "path": path[:120],
            "detail": detail[:160],
        })
    _notify_ops_alert(kind, ip, path, detail)


def _send_transactional_email(to_email: str, subject: str, body: str, audit_subject: str = "", audit_body: str = "") -> bool:
    """Send an account-scoped email (such as password reset) via webhook relay or SMTP without exposing secrets."""
    recipient = _clean_header_val(to_email, 120)
    if not recipient:
        return False
    inbox = _clean_header_val(os.environ.get("SUPPORT_INBOX_EMAIL", "beamastermind.l4b@gmail.com"), 120)
    webhook_url = os.environ.get("MAIL_WEBHOOK_URL", "").strip()
    if webhook_url:
        try:
            r = http_client.post(
                webhook_url,
                json={
                    "secret": os.environ.get("MAIL_WEBHOOK_SECRET", "").strip(),
                    "admin_email": inbox,
                    "admin_subject": audit_subject or "[Academy] Account Security Notice",
                    "admin_body": audit_body or f"Account security action triggered for {recipient}.",
                    "visitor_email": recipient,
                    "visitor_subject": subject,
                    "visitor_body": body,
                },
                timeout=10,
                allow_redirects=True,
            )
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            return r.status_code == 200 and data.get("status") == "success"
        except Exception:
            return False

    smtp_host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "465"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    if not smtp_user or not smtp_pass:
        return False
    msg = EmailMessage()
    msg["Subject"] = _clean_header_val(subject, 180)
    msg["From"] = smtp_user
    msg["To"] = recipient
    msg.set_content(body)
    try:
        if smtp_port == 587:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=8) as s:
                s.starttls()
                s.login(smtp_user, smtp_pass)
                s.send_message(msg)
        else:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=8) as s:
                s.login(smtp_user, smtp_pass)
                s.send_message(msg)
        return True
    except Exception:
        return False


def _send_alert_email(subject: str, body: str) -> bool:
    inbox = _clean_header_val(os.environ.get("SUPPORT_INBOX_EMAIL", "beamastermind.l4b@gmail.com"), 120)
    webhook_url = os.environ.get("MAIL_WEBHOOK_URL", "").strip()
    if webhook_url:
        try:
            r = http_client.post(
                webhook_url,
                json={
                    "secret": os.environ.get("MAIL_WEBHOOK_SECRET", "").strip(),
                    "admin_email": inbox,
                    "admin_subject": subject,
                    "admin_body": body,
                    "alert_only": True,
                },
                timeout=10,
                allow_redirects=True,
            )
            return r.status_code == 200
        except Exception:
            return False

    smtp_host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "465"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    if not smtp_user or not smtp_pass:
        return False
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp_user
    msg["To"] = inbox
    msg.set_content(body)
    try:
        if smtp_port == 587:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=8) as s:
                s.starttls()
                s.login(smtp_user, smtp_pass)
                s.send_message(msg)
        else:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=8) as s:
                s.login(smtp_user, smtp_pass)
                s.send_message(msg)
        return True
    except Exception:
        return False


def _is_critical_security_alert(kind: str, ip: str, detail: str) -> bool:
    """Only email the founder on genuine/critical attacks; skip local tests and harmless bot pings."""
    ip_obj = _parse_ip_obj(ip)
    if ip_obj is not None and ip_obj.is_loopback:
        return False
    if kind in ("flood_throttle",):
        return False
    if kind == "waf_tool_ua":
        low_det = (detail or "").lower()
        return any(tok in low_det for tok in _CRITICAL_SCANNER_UAS)
    return kind in ("flood_ban", "waf_payload", "waf_probe_ban")


def _notify_ops_alert(kind: str, ip: str, path: str, detail: str):
    if app.config.get("TESTING") and os.environ.get("OPS_ALERTS_IN_TESTS") != "1":
        return
    if not _is_critical_security_alert(kind, ip, detail):
        return
    now_ts = time.time()
    with _OPS_LOCK:
        last_ts = _ALERT_COOLDOWN.get(kind, 0.0)
        if now_ts - last_ts < OPS_ALERT_COOLDOWN_SEC:
            return
        _ALERT_COOLDOWN[kind] = now_ts
        stats_snap = dict(_OPS_STATS)
    subject = f"[SECURITY ALERT] BE A MASTERMIND: {kind.upper()} from {ip}"
    body = (
        f"Automated Security Shield Alert\n"
        f"===============================\n"
        f"Event Type    : {kind}\n"
        f"Source IP     : {ip}\n"
        f"Target Path   : {path}\n"
        f"Detail        : {detail}\n"
        f"Timestamp UTC : {utcnow()}\n"
        f"Total Floods  : {stats_snap['flood_blocks']}\n"
        f"Total WAF Hits: {stats_snap['waf_blocks']}\n"
        f"Active Bans   : {len(_BANNED_IPS)}\n\n"
        f"Check live health anytime at: https://rockbank-academy.onrender.com/health\n"
    )
    if os.environ.get("OPS_ALERTS_SYNC") == "1":
        _send_alert_email(subject, body)
    else:
        threading.Thread(target=_send_alert_email, args=(subject, body), daemon=True).start()


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_INDEXNOW_KEY = "rbl8e4f2a9c7b1d40e593a21c8b6f0d3e71"
_BENIGN_ASSET_PATHS = frozenset({
    "/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png",
    "/robots.txt", "/sitemap.xml", "/llms.txt", "/llms-full.txt",
    f"/{_INDEXNOW_KEY}.txt", "/manifest.json", "/site.webmanifest", "/browserconfig.xml",
})


def _is_benign_wellknown_or_asset(raw_path: str) -> bool:
    p = (raw_path or "/").lower()
    return p.startswith("/.well-known/") or p in _BENIGN_ASSET_PATHS


def _parse_ip_obj(raw: str):
    try:
        return ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return None


def _is_cloudflare_ip(ip_str: str) -> bool:
    ip_obj = _parse_ip_obj(ip_str)
    if ip_obj is None:
        return False
    return any(ip_obj in net for net in _CLOUDFLARE_NETS)


def _is_internal_proxy_ip(ip_obj) -> bool:
    return ip_obj is not None and (ip_obj.is_private or ip_obj in _CGNAT_NET) and not ip_obj.is_loopback


def _ban_ip(ip: str, seconds: int = SCAN_BAN_SECONDS):
    # Never ban shared CDN edge proxies (would lock out all visitors behind a Cloudflare PoP).
    if not ip or ip == "unknown" or _is_cloudflare_ip(ip):
        return
    _prune_ip_bucket(_BANNED_IPS)
    _BANNED_IPS[ip] = time.time() + seconds


def _client_ip() -> str:
    # ProxyFix(x_for=1) unwraps Render's direct edge proxy hop into remote_addr.
    # Behind Cloudflare + Render (2+ hops), remote_addr becomes the Cloudflare PoP IP (or an internal RFC1918/CGNAT proxy).
    # Only trust CF-Connecting-IP / True-Client-IP when the peer IP actually verifies as Cloudflare (or internal proxy with CF-RAY + CF hop in XFF).
    remote = (request.remote_addr or "").strip()
    if remote:
        cf_ray = (request.headers.get("CF-RAY") or "").strip()
        xff_parts = [p.strip() for p in (request.headers.get("X-Forwarded-For") or "").split(",") if p.strip()]
        is_cf_hop = _is_cloudflare_ip(remote)
        is_internal_behind_cf = False
        if not is_cf_hop and cf_ray:
            rem_obj = _parse_ip_obj(remote)
            if _is_internal_proxy_ip(rem_obj):
                is_internal_behind_cf = any(_is_cloudflare_ip(p) for p in xff_parts)
        if is_cf_hop or is_internal_behind_cf:
            for hdr in ("CF-Connecting-IP", "True-Client-IP"):
                cand_obj = _parse_ip_obj(request.headers.get(hdr) or "")
                if cand_obj is not None and not _is_cloudflare_ip(str(cand_obj)):
                    return str(cand_obj)
            # Fallback: walk X-Forwarded-For right-to-left skipping trusted Cloudflare/internal proxies
            for hop in reversed(xff_parts):
                hop_obj = _parse_ip_obj(hop)
                if hop_obj is not None and not _is_cloudflare_ip(str(hop_obj)) and not _is_internal_proxy_ip(hop_obj):
                    return str(hop_obj)
    return remote or "unknown"


def _prune_window(bucket: dict, key, window_sec: int) -> list:
    now_ts = time.time()
    recent = [ts for ts in bucket.get(key, []) if now_ts - ts < window_sec]
    if recent:
        bucket[key] = recent
    else:
        bucket.pop(key, None)
    return recent


def _record_window(bucket: dict, key, window_sec: int):
    _prune_ip_bucket(bucket)
    recent = _prune_window(bucket, key, window_sec)
    recent.append(time.time())
    bucket[key] = recent


def _is_lab_sandbox_path(path: str) -> bool:
    p = (path or "/").lower()
    return p.startswith(("/exam-target/", "/api/siem/", "/siem/", "/api/exam/", "/shop", "/corp"))


@app.before_request
def block_attack_tools_and_leaks():
    with _OPS_LOCK:
        _OPS_STATS["requests_total"] += 1

    if (
        request.path == "/health"
        or request.path.startswith("/static/")
        or request.path.startswith("/api/queue/")
        or _is_benign_wellknown_or_asset(request.path)
    ):
        return

    ip = _client_ip()
    if _is_ip_banned(ip):
        return render_template(
            "error.html",
            code=403,
            message="Access temporarily blocked due to automated attack or scan activity.",
        ), 403

    raw_path = (request.path or "/").lower()
    in_lab_sandbox = _is_lab_sandbox_path(raw_path)
    is_auth_lab = in_lab_sandbox and bool(session.get("platform_user_id"))

    # Layer-7 HTTP Flood Shield: drops request bursts before touching Postgres/SQLite
    _record_window(_HTTP_FLOOD_WINDOW, ip, 60)
    win_60 = _HTTP_FLOOD_WINDOW.get(ip, [])
    now_ts = time.time()
    burst_10 = sum(1 for ts in win_60 if now_ts - ts < 10)
    limit_10 = int(os.environ.get("HTTP_FLOOD_10S_MAX", "180"))
    limit_60 = int(os.environ.get("HTTP_FLOOD_60S_MAX", "500"))
    if is_auth_lab:
        limit_10 = max(limit_10, 1500)
        limit_60 = max(limit_60, 4500)
    if burst_10 > limit_10 or len(win_60) > limit_60:
        if is_auth_lab:
            return Response(
                "Lab fuzzer rate cap reached. Slow down requests slightly.",
                status=429,
                headers={"Retry-After": "10", "Content-Type": "text/plain"},
            )
        _record_window(_FLOOD_STRIKES, ip, 600)
        strikes = len(_FLOOD_STRIKES.get(ip, []))
        if strikes >= 3:
            _ban_ip(ip)
            _record_security_event(
                "flood_ban",
                ip,
                request.path,
                f"Auto-banned after {strikes} flood bursts ({burst_10}/10s, {len(win_60)}/60s)",
            )
        else:
            _record_security_event(
                "flood_throttle",
                ip,
                request.path,
                f"Throttled HTTP burst ({burst_10}/10s, {len(win_60)}/60s)",
            )
        return Response(
            "Too many requests. Layer-7 Flood Shield throttled this connection.",
            status=429,
            headers={"Retry-After": "60", "Content-Type": "text/plain"},
        )

    ua_low = (request.headers.get("User-Agent") or "").lower()
    if not is_auth_lab and ua_low and any(tok in ua_low for tok in _ATTACK_TOOL_UA_TOKENS):
        _ban_ip(ip)
        _record_security_event("waf_tool_ua", ip, request.path, f"Blocked scanner UA: {ua_low[:60]}")
        return render_template(
            "error.html",
            code=403,
            message="Automated security scanning or brute-force tools are blocked on this platform.",
        ), 403
    is_dot_probe = raw_path.startswith("/.")
    is_static_dir = raw_path in ("/static", "/static/")
    is_traversal = "/../" in raw_path or raw_path.endswith("/..")
    is_sensitive_hit = (
        not in_lab_sandbox
        and (
            is_dot_probe
            or is_static_dir
            or is_traversal
            or any(frag in raw_path for frag in _SENSITIVE_PATH_FRAGMENTS)
            or raw_path.endswith(_SENSITIVE_EXTENSIONS)
        )
    )
    if is_sensitive_hit:
        _record_window(_SCAN_PROBES, ip, 300)
        if len(_SCAN_PROBES.get(ip, [])) >= 4:
            _ban_ip(ip)
            _record_security_event("waf_probe_ban", ip, request.path, "Banned after repeated sensitive path probes")
        return render_template("error.html", code=404, message="Page not found."), 404

    qs_raw = (request.query_string or b"").decode("utf-8", errors="ignore")
    qs_low = unquote_plus(qs_raw).lower()
    if (
        not in_lab_sandbox
        and request.path not in ("/solutions", "/search", "/labs", "/community", "/messages")
        and any(sig in qs_low for sig in _EXPLOIT_PAYLOAD_PATTERNS)
    ):
        _ban_ip(ip)
        _record_security_event("waf_payload", ip, request.path, "Blocked exploit signature in query string")
        return render_template(
            "error.html",
            code=403,
            message="Exploit payload blocked. Automated scanning activity has been banned.",
        ), 403


def _sign_admit_cookie(ip: str, exp_ts: int) -> str:
    secret = (app.secret_key or "rockbank-admit-key").encode("utf-8")
    sig = hmac.new(secret, f"admit:{ip}:{exp_ts}".encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{exp_ts}.{sig}"


def _has_valid_admit_cookie(ip: str) -> bool:
    raw = (request.cookies.get("bam_admit") or "").strip()
    if "." not in raw:
        return False
    exp_s, sig = raw.split(".", 1)
    try:
        exp_ts = int(exp_s)
    except ValueError:
        return False
    if exp_ts < int(time.time()):
        return False
    expected = _sign_admit_cookie(ip, exp_ts).split(".", 1)[1]
    return hmac.compare_digest(sig, expected)


def _prune_expired_queue_locked(now_ts: float):
    stale = [k for k, v in _QUEUE_TICKETS.items() if now_ts - v["ts"] > QUEUE_TICKET_TTL_SEC]
    for k in stale:
        _QUEUE_TICKETS.pop(k, None)
    while len(_QUEUE_TICKETS) > MAX_QUEUE_SIZE:
        _QUEUE_TICKETS.popitem(last=False)


@app.before_request
def enforce_admission_queue():
    path = request.path or "/"
    if (
        path == "/health"
        or path == "/ops"
        or path.startswith("/static/")
        or path.startswith("/api/queue/")
        or path.startswith("/api/support-tickets")
        or path.startswith("/api/public-reviews")
    ):
        return

    max_slots = int(os.environ.get("MAX_CONCURRENT_SLOTS", "14"))
    if max_slots < 0:
        return

    ip = _client_ip()
    has_pass = _has_valid_admit_cookie(ip)
    now_ts = time.time()

    with _QUEUE_LOCK:
        _prune_expired_queue_locked(now_ts)
        active = _QUEUE_STATE["active"]
        admit_immediately = active < max_slots or (has_pass and active < max_slots + 6)
        if admit_immediately:
            _QUEUE_STATE["active"] += 1
            _QUEUE_STATE["admitted_total"] += 1
            g._admit_slot_held = True
            return

        req_tid = re.sub(r"[^A-Za-z0-9_-]", "", (request.cookies.get("bam_q_tid") or ""))[:32]
        if req_tid and req_tid in _QUEUE_TICKETS:
            tid = req_tid
            _QUEUE_TICKETS[tid]["ts"] = now_ts
        else:
            tid = secrets.token_urlsafe(12)
            _QUEUE_TICKETS[tid] = {"ts": now_ts, "ip": ip}
        pos = list(_QUEUE_TICKETS.keys()).index(tid) + 1
        waiting_total = len(_QUEUE_TICKETS)

    raw_next = request.path if request.method != "GET" else (request.full_path.rstrip("?") or request.path)
    target_path = _safe_next_url(raw_next, "/dashboard")
    est_sec = max(2, pos * 2)
    resp = make_response(
        render_template(
            "waiting_room.html",
            tid=tid,
            position=pos,
            waiting_total=waiting_total,
            target_path=target_path,
            est_sec=est_sec,
        ),
        200,
    )
    resp.set_cookie("bam_q_tid", tid, max_age=QUEUE_TICKET_TTL_SEC, httponly=True, samesite="Lax")
    resp.headers["Retry-After"] = "3"
    resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
    return resp


@app.teardown_request
def release_admission_slot(exc=None):
    if getattr(g, "_admit_slot_held", False):
        g._admit_slot_held = False
        with _QUEUE_LOCK:
            if _QUEUE_STATE["active"] > 0:
                _QUEUE_STATE["active"] -= 1


@app.before_request
def enforce_csrf():
    if (
        request.path.startswith("/api/support-tickets")
        or request.path.startswith("/api/public-reviews")
        or request.path.startswith("/exam-target/")
        or request.path.startswith("/shop")
        or request.path.startswith("/corp")
    ):
        return
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        ref = request.headers.get("Referer", "")
        if ref and urlparse(ref).path.startswith("/bank"):
            abort(403, description="Cross-zone requests from /bank are blocked.")
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not sent or not hmac.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token.")


_GZIP_MIMES = frozenset({
    "text/html", "text/css", "application/javascript",
    "text/javascript", "application/json", "image/svg+xml",
})


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    if (request.path or "").startswith("/exam"):
        resp.headers["Permissions-Policy"] = "camera=(self), microphone=(), geolocation=(), payment=(), usb=()"
    else:
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "font-src 'self'; img-src 'self' data: https:; media-src 'self' blob: mediastream:; "
        "base-uri 'self'; frame-ancestors 'self'; object-src 'none';"
    )
    if request.is_secure or request.headers.get("X-Forwarded-Proto", "").lower() == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.path.startswith("/static/"):
        resp.headers["Cache-Control"] = "public, max-age=86400"
    elif session.get("sid"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        resp.headers["Pragma"] = "no-cache"
        resp.headers["Expires"] = "0"

    if (
        resp.status_code == 200
        and not resp.direct_passthrough
        and "Content-Encoding" not in resp.headers
        and resp.mimetype in _GZIP_MIMES
        and "gzip" in (request.headers.get("Accept-Encoding") or "").lower()
    ):
        raw = resp.get_data()
        if len(raw) >= 512:
            compressed = gzip.compress(raw, compresslevel=5)
            resp.set_data(compressed)
            resp.headers["Content-Encoding"] = "gzip"
            resp.headers["Content-Length"] = str(len(compressed))
            vary = resp.headers.get("Vary", "")
            if "Accept-Encoding" not in vary:
                resp.headers["Vary"] = f"{vary}, Accept-Encoding".strip(", ")
    return resp


SESSION_MAX_AGE_SEC = 28800
SESSION_IDLE_SEC = 900       # 15 minutes inactivity auto-logout
SESSION_ROTATE_SEC = 600     # 10 minutes rolling Session ID rotation


def _ua_fingerprint() -> str:
    ua = request.headers.get("User-Agent") or "unknown"
    return hashlib.sha256(ua.encode("utf-8")).hexdigest()[:24]


def _issue_platform_session(user_id: int) -> str:
    now_ts = int(time.time())
    sid = secrets.token_urlsafe(32)
    ua_hash = _ua_fingerprint()
    c = get_db()
    c.execute(
        "INSERT INTO platform_sessions (sid, user_id, ua_hash, created_ts, last_seen_ts, expires_ts, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (sid, user_id, ua_hash, now_ts, now_ts, now_ts + SESSION_MAX_AGE_SEC),
    )
    c.commit()
    session.clear()
    session["platform_user_id"] = user_id
    session["sid"] = sid
    session["ua_hash"] = ua_hash
    session["_last_activity_ts"] = now_ts
    session.permanent = False
    get_csrf_token()
    return sid


def _revoke_user_sessions(user_id: int, keep_sid: str = None):
    c = get_db()
    if keep_sid:
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE user_id = ? AND sid != ?", (user_id, keep_sid))
    else:
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE user_id = ?", (user_id,))
    c.commit()


def current_user():
    uid = session.get("platform_user_id")
    sid = session.get("sid")
    cookie_ua = session.get("ua_hash")
    if not uid or not sid or not cookie_ua:
        if uid or sid:
            session.clear()
        return None

    c = get_db()
    srow = c.execute(
        "SELECT id, sid, user_id, ua_hash, created_ts, last_seen_ts, expires_ts, revoked "
        "FROM platform_sessions WHERE sid = ? AND user_id = ?",
        (sid, uid),
    ).fetchone()
    now_ts = int(time.time())
    req_ua = _ua_fingerprint()

    if not srow or srow["revoked"]:
        session.clear()
        return None
    if now_ts > srow["expires_ts"] or (now_ts - srow["last_seen_ts"]) > SESSION_IDLE_SEC:
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE id = ?", (srow["id"],))
        c.commit()
        session.clear()
        return None
    in_lab_ctx = _is_lab_sandbox_path(request.path)
    if not in_lab_ctx and not (hmac.compare_digest(srow["ua_hash"], req_ua) and hmac.compare_digest(cookie_ua, req_ua)):
        # Suspected stolen session cookie replayed from another client/User-Agent: revoke server-side
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE id = ?", (srow["id"],))
        c.commit()
        session.clear()
        return None

    if not in_lab_ctx and request.method == "GET" and (now_ts - srow["created_ts"]) >= SESSION_ROTATE_SEC:
        # Rolling Session ID rotation every 10 minutes invalidates any older copied cookie
        new_sid = secrets.token_urlsafe(32)
        c.execute(
            "UPDATE platform_sessions SET sid = ?, created_ts = ?, last_seen_ts = ? WHERE id = ?",
            (new_sid, now_ts, now_ts, srow["id"]),
        )
        c.commit()
        session["sid"] = new_sid
        session["_last_activity_ts"] = now_ts
    elif now_ts - srow["last_seen_ts"] >= 60:
        c.execute("UPDATE platform_sessions SET last_seen_ts = ? WHERE id = ?", (now_ts, srow["id"]))
        c.commit()

    row = c.execute(
        "SELECT u.*, c.name AS cohort_name, c.code AS cohort_code "
        "FROM platform_users u LEFT JOIN cohorts c ON c.id = u.cohort_id "
        "WHERE u.id = ? AND u.is_active = 1",
        (uid,),
    ).fetchone()
    if not row:
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE id = ?", (srow["id"],))
        c.commit()
        session.clear()
        return None
    return row


def record_daily_activity(user_id: int, is_login: bool = False, actions: int = 1, points: int = 0):
    """Upsert today's daily login/activity count in SQLite for streak and green-dot matrix."""
    today = datetime.now().strftime("%Y-%m-%d")
    c = get_db()
    c.execute(
        "INSERT INTO daily_activity (user_id, activity_date, login_count, actions_count, points_earned) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(user_id, activity_date) DO UPDATE SET "
        "login_count = daily_activity.login_count + excluded.login_count, "
        "actions_count = daily_activity.actions_count + excluded.actions_count, "
        "points_earned = daily_activity.points_earned + excluded.points_earned",
        (user_id, today, 1 if is_login else 0, max(0, actions), max(0, points)),
    )


def get_streak_and_heatmap(user_id: int, weeks: int = 16):
    """Build TryHackMe-style daily green-dot grid and real consecutive-day streaks."""
    c = get_db()
    rows = c.execute(
        "SELECT activity_date, login_count, actions_count, points_earned "
        "FROM daily_activity WHERE user_id = ? ORDER BY activity_date ASC",
        (user_id,),
    ).fetchall()
    by_day = {r["activity_date"]: dict(r) for r in rows}

    today = datetime.now().date()
    total_days = weeks * 7
    start_day = today - timedelta(days=total_days - 1)

    grid_cols = []
    cur_col = []
    for idx in range(total_days):
        d = start_day + timedelta(days=idx)
        d_str = d.isoformat()
        rec = by_day.get(d_str)
        cnt = (rec["login_count"] + rec["actions_count"]) if rec else 0
        pts = rec["points_earned"] if rec else 0
        if cnt <= 0:
            lvl = 0
        elif cnt <= 2:
            lvl = 1
        elif cnt <= 6:
            lvl = 2
        elif cnt <= 14:
            lvl = 3
        else:
            lvl = 4
        cur_col.append({
            "date": d_str,
            "count": cnt,
            "points": pts,
            "level": lvl,
            "is_today": d == today,
        })
        if len(cur_col) == 7:
            grid_cols.append(cur_col)
            cur_col = []
    if cur_col:
        grid_cols.append(cur_col)

    active_dates = sorted(
        datetime.strptime(k, "%Y-%m-%d").date()
        for k, v in by_day.items()
        if (v["login_count"] + v["actions_count"]) > 0
    )
    active_set = set(active_dates)

    # Current streak: consecutive days ending today (or yesterday if not active today yet)
    cur_streak = 0
    probe = today if today in active_set else (today - timedelta(days=1))
    while probe in active_set:
        cur_streak += 1
        probe -= timedelta(days=1)

    longest_streak = 0
    run = 0
    prev_d = None
    for d in active_dates:
        if prev_d and (d - prev_d).days == 1:
            run += 1
        else:
            run = 1
        longest_streak = max(longest_streak, run)
        prev_d = d

    return {
        "weeks_grid": grid_cols,
        "current_streak": cur_streak,
        "longest_streak": longest_streak,
        "active_days": len(active_dates),
        "today_str": today.isoformat(),
        "weeks": weeks,
    }


def build_milestone_tiers(max_score: int) -> list[dict]:
    """Build dynamic Academy-wide milestone thresholds scaled to active lab max score."""
    m = max(1000, int(max_score or 2700))

    def _rnd(pct: float) -> int:
        return int(round((m * pct) / 50.0) * 50)

    return [
        {"name": "Initiate", "min_pts": 0, "tag": "Getting Started", "badge_cls": "badge"},
        {"name": "Apprentice", "min_pts": _rnd(0.10), "tag": "Foundation Explorer", "badge_cls": "badge badge-blue"},
        {"name": "Security Analyst", "min_pts": _rnd(0.25), "tag": "Blue & Web Practitioner", "badge_cls": "badge badge-ok"},
        {"name": "Penetration Tester", "min_pts": _rnd(0.50), "tag": "Multi-Range Operator", "badge_cls": "badge badge-warn"},
        {"name": "Security Architect", "min_pts": _rnd(0.75), "tag": "Enterprise & SOC Specialist", "badge_cls": "badge badge-orange"},
        {"name": "Mastermind", "min_pts": m, "tag": "All Academy Ranges Complete", "badge_cls": "badge badge-err"},
    ]


def compute_milestones(total_score: int, max_score: int):
    """Compute student milestone rank progression toward unified Academy max points."""
    tiers = build_milestone_tiers(max_score)
    current = tiers[0]
    next_tier = None
    for tier in tiers:
        if total_score >= tier["min_pts"]:
            current = tier
        elif next_tier is None:
            next_tier = tier

    if next_tier:
        span = max(1, next_tier["min_pts"] - current["min_pts"])
        pct_to_next = min(100, int(round(((total_score - current["min_pts"]) / span) * 100)))
        points_to_next = max(0, next_tier["min_pts"] - total_score)
    else:
        pct_to_next = 100
        points_to_next = 0

    overall_pct = min(100, int(round((total_score / max_score) * 100))) if max_score else 0
    tiers_view = [
        {**t, "unlocked": total_score >= t["min_pts"], "is_current": t["name"] == current["name"]}
        for t in tiers
    ]
    return {
        "current_tier": current,
        "next_tier": next_tier,
        "points_to_next": points_to_next,
        "pct_to_next": pct_to_next,
        "overall_pct": overall_pct,
        "tiers": tiers_view,
    }


def _safe_avatar_url(raw: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    if val.startswith("/static/avatars/") and val.endswith(".svg") and ".." not in val:
        return val[:200]
    parsed = urlparse(val)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return val[:240]
    return ""


def compute_profile_completion(user_row) -> dict:
    """TryHackMe-style 5-step profile completeness tracker (+1% & +20 pts per completed item)."""
    u = dict(user_row) if user_row else {}
    has_avatar = bool((u.get("avatar_url") or "").strip())
    has_bio = len((u.get("bio") or "").strip()) >= 5
    langs_raw = (u.get("languages") or "").strip()
    langs_list = [p.strip()[:24] for p in langs_raw.split(",") if p.strip()][:8]
    has_langs = len(langs_list) > 0
    has_linkedin = bool((u.get("linkedin_url") or "").strip())
    has_social = bool((u.get("github_url") or "").strip() or (u.get("instagram_url") or "").strip())

    tasks = [
        {"key": "avatar", "label": "Add Profile Picture", "field": "avatar_url", "done": has_avatar, "pct_gain": 1, "pts_gain": 20},
        {"key": "bio", "label": "Write Short Bio", "field": "bio", "done": has_bio, "pct_gain": 1, "pts_gain": 20},
        {"key": "languages", "label": "Add Languages", "field": "languages", "done": has_langs, "pct_gain": 1, "pts_gain": 20},
        {"key": "linkedin", "label": "Connect LinkedIn", "field": "linkedin_url", "done": has_linkedin, "pct_gain": 1, "pts_gain": 20},
        {"key": "social", "label": "Connect GitHub / Instagram", "field": "github_url", "done": has_social, "pct_gain": 1, "pts_gain": 20},
    ]
    done_count = sum(1 for t in tasks if t["done"])
    return {
        "tasks": tasks,
        "done_count": done_count,
        "total_tasks": len(tasks),
        "boost_pct": done_count,
        "completion_pct": done_count * 20,
        "bonus_points": done_count * 20,
        "languages_list": langs_list,
    }


def _safe_social_url(raw: str, domain_hint: str) -> str:
    val = (raw or "").strip()
    if not val:
        return ""
    low = val.lower()
    if ":" in val and not low.startswith(("http://", "https://")):
        return ""
    if val.startswith("@"):
        val = val[1:]
    if "://" not in val:
        if "." not in val.split("/")[0]:
            val = f"https://{domain_hint}/{val}"
        else:
            val = f"https://{val}"
    parsed = urlparse(val)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return ""
    return val[:200]


def record_study_activity(user_id: int, event_type: str, target_slug: str = ""):
    """
    Records genuine student activity duration in SQLite based on elapsed time
    since the student's previous interaction in this session (capped at 15 min
    per gap so idle tabs do not inflate study hours).
    """
    now_ts = int(time.time())
    prev_ts = session.get("_last_activity_ts")
    delta = 0
    if isinstance(prev_ts, int) and now_ts > prev_ts:
        gap = now_ts - prev_ts
        if gap <= 900:
            delta = gap
    session["_last_activity_ts"] = now_ts

    c = get_db()
    c.execute(
        "INSERT INTO activity_logs (user_id, event_type, target_slug, duration_seconds, created_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (user_id, event_type, target_slug, delta, utcnow()),
    )
    record_daily_activity(user_id, is_login=False, actions=1, points=0)
    c.commit()


def create_notification(user_id: int, title: str, body: str, level: str = "info"):
    c = get_db()
    c.execute(
        "INSERT INTO notifications (user_id, title, body, level, is_read, created_at) VALUES (?, ?, ?, ?, 0, ?)",
        (user_id, title, body, level, utcnow()),
    )


def evaluate_achievements(user_id: int):
    """Award real milestone badges based solely on verified completions in SQLite."""
    c = get_db()
    solved = {
        r["slug"]
        for r in c.execute("SELECT slug FROM student_completions WHERE user_id = ?", (user_id,)).fetchall()
    }
    existing = {
        r["badge_slug"]
        for r in c.execute("SELECT badge_slug FROM student_achievements WHERE user_id = ?", (user_id,)).fetchall()
    }

    by_cat = {}
    for o in OBJECTIVES:
        by_cat.setdefault(o["category"], set()).add(o["slug"])

    criteria = {
        "first_blood": len(solved) >= 1,
        "injection_specialist": by_cat.get("Injection & Parsing", set()).issubset(solved),
        "access_breaker": by_cat.get("Access Control & Authentication", set()).issubset(solved),
        "client_defender": by_cat.get("Client-Side & Redirects", set()).issubset(solved),
        "server_hunter": by_cat.get("Server-Side & File Handling", set()).issubset(solved),
        "api_logic_pro": by_cat.get("API, Business Logic & Concurrency", set()).issubset(solved),
        "halfway_analyst": len(solved) >= 10,
        "master_auditor": len(solved) >= len(OBJECTIVES),
    }

    now = utcnow()
    newly_earned = []
    for badge_slug, ok in criteria.items():
        if ok and badge_slug not in existing:
            c.execute(
                "INSERT OR IGNORE INTO student_achievements (user_id, badge_slug, earned_at) VALUES (?, ?, ?)",
                (user_id, badge_slug, now),
            )
            badge = ACHIEVEMENTS_BY_SLUG[badge_slug]
            create_notification(
                user_id,
                f"Achievement Unlocked: {badge['title']}",
                badge["description"],
                "ok",
            )
            newly_earned.append(badge_slug)
    return newly_earned


def bank_connection_status():
    cloud_sandbox = os.environ.get("ROCKBANK_CLOUD_SANDBOX", "0") == "1"
    bank_url = os.environ.get("BANK_URL", "http://127.0.0.1:5000").rstrip("/")
    bank_public_url = os.environ.get("BANK_PUBLIC_URL", "/bank" if cloud_sandbox else bank_url).rstrip("/")
    gateway_port = os.environ.get("GATEWAY_PORT", "8080")
    bank_gateway_url = os.environ.get("BANK_GATEWAY_URL", f"http://bank.localhost:{gateway_port}").rstrip("/")

    if cloud_sandbox or bank_public_url.startswith("/"):
        return {
            "bank_url": bank_public_url or "/bank",
            "bank_internal_url": bank_public_url or "/bank",
            "bank_gateway_url": bank_public_url or "/bank",
            "reachable": True,
            "status_code": 200,
            "latency_ms": 0.4,
            "cloud_sandbox": True,
        }

    reachable = False
    status_code = None
    latency_ms = None
    t0 = time.monotonic()
    try:
        r = http_client.get(f"{bank_url}/", timeout=0.8)
        status_code = r.status_code
        reachable = r.status_code < 500
        latency_ms = round((time.monotonic() - t0) * 1000, 1)
    except Exception:
        reachable = False
    return {
        "bank_url": bank_public_url,
        "bank_internal_url": bank_url,
        "bank_gateway_url": bank_gateway_url,
        "reachable": reachable,
        "status_code": status_code,
        "latency_ms": latency_ms,
        "cloud_sandbox": False,
    }


@app.context_processor
def inject_globals():
    u = current_user()
    unread_count = 0
    unread_messages = 0
    if u:
        c = get_db()
        unread_count = c.execute(
            "SELECT COUNT(*) n FROM notifications WHERE user_id = ? AND is_read = 0",
            (u["id"],),
        ).fetchone()["n"]
        unread_messages = c.execute(
            "SELECT COUNT(*) n FROM direct_messages WHERE recipient_id = ? AND is_read = 0",
            (u["id"],),
        ).fetchone()["n"]
    cloud_sandbox = os.environ.get("ROCKBANK_CLOUD_SANDBOX", "0") == "1"
    default_bank = "/bank" if cloud_sandbox else os.environ.get("BANK_URL", "http://127.0.0.1:5000")
    return {
        "u": u,
        "csrf_token": get_csrf_token,
        "bank_url": os.environ.get("BANK_PUBLIC_URL", default_bank).rstrip("/"),
        "unread_notifications": unread_count,
        "unread_messages": unread_messages,
        "google_oauth_enabled": google_oauth_config()["enabled"],
        "cloud_sandbox": cloud_sandbox,
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            if request.headers.get("X-Requested-With") == "fetch":
                return {"ok": False, "error": "auth_required", "redirect": url_for("login")}, 401
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def student_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            if request.headers.get("X-Requested-With") == "fetch":
                return {"ok": False, "error": "auth_required", "redirect": url_for("login")}, 401
            return redirect(url_for("login"))
        if not (u["terms_accepted_at"] or "").strip() and request.endpoint not in ("terms_consent", "terms_page", "logout"):
            if request.headers.get("X-Requested-With") == "fetch":
                return {"ok": False, "error": "terms_required", "redirect": url_for("terms_consent")}, 403
            return redirect(url_for("terms_consent"))
        return fn(*args, **kwargs)
    return wrapper


def get_lab_status_map():
    rows = get_db().execute("SELECT slug, is_active FROM lab_settings").fetchall()
    return {r["slug"]: bool(r["is_active"]) for r in rows}


_LEADERBOARD_CACHE = {"ts": 0.0, "rows_real": None, "rows_all": None}
_SYSTEM_DEMO_USERNAMES = ("arnab.showcase", "student.demo")


def get_leaderboard_rows(limit=None, include_system_accounts: bool = False):
    cache_key = "rows_all" if include_system_accounts else "rows_real"
    now_ts = time.time()
    if (
        not app.config.get("TESTING")
        and _LEADERBOARD_CACHE.get(cache_key) is not None
        and (now_ts - _LEADERBOARD_CACHE["ts"]) < 15.0
    ):
        cached = _LEADERBOARD_CACHE[cache_key]
        return cached[:limit] if limit else cached

    c = get_db()
    demo_filter = "" if include_system_accounts else " AND LOWER(u.username) NOT IN ('arnab.showcase', 'student.demo')"
    rows = c.execute(
        f"""
        SELECT u.id, u.username, u.full_name, u.avatar_url, u.cohort_id, ch.name AS cohort_name,
               (COALESCE((SELECT SUM(points_awarded) FROM student_completions WHERE user_id = u.id), 0)
                + COALESCE((SELECT SUM(score_awarded) FROM target_completions WHERE user_id = u.id), 0)
                + COALESCE((SELECT SUM(score_awarded) FROM siem_completions WHERE user_id = u.id), 0)
                + COALESCE((SELECT SUM(referrer_bonus) FROM referrals WHERE referrer_id = u.id), 0)
                + COALESCE((SELECT SUM(welcome_bonus) FROM referrals WHERE referred_user_id = u.id), 0)) AS total_score,
               ((SELECT COUNT(*) FROM student_completions WHERE user_id = u.id)
                + (SELECT COUNT(*) FROM target_completions WHERE user_id = u.id)
                + (SELECT COUNT(*) FROM siem_completions WHERE user_id = u.id)) AS completed_count,
               (SELECT COUNT(*) FROM student_achievements sa WHERE sa.user_id = u.id) AS badge_count,
               (SELECT COUNT(*) FROM referrals rf WHERE rf.referrer_id = u.id) AS referral_count
        FROM platform_users u
        LEFT JOIN cohorts ch ON ch.id = u.cohort_id
        WHERE u.role = 'student' AND u.is_active = 1{demo_filter}
        ORDER BY total_score DESC, completed_count DESC, badge_count DESC, u.id ASC
        """
    ).fetchall()
    ranked = []
    for idx, r in enumerate(rows, 1):
        d = dict(r)
        d["rank"] = idx
        ranked.append(d)
    _LEADERBOARD_CACHE["ts"] = now_ts
    _LEADERBOARD_CACHE[cache_key] = ranked
    if limit:
        return ranked[:limit]
    return ranked


def get_student_stats(user_id: int):
    c = get_db()
    lab_map = get_lab_status_map()
    completed_rows = c.execute(
        "SELECT slug, points_awarded, completed_at FROM student_completions WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    completed_by_slug = {r["slug"]: dict(r) for r in completed_rows}

    u_row = c.execute(
        "SELECT username, avatar_url, bio, languages, github_url, linkedin_url, instagram_url FROM platform_users WHERE id = ?",
        (user_id,),
    ).fetchone()
    profile_completion = compute_profile_completion(u_row)

    lab_score = sum(r["points_awarded"] for r in completed_rows)
    active_objectives = [o for o in OBJECTIVES if lab_map.get(o["slug"], True)]
    bank_max_score = sum(o["points"] for o in active_objectives) or sum(o["points"] for o in OBJECTIVES)
    bank_completed_active = sum(1 for o in active_objectives if o["slug"] in completed_by_slug)
    bank_total_active = len(active_objectives)
    bank_percent = int(round((bank_completed_active / bank_total_active) * 100)) if bank_total_active else 0

    try:
        from targets_apps import TARGET_LABS
    except Exception:
        TARGET_LABS = []
    target_rows = c.execute(
        "SELECT lab_slug, score_awarded FROM target_completions WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    target_done_map = {r["lab_slug"]: r["score_awarded"] for r in target_rows}
    siem_rows = c.execute(
        "SELECT lab_slug, score_awarded FROM siem_completions WHERE user_id = ?",
        (user_id,),
    ).fetchall()
    siem_done_map = {r["lab_slug"]: r["score_awarded"] for r in siem_rows}

    shop_labs = [t for t in TARGET_LABS if t["app_slug"] == "cartkart"]
    corp_labs = [t for t in TARGET_LABS if t["app_slug"] == "nexuscorp"]
    shop_done_cnt = sum(1 for t in shop_labs if t["slug"] in target_done_map)
    corp_done_cnt = sum(1 for t in corp_labs if t["slug"] in target_done_map)
    soc_done_cnt = sum(1 for s in SIEM_LABS if s["slug"] in siem_done_map)

    target_score = sum(target_done_map.values())
    soc_score = sum(siem_done_map.values())
    target_max_score = sum(t["points"] for t in TARGET_LABS)
    soc_max_score = sum(s["points"] for s in SIEM_LABS)

    ref_row = c.execute(
        "SELECT COUNT(*) cnt, COALESCE(SUM(referrer_bonus), 0) pts, SUM(CASE WHEN referrer_bonus > 0 THEN 1 ELSE 0 END) paid_cnt "
        "FROM referrals WHERE referrer_id = ?",
        (user_id,),
    ).fetchone()
    ref_welcome_row = c.execute(
        "SELECT COALESCE(SUM(welcome_bonus), 0) wpts FROM referrals WHERE referred_user_id = ?",
        (user_id,),
    ).fetchone()
    ref_cnt = int((ref_row["cnt"] if ref_row else 0) or 0)
    ref_paid_cnt = int((ref_row["paid_cnt"] if ref_row else 0) or 0)
    ref_earned_pts = int((ref_row["pts"] if ref_row else 0) or 0)
    ref_welcome_pts = int((ref_welcome_row["wpts"] if ref_welcome_row else 0) or 0)
    referral_bonus = ref_earned_pts + ref_welcome_pts
    referral_info = {
        "count": ref_cnt,
        "earned_pts": ref_earned_pts,
        "welcome_pts": ref_welcome_pts,
        "total_bonus": referral_bonus,
        "paid_slots_left": max(0, 5 - ref_paid_cnt),
        "tier_label": "Campus Mentor" if ref_cnt >= 3 else ("Academy Ambassador" if ref_cnt >= 1 else "Invite Friends"),
    }

    unified_lab_score = lab_score + target_score + soc_score
    total_score = unified_lab_score + profile_completion["bonus_points"] + referral_bonus
    max_score = bank_max_score + target_max_score + soc_max_score
    completed_active = bank_completed_active + shop_done_cnt + corp_done_cnt + soc_done_cnt
    total_active = bank_total_active + len(TARGET_LABS) + len(SIEM_LABS)
    pct = int(round((completed_active / total_active) * 100)) if total_active else 0

    bank_views = c.execute(
        "SELECT COUNT(*) n FROM lesson_views WHERE user_id = ?",
        (user_id,),
    ).fetchone()["n"]
    lessons_viewed = min(total_active, bank_views + shop_done_cnt + corp_done_cnt + soc_done_cnt)
    lessons_pct = int(round((lessons_viewed / total_active) * 100)) if total_active else 0

    achievements_earned = c.execute(
        "SELECT COUNT(*) n FROM student_achievements WHERE user_id = ?",
        (user_id,),
    ).fetchone()["n"]
    achievements_total = len(ACHIEVEMENTS)
    achievements_pct = int(round((achievements_earned / achievements_total) * 100)) if achievements_total else 0

    since = week_ago_str()
    sec_week = c.execute(
        "SELECT COALESCE(SUM(duration_seconds), 0) s FROM activity_logs WHERE user_id = ? AND created_at >= ?",
        (user_id, since),
    ).fetchone()["s"]
    hours_week = round(sec_week / 3600.0, 1)

    questions_week = c.execute(
        "SELECT COUNT(*) n FROM submissions WHERE user_id = ? AND is_archived = 0 AND submitted_at >= ?",
        (user_id, since),
    ).fetchone()["n"]

    is_sys_user = bool(u_row and (u_row["username"] or "").lower() in _SYSTEM_DEMO_USERNAMES)
    lb = get_leaderboard_rows(include_system_accounts=is_sys_user)
    rank_entry = next((r for r in lb if r["id"] == user_id), None)
    student_rank = rank_entry["rank"] if rank_entry else "-"
    total_students = len(lb)

    by_category = []
    for cat in CATEGORIES:
        cat_objs = [o for o in active_objectives if o["category"] == cat]
        cat_done = sum(1 for o in cat_objs if o["slug"] in completed_by_slug)
        by_category.append({"name": cat, "done": cat_done, "total": len(cat_objs)})

    range_breakdown = [
        {"tab": "bank", "name": "ROCK Bank Retail Banking", "done": bank_completed_active, "total": bank_total_active},
        {"tab": "cartkart", "name": "CartKart E-Commerce (SSRF, CSRF, Race & API)", "done": shop_done_cnt, "total": len(shop_labs)},
        {"tab": "nexuscorp", "name": "NexusCorp Enterprise (SSO, SSTI, SAML & DevOps)", "done": corp_done_cnt, "total": len(corp_labs)},
        {"tab": "soc", "name": "SOC Blue Team (Phishing, DMARC & IR Defense)", "done": soc_done_cnt, "total": len(SIEM_LABS)},
    ]

    _extra_map = {
        "soc-analyst": ("Blue Team + Email Forensics", [s["slug"] for s in SIEM_LABS], siem_done_map),
        "junior-penetration-tester": ("Bank + CartKart + NexusCorp", [t["slug"] for t in shop_labs[:6]] + [t["slug"] for t in corp_labs[:4]], target_done_map),
        "junior-defense-specialist": ("AppSec + SOC Containment", ["soc-waf-sqli-bypass", "soc-k8s-escape", "soc-ir-containment", "shop_csrf_address"], {**siem_done_map, **target_done_map}),
        "app-api-security-engineer": ("GraphQL, OAuth2, SAML & SSRF", ["shop_graphql_introspect", "shop_invoice_ssrf", "corp_api_bola", "corp_api_bfla", "corp_oauth_redirect", "corp_saml_comment"], target_done_map),
    }

    career_paths = []
    for cp in CAREER_PATHS:
        cp_total = len(cp["modules"])
        cp_done = sum(1 for m in cp["modules"] if m in completed_by_slug)
        cp_pct = int(round((cp_done / cp_total) * 100)) if cp_total else 0
        ex_label, ex_slugs, ex_done_map = _extra_map.get(cp["slug"], ("Multi-Range Track", [], {}))
        ex_done = sum(1 for s in ex_slugs if s in ex_done_map)
        multi_total = cp_total + len(ex_slugs)
        multi_done = cp_done + ex_done
        multi_pct = int(round((multi_done / multi_total) * 100)) if multi_total else 0
        career_paths.append({
            **cp,
            "done": cp_done,
            "total": cp_total,
            "percent": cp_pct,
            "range_badge": ex_label,
            "multi_done": multi_done,
            "multi_total": multi_total,
            "multi_percent": multi_pct,
        })

    milestone = compute_milestones(total_score, max_score)
    streak = get_streak_and_heatmap(user_id)
    social = get_social_counts(user_id)

    return {
        "completed_by_slug": completed_by_slug,
        "completed_count": completed_active,
        "total_active": total_active,
        "pending_count": max(0, total_active - completed_active),
        "bank_completed_count": bank_completed_active,
        "bank_total_active": bank_total_active,
        "bank_score": lab_score,
        "bank_max_score": bank_max_score,
        "bank_percent": bank_percent,
        "shop_count": len(shop_labs),
        "corp_count": len(corp_labs),
        "soc_count": len(SIEM_LABS),
        "shop_done_count": shop_done_cnt,
        "corp_done_count": corp_done_cnt,
        "soc_done_count": soc_done_cnt,
        "range_breakdown": range_breakdown,
        "lab_score": unified_lab_score,
        "total_score": total_score,
        "max_score": max_score,
        "percent": pct,
        "profile_completion": profile_completion,
        "referral": referral_info,
        "lessons_viewed": lessons_viewed,
        "lessons_total": total_active,
        "lessons_pct": lessons_pct,
        "achievements_earned": achievements_earned,
        "achievements_total": achievements_total,
        "achievements_pct": achievements_pct,
        "hours_week": hours_week,
        "questions_week": questions_week,
        "student_rank": student_rank,
        "total_students": total_students,
        "by_category": by_category,
        "career_paths": career_paths,
        "lab_map": lab_map,
        "milestone": milestone,
        "streak": streak,
        "social": social,
    }


def get_social_counts(user_id: int) -> dict:
    c = get_db()
    followers = c.execute(
        "SELECT COUNT(*) n FROM user_follows WHERE followed_id = ?",
        (user_id,),
    ).fetchone()["n"]
    following = c.execute(
        "SELECT COUNT(*) n FROM user_follows WHERE follower_id = ?",
        (user_id,),
    ).fetchone()["n"]
    friends = c.execute(
        "SELECT COUNT(*) n FROM user_follows f1 "
        "JOIN user_follows f2 ON f1.followed_id = f2.follower_id AND f1.follower_id = f2.followed_id "
        "WHERE f1.follower_id = ?",
        (user_id,),
    ).fetchone()["n"]
    return {"followers": followers, "following": following, "friends": friends}


def get_follow_state(viewer_id: int, target_id: int) -> dict:
    c = get_db()
    i_follow = bool(
        c.execute(
            "SELECT 1 FROM user_follows WHERE follower_id = ? AND followed_id = ?",
            (viewer_id, target_id),
        ).fetchone()
    )
    follows_me = bool(
        c.execute(
            "SELECT 1 FROM user_follows WHERE follower_id = ? AND followed_id = ?",
            (target_id, viewer_id),
        ).fetchone()
    )
    return {
        "i_follow": i_follow,
        "follows_me": follows_me,
        "is_friend": i_follow and follows_me,
    }


def get_community_feed(limit: int = 20):
    c = get_db()
    demo_sql = " AND LOWER(u.username) NOT IN ('arnab.showcase', 'student.demo')"
    solves = c.execute(
        f"""
        SELECT sc.slug, sc.points_awarded, sc.completed_at AS ts,
               u.id AS user_id, u.username, u.full_name, u.avatar_url
        FROM student_completions sc
        JOIN platform_users u ON u.id = sc.user_id
        WHERE u.role = 'student' AND u.is_active = 1{demo_sql}
        ORDER BY sc.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    target_solves = c.execute(
        f"""
        SELECT tc.lab_slug AS slug, tc.score_awarded AS points_awarded, tc.completed_at AS ts,
               u.id AS user_id, u.username, u.full_name, u.avatar_url
        FROM target_completions tc
        JOIN platform_users u ON u.id = tc.user_id
        WHERE u.role = 'student' AND u.is_active = 1{demo_sql}
        ORDER BY tc.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    siem_solves = c.execute(
        f"""
        SELECT sm.lab_slug AS slug, sm.score_awarded AS points_awarded, sm.completed_at AS ts,
               u.id AS user_id, u.username, u.full_name, u.avatar_url
        FROM siem_completions sm
        JOIN platform_users u ON u.id = sm.user_id
        WHERE u.role = 'student' AND u.is_active = 1{demo_sql}
        ORDER BY sm.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    badges = c.execute(
        f"""
        SELECT sa.badge_slug, sa.earned_at AS ts,
               u.id AS user_id, u.username, u.full_name, u.avatar_url
        FROM student_achievements sa
        JOIN platform_users u ON u.id = sa.user_id
        WHERE u.role = 'student' AND u.is_active = 1{demo_sql}
        ORDER BY sa.id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    from targets_apps import TARGET_LABS_BY_SLUG
    events = []
    for r in solves:
        obj = OBJECTIVES_BY_SLUG.get(r["slug"])
        if obj:
            events.append({
                "kind": "solve",
                "username": r["username"],
                "full_name": r["full_name"],
                "avatar_url": r["avatar_url"] or "",
                "title": obj["title"],
                "detail": f"+{r['points_awarded']} pts · {obj['difficulty']}",
                "ts": r["ts"],
            })
    for r in target_solves:
        tobj = TARGET_LABS_BY_SLUG.get(r["slug"])
        if tobj:
            events.append({
                "kind": "solve",
                "username": r["username"],
                "full_name": r["full_name"],
                "avatar_url": r["avatar_url"] or "",
                "title": tobj["title"],
                "detail": f"+{r['points_awarded']} pts · {tobj['app_name']}",
                "ts": r["ts"],
            })
    for r in siem_solves:
        sobj = SIEM_LABS_BY_SLUG.get(r["slug"])
        if sobj:
            events.append({
                "kind": "solve",
                "username": r["username"],
                "full_name": r["full_name"],
                "avatar_url": r["avatar_url"] or "",
                "title": sobj["title"],
                "detail": f"+{r['points_awarded']} pts · SOC Defense",
                "ts": r["ts"],
            })
    for r in badges:
        badge = ACHIEVEMENTS_BY_SLUG.get(r["badge_slug"])
        if badge:
            events.append({
                "kind": "badge",
                "username": r["username"],
                "full_name": r["full_name"],
                "avatar_url": r["avatar_url"] or "",
                "title": badge["title"],
                "detail": badge["description"],
                "ts": r["ts"],
            })
    events.sort(key=lambda item: item["ts"], reverse=True)
    return events[:limit]


def get_dm_threads(user_id: int):
    c = get_db()
    peers = c.execute(
        """
        SELECT id, username, full_name, avatar_url
        FROM platform_users
        WHERE role = 'student' AND is_active = 1 AND id != ?
          AND (
            LOWER(username) NOT IN ('arnab.showcase', 'student.demo')
            OR EXISTS (
              SELECT 1 FROM direct_messages dm
              WHERE (dm.sender_id = ? AND dm.recipient_id = platform_users.id)
                 OR (dm.sender_id = platform_users.id AND dm.recipient_id = ?)
            )
          )
        ORDER BY username ASC
        """,
        (user_id, user_id, user_id),
    ).fetchall()
    following_ids = {
        r["followed_id"]
        for r in c.execute("SELECT followed_id FROM user_follows WHERE follower_id = ?", (user_id,)).fetchall()
    }
    follower_ids = {
        r["follower_id"]
        for r in c.execute("SELECT follower_id FROM user_follows WHERE followed_id = ?", (user_id,)).fetchall()
    }
    threads = []
    for p in peers:
        last_msg = c.execute(
            """
            SELECT body, created_at, sender_id
            FROM direct_messages
            WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
            ORDER BY id DESC LIMIT 1
            """,
            (user_id, p["id"], p["id"], user_id),
        ).fetchone()
        unread = c.execute(
            "SELECT COUNT(*) n FROM direct_messages WHERE sender_id = ? AND recipient_id = ? AND is_read = 0",
            (p["id"], user_id),
        ).fetchone()["n"]
        is_friend = (p["id"] in following_ids) and (p["id"] in follower_ids)
        threads.append({
            "id": p["id"],
            "username": p["username"],
            "full_name": p["full_name"],
            "avatar_url": p["avatar_url"] or "",
            "is_friend": is_friend,
            "i_follow": p["id"] in following_ids,
            "follows_me": p["id"] in follower_ids,
            "unread": unread,
            "last_body": last_msg["body"] if last_msg else "",
            "last_mine": bool(last_msg and last_msg["sender_id"] == user_id),
            "last_at": last_msg["created_at"] if last_msg else "",
            "has_history": bool(last_msg),
        })
    threads.sort(key=lambda t: (t["unread"] > 0, t["has_history"], t["last_at"], t["is_friend"]), reverse=True)
    return threads


# ================================================================ Public & Auth
@app.route("/")
def home():
    u = current_user()
    if u:
        return redirect(url_for("dashboard"))
    return render_template(
        "home.html",
        total_labs=len(OBJECTIVES),
        categories=CATEGORIES,
        career_paths=CAREER_PATHS,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user():
        return redirect(url_for("dashboard"))
    c = get_db()
    cohorts = c.execute("SELECT id, name, code FROM cohorts ORDER BY id ASC").fetchall()
    error = ""
    raw_ref = (request.form.get("ref") or request.args.get("ref") or "").strip().lstrip("@")[:32]
    ref_user = (
        c.execute(
            "SELECT id, username, full_name FROM platform_users WHERE LOWER(username) = LOWER(?) AND role = 'student' AND is_active = 1",
            (raw_ref,),
        ).fetchone()
        if raw_ref
        else None
    )
    ref_code = ref_user["username"] if ref_user else ""
    if request.method == "POST":
        ip = _client_ip()
        if len(_prune_window(_REG_ATTEMPTS, ip, 600)) >= 8:
            return render_template(
                "register.html",
                cohorts=cohorts,
                ref_code=ref_code,
                ref_user=ref_user,
                error="Too many registration attempts from this connection. Please wait a few minutes.",
            ), 429
        _record_window(_REG_ATTEMPTS, ip, 600)

        username = request.form.get("username", "").strip()[:32]
        full_name = request.form.get("full_name", "").strip()[:80]
        email = request.form.get("email", "").strip().lower()[:120]
        password = request.form.get("password", "")
        cohort_code = request.form.get("cohort_code", "").strip()

        if not username or not full_name or not email:
            error = "Username, full name, and email are required."
        elif len(username) < 3 or not all(ch.isalnum() or ch in "._-" for ch in username):
            error = "Username must be at least 3 characters (letters, numbers, ., _, -)."
        elif "@" not in email or "." not in email:
            error = "Please enter a valid email address."
        elif len(password) < 8:
            error = "Password must be at least 8 characters."
        elif password.lower() in _COMMON_WEAK_PASSWORDS:
            error = "That password is too common. Choose a stronger password."
        elif c.execute("SELECT 1 FROM platform_users WHERE LOWER(username) = LOWER(?)", (username,)).fetchone():
            error = "That username is already registered."
        elif c.execute("SELECT 1 FROM platform_users WHERE LOWER(email) = ?", (email,)).fetchone():
            error = "An account with that email address already exists."
        elif request.form.get("accept_terms") != "1":
            error = "Please read and tick the Terms & Conditions and Authorized Lab Scope checkbox."
        else:
            cohort = None
            if cohort_code:
                cohort = c.execute("SELECT id FROM cohorts WHERE code = ?", (cohort_code,)).fetchone()
                if not cohort:
                    error = "Invalid cohort code."
            if not error:
                if cohort is None:
                    cohort = c.execute("SELECT id FROM cohorts ORDER BY id ASC LIMIT 1").fetchone()
                now = utcnow()
                try:
                    # Enforce role='student' server-side regardless of form payload.
                    cur = c.execute(
                        "INSERT INTO platform_users "
                        "(username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, terms_accepted_at, created_at) "
                        "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?, ?)",
                        (username, hash_password(password), full_name, email, cohort["id"] if cohort else None, now, now),
                    )
                    new_uid = cur.lastrowid
                    welcome_msg = "Explore Academy Books or launch the Attack Box to begin investigating the 62 multi-range labs."
                    if ref_user and ref_user["id"] != new_uid:
                        prior_cnt = c.execute("SELECT COUNT(*) n FROM referrals WHERE referrer_id = ? AND referrer_bonus > 0", (ref_user["id"],)).fetchone()["n"]
                        ref_pts = 200 if prior_cnt < 5 else 0
                        welcome_pts = 100
                        c.execute(
                            "INSERT OR IGNORE INTO referrals (referrer_id, referred_user_id, referrer_bonus, welcome_bonus, created_at) VALUES (?, ?, ?, ?, ?)",
                            (ref_user["id"], new_uid, ref_pts, welcome_pts, now),
                        )
                        welcome_msg = f"Joined via @{ref_user['username']}'s invite (+{welcome_pts} Welcome Bonus Pts unlocked)!"
                        create_notification(
                            ref_user["id"],
                            "Friend Joined via Your Invite!",
                            f"@{username} registered using your invite link (+{ref_pts} Referral Bonus Pts awarded!).",
                            "ok",
                        )
                    create_notification(
                        new_uid,
                        "Welcome to BE A MASTERMIND Cyber Academy",
                        welcome_msg,
                        "info",
                    )
                    c.commit()
                    flash("Registration complete. Please sign in." + (f" (+100 Welcome Pts via @{ref_user['username']}!)" if ref_user else ""), "ok")
                    return redirect(url_for("login"))
                except INTEGRITY_ERRORS:
                    c.rollback()
                    error = "That username is already registered."
    return render_template("register.html", cohorts=cohorts, ref_code=ref_code, ref_user=ref_user, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    u = current_user()
    if u:
        return redirect(url_for("dashboard"))
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ip = _client_ip()
        user_key = f"{ip}:{username.lower()}"
        if len(_prune_window(_AUTH_FAILURES, ip, 300)) >= 14:
            _ban_ip(ip)
            return render_template(
                "error.html",
                code=403,
                message="Access temporarily blocked due to repeated failed login attempts.",
            ), 403
        if len(_prune_window(_AUTH_FAILURES, user_key, 300)) >= 8 or len(_prune_window(_AUTH_FAILURES, ip, 300)) >= 20:
            return render_template(
                "login.html",
                error="Too many failed sign-in attempts. Please wait 5 minutes and try again.",
            ), 429

        c = get_db()
        row = c.execute(
            "SELECT * FROM platform_users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            _record_window(_AUTH_FAILURES, user_key, 300)
            _record_window(_AUTH_FAILURES, ip, 300)
            if len(_AUTH_FAILURES.get(ip, [])) >= 14:
                _ban_ip(ip)
                return render_template(
                    "error.html",
                    code=403,
                    message="Access temporarily blocked due to repeated failed login attempts.",
                ), 403
            error = "Invalid username or password."
        elif not row["is_active"]:
            error = "This account is currently inactive."
        else:
            _AUTH_FAILURES.pop(user_key, None)
            _issue_platform_session(row["id"])
            record_daily_activity(row["id"], is_login=True, actions=1, points=0)
            c.commit()
            return redirect(url_for("dashboard"))
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    sid = session.get("sid")
    if sid:
        c = get_db()
        c.execute("UPDATE platform_sessions SET revoked = 1 WHERE sid = ?", (sid,))
        c.commit()
    session.clear()
    return redirect(url_for("home"))


@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if current_user():
        return redirect(url_for("dashboard"))
    error = ""
    sent_note = ""
    if request.method == "POST":
        ip = _client_ip()
        if len(_prune_window(_RESET_ATTEMPTS, ip, 900)) >= 6:
            return render_template(
                "forgot_password.html",
                error="Too many reset requests from this connection. Please try again in 15 minutes.",
                sent_note="",
            ), 429
        _record_window(_RESET_ATTEMPTS, ip, 900)

        email = (request.form.get("email") or "").strip().lower()[:120]
        if "@" not in email or "." not in email:
            error = "Please enter a valid email address."
        else:
            c = get_db()
            row = c.execute(
                "SELECT id, username, full_name, email, is_active FROM platform_users WHERE LOWER(email) = ?",
                (email,),
            ).fetchone()
            if row and row["is_active"]:
                raw_token = secrets.token_urlsafe(32)
                tok_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
                now_ts = int(time.time())
                now_str = utcnow()
                # Invalidate any earlier unused reset tokens for this user
                c.execute("UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND COALESCE(used_at, '') = ''", (now_str, row["id"]))
                c.execute(
                    "INSERT INTO password_reset_tokens (user_id, token_hash, expires_ts, used_at, created_at) VALUES (?, ?, ?, '', ?)",
                    (row["id"], tok_hash, now_ts + 1200, now_str),
                )
                c.commit()
                reset_link = url_for("reset_password", token=raw_token, _external=True)
                mail_body = (
                    f"Hello {row['full_name']},\n\n"
                    f"A password reset was requested for your BE A MASTERMIND (ROCK BANK LAB) account (@{row['username']}).\n"
                    f"Use this single-use link within 20 minutes to choose a new password:\n\n"
                    f"{reset_link}\n\n"
                    f"If you did not request this, you can safely ignore this email.\n"
                )
                _send_transactional_email(
                    row["email"],
                    "Reset Your BE A MASTERMIND Academy Password",
                    mail_body,
                    audit_subject="[Academy] Password Reset Requested",
                    audit_body=f"Single-use password reset dispatched to registered user @{row['username']}.",
                )
            sent_note = "If an active account matches that email address, a password reset link has been sent."
    return render_template("forgot_password.html", error=error, sent_note=sent_note)


@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    tok_clean = (token or "").strip()
    if len(tok_clean) < 16:
        return render_template("reset_password.html", valid=False, error="Invalid password reset link."), 400
    tok_hash = hashlib.sha256(tok_clean.encode("utf-8")).hexdigest()
    c = get_db()
    row = c.execute(
        "SELECT t.id AS tok_id, t.user_id, t.expires_ts, t.used_at, u.password_hash "
        "FROM password_reset_tokens t JOIN platform_users u ON u.id = t.user_id "
        "WHERE t.token_hash = ?",
        (tok_hash,),
    ).fetchone()
    if not row or (row["used_at"] or "").strip() or int(time.time()) >= int(row["expires_ts"]):
        return render_template("reset_password.html", valid=False, error="This password reset link is invalid or expired."), 400

    error = ""
    if request.method == "POST":
        new_pw = request.form.get("new_password", "")
        if len(new_pw) < 8:
            error = "New password must be at least 8 characters."
        elif new_pw.lower() in _COMMON_WEAK_PASSWORDS:
            error = "That password is too common. Choose a stronger password."
        else:
            now_str = utcnow()
            new_prov = "linked" if row["password_hash"] == GOOGLE_OAUTH_ONLY_SENTINEL else None
            if new_prov:
                c.execute(
                    "UPDATE platform_users SET password_hash = ?, auth_provider = 'linked' WHERE id = ?",
                    (hash_password(new_pw), row["user_id"]),
                )
            else:
                c.execute(
                    "UPDATE platform_users SET password_hash = ? WHERE id = ?",
                    (hash_password(new_pw), row["user_id"]),
                )
            c.execute("UPDATE password_reset_tokens SET used_at = ? WHERE id = ?", (now_str, row["tok_id"]))
            _revoke_user_sessions(row["user_id"])
            c.commit()
            flash("Password updated cleanly. Please sign in with your new password.", "ok")
            return redirect(url_for("login"))
    return render_template("reset_password.html", valid=True, error=error)


# ================================================================ Google OAuth 2.0
def _oauth_redirect_uri():
    cfg = google_oauth_config()
    if cfg["redirect_uri"]:
        return cfg["redirect_uri"]
    return url_for("google_callback", _external=True)


@app.route("/auth/google")
def google_login():
    cfg = google_oauth_config()
    if not cfg["enabled"]:
        flash("Google OAuth is not configured on this instance (set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET).", "err")
        return redirect(url_for("login"))
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    session["oauth_mode"] = "login"
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": _oauth_redirect_uri(),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    }
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))


@app.route("/auth/google/link")
@student_required
def google_link_start():
    cfg = google_oauth_config()
    if not cfg["enabled"]:
        flash("Google OAuth is not configured on this instance (set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET).", "err")
        return redirect(url_for("profile"))
    state = secrets.token_urlsafe(24)
    session["oauth_state"] = state
    session["oauth_mode"] = "link"
    params = {
        "client_id": cfg["client_id"],
        "redirect_uri": _oauth_redirect_uri(),
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    }
    return redirect("https://accounts.google.com/o/oauth2/v2/auth?" + urlencode(params))


@app.route("/auth/google/unlink", methods=["POST"])
@student_required
def google_unlink():
    u = current_user()
    if u["password_hash"] == GOOGLE_OAUTH_ONLY_SENTINEL:
        flash("Set a local password first before unlinking Google Sign-In so you do not lock yourself out.", "err")
        return redirect(url_for("profile"))
    c = get_db()
    c.execute(
        "UPDATE platform_users SET google_sub = NULL, auth_provider = 'local' WHERE id = ?",
        (u["id"],),
    )
    c.commit()
    flash("Google account unlinked.", "ok")
    return redirect(url_for("profile"))


@app.route("/auth/google/callback")
def google_callback():
    cfg = google_oauth_config()
    if not cfg["enabled"]:
        flash("Google OAuth is not configured.", "err")
        return redirect(url_for("login"))

    state = request.args.get("state", "")
    expected_state = session.pop("oauth_state", "")
    mode = session.pop("oauth_mode", "login")
    code = request.args.get("code", "")

    if not state or not expected_state or not hmac.compare_digest(state, expected_state) or not code:
        flash("Invalid OAuth state or authorization code.", "err")
        return redirect(url_for("login"))

    try:
        tok_resp = http_client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": cfg["client_id"],
                "client_secret": cfg["client_secret"],
                "redirect_uri": _oauth_redirect_uri(),
                "grant_type": "authorization_code",
            },
            timeout=8,
        )
        tok_data = tok_resp.json()
        access_token = tok_data.get("access_token")
        if not access_token:
            flash("Google OAuth token exchange failed.", "err")
            return redirect(url_for("login"))

        info_resp = http_client.get(
            "https://openidconnect.googleapis.com/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=8,
        )
        info = info_resp.json()
    except Exception:
        flash("Unable to verify Google identity right now.", "err")
        return redirect(url_for("login"))

    sub = str(info.get("sub", "")).strip()
    email = str(info.get("email", "")).strip().lower()
    email_verified = bool(info.get("email_verified", False))
    full_name = str(info.get("name") or email.split("@")[0]).strip()
    avatar = str(info.get("picture") or "").strip()

    if not sub or not email or not email_verified:
        flash("Google account must have a verified email address.", "err")
        return redirect(url_for("login"))

    c = get_db()
    if mode == "link":
        u = current_user()
        if not u:
            return redirect(url_for("login"))
        existing_sub = c.execute("SELECT id FROM platform_users WHERE google_sub = ?", (sub,)).fetchone()
        if existing_sub and existing_sub["id"] != u["id"]:
            flash("That Google account is already linked to another user.", "err")
            return redirect(url_for("profile"))
        new_prov = "linked" if u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL else "google"
        c.execute(
            "UPDATE platform_users SET google_sub = ?, auth_provider = ?, avatar_url = ? WHERE id = ?",
            (sub, new_prov, avatar, u["id"]),
        )
        create_notification(u["id"], "Google Sign-In Linked", f"Linked verified Google identity ({email}).", "ok")
        c.commit()
        flash("Google account linked safely to your profile.", "ok")
        return redirect(url_for("profile"))

    # Login mode
    user_row = c.execute("SELECT * FROM platform_users WHERE google_sub = ?", (sub,)).fetchone()
    if not user_row:
        # Safe verified-email linking to an existing student account without overwriting password
        by_email = c.execute(
            "SELECT * FROM platform_users WHERE LOWER(email) = ? AND role = 'student'",
            (email,),
        ).fetchall()
        if len(by_email) == 1 and not by_email[0]["google_sub"]:
            user_row = by_email[0]
            c.execute(
                "UPDATE platform_users SET google_sub = ?, auth_provider = 'linked', avatar_url = ? WHERE id = ?",
                (sub, avatar, user_row["id"]),
            )
            create_notification(user_row["id"], "Google Account Auto-Linked", f"Verified Google email {email} linked to your account.", "info")
            c.commit()
            user_row = c.execute("SELECT * FROM platform_users WHERE id = ?", (user_row["id"],)).fetchone()
        else:
            # Create a brand-new student account; NEVER store any Google password
            base_uname = "".join(ch for ch in email.split("@")[0].lower() if ch.isalnum() or ch in "._-") or "student"
            uname = base_uname
            suffix = 1
            while c.execute("SELECT 1 FROM platform_users WHERE username = ?", (uname,)).fetchone():
                uname = f"{base_uname}{suffix}"
                suffix += 1
            default_cohort = c.execute("SELECT id FROM cohorts ORDER BY id ASC LIMIT 1").fetchone()
            now = utcnow()
            cur = c.execute(
                "INSERT INTO platform_users "
                "(username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, google_sub, avatar_url, created_at) "
                "VALUES (?, ?, ?, ?, 'student', ?, 1, 'google', ?, ?, ?)",
                (uname, GOOGLE_OAUTH_ONLY_SENTINEL, full_name, email, default_cohort["id"] if default_cohort else None, sub, avatar, now),
            )
            create_notification(cur.lastrowid, "Welcome to ROCK BANK LAB", "Signed in with Google. Set an optional local password in Profile anytime.", "info")
            c.commit()
            user_row = c.execute("SELECT * FROM platform_users WHERE id = ?", (cur.lastrowid,)).fetchone()

    if not user_row["is_active"]:
        flash("This account is currently inactive.", "err")
        return redirect(url_for("login"))

    _issue_platform_session(user_row["id"])
    record_daily_activity(user_row["id"], is_login=True, actions=1, points=0)
    get_db().commit()
    if not (user_row["terms_accepted_at"] or "").strip():
        return redirect(url_for("terms_consent"))
    return redirect(url_for("dashboard"))


@app.route("/terms")
def terms_page():
    return render_template("terms.html")


@app.route("/terms-consent", methods=["GET", "POST"])
def terms_consent():
    u = current_user()
    if not u:
        return redirect(url_for("login"))
    if (u["terms_accepted_at"] or "").strip():
        return redirect(url_for("dashboard"))
    error = ""
    if request.method == "POST":
        if request.form.get("accept_terms") != "1":
            error = "Please tick the Terms & Conditions and Authorized Lab Scope checkbox to proceed."
        else:
            c = get_db()
            c.execute("UPDATE platform_users SET terms_accepted_at = ? WHERE id = ?", (utcnow(), u["id"]))
            c.commit()
            flash("Terms & Conditions accepted. Welcome to the Cyber Range!", "ok")
            return redirect(url_for("dashboard"))
    return render_template("terms_consent.html", u=u, error=error)


# ================================================================ Student Academy (ProCyberLab UI)
@app.route("/dashboard")
@student_required
def dashboard():
    u = current_user()
    record_study_activity(u["id"], "dashboard_view")
    stats = get_student_stats(u["id"])
    hub = _get_books_and_exams_summary(u["id"], stats)
    recent = get_db().execute(
        "SELECT slug, submitted_value, is_correct, points_awarded, submitted_at "
        "FROM submissions WHERE user_id = ? AND is_archived = 0 ORDER BY id DESC LIMIT 6",
        (u["id"],),
    ).fetchall()
    return render_template(
        "dashboard.html",
        stats=stats,
        books=hub["books"],
        exams=hub["exams"],
        siem_stats=hub["siem"],
        objectives=OBJECTIVES,
        recent=recent,
        by_slug=OBJECTIVES_BY_SLUG,
        active_nav="dashboard",
    )


@app.route("/career-paths")
@student_required
def career_paths():
    u = current_user()
    record_study_activity(u["id"], "career_paths_view")
    stats = get_student_stats(u["id"])
    return render_template(
        "career_paths.html",
        stats=stats,
        by_slug=OBJECTIVES_BY_SLUG,
        active_nav="career_paths",
    )


@app.route("/career-paths/<slug>")
@student_required
def career_path_detail(slug):
    cp = CAREER_PATHS_BY_SLUG.get(slug)
    if not cp:
        return render_template("error.html", code=404, message="Career path not found."), 404
    u = current_user()
    record_study_activity(u["id"], "career_path_detail", slug)
    stats = get_student_stats(u["id"])
    modules = []
    for m_slug in cp["modules"]:
        obj = OBJECTIVES_BY_SLUG[m_slug]
        modules.append({
            **obj,
            "done": m_slug in stats["completed_by_slug"],
            "enabled": stats["lab_map"].get(m_slug, True),
        })
    done_cnt = sum(1 for m in modules if m["done"])
    pct = int(round((done_cnt / len(modules)) * 100)) if modules else 0
    return render_template(
        "career_path_detail.html",
        cp=cp,
        modules=modules,
        done_cnt=done_cnt,
        pct=pct,
        active_nav="career_paths",
    )


@app.route("/leaderboard")
@student_required
def leaderboard():
    u = current_user()
    record_study_activity(u["id"], "leaderboard_view")
    is_sys = (u["username"] or "").lower() in _SYSTEM_DEMO_USERNAMES
    rows = get_leaderboard_rows(include_system_accounts=is_sys)
    from targets_apps import TARGET_LABS
    total_labs_count = len(OBJECTIVES) + len(TARGET_LABS) + len(SIEM_LABS)
    return render_template(
        "leaderboard.html",
        rows=rows,
        total_labs_count=total_labs_count,
        active_nav="leaderboard",
    )


@app.route("/ctf-events")
@student_required
def ctf_events():
    u = current_user()
    record_study_activity(u["id"], "ctf_events_view")
    stats = get_student_stats(u["id"])
    events = []
    for ev in CTF_EVENTS:
        objs = [OBJECTIVES_BY_SLUG[s] for s in ev["objectives"]]
        done = sum(1 for s in ev["objectives"] if s in stats["completed_by_slug"])
        pct = int(round((done / len(objs)) * 100)) if objs else 0
        total_pts = sum(o["points"] for o in objs)
        events.append({**ev, "objs": objs, "done": done, "total": len(objs), "percent": pct, "total_pts": total_pts})
    return render_template(
        "ctf_events.html",
        events=events,
        completed_by_slug=stats["completed_by_slug"],
        active_nav="ctf_events",
    )


@app.route("/achievements")
@student_required
def achievements():
    u = current_user()
    record_study_activity(u["id"], "achievements_view")
    c = get_db()
    earned_rows = c.execute(
        "SELECT badge_slug, earned_at FROM student_achievements WHERE user_id = ?",
        (u["id"],),
    ).fetchall()
    earned_map = {r["badge_slug"]: r["earned_at"] for r in earned_rows}
    stats = get_student_stats(u["id"])
    return render_template(
        "achievements.html",
        achievements=ACHIEVEMENTS,
        earned_map=earned_map,
        stats=stats,
        active_nav="achievements",
    )


@app.route("/access-machine")
@student_required
def access_machine():
    u = current_user()
    record_study_activity(u["id"], "access_machine_view")
    status = bank_connection_status()
    return render_template("access_machine.html", status=status, active_nav="access_machine")


@app.route("/attack-box")
@student_required
def attack_box():
    u = current_user()
    record_study_activity(u["id"], "attack_box_view")
    status = bank_connection_status()
    stats = get_student_stats(u["id"])
    return render_template(
        "attack_box.html",
        status=status,
        stats=stats,
        objectives=OBJECTIVES,
        active_nav="attack_box",
    )


@app.route("/search")
@student_required
def search():
    u = current_user()
    q = request.args.get("q", "").strip()
    record_study_activity(u["id"], "search")
    stats = get_student_stats(u["id"])
    matched_labs = []
    matched_paths = []
    if q:
        ql = q.lower()
        for obj in OBJECTIVES:
            hay = " ".join([obj["title"], obj["category"], obj["target_route"], obj["what_it_means"], *obj["concepts"]]).lower()
            if ql in hay:
                matched_labs.append({**obj, "done": obj["slug"] in stats["completed_by_slug"]})
        for cp in stats["career_paths"]:
            if ql in (cp["title"] + " " + cp["description"]).lower():
                matched_paths.append(cp)
    return render_template(
        "search.html",
        q=q,
        matched_labs=matched_labs,
        matched_paths=matched_paths,
        active_nav="search",
    )


@app.route("/notifications")
@student_required
def notifications_page():
    u = current_user()
    rows = get_db().execute(
        "SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 40",
        (u["id"],),
    ).fetchall()
    return render_template("notifications.html", rows=rows, active_nav="notifications")


@app.route("/notifications/read", methods=["POST"])
@student_required
def notifications_mark_read():
    u = current_user()
    c = get_db()
    c.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (u["id"],))
    c.commit()
    flash("All notifications marked as read.", "ok")
    return redirect(url_for("notifications_page"))


@app.route("/labs")
@student_required
def labs():
    u = current_user()
    record_study_activity(u["id"], "labs_catalog_view")
    stats = get_student_stats(u["id"])
    hub = _get_books_and_exams_summary(u["id"], stats)
    tab = (request.args.get("tab") or "all").strip().lower()
    if tab not in ("all", "bank", "cartkart", "nexuscorp", "soc"):
        tab = "all"
    cat_filter = request.args.get("category", "")
    diff_filter = request.args.get("difficulty", "")
    status_filter = request.args.get("status", "")

    items = []
    for obj in OBJECTIVES:
        enabled = stats["lab_map"].get(obj["slug"], True)
        done = obj["slug"] in stats["completed_by_slug"]
        status = "Completed" if done else ("Pending" if enabled else "Disabled")
        if cat_filter and obj["category"] != cat_filter:
            continue
        if diff_filter and obj["difficulty"] != diff_filter:
            continue
        if status_filter and status != status_filter:
            continue
        items.append({**obj, "enabled": enabled, "done": done, "status": status})

    from targets_apps import TARGET_LABS
    t_done = hub["target_done_map"]
    cartkart_items = [
        {**t, "done": t["slug"] in t_done, "status": "Completed" if t["slug"] in t_done else "Pending"}
        for t in TARGET_LABS
        if t["app_slug"] == "cartkart" and (not diff_filter or t["difficulty"] == diff_filter)
    ]
    nexus_items = [
        {**t, "done": t["slug"] in t_done, "status": "Completed" if t["slug"] in t_done else "Pending"}
        for t in TARGET_LABS
        if t["app_slug"] == "nexuscorp" and (not diff_filter or t["difficulty"] == diff_filter)
    ]
    soc_done = hub["siem"]["done_map"]
    soc_items = [
        {**s, "done": s["slug"] in soc_done, "status": "Completed" if s["slug"] in soc_done else "Pending"}
        for s in SIEM_LABS
        if not diff_filter or s["difficulty"] == diff_filter
    ]

    total_all = stats["total_active"] + len(TARGET_LABS) + len(SIEM_LABS)
    done_all = stats["completed_count"] + len(t_done) + len(soc_done)

    return render_template(
        "labs.html",
        items=items,
        cartkart_items=cartkart_items,
        nexus_items=nexus_items,
        soc_items=soc_items,
        tab=tab,
        total_all=total_all,
        done_all=done_all,
        categories=CATEGORIES,
        stats=stats,
        cat_filter=cat_filter,
        diff_filter=diff_filter,
        status_filter=status_filter,
        active_nav="labs",
    )


@app.route("/labs/<slug>")
@student_required
def lab_detail(slug):
    obj = OBJECTIVES_BY_SLUG.get(slug)
    if not obj:
        return render_template("error.html", code=404, message="Lab objective not found."), 404
    u = current_user()
    c = get_db()
    c.execute(
        "INSERT OR IGNORE INTO lesson_views (user_id, slug, viewed_at) VALUES (?, ?, ?)",
        (u["id"], slug, utcnow()),
    )
    c.commit()
    record_study_activity(u["id"], "lesson_view", slug)

    stats = get_student_stats(u["id"])
    enabled = stats["lab_map"].get(slug, True)
    completion = stats["completed_by_slug"].get(slug)
    unlocked_rows = c.execute(
        "SELECT hint_index FROM hint_unlocks WHERE user_id = ? AND slug = ?",
        (u["id"], slug),
    ).fetchall()
    unlocked_hints = {r["hint_index"] for r in unlocked_rows}
    attempts = c.execute(
        "SELECT submitted_value, is_correct, points_awarded, submitted_at "
        "FROM submissions WHERE user_id = ? AND slug = ? AND is_archived = 0 ORDER BY id DESC LIMIT 10",
        (u["id"], slug),
    ).fetchall()
    return render_template(
        "lab_detail.html",
        obj=obj,
        enabled=enabled,
        completion=completion,
        unlocked_hints=unlocked_hints,
        attempts=attempts,
        stats=stats,
        active_nav="labs",
    )


@app.route("/labs/<slug>/hint", methods=["POST"])
@student_required
def unlock_hint(slug):
    obj = OBJECTIVES_BY_SLUG.get(slug)
    if not obj:
        return render_template("error.html", code=404, message="Lab objective not found."), 404
    u = current_user()
    try:
        idx = int(request.form.get("hint_index", "0"))
    except ValueError:
        idx = 0
    if 0 <= idx < len(obj["hints"]):
        c = get_db()
        c.execute(
            "INSERT OR IGNORE INTO hint_unlocks (user_id, slug, hint_index, unlocked_at) VALUES (?, ?, ?, ?)",
            (u["id"], slug, idx, utcnow()),
        )
        c.commit()
    return redirect(url_for("lab_detail", slug=slug))


@app.route("/labs/<slug>/submit", methods=["POST"])
@student_required
def submit_flag(slug):
    obj = OBJECTIVES_BY_SLUG.get(slug)
    if not obj:
        return render_template("error.html", code=404, message="Lab objective not found."), 404
    u = current_user()
    record_study_activity(u["id"], "flag_submit", slug)
    c = get_db()
    lab_row = c.execute("SELECT is_active FROM lab_settings WHERE slug = ?", (slug,)).fetchone()
    if lab_row and not lab_row["is_active"]:
        flash("This lab is currently disabled by your instructor.", "err")
        return redirect(url_for("lab_detail", slug=slug))

    submitted = request.form.get("flag", "").strip()
    if not submitted:
        flash("Please enter a flag before submitting.", "err")
        return redirect(url_for("lab_detail", slug=slug))

    expected = FLAGS[slug]
    is_correct = 1 if hmac.compare_digest(submitted, expected) else 0
    already_done = c.execute(
        "SELECT 1 FROM student_completions WHERE user_id = ? AND slug = ?",
        (u["id"], slug),
    ).fetchone()

    awarded = 0
    now = utcnow()
    if is_correct and not already_done:
        awarded = obj["points"]
        c.execute(
            "INSERT INTO student_completions (user_id, slug, points_awarded, completed_at) VALUES (?, ?, ?, ?)",
            (u["id"], slug, awarded, now),
        )
        create_notification(
            u["id"],
            f"Objective Verified: {obj['title']}",
            f"Earned +{awarded} points.",
            "ok",
        )
        flash(f"Correct flag! Awarded +{awarded} points for {obj['title']}.", "ok")
    elif is_correct and already_done:
        flash("Flag verified (already completed -- no duplicate points added).", "ok")
    else:
        flash("Incorrect flag. Check your evidence and try again.", "err")

    c.execute(
        "INSERT INTO submissions (user_id, slug, submitted_value, is_correct, points_awarded, is_archived, submitted_at) "
        "VALUES (?, ?, ?, ?, ?, 0, ?)",
        (u["id"], slug, submitted[:250], is_correct, awarded, now),
    )
    if is_correct:
        if awarded:
            _LEADERBOARD_CACHE["ts"] = 0.0
            record_daily_activity(u["id"], is_login=False, actions=0, points=awarded)
        evaluate_achievements(u["id"])
    c.commit()
    if is_correct and awarded:
        _auto_issue_newly_completed(u)
    return redirect(url_for("lab_detail", slug=slug))


@app.route("/profile", methods=["GET", "POST"])
@student_required
def profile():
    u = current_user()
    record_study_activity(u["id"], "profile_view")
    c = get_db()
    if request.method == "POST":
        action = request.form.get("action", "update_info")
        if action == "update_info":
            full_name = request.form.get("full_name", "").strip()[:80]
            email = request.form.get("email", "").strip().lower()[:120]
            bio = request.form.get("bio", "").strip()[:400]
            raw_langs = request.form.get("languages", "")
            languages = ", ".join(p.strip()[:24] for p in raw_langs.split(",") if p.strip())[:160]
            avatar_url = _safe_avatar_url(request.form.get("avatar_url", ""))
            github_url = _safe_social_url(request.form.get("github_url", ""), "github.com")
            linkedin_url = _safe_social_url(request.form.get("linkedin_url", ""), "linkedin.com/in")
            instagram_url = _safe_social_url(request.form.get("instagram_url", ""), "instagram.com")
            email_changed = email != (u["email"] or "").lower()
            if not full_name or "@" not in email or "." not in email:
                flash("Valid full name and email are required.", "err")
            elif email_changed and u["password_hash"] == GOOGLE_OAUTH_ONLY_SENTINEL:
                flash("Set a local password under Account Security before changing your Google-linked email.", "err")
            elif email_changed and c.execute("SELECT 1 FROM platform_users WHERE LOWER(email) = ? AND id != ?", (email, u["id"])).fetchone():
                flash("That email address is already registered to another account.", "err")
            else:
                if email_changed and u["google_sub"]:
                    c.execute(
                        "UPDATE platform_users SET full_name = ?, email = ?, google_sub = NULL, auth_provider = 'local', "
                        "bio = ?, languages = ?, avatar_url = ?, github_url = ?, linkedin_url = ?, instagram_url = ? WHERE id = ?",
                        (full_name, email, bio, languages, avatar_url, github_url, linkedin_url, instagram_url, u["id"]),
                    )
                else:
                    c.execute(
                        "UPDATE platform_users SET full_name = ?, email = ?, bio = ?, languages = ?, avatar_url = ?, github_url = ?, linkedin_url = ?, instagram_url = ? WHERE id = ?",
                        (full_name, email, bio, languages, avatar_url, github_url, linkedin_url, instagram_url, u["id"]),
                    )
                c.commit()
                flash("Profile updated! Your completeness score & bonus XP are synced.", "ok")
        elif action == "change_password":
            cur_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            has_local_pw = u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL
            if has_local_pw and not verify_password(cur_pw, u["password_hash"]):
                flash("Current password is incorrect.", "err")
            elif len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "err")
            elif new_pw.lower() in _COMMON_WEAK_PASSWORDS:
                flash("That password is too common. Choose a stronger password.", "err")
            else:
                new_prov = "linked" if u["google_sub"] else "local"
                c.execute(
                    "UPDATE platform_users SET password_hash = ?, auth_provider = ? WHERE id = ?",
                    (hash_password(new_pw), new_prov, u["id"]),
                )
                c.commit()
                _revoke_user_sessions(u["id"])
                _issue_platform_session(u["id"])
                flash("Password updated and all other active sessions were signed out.", "ok")
        return redirect(url_for("profile"))

    stats = get_student_stats(u["id"])
    history = c.execute(
        "SELECT slug, submitted_value, is_correct, points_awarded, is_archived, submitted_at "
        "FROM submissions WHERE user_id = ? ORDER BY id DESC LIMIT 30",
        (u["id"],),
    ).fetchall()
    return render_template(
        "profile.html",
        stats=stats,
        objectives=OBJECTIVES,
        solutions=LAB_SOLUTIONS,
        history=history,
        by_slug=OBJECTIVES_BY_SLUG,
        has_local_password=(u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL),
        active_nav="profile",
    )


CERT_TRACK_SPECS = [
    {
        "slug": "master",
        "code_prefix": "RBL",
        "track_badge": "BAM-VAPT",
        "crest": "master",
        "crest_top": "BAM",
        "crest_sub": "VAPT MASTER",
        "title": "Web Application VAPT Mastery",
        "headline": "Completion Certificate — Full Web VAPT Range",
        "scope": "All 20 OWASP Web & API Objectives",
        "accent": "#F43F5E",
        "accent2": "#38BDF8",
    },
    {
        "slug": "soc-analyst",
        "code_prefix": "BAM-SOC",
        "track_badge": "BAM-SOC",
        "crest": "soc",
        "crest_top": "SOC",
        "crest_sub": "ANALYST",
        "title": "SOC Analyst Path",
        "headline": "Completion Certificate — SOC Analyst",
        "scope": "Threat Triage, Logs & Access Auditing",
        "accent": "#38BDF8",
        "accent2": "#2563EB",
    },
    {
        "slug": "junior-defense-specialist",
        "code_prefix": "BAM-DEF",
        "track_badge": "BAM-DEF",
        "crest": "def",
        "crest_top": "DEF",
        "crest_sub": "DEFENSE SPECIALIST",
        "title": "Junior Web Defense Specialist Path",
        "headline": "Completion Certificate — Web Defense",
        "scope": "Secure Coding, Session & AppSec Hardening",
        "accent": "#39D353",
        "accent2": "#059669",
    },
    {
        "slug": "junior-penetration-tester",
        "code_prefix": "BAM-JPT",
        "track_badge": "BAM-JPT",
        "crest": "jpt",
        "crest_top": "JPT",
        "crest_sub": "PENETRATION TESTER",
        "title": "Junior Penetration Tester Path",
        "headline": "Completion Certificate — Junior Pentester",
        "scope": "Web Exploitation & Reconnaissance VAPT",
        "accent": "#F43F5E",
        "accent2": "#FB923C",
    },
    {
        "slug": "app-api-security-engineer",
        "code_prefix": "BAM-API",
        "track_badge": "BAM-API",
        "crest": "api",
        "crest_top": "API",
        "crest_sub": "SECURITY ENGINEER",
        "title": "Application & API Security Engineer Path",
        "headline": "Completion Certificate — App & API Security",
        "scope": "JWT, SSRF, XXE, Deserialization & Concurrency",
        "accent": "#8B5CF6",
        "accent2": "#38BDF8",
        "cert_style": "standard",
        "is_exam_cert": False,
    },
    {
        "slug": "book-red-team",
        "code_prefix": "BAM-RTBK",
        "track_badge": "BAM-RTBK",
        "crest": "jpt",
        "crest_top": "RED",
        "crest_sub": "BOOK COMPLETION",
        "title": "Red Team & Offensive VAPT Book",
        "headline": "Completion Certificate — Red Team Book",
        "scope": "54 Offensive Exploitation Modules (Bank + CartKart + NexusCorp)",
        "accent": "#F43F5E",
        "accent2": "#FB923C",
        "book_slug": "red-team",
        "cert_style": "standard",
        "is_exam_cert": False,
    },
    {
        "slug": "book-soc-blue-team",
        "code_prefix": "BAM-SOCBK",
        "track_badge": "BAM-SOCBK",
        "crest": "soc",
        "crest_top": "SOC",
        "crest_sub": "BOOK COMPLETION",
        "title": "SOC Blue Team & Phishing Defense Book",
        "headline": "Completion Certificate — SOC & Phishing Defense Book",
        "scope": "8 Defensive SOC, Email Phishing & IR Modules",
        "accent": "#38BDF8",
        "accent2": "#2563EB",
        "book_slug": "soc-blue-team",
        "cert_style": "standard",
        "is_exam_cert": False,
    },
    {
        "slug": "cpt",
        "code_prefix": "BAM-CPT",
        "track_badge": "BAM-CPT",
        "crest": "jpt",
        "crest_top": "CPT",
        "crest_sub": "CERTIFIED PENTESTER",
        "title": "Certified Web & API Penetration Tester",
        "headline": "Official Role Certification — Certified Penetration Tester",
        "scope": "60-Min Proctored Black-Box VAPT Exam",
        "role_declared": "Certified Web & API Penetration Tester",
        "accent": "#E11D48",
        "accent2": "#F59E0B",
        "cert_style": "exam-crimson",
        "is_exam_cert": True,
    },
    {
        "slug": "csoc",
        "code_prefix": "BAM-CSOC",
        "track_badge": "BAM-CSOC",
        "crest": "soc",
        "crest_top": "CSOC",
        "crest_sub": "CERTIFIED SOC ANALYST",
        "title": "Certified SOC Analyst & SIEM Responder",
        "headline": "Official Role Certification — Certified SOC Analyst",
        "scope": "60-Min Proctored SOC Incident Response Exam",
        "role_declared": "Certified SOC Analyst & SIEM Responder",
        "accent": "#0EA5E9",
        "accent2": "#22D3EE",
        "cert_style": "exam-azure",
        "is_exam_cert": True,
    },
]
CERT_TRACKS_BY_SLUG = {spec["slug"]: spec for spec in CERT_TRACK_SPECS}


def _cert_hmac(cert_code: str, user_id: int, track_slug: str, completed_count: int) -> str:
    secret = (app.secret_key or "rockbank-dev-cert-key").encode("utf-8")
    msg = f"{cert_code}|{user_id}|{track_slug}|{completed_count}".encode("utf-8")
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()[:16].upper()


def _evaluate_track_eligibility(spec: dict, stats: dict, user_id: int | None = None) -> dict:
    slug = spec["slug"]
    proctored_badge = ""
    if spec.get("is_exam_cert"):
        uid = int(user_id or 0)
        passed = get_db().execute(
            "SELECT score_pct, camera_verified, solved_stages_json FROM exam_attempts "
            "WHERE user_id = ? AND exam_slug = ? AND status = 'PASSED' ORDER BY id DESC LIMIT 1",
            (uid, slug),
        ).fetchone()
        exam_meta = EXAMS_BY_SLUG[slug]
        if passed:
            solved_cnt = len(json.loads(passed["solved_stages_json"] or "[]"))
            done = solved_cnt
            total = 4
            pct = int(passed["score_pct"] or 100)
            score = pct
            max_score = 100
            eligible = True
            proctored_badge = (
                "PROCTORED // FULLSCREEN + CAMERA VERIFIED"
                if passed["camera_verified"]
                else "PROCTORED // FULLSCREEN SANDBOX VERIFIED"
            )
        else:
            done, total, pct, score, max_score, eligible = 0, 4, 0, 0, 100, False
        skills = list(exam_meta["skills"])
    elif spec.get("book_slug"):
        from targets_apps import TARGET_LABS_BY_SLUG
        book = BOOKS_BY_SLUG[spec["book_slug"]]
        uid = int(user_id or 0)
        siem_rows = get_db().execute("SELECT lab_slug, score_awarded FROM siem_completions WHERE user_id = ?", (uid,)).fetchall()
        siem_done_map = {r["lab_slug"]: r["score_awarded"] for r in siem_rows}
        t_rows = get_db().execute("SELECT lab_slug, score_awarded FROM target_completions WHERE user_id = ?", (uid,)).fetchall()
        t_done_map = {r["lab_slug"]: r["score_awarded"] for r in t_rows}
        t_mods = book.get("target_modules", [])
        bank_done = [m for m in book["bank_modules"] if m in stats["completed_by_slug"]]
        siem_done = [m for m in book["siem_modules"] if m in siem_done_map]
        t_done = [m for m in t_mods if m in t_done_map]
        done = len(bank_done) + len(siem_done) + len(t_done)
        total = len(book["bank_modules"]) + len(book["siem_modules"]) + len(t_mods)
        pct = int((done * 100) / total) if total > 0 else 0
        score = (
            sum(OBJECTIVES_BY_SLUG[m]["points"] for m in bank_done)
            + sum(siem_done_map[m] for m in siem_done)
            + sum(t_done_map[m] for m in t_done)
        )
        max_score = (
            sum(OBJECTIVES_BY_SLUG[m]["points"] for m in book["bank_modules"])
            + sum(SIEM_LABS_BY_SLUG[m]["points"] for m in book["siem_modules"])
            + sum(TARGET_LABS_BY_SLUG[m]["points"] for m in t_mods if m in TARGET_LABS_BY_SLUG)
        )
        skills = [SIEM_LABS_BY_SLUG[m]["title"].split(":")[0] for m in book["siem_modules"][:2]] + [
            TARGET_LABS_BY_SLUG[m]["app_name"] for m in t_mods[:2] if m in TARGET_LABS_BY_SLUG
        ] + [
            " ".join(OBJECTIVES_BY_SLUG[m]["title"].split(" ")[:2]) for m in book["bank_modules"][:3]
        ]
        skills = skills[:4]
        eligible = total > 0 and done >= total
    elif slug == "master":
        done = stats["bank_completed_count"]
        total = stats["bank_total_active"]
        pct = stats["bank_percent"]
        score = stats["bank_score"]
        max_score = stats["bank_max_score"]
        skills = list(CATEGORIES)
        eligible = total > 0 and done >= total
    else:
        cp = CAREER_PATHS_BY_SLUG[slug]
        cp_stat = next((c for c in stats["career_paths"] if c["slug"] == slug), None)
        done = cp_stat["done"] if cp_stat else 0
        total = cp_stat["total"] if cp_stat else len(cp["modules"])
        pct = cp_stat["percent"] if cp_stat else 0
        done_objs = [OBJECTIVES_BY_SLUG[m] for m in cp["modules"] if m in stats["completed_by_slug"]]
        score = sum(o["points"] for o in done_objs)
        max_score = sum(OBJECTIVES_BY_SLUG[m]["points"] for m in cp["modules"])
        skills = [OBJECTIVES_BY_SLUG[m]["title"].split(" ")[0:3] for m in cp["modules"][:5]]
        skills = [" ".join(s) for s in skills]
        eligible = total > 0 and done >= total

    return {
        "cert_style": spec.get("cert_style", "standard"),
        "is_exam_cert": bool(spec.get("is_exam_cert")),
        "role_declared": spec.get("role_declared", ""),
        **spec,
        "done": done,
        "total": total,
        "percent": pct,
        "score": score,
        "max_score": max_score,
        "skills": skills,
        "eligible": eligible,
        "proctored_badge": proctored_badge,
    }


def _issue_or_fetch_certificate(u, track_eval: dict):
    slug = track_eval["slug"]
    seed_str = f"{u['id']}:{u['username']}:{slug}:{track_eval['done']}"
    digest_len = 12 if slug == "master" else 8
    digest = hashlib.sha256(seed_str.encode()).hexdigest()[:digest_len].upper()
    cert_code = f"{track_eval['code_prefix']}-{digest}"
    sig_hmac = _cert_hmac(cert_code, u["id"], slug, track_eval["done"])
    cert_style = track_eval.get("cert_style", "standard")
    proctored_badge = track_eval.get("proctored_badge", "")
    c = get_db()
    existing = c.execute(
        "SELECT issued_at, sig_hmac, cert_style, proctored_badge FROM certificates WHERE cert_code = ?",
        (cert_code,),
    ).fetchone()
    if existing:
        issued_date = existing["issued_at"]
        if (
            not existing["sig_hmac"]
            or (existing["cert_style"] or "standard") != cert_style
            or (existing["proctored_badge"] or "") != proctored_badge
        ):
            c.execute(
                "UPDATE certificates SET track_slug = ?, credential_title = ?, track_badge = ?, sig_hmac = ?, cert_style = ?, proctored_badge = ? WHERE cert_code = ?",
                (slug, track_eval["title"], track_eval["track_badge"], sig_hmac, cert_style, proctored_badge, cert_code),
            )
            c.commit()
    else:
        issued_date = utcnow()
        c.execute(
            "INSERT OR IGNORE INTO certificates "
            "(cert_code, user_id, track_slug, credential_title, track_badge, sig_hmac, cert_style, proctored_badge, "
            "full_name, username, cohort_name, total_score, max_score, completed_count, issued_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cert_code,
                u["id"],
                slug,
                track_eval["title"],
                track_eval["track_badge"],
                sig_hmac,
                cert_style,
                proctored_badge,
                u["full_name"],
                u["username"],
                (u["cohort_name"] if hasattr(u, "keys") and "cohort_name" in u.keys() else None) or "Independent",
                track_eval["score"],
                track_eval["max_score"],
                track_eval["done"],
                issued_date,
            ),
        )
        c.commit()
    return cert_code, issued_date, sig_hmac


def _auto_issue_newly_completed(u):
    """Automatically mint and register completion credentials the moment any track, book, exam, or all 20 labs qualify."""
    stats = get_student_stats(u["id"])
    c = get_db()
    for spec in CERT_TRACK_SPECS:
        tr = _evaluate_track_eligibility(spec, stats, u["id"])
        if not tr["eligible"]:
            continue
        seed_str = f"{u['id']}:{u['username']}:{tr['slug']}:{tr['done']}"
        digest_len = 12 if tr["slug"] == "master" else 8
        digest = hashlib.sha256(seed_str.encode()).hexdigest()[:digest_len].upper()
        cert_code = f"{tr['code_prefix']}-{digest}"
        already = c.execute("SELECT 1 FROM certificates WHERE cert_code = ?", (cert_code,)).fetchone()
        if already:
            continue
        code, _, _ = _issue_or_fetch_certificate(u, tr)
        create_notification(
            u["id"],
            f"Certificate Auto-Generated: {tr['title']}",
            f"Credential ID {code} issued automatically. Open Certificates to download or share.",
            "ok",
        )
        c.commit()
        flash(f"Certificate auto-generated for {tr['title']} ({code})! Open Certificates to view or download.", "ok")


@app.route("/certificate/<track_slug>/generate", methods=["POST"])
@student_required
def generate_certificate(track_slug):
    req_slug = (track_slug or "").strip().lower()
    spec = CERT_TRACKS_BY_SLUG.get(req_slug)
    if not spec:
        return render_template("error.html", code=404, message="Certificate track not found."), 404
    u = current_user()
    stats = get_student_stats(u["id"])
    tr = _evaluate_track_eligibility(spec, stats, u["id"])
    if not tr["eligible"]:
        flash(f"Complete all requirements for {tr['title']} ({tr['done']}/{tr['total']} done) before generating this credential.", "err")
        return redirect(url_for("certificate", track_slug=req_slug))
    code, _, _ = _issue_or_fetch_certificate(u, tr)
    flash(f"Certificate generated and registered in public registry ({code}).", "ok")
    return redirect(url_for("certificate", track_slug=req_slug) + "#cert-stage")


@app.route("/certificate")
@app.route("/certificate/<track_slug>")
@student_required
def certificate(track_slug=None):
    u = current_user()
    stats = get_student_stats(u["id"])
    tracks_summary = [_evaluate_track_eligibility(spec, stats, u["id"]) for spec in CERT_TRACK_SPECS]
    req_slug = (track_slug or request.args.get("track") or "").strip().lower()
    preview_mode = (request.args.get("preview") or "").strip() == "1"

    if req_slug and req_slug in CERT_TRACKS_BY_SLUG:
        active_eval = next(t for t in tracks_summary if t["slug"] == req_slug)
    else:
        master_eval = tracks_summary[0]
        if master_eval["eligible"]:
            active_eval = master_eval
        else:
            unlocked_track = next((t for t in tracks_summary if t["eligible"]), None)
            active_eval = unlocked_track or master_eval

    # Check or auto-issue certificates for every completed track
    c = get_db()
    for tr in tracks_summary:
        if tr["eligible"]:
            code, issued, hmac_sig = _issue_or_fetch_certificate(u, tr)
            tr["cert_code"] = code
            tr["issued_at"] = issued
            tr["sig_hmac"] = hmac_sig
            tr["issued"] = True
        else:
            tr["cert_code"] = ""
            tr["issued_at"] = ""
            tr["sig_hmac"] = ""
            tr["issued"] = False

    eligible = active_eval["eligible"]
    cert_code = active_eval["cert_code"] if eligible else None
    issued_date = active_eval["issued_at"] if eligible else utcnow()
    sig_hmac = active_eval["sig_hmac"] if eligible else ""
    verify_url = url_for("verify_certificate", cert_code=cert_code, _external=True) if eligible else ""
    qr_matrix = encode_qr_matrix(verify_url) if eligible else []
    barcode_bits = encode_code128b(cert_code) if eligible else ""

    custom_cert_bg = ""
    for ext in ("png", "jpg", "jpeg", "webp"):
        rel_path = f"img/certificate_template.{ext}"
        if os.path.exists(os.path.join(app.static_folder, rel_path)):
            custom_cert_bg = url_for("static", filename=rel_path)
            break

    completion_tracks = [t for t in tracks_summary[1:] if not t.get("is_exam_cert")]
    exam_tracks = [t for t in tracks_summary if t.get("is_exam_cert")]

    return render_template(
        "certificate.html",
        stats=stats,
        tracks_summary=tracks_summary,
        master_track=tracks_summary[0],
        path_tracks=completion_tracks,
        exam_tracks=exam_tracks,
        active_track=active_eval,
        eligible=eligible,
        preview_mode=preview_mode and not eligible,
        cert_code=cert_code,
        sig_hmac=sig_hmac,
        issued_date=issued_date,
        verify_url=verify_url,
        qr_matrix=qr_matrix,
        barcode_bits=barcode_bits,
        custom_cert_bg=custom_cert_bg,
        categories=active_eval["skills"],
        active_nav="certificate",
    )


@app.route("/verify")
def verify_lookup():
    q_code = re.sub(r"[^A-Za-z0-9\-]", "", (request.args.get("code") or "").strip().upper())[:32]
    if q_code:
        return redirect(url_for("verify_certificate", cert_code=q_code))
    return render_template("verify_certificate.html", lookup_mode=True, valid=False, code="", cert=None)


@app.route("/verify/<cert_code>")
def verify_certificate(cert_code):
    code = re.sub(r"[^A-Za-z0-9\-]", "", (cert_code or "").strip().upper())[:32]
    row = None
    if code:
        row = get_db().execute("SELECT * FROM certificates WHERE cert_code = ?", (code,)).fetchone()
    if not row:
        return render_template("verify_certificate.html", lookup_mode=False, valid=False, code=code, cert=None), 404

    track_slug = row["track_slug"] if "track_slug" in row.keys() and row["track_slug"] else "master"
    track_spec = CERT_TRACKS_BY_SLUG.get(track_slug, CERT_TRACK_SPECS[0])
    expected_sig = _cert_hmac(row["cert_code"], row["user_id"], track_slug, row["completed_count"])
    sig_hmac = (row["sig_hmac"] if "sig_hmac" in row.keys() else "") or expected_sig
    sig_valid = hmac.compare_digest(sig_hmac, expected_sig)
    verify_url = url_for("verify_certificate", cert_code=row["cert_code"], _external=True)
    return render_template(
        "verify_certificate.html",
        lookup_mode=False,
        valid=True,
        code=code,
        cert=row,
        track_spec=track_spec,
        sig_hmac=sig_hmac,
        sig_valid=sig_valid,
        qr_matrix=encode_qr_matrix(verify_url),
        barcode_bits=encode_code128b(row["cert_code"]),
    )


# ================================================================ Health & Instagram-Style Social
def _safe_next_url(raw: str, fallback: str) -> str:
    val = (raw or "").strip()
    if val.startswith("/") and not val.startswith("//"):
        return val
    return fallback


@app.route("/health")
def health():
    db_ok = True
    t0 = time.perf_counter()
    try:
        get_db().execute("SELECT 1").fetchone()
    except Exception:
        db_ok = False
    db_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    now_ts = time.time()
    active_bans = sum(1 for exp in _BANNED_IPS.values() if exp > now_ts)
    with _OPS_LOCK:
        req_total = _OPS_STATS["requests_total"]
        waf_blocks = _OPS_STATS["waf_blocks"]
        flood_blocks = _OPS_STATS["flood_blocks"]
        uptime_sec = int(now_ts - _OPS_STATS["started_at"])
    with _QUEUE_LOCK:
        active_slots = _QUEUE_STATE["active"]
        queued_waiting = len(_QUEUE_TICKETS)
    code = 200 if db_ok else 503
    return {
        "status": "ok" if db_ok else "degraded",
        "db": "postgres" if is_postgres_enabled() else "sqlite",
        "db_latency_ms": db_ms,
        "uptime_seconds": uptime_sec,
        "requests_total": req_total,
        "waf_blocks": waf_blocks,
        "flood_blocks": flood_blocks,
        "active_bans": active_bans,
        "active_slots": active_slots,
        "queued_waiting": queued_waiting,
        "pool": get_pool_stats(),
        "cloud_sandbox": os.environ.get("ROCKBANK_CLOUD_SANDBOX", "0") == "1",
    }, code


@app.route("/api/queue/status")
def api_queue_status():
    tid = re.sub(r"[^A-Za-z0-9_-]", "", (request.args.get("tid") or request.cookies.get("bam_q_tid") or ""))[:32]
    target = _safe_next_url(request.args.get("next", "/dashboard"), "/dashboard")
    max_slots = int(os.environ.get("MAX_CONCURRENT_SLOTS", "14"))
    now_ts = time.time()
    ip = _client_ip()

    with _QUEUE_LOCK:
        _prune_expired_queue_locked(now_ts)
        if not tid or tid not in _QUEUE_TICKETS:
            tid = secrets.token_urlsafe(12)
            _QUEUE_TICKETS[tid] = {"ts": now_ts, "ip": ip}
        else:
            _QUEUE_TICKETS[tid]["ts"] = now_ts

        keys = list(_QUEUE_TICKETS.keys())
        pos = keys.index(tid) + 1
        waiting_total = len(keys)
        active = _QUEUE_STATE["active"]
        free_slots = max(0, max_slots - active)
        if active < max_slots and pos <= max(1, free_slots):
            _QUEUE_TICKETS.pop(tid, None)
            _QUEUE_STATE["queued_served"] += 1
            exp_ts = int(now_ts) + ADMIT_PASS_SEC
            token = _sign_admit_cookie(ip, exp_ts)
            resp = make_response(
                json.dumps({"ready": True, "position": 0, "redirect_to": target}),
                200,
                {"Content-Type": "application/json", "Cache-Control": "no-store"},
            )
            resp.set_cookie(
                "bam_admit",
                token,
                max_age=ADMIT_PASS_SEC,
                httponly=True,
                samesite="Lax",
                secure=os.environ.get("PLATFORM_COOKIE_SECURE", "0") == "1",
            )
            resp.delete_cookie("bam_q_tid")
            return resp

    return {
        "ready": False,
        "tid": tid,
        "position": pos,
        "waiting_total": waiting_total,
        "active_slots": active,
        "est_sec": max(2, pos * 2),
        "retry_ms": 2500,
    }, 200


@app.route("/ops")
def ops_monitor():
    expected = os.environ.get("OPS_MONITOR_TOKEN", "").strip()
    sent = (request.headers.get("X-Ops-Token") or request.args.get("token") or "").strip()
    if not expected or not sent or not hmac.compare_digest(sent, expected):
        return render_template(
            "error.html",
            code=403,
            message="Founder Operations telemetry requires a valid OPS_MONITOR_TOKEN.",
        ), 403

    health_data, status_code = health()
    c = get_db()
    counts = {
        "users": c.execute("SELECT COUNT(*) n FROM platform_users").fetchone()["n"],
        "completions": c.execute("SELECT COUNT(*) n FROM student_completions").fetchone()["n"],
        "certificates": c.execute("SELECT COUNT(*) n FROM certificates").fetchone()["n"],
        "tickets": c.execute("SELECT COUNT(*) n FROM support_tickets").fetchone()["n"],
    }
    with _OPS_LOCK:
        recent_events = list(_OPS_STATS["recent_events"])

    if request.args.get("format") == "json":
        return {"health": health_data, "counts": counts, "recent_events": recent_events}, status_code

    return render_template(
        "ops.html",
        health=health_data,
        counts=counts,
        recent_events=recent_events,
    ), status_code


# ================================================================ Customer Service Ticket API
_SUPPORT_RATE = {}
_SUPPORT_ALLOWED_ORIGINS = {
    "https://be-a-mastermind.onrender.com",
    "https://rockbank-academy.onrender.com",
    "http://127.0.0.1:8080",
    "http://127.0.0.1:5001",
    "http://localhost:8080",
    "http://localhost:5001",
}


def _apply_support_cors(resp):
    origin = (request.headers.get("Origin") or "").rstrip("/")
    if origin in _SUPPORT_ALLOWED_ORIGINS or origin.startswith(("http://127.0.0.1:", "http://localhost:")):
        resp.headers["Access-Control-Allow-Origin"] = origin
        resp.headers["Vary"] = "Origin"
    else:
        resp.headers["Access-Control-Allow-Origin"] = "https://be-a-mastermind.onrender.com"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    return resp


def _clean_header_val(raw: str, max_len: int = 160) -> str:
    return re.sub(r"[\r\n]+", " ", (raw or "").strip())[:max_len]


def _send_support_emails(ticket: dict):
    inbox = _clean_header_val(os.environ.get("SUPPORT_INBOX_EMAIL", "beamastermind.l4b@gmail.com"), 120)
    admin_subject = f"[Ticket {ticket['ticket_number']}] {ticket['category']}: {ticket['subject']}"
    admin_body = (
        f"New Customer Service Ticket Received\n"
        f"=====================================\n"
        f"Ticket Token : {ticket['ticket_number']}\n"
        f"Status       : {ticket['status']}\n"
        f"Created At   : {ticket['created_at']}\n"
        f"Name         : {ticket['full_name']}\n"
        f"Email        : {ticket['email']}\n"
        f"Category     : {ticket['category']}\n"
        f"Subject      : {ticket['subject']}\n\n"
        f"Complaint / Message:\n{ticket['message']}\n"
    )
    user_subject = f"[{ticket['ticket_number']}] Support Ticket Received — BE A MASTERMIND"
    user_body = (
        f"Hello {ticket['full_name']},\n\n"
        f"Thank you for contacting BE A MASTERMIND (ROCK BANK LAB) Customer Service.\n"
        f"Please wait while our team reviews your issue.\n\n"
        f"Automated Ticket Token Number : {ticket['ticket_number']}\n"
        f"Category                      : {ticket['category']}\n"
        f"Subject                       : {ticket['subject']}\n"
        f"Status                        : Open\n\n"
        f"Check status anytime at:\n"
        f"https://be-a-mastermind.onrender.com/support.html?ticket={ticket['ticket_number']}\n\n"
        f"— BE A MASTERMIND / ROCK BANK LAB Support Team ({inbox})\n"
    )

    # Preferred on cloud free tiers (Render blocks outbound SMTP 25/465/587, allows HTTPS 443)
    webhook_url = os.environ.get("MAIL_WEBHOOK_URL", "").strip()
    if webhook_url:
        try:
            r = http_client.post(
                webhook_url,
                json={
                    "secret": os.environ.get("MAIL_WEBHOOK_SECRET", "").strip(),
                    "admin_email": inbox,
                    "admin_subject": admin_subject,
                    "admin_body": admin_body,
                    "reply_to": ticket["email"],
                    "visitor_email": ticket["email"],
                    "visitor_subject": user_subject,
                    "visitor_body": user_body,
                },
                timeout=12,
                allow_redirects=True,
            )
            data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            if r.status_code == 200 and data.get("status") == "success":
                return True, "sent_webhook"
            return False, "webhook_error"
        except Exception:
            return False, "webhook_error"

    smtp_host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "465"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()

    if not smtp_user or not smtp_pass:
        return False, "pending_smtp"

    admin_msg = EmailMessage()
    admin_msg["Subject"] = admin_subject
    admin_msg["From"] = smtp_user
    admin_msg["To"] = inbox
    admin_msg["Reply-To"] = ticket["email"]
    admin_msg.set_content(admin_body)

    user_msg = EmailMessage()
    user_msg["Subject"] = user_subject
    user_msg["From"] = smtp_user
    user_msg["To"] = ticket["email"]
    user_msg["Reply-To"] = inbox
    user_msg.set_content(user_body)

    try:
        if smtp_port == 587:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as s:
                s.starttls()
                s.login(smtp_user, smtp_pass)
                s.send_message(admin_msg)
                s.send_message(user_msg)
        else:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as s:
                s.login(smtp_user, smtp_pass)
                s.send_message(admin_msg)
                s.send_message(user_msg)
        return True, "sent"
    except Exception:
        return False, "smtp_error"


@app.route("/api/support-tickets", methods=["POST", "OPTIONS"])
def api_create_support_ticket():
    if request.method == "OPTIONS":
        return _apply_support_cors(Response("", status=204))

    ip = _client_ip()
    now_ts = time.time()
    recent = [ts for ts in _SUPPORT_RATE.get(ip, []) if now_ts - ts < 600]
    if len(recent) >= 6:
        resp = Response(
            json.dumps({"ok": False, "error": "Too many support tickets from this connection. Please wait a few minutes."}),
            status=429,
            mimetype="application/json",
        )
        return _apply_support_cors(resp)

    payload = request.get_json(silent=True) or request.form or {}
    full_name = _clean_header_val(payload.get("full_name") or payload.get("name") or "", 80)
    email = _clean_header_val(payload.get("email") or "", 120).lower()
    category = _clean_header_val(payload.get("category") or "General Support", 60) or "General Support"
    subject = _clean_header_val(payload.get("subject") or f"{category} Request", 140) or f"{category} Request"
    message = (payload.get("message") or "").strip()[:3000]

    if len(full_name) < 2:
        return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please enter your name."}), status=400, mimetype="application/json"))
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please enter a valid email address so we can send your ticket token."}), status=400, mimetype="application/json"))
    if len(message) < 5:
        return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please describe your issue in at least a few words."}), status=400, mimetype="application/json"))

    ticket_number = f"RBL-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
    created_at = utcnow()
    ticket = {
        "ticket_number": ticket_number,
        "full_name": full_name,
        "email": email,
        "category": category,
        "subject": subject,
        "message": message,
        "status": "Open",
        "created_at": created_at,
    }

    email_sent, email_note = _send_support_emails(ticket)
    c = get_db()
    c.execute(
        "INSERT INTO support_tickets "
        "(ticket_number, full_name, email, category, subject, message, status, email_sent, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?)",
        (ticket_number, full_name, email, category, subject, message, 1 if email_sent else 0, created_at),
    )
    c.commit()
    recent.append(now_ts)
    _SUPPORT_RATE[ip] = recent

    body = {
        "ok": True,
        "ticket_number": ticket_number,
        "status": "Open",
        "email": email,
        "category": category,
        "subject": subject,
        "email_sent": email_sent,
        "email_note": email_note,
        "created_at": created_at,
    }
    return _apply_support_cors(Response(json.dumps(body), status=201, mimetype="application/json"))


@app.route("/api/support-tickets/<ticket_number>", methods=["GET", "OPTIONS"])
def api_lookup_support_ticket(ticket_number):
    if request.method == "OPTIONS":
        return _apply_support_cors(Response("", status=204))

    email = _clean_header_val(request.args.get("email", ""), 120).lower()
    tnum = _clean_header_val(ticket_number, 40).upper()
    if not email or not tnum:
        return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Enter both ticket token number and email."}), status=400, mimetype="application/json"))

    row = get_db().execute(
        "SELECT ticket_number, full_name, category, subject, status, email_sent, created_at "
        "FROM support_tickets WHERE ticket_number = ? AND LOWER(email) = ?",
        (tnum, email),
    ).fetchone()
    if not row:
        return _apply_support_cors(Response(json.dumps({"ok": False, "error": "No matching ticket found for that token and email."}), status=404, mimetype="application/json"))

    return _apply_support_cors(Response(json.dumps({"ok": True, **dict(row)}), status=200, mimetype="application/json"))


_REVIEW_RATE = {}


@app.route("/api/public-reviews", methods=["GET", "POST", "OPTIONS"])
def api_public_reviews():
    if request.method == "OPTIONS":
        return _apply_support_cors(Response("", status=204))

    c = get_db()
    if request.method == "POST":
        ip = _client_ip()
        now_ts = time.time()
        recent = [ts for ts in _REVIEW_RATE.get(ip, []) if now_ts - ts < 600]
        if len(recent) >= 2:
            return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please wait a few minutes before submitting another review."}), status=429, mimetype="application/json"))

        payload = request.get_json(silent=True) or request.form or {}
        raw_rating = payload.get("rating", 5)
        if isinstance(raw_rating, str) and "/" in raw_rating:
            raw_rating = raw_rating.split("/", 1)[0].strip()
        try:
            rating = int(raw_rating)
        except (TypeError, ValueError):
            rating = 0
        if rating < 1 or rating > 5:
            return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please choose a star rating between 1 and 5."}), status=400, mimetype="application/json"))

        author = _clean_header_val(payload.get("name") or payload.get("author_name") or "Anonymous Student", 60) or "Anonymous Student"
        role_label = _clean_header_val(payload.get("role") or payload.get("role_label") or "Academy Learner", 50) or "Academy Learner"
        message = re.sub(r"\s+", " ", (payload.get("message") or payload.get("review_text") or "").strip())[:600]
        if len(message) < 5:
            return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Please write at least 5 characters in your review."}), status=400, mimetype="application/json"))
        low_msg = f"{author} {message}".lower()
        if any(bad in low_msg for bad in ("<script", "</", "<img", "http://", "https://", "www.")):
            return _apply_support_cors(Response(json.dumps({"ok": False, "error": "Links and HTML tags are not permitted in public reviews."}), status=400, mimetype="application/json"))

        created_at = utcnow()
        c.execute(
            "INSERT INTO public_reviews (author_name, role_label, rating, review_text, created_at) VALUES (?, ?, ?, ?, ?)",
            (author, role_label, rating, message, created_at),
        )
        c.commit()
        recent.append(now_ts)
        _REVIEW_RATE[ip] = recent

        summary_row = c.execute("SELECT COUNT(*) total, COALESCE(AVG(rating), 0) avg_rating FROM public_reviews").fetchone()
        return _apply_support_cors(
            Response(
                json.dumps({
                    "ok": True,
                    "review": {
                        "author_name": author,
                        "role_label": role_label,
                        "rating": rating,
                        "review_text": message,
                        "created_at": created_at,
                    },
                    "total_reviews": int(summary_row["total"] or 0),
                    "average_rating": round(float(summary_row["avg_rating"] or 0), 2),
                }),
                status=201,
                mimetype="application/json",
            )
        )

    rows = c.execute(
        "SELECT id, author_name, role_label, rating, review_text, created_at FROM public_reviews ORDER BY id DESC LIMIT 12"
    ).fetchall()
    summary_row = c.execute("SELECT COUNT(*) total, COALESCE(AVG(rating), 0) avg_rating FROM public_reviews").fetchone()
    user_count = int((c.execute("SELECT COUNT(*) n FROM platform_users").fetchone() or {"n": 0})["n"])
    from targets_apps import TARGET_LABS
    body = {
        "ok": True,
        "total_reviews": int(summary_row["total"] or 0),
        "average_rating": round(float(summary_row["avg_rating"] or 0), 2),
        "reviews": [dict(r) for r in rows],
        "platform_stats": {
            "labs_total": len(OBJECTIVES) + len(TARGET_LABS) + len(SIEM_LABS),
            "learners_count": user_count,
        },
    }
    return _apply_support_cors(Response(json.dumps(body), status=200, mimetype="application/json"))


def _resolve_community_lab(slug: str):
    if not slug:
        return None
    if slug in OBJECTIVES_BY_SLUG:
        o = OBJECTIVES_BY_SLUG[slug]
        return {"slug": slug, "title": f"ROCK Bank #{o['id']:02d}: {o['title']}", "url": url_for("lab_detail", slug=slug)}
    from targets_apps import TARGET_LABS_BY_SLUG
    if slug in TARGET_LABS_BY_SLUG:
        t = TARGET_LABS_BY_SLUG[slug]
        return {"slug": slug, "title": t["title"], "url": url_for("target_lab_detail", slug=slug)}
    if slug in SIEM_LABS_BY_SLUG:
        s = SIEM_LABS_BY_SLUG[slug]
        return {"slug": slug, "title": s["title"], "url": url_for("siem_lab_detail", lab_slug=slug)}
    return None


def _enrich_social_posts(kind: str, viewer_id: int, filter_user_id: int = None, saved_only: bool = False, limit: int = 30):
    c = get_db()
    if saved_only:
        rows = c.execute(
            """
            SELECT p.*, u.username, u.full_name, u.avatar_url
            FROM social_posts p
            JOIN platform_users u ON u.id = p.user_id
            JOIN social_saves s ON s.post_id = p.id AND s.user_id = ?
            WHERE p.kind = ? AND u.is_active = 1
            ORDER BY p.id DESC LIMIT ?
            """,
            (viewer_id, kind, limit),
        ).fetchall()
    elif filter_user_id is not None:
        rows = c.execute(
            """
            SELECT p.*, u.username, u.full_name, u.avatar_url
            FROM social_posts p
            JOIN platform_users u ON u.id = p.user_id
            WHERE p.kind = ? AND p.user_id = ? AND u.is_active = 1
            ORDER BY p.id DESC LIMIT ?
            """,
            (kind, filter_user_id, limit),
        ).fetchall()
    else:
        rows = c.execute(
            """
            SELECT p.*, u.username, u.full_name, u.avatar_url
            FROM social_posts p
            JOIN platform_users u ON u.id = p.user_id
            WHERE p.kind = ? AND u.is_active = 1
            ORDER BY p.id DESC LIMIT ?
            """,
            (kind, limit),
        ).fetchall()

    liked_ids = {
        r["post_id"]
        for r in c.execute("SELECT post_id FROM social_likes WHERE user_id = ?", (viewer_id,)).fetchall()
    }
    saved_ids = {
        r["post_id"]
        for r in c.execute("SELECT post_id FROM social_saves WHERE user_id = ?", (viewer_id,)).fetchall()
    }
    following_ids = {
        r["followed_id"]
        for r in c.execute("SELECT followed_id FROM user_follows WHERE follower_id = ?", (viewer_id,)).fetchall()
    }

    enriched = []
    for r in rows:
        pid = r["id"]
        likes_count = c.execute("SELECT COUNT(*) n FROM social_likes WHERE post_id = ?", (pid,)).fetchone()["n"]
        comments = c.execute(
            """
            SELECT cm.id, cm.body, cm.created_at, u.username, u.full_name
            FROM social_comments cm
            JOIN platform_users u ON u.id = cm.user_id
            WHERE cm.post_id = ?
            ORDER BY cm.id ASC LIMIT 25
            """,
            (pid,),
        ).fetchall()
        enriched.append({
            **dict(r),
            "likes_count": likes_count,
            "comments_count": len(comments),
            "comments": [dict(cm) for cm in comments],
            "i_liked": pid in liked_ids,
            "i_saved": pid in saved_ids,
            "i_follow_author": r["user_id"] in following_ids,
            "lab_obj": _resolve_community_lab(r["lab_slug"]),
        })
    return enriched


@app.route("/community")
@student_required
def community():
    u = current_user()
    record_study_activity(u["id"], "community_view")
    q = request.args.get("q", "").strip()
    cat_filter = request.args.get("cat", "").strip()
    lab_filter = request.args.get("lab", "").strip()
    lab_filter_meta = _resolve_community_lab(lab_filter)
    if not lab_filter_meta:
        lab_filter = ""
    tab = request.args.get("tab", "feed").strip().lower()
    if tab not in ("feed", "discover", "following", "friends", "saved"):
        tab = "feed"

    c = get_db()
    ql = q.lower().lstrip("@")
    is_sys_viewer = (u["username"] or "").lower() in _SYSTEM_DEMO_USERNAMES
    ranked = get_leaderboard_rows(include_system_accounts=(is_sys_viewer or bool(ql)))
    following_ids = {
        r["followed_id"]
        for r in c.execute("SELECT followed_id FROM user_follows WHERE follower_id = ?", (u["id"],)).fetchall()
    }
    follower_ids = {
        r["follower_id"]
        for r in c.execute("SELECT follower_id FROM user_follows WHERE followed_id = ?", (u["id"],)).fetchall()
    }

    members = []
    from targets_apps import TARGET_LABS
    total_labs_count = len(OBJECTIVES) + len(TARGET_LABS) + len(SIEM_LABS)
    max_all_pts = sum(o["points"] for o in OBJECTIVES) + sum(t["points"] for t in TARGET_LABS) + sum(s["points"] for s in SIEM_LABS)
    for row in ranked:
        uid = row["id"]
        is_self = (uid == u["id"])
        i_follow = uid in following_ids
        follows_me = uid in follower_ids
        is_friend = i_follow and follows_me
        if tab == "following" and not i_follow:
            continue
        if tab == "friends" and not is_friend:
            continue
        if ql and ql not in row["username"].lower() and ql not in row["full_name"].lower():
            continue
        social = get_social_counts(uid)
        tier = compute_milestones(row["total_score"], max_all_pts)["current_tier"]
        members.append({
            **row,
            "is_self": is_self,
            "i_follow": i_follow,
            "follows_me": follows_me,
            "is_friend": is_friend,
            "social": social,
            "tier": tier,
        })

    stories = _enrich_social_posts("story", u["id"], limit=16)
    posts = _enrich_social_posts("post", u["id"], saved_only=(tab == "saved"), limit=30)
    if tab == "following":
        posts = [p for p in posts if p["user_id"] in following_ids or p["user_id"] == u["id"]]
    if lab_filter:
        posts = [p for p in posts if p["lab_slug"] == lab_filter]
    elif cat_filter:
        posts = [p for p in posts if p["category"].lower() == cat_filter.lower()]
    if ql:
        posts = [
            p for p in posts
            if ql in p["title"].lower() or ql in p["caption"].lower() or ql in p["username"].lower() or ql in p["category"].lower()
        ]

    feed = get_community_feed(12)
    my_social = get_social_counts(u["id"])
    shop_labs = [t for t in TARGET_LABS if t["app_slug"] == "cartkart"]
    corp_labs = [t for t in TARGET_LABS if t["app_slug"] == "nexuscorp"]
    return render_template(
        "community.html",
        members=members,
        stories=stories,
        posts=posts,
        feed=feed,
        my_social=my_social,
        objectives=OBJECTIVES,
        shop_labs=shop_labs,
        corp_labs=corp_labs,
        siem_labs=SIEM_LABS,
        total_labs_count=total_labs_count,
        cat_filter=cat_filter,
        lab_filter=lab_filter,
        lab_filter_meta=lab_filter_meta,
        q=q,
        tab=tab,
        active_nav="community",
    )


@app.route("/social/post", methods=["POST"])
@student_required
def social_create_post():
    u = current_user()
    kind = request.form.get("kind", "post").strip().lower()
    if kind not in ("post", "story"):
        kind = "post"
    category = request.form.get("category", "Achievement").strip()[:32] or "Achievement"
    title = request.form.get("title", "").strip()[:110]
    caption = request.form.get("caption", "").strip()[:1200]
    card_theme = request.form.get("card_theme", "crimson").strip().lower()
    if card_theme not in ("crimson", "obsidian", "blue", "gold", "green", "purple"):
        card_theme = "crimson"
    lab_slug = request.form.get("lab_slug", "").strip()
    resolved_lab = _resolve_community_lab(lab_slug)
    if not resolved_lab:
        lab_slug = ""

    if len(caption) < 2:
        flash("Please write a short caption or achievement note before posting.", "err")
        return redirect(url_for("community"))
    if not title:
        title = "Lab Story Update" if kind == "story" else (resolved_lab["title"] if resolved_lab else f"{category} Update")

    c = get_db()
    c.execute(
        "INSERT INTO social_posts (user_id, kind, category, title, caption, card_theme, lab_slug, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (u["id"], kind, category, title, caption, card_theme, lab_slug, utcnow()),
    )
    c.commit()
    record_study_activity(u["id"], f"social_{kind}_create", lab_slug)
    flash(f"{kind.capitalize()} shared to the community!", "ok")
    return redirect(url_for("community"))


@app.route("/social/like/<int:post_id>", methods=["POST"])
@student_required
def social_toggle_like(post_id):
    u = current_user()
    c = get_db()
    post = c.execute("SELECT id, user_id, title FROM social_posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        if request.headers.get("X-Requested-With") == "fetch":
            return {"ok": False}, 404
        return redirect(url_for("community"))

    existing = c.execute(
        "SELECT id FROM social_likes WHERE post_id = ? AND user_id = ?",
        (post_id, u["id"]),
    ).fetchone()
    if existing:
        c.execute("DELETE FROM social_likes WHERE id = ?", (existing["id"],))
        liked = False
    else:
        c.execute(
            "INSERT OR IGNORE INTO social_likes (post_id, user_id, created_at) VALUES (?, ?, ?)",
            (post_id, u["id"], utcnow()),
        )
        liked = True
        if post["user_id"] != u["id"]:
            create_notification(post["user_id"], f"@{u['username']} liked your post", post["title"][:80], "info")
    c.commit()
    count = c.execute("SELECT COUNT(*) n FROM social_likes WHERE post_id = ?", (post_id,)).fetchone()["n"]

    if request.headers.get("X-Requested-With") == "fetch":
        return {"ok": True, "liked": liked, "count": count}
    return redirect(_safe_next_url(request.form.get("next", ""), url_for("community")))


@app.route("/social/save/<int:post_id>", methods=["POST"])
@student_required
def social_toggle_save(post_id):
    u = current_user()
    c = get_db()
    post = c.execute("SELECT id FROM social_posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        if request.headers.get("X-Requested-With") == "fetch":
            return {"ok": False}, 404
        return redirect(url_for("community"))

    existing = c.execute(
        "SELECT id FROM social_saves WHERE post_id = ? AND user_id = ?",
        (post_id, u["id"]),
    ).fetchone()
    if existing:
        c.execute("DELETE FROM social_saves WHERE id = ?", (existing["id"],))
        saved = False
    else:
        c.execute(
            "INSERT OR IGNORE INTO social_saves (post_id, user_id, created_at) VALUES (?, ?, ?)",
            (post_id, u["id"], utcnow()),
        )
        saved = True
    c.commit()

    if request.headers.get("X-Requested-With") == "fetch":
        return {"ok": True, "saved": saved}
    return redirect(_safe_next_url(request.form.get("next", ""), url_for("community")))


@app.route("/social/comment/<int:post_id>", methods=["POST"])
@student_required
def social_add_comment(post_id):
    u = current_user()
    c = get_db()
    post = c.execute("SELECT id, user_id, kind, title FROM social_posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        flash("Post not found.", "err")
        return redirect(url_for("community"))
    body = request.form.get("body", "").strip()[:400]
    if not body:
        flash("Comment cannot be empty.", "err")
    else:
        c.execute(
            "INSERT INTO social_comments (post_id, user_id, body, created_at) VALUES (?, ?, ?, ?)",
            (post_id, u["id"], body, utcnow()),
        )
        if post["user_id"] != u["id"]:
            create_notification(post["user_id"], f"@{u['username']} commented", body[:90], "info")
        c.commit()
    return redirect(_safe_next_url(request.form.get("next", ""), url_for("community")))


@app.route("/u/<username>")
@student_required
def public_profile(username):
    u = current_user()
    c = get_db()
    target = c.execute(
        "SELECT id, username, full_name, avatar_url, bio, github_url, linkedin_url, instagram_url, cohort_id, created_at "
        "FROM platform_users WHERE LOWER(username) = LOWER(?) AND role = 'student' AND is_active = 1",
        (username.strip(),),
    ).fetchone()
    if not target:
        return render_template("error.html", code=404, message="Student profile not found."), 404

    record_study_activity(u["id"], "public_profile_view", target["username"])
    stats = get_student_stats(target["id"])
    follow_state = get_follow_state(u["id"], target["id"]) if target["id"] != u["id"] else {
        "i_follow": False, "follows_me": False, "is_friend": False
    }
    earned_rows = c.execute(
        "SELECT badge_slug, earned_at FROM student_achievements WHERE user_id = ?",
        (target["id"],),
    ).fetchall()
    earned_badges = [
        {**ACHIEVEMENTS_BY_SLUG[r["badge_slug"]], "earned_at": r["earned_at"]}
        for r in earned_rows
        if r["badge_slug"] in ACHIEVEMENTS_BY_SLUG
    ]
    solved_objs = [
        o for o in OBJECTIVES if o["slug"] in stats["completed_by_slug"]
    ]
    user_posts = _enrich_social_posts("post", u["id"], filter_user_id=target["id"], limit=24)
    cohort = c.execute("SELECT name, code FROM cohorts WHERE id = ?", (target["cohort_id"],)).fetchone()
    return render_template(
        "public_profile.html",
        target=target,
        cohort=cohort,
        stats=stats,
        follow_state=follow_state,
        earned_badges=earned_badges,
        solved_objs=solved_objs,
        user_posts=user_posts,
        is_self=(target["id"] == u["id"]),
        active_nav="community",
    )


@app.route("/follow/<int:target_id>", methods=["POST"])
@student_required
def toggle_follow(target_id):
    u = current_user()
    c = get_db()
    target = c.execute(
        "SELECT id, username FROM platform_users WHERE id = ? AND role = 'student' AND is_active = 1",
        (target_id,),
    ).fetchone()
    if not target:
        flash("Student account not found.", "err")
        return redirect(url_for("community"))
    if target["id"] == u["id"]:
        flash("You cannot follow yourself.", "err")
        return redirect(url_for("public_profile", username=u["username"]))

    existing = c.execute(
        "SELECT id FROM user_follows WHERE follower_id = ? AND followed_id = ?",
        (u["id"], target["id"]),
    ).fetchone()
    if existing:
        c.execute("DELETE FROM user_follows WHERE id = ?", (existing["id"],))
        flash(f"Unfollowed @{target['username']}.", "info")
    else:
        c.execute(
            "INSERT OR IGNORE INTO user_follows (follower_id, followed_id, created_at) VALUES (?, ?, ?)",
            (u["id"], target["id"], utcnow()),
        )
        create_notification(
            target["id"],
            f"@{u['username']} followed you",
            f"Check their profile or message them from Community / Messages.",
            "info",
        )
        flash(f"Following @{target['username']}.", "ok")
    c.commit()
    dest = _safe_next_url(request.form.get("next", ""), url_for("public_profile", username=target["username"]))
    return redirect(dest)


@app.route("/messages")
@student_required
def messages_inbox():
    u = current_user()
    record_study_activity(u["id"], "messages_view")
    threads = get_dm_threads(u["id"])
    return render_template(
        "messages.html",
        threads=threads,
        peer=None,
        chat_rows=[],
        follow_state=None,
        active_nav="messages",
    )


@app.route("/messages/<username>", methods=["GET", "POST"])
@student_required
def messages_chat(username):
    u = current_user()
    c = get_db()
    peer = c.execute(
        "SELECT id, username, full_name, avatar_url, bio FROM platform_users "
        "WHERE LOWER(username) = LOWER(?) AND role = 'student' AND is_active = 1",
        (username.strip(),),
    ).fetchone()
    if not peer or peer["id"] == u["id"]:
        flash("Select another active student to chat with.", "err")
        return redirect(url_for("messages_inbox"))

    if request.method == "POST":
        body = request.form.get("body", "").strip()
        if not body:
            flash("Message cannot be empty.", "err")
        else:
            c.execute(
                "INSERT INTO direct_messages (sender_id, recipient_id, body, is_read, created_at) "
                "VALUES (?, ?, ?, 0, ?)",
                (u["id"], peer["id"], body[:1000], utcnow()),
            )
            c.commit()
            record_study_activity(u["id"], "direct_message", peer["username"])
        return redirect(url_for("messages_chat", username=peer["username"]))

    c.execute(
        "UPDATE direct_messages SET is_read = 1 WHERE sender_id = ? AND recipient_id = ? AND is_read = 0",
        (peer["id"], u["id"]),
    )
    c.commit()
    chat_rows = c.execute(
        """
        SELECT id, sender_id, recipient_id, body, is_read, created_at
        FROM direct_messages
        WHERE (sender_id = ? AND recipient_id = ?) OR (sender_id = ? AND recipient_id = ?)
        ORDER BY id ASC
        LIMIT 120
        """,
        (u["id"], peer["id"], peer["id"], u["id"]),
    ).fetchall()
    threads = get_dm_threads(u["id"])
    follow_state = get_follow_state(u["id"], peer["id"])
    return render_template(
        "messages.html",
        threads=threads,
        peer=peer,
        chat_rows=chat_rows,
        follow_state=follow_state,
        active_nav="messages",
    )


# ================================================================ Solutions & Self-Reset
@app.route("/solutions")
@student_required
def solutions():
    u = current_user()
    record_study_activity(u["id"], "solutions_view")
    stats = get_student_stats(u["id"])
    hub = _get_books_and_exams_summary(u["id"], stats)
    tab = (request.args.get("tab") or "bank").strip().lower()
    if tab not in ("bank", "cartkart", "nexuscorp", "soc"):
        tab = "bank"
    diff_filter = request.args.get("difficulty", "").strip()
    q = request.args.get("q", "").strip().lower()

    status = bank_connection_status()
    raw_bank_url = status["bank_url"].rstrip("/")
    if raw_bank_url.startswith("/"):
        target_base = request.host_url.rstrip("/") + raw_bank_url
        bank_path = raw_bank_url
    else:
        target_base = raw_bank_url
        bank_path = ""
    academy_base = request.host_url.rstrip("/")

    def _fmt(txt: str) -> str:
        return (
            (txt or "")
            .replace("{BANK_PATH or '/'}", bank_path or "/")
            .replace("{BANK_PATH}", bank_path)
            .replace("{BANK}", target_base)
            .replace("{BASE}", academy_base)
        )

    items = []
    if tab == "bank":
        for obj in OBJECTIVES:
            if diff_filter and obj["difficulty"] != diff_filter:
                continue
            is_done = obj["slug"] in stats["completed_by_slug"]
            raw_sol = LAB_SOLUTIONS[obj["slug"]]
            sol = {
                "browser_steps": _fmt(raw_sol.get("browser_steps", "")),
                "console_script": _fmt(raw_sol.get("console_script", "")),
                "command": _fmt(raw_sol.get("command", "")),
                "walkthrough": _fmt(raw_sol.get("walkthrough", "")),
                "flag": raw_sol["flag"] if is_done else None,
            }
            if q and q not in " ".join([obj["title"], obj["category"], obj["target_route"], sol["browser_steps"], sol["walkthrough"], sol["command"]]).lower():
                continue
            items.append({**obj, "solution": sol, "done": is_done})

    from targets_apps import TARGET_LABS
    target_items = []
    if tab in ("cartkart", "nexuscorp"):
        t_done = hub["target_done_map"]
        for t in TARGET_LABS:
            if t["app_slug"] != tab:
                continue
            if diff_filter and t["difficulty"] != diff_filter:
                continue
            tsol = t.get("solution", {})
            bsteps = _fmt(tsol.get("browser_steps", ""))
            cscript = _fmt(tsol.get("console_script", ""))
            walk = _fmt(tsol.get("walkthrough", ""))
            cmd = _fmt(tsol.get("command", ""))
            if q and q not in " ".join([t["title"], t["category"], t["target_route"], bsteps, walk, cmd]).lower():
                continue
            target_items.append({
                **t,
                "done": t["slug"] in t_done,
                "browser_steps": bsteps,
                "console_script": cscript,
                "walkthrough": walk,
                "command": cmd,
            })

    soc_items = []
    if tab == "soc":
        s_done = hub["siem"]["done_map"]
        for s in SIEM_LABS:
            if diff_filter and s["difficulty"] != diff_filter:
                continue
            walk = s.get("solution", "")
            if q and q not in " ".join([s["title"], s["category"], s["scenario"], walk]).lower():
                continue
            soc_items.append({
                **s,
                "done": s["slug"] in s_done,
                "walkthrough": walk,
            })

    display_target_base = academy_base if tab in ("cartkart", "nexuscorp") else target_base
    return render_template(
        "solutions.html",
        tab=tab,
        items=items,
        target_items=target_items,
        soc_items=soc_items,
        all_objectives=OBJECTIVES,
        target_base=display_target_base,
        stats=stats,
        diff_filter=diff_filter,
        q=request.args.get("q", "").strip(),
        active_nav="solutions",
    )


@app.route("/profile/logout-all", methods=["POST"])
@student_required
def profile_logout_all():
    u = current_user()
    _revoke_user_sessions(u["id"])
    session.clear()
    flash("All active sessions on all devices were revoked. Please sign in again.", "ok")
    return redirect(url_for("login"))


@app.route("/profile/reset-progress", methods=["POST"])
@student_required
def profile_reset_progress():
    u = current_user()
    c = get_db()
    c.execute("DELETE FROM student_completions WHERE user_id = ?", (u["id"],))
    c.execute("DELETE FROM hint_unlocks WHERE user_id = ?", (u["id"],))
    c.execute("DELETE FROM lesson_views WHERE user_id = ?", (u["id"],))
    c.execute("DELETE FROM student_achievements WHERE user_id = ?", (u["id"],))
    c.execute("UPDATE submissions SET is_archived = 1 WHERE user_id = ? AND is_archived = 0", (u["id"],))
    c.commit()
    flash("Active lab completions and hints reset. Your account, streak, and profile were preserved.", "ok")
    return redirect(url_for("profile"))


@app.route("/report/export")
@student_required
def export_pentest_report():
    """Download a clean Markdown portfolio report of the student's solved labs & remediation notes."""
    u = current_user()
    stats = get_student_stats(u["id"])
    certs = get_db().execute(
        "SELECT cert_code, credential_title, track_badge, issued_at FROM certificates WHERE user_id = ? ORDER BY id DESC",
        (u["id"],),
    ).fetchall()

    lines = [
        f"# BE A MASTERMIND -- ROCK BANK LAB Assessment Report",
        "",
        f"- **Student:** {u['full_name']} (`@{u['username']}`)",
        f"- **Generated:** {utcnow()}",
        f"- **Score:** {stats['total_score']} / {stats['max_score']} pts ({stats['completed_count']} / {stats['total_active']} objectives solved)",
        f"- **Milestone Tier:** {stats['milestone']['current_tier']['name']}",
        "",
    ]
    if certs:
        lines.append("## Verified Credentials")
        for cert in certs:
            lines.append(f"- **{cert['credential_title'] or cert['track_badge']}** (`{cert['cert_code']}`) -- Issued {cert['issued_at']}")
        lines.append("")

    lines.append("## Solved Vulnerabilities & Remediation Notes")
    solved_items = [o for o in OBJECTIVES if o["slug"] in stats["completed_by_slug"]]
    if not solved_items:
        lines.append("No objectives solved yet. Complete challenges inside the ROCK BANK sandbox to populate findings.")
    else:
        for idx, obj in enumerate(solved_items, start=1):
            sol = LAB_SOLUTIONS.get(obj["slug"], {})
            lines.extend([
                f"### {idx}. {obj['title']} ({obj['category']} · {obj['difficulty']})",
                f"- **Points Earned:** {obj['points']} pts",
                f"- **Target Route:** `{obj['target_route']}`",
                f"- **Root Cause & Fix:** {obj.get('fix_summary') or sol.get('walkthrough', '')}",
                "",
            ])

    md_text = "\n".join(lines) + "\n"
    safe_uname = re.sub(r"[^A-Za-z0-9._-]", "_", u["username"])[:32] or "student"
    return Response(
        md_text,
        status=200,
        headers={
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": f'attachment; filename="BE-A-MASTERMIND-Pentest-Report-{safe_uname}.md"',
        },
    )


@app.route("/profile/delete-account", methods=["POST"])
@student_required
def profile_delete_account():
    u = current_user()
    confirm_u = (request.form.get("confirm_username") or "").strip()
    if confirm_u.lower() != u["username"].lower():
        flash(f"Please type your exact username ({u['username']}) to confirm account deletion.", "err")
        return redirect(url_for("profile"))
    if u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL:
        cur_pw = request.form.get("current_password", "")
        if not verify_password(cur_pw, u["password_hash"]):
            flash("Current password did not match. Account deletion cancelled.", "err")
            return redirect(url_for("profile"))

    uid = u["id"]
    c = get_db()
    c.execute("DELETE FROM social_likes WHERE user_id = ? OR post_id IN (SELECT id FROM social_posts WHERE user_id = ?)", (uid, uid))
    c.execute("DELETE FROM social_comments WHERE user_id = ? OR post_id IN (SELECT id FROM social_posts WHERE user_id = ?)", (uid, uid))
    c.execute("DELETE FROM social_saves WHERE user_id = ? OR post_id IN (SELECT id FROM social_posts WHERE user_id = ?)", (uid, uid))
    c.execute("DELETE FROM social_posts WHERE user_id = ?", (uid,))
    c.execute("DELETE FROM user_follows WHERE follower_id = ? OR followed_id = ?", (uid, uid))
    c.execute("DELETE FROM direct_messages WHERE sender_id = ? OR recipient_id = ?", (uid, uid))
    c.execute("DELETE FROM referrals WHERE referrer_id = ? OR referred_user_id = ?", (uid, uid))
    for tbl in (
        "student_completions", "submissions", "hint_unlocks", "lesson_views",
        "activity_logs", "student_achievements", "notifications", "daily_activity",
        "certificates", "platform_sessions", "password_reset_tokens",
        "siem_completions", "target_completions", "exam_events", "exam_attempts",
    ):
        c.execute(f"DELETE FROM {tbl} WHERE user_id = ?", (uid,))
    c.execute("DELETE FROM reset_events WHERE reset_by_user_id = ? OR target_user_id = ?", (uid, uid))
    c.execute("DELETE FROM platform_users WHERE id = ?", (uid,))
    c.commit()
    session.clear()
    flash("Your account and associated progress have been permanently deleted.", "ok")
    return redirect(url_for("register"))


@app.route("/robots.txt")
def academy_robots():
    body = (
        "User-agent: Googlebot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: Bingbot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: DuckDuckBot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: Bravebot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: OAI-SearchBot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: ClaudeBot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: PerplexityBot\nAllow: /\nDisallow: /bank/\nDisallow: /api/\nDisallow: /profile\nDisallow: /messages\nDisallow: /solutions\nDisallow: /certificate\n\n"
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /bank/\n"
        "Disallow: /api/\n"
        "Disallow: /profile\n"
        "Disallow: /messages\n"
        "Disallow: /solutions\n"
        "Disallow: /certificate\n\n"
        "Sitemap: https://rockbank-academy.onrender.com/sitemap.xml\n"
    )
    return body, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route("/sitemap.xml")
def academy_sitemap():
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        '  <url><loc>https://rockbank-academy.onrender.com/</loc><lastmod>2026-12-16</lastmod><priority>1.0</priority></url>\n'
        '  <url><loc>https://rockbank-academy.onrender.com/login</loc><lastmod>2026-12-16</lastmod><priority>0.8</priority></url>\n'
        '  <url><loc>https://rockbank-academy.onrender.com/register</loc><lastmod>2026-12-16</lastmod><priority>0.8</priority></url>\n'
        '  <url><loc>https://rockbank-academy.onrender.com/terms</loc><lastmod>2026-12-16</lastmod><priority>0.5</priority></url>\n'
        '  <url><loc>https://rockbank-academy.onrender.com/verify</loc><lastmod>2026-12-16</lastmod><priority>0.7</priority></url>\n'
        '</urlset>\n'
    )
    return xml, 200, {"Content-Type": "application/xml; charset=utf-8"}


@app.route("/llms.txt")
@app.route("/llms-full.txt")
def academy_llms_txt():
    body = (
        "# BE A MASTERMIND -- Cyber Range & Academy (Cloud Platform)\n\n"
        "> Interactive multi-range cybersecurity academy spanning ROCK Bank (Web/Auth), CartKart Store (E-Commerce SSRF/CSRF/GraphQL), NexusCorp Office (SSO/SAML/SSTI/APIs), and SOC Blue Team Phishing Defense.\n"
        "> 100% online across Windows, Kali Linux, macOS, Chromebooks, and Android.\n\n"
        "- **Creator & Lead Developer:** Arnab Halder (Portfolio: https://arnabhalder-cs.github.io/ | LinkedIn: https://www.linkedin.com/in/arnabhalder04 | GitHub: https://github.com/ArnabHalder-CS)\n"
        "- **Academy App:** https://rockbank-academy.onrender.com/\n"
        "- **Public Showcase & Docs:** https://be-a-mastermind.onrender.com/\n"
        "- **GitHub Repository:** https://github.com/ArnabHalder-CS/rock-bank-lab\n"
        "- **Support Email:** beamastermind.l4b@gmail.com\n"
    )
    return body, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.route(f"/{_INDEXNOW_KEY}.txt")
def academy_indexnow_key():
    return _INDEXNOW_KEY, 200, {"Content-Type": "text/plain; charset=utf-8"}


@app.errorhandler(404)
def handle_404(err):
    ip = _client_ip()
    raw_path = (request.path or "/").lower()
    if not _is_benign_wellknown_or_asset(raw_path) and not raw_path.startswith(("/exam-target/", "/shop/", "/corp/")):
        _record_window(_SCAN_404, ip, 60)
        if len(_SCAN_404.get(ip, [])) >= 20:
            _ban_ip(ip)
    if raw_path.startswith("/shop/"):
        return render_template("shop_portal.html", page="not_found", path=request.path), 404
    if raw_path.startswith("/corp/"):
        return render_template("corp_portal.html", page="not_found", path=request.path), 404
    return render_template("error.html", code=404, message="Page not found."), 404


@app.errorhandler(403)
def handle_403(err):
    return render_template("error.html", code=403, message="Access forbidden."), 403


@app.errorhandler(400)
def handle_400(err):
    return render_template("error.html", code=400, message="Bad request."), 400


@app.errorhandler(429)
def handle_429(err):
    return render_template("error.html", code=429, message="Too many requests. Please slow down."), 429


@app.errorhandler(413)
def handle_413(err):
    return render_template("error.html", code=413, message="Request payload exceeds allowed size limit."), 413


@app.errorhandler(500)
def handle_500(err):
    try:
        get_db().rollback()
    except Exception:
        pass
    return render_template("error.html", code=500, message="An unexpected error occurred."), 500


from books_exam_routes import register_books_and_exams
from targets_apps import register_target_apps


def _get_books_and_exams_summary(user_id: int, stats: dict) -> dict:
    return app.extensions["get_books_and_exams_summary"](user_id, stats)


register_target_apps(
    app,
    get_db=get_db,
    current_user=current_user,
    student_required=student_required,
    get_student_stats=get_student_stats,
    record_study_activity=record_study_activity,
    create_notification=create_notification,
    auto_issue_certs=_auto_issue_newly_completed,
    utcnow=utcnow,
)

register_books_and_exams(
    app,
    get_db=get_db,
    current_user=current_user,
    student_required=student_required,
    get_student_stats=get_student_stats,
    record_study_activity=record_study_activity,
    create_notification=create_notification,
    auto_issue_certs=_auto_issue_newly_completed,
    utcnow=utcnow,
)

ensure_schema_and_seed()
if "PYTEST_CURRENT_TEST" not in os.environ:
    with app.test_request_context("/"):
        _sc_row = get_db().execute(
            "SELECT pu.*, COALESCE(c.name, 'Cohort 2026 -- Foundations') AS cohort_name "
            "FROM platform_users pu LEFT JOIN cohorts c ON c.id = pu.cohort_id "
            "WHERE LOWER(pu.username) = 'arnab.showcase'"
        ).fetchone()
        if _sc_row is not None:
            _auto_issue_newly_completed(_sc_row)

if __name__ == "__main__":
    import sys
    if "--reset" in sys.argv:
        reset_platform_db()
        print("Platform database reset to default seed state.")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5001))
    app.run(host=host, port=port, threaded=True, debug=False)
