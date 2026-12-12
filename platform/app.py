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
import hmac
import json
import time
import hashlib
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlencode

import bcrypt
import requests as http_client
from werkzeug.middleware.proxy_fix import ProxyFix
from flask import (
    Flask,
    Response,
    abort,
    flash,
    g,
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
    INSTRUCTOR_SOLUTIONS,
    OBJECTIVES,
    OBJECTIVES_BY_SLUG,
)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_port=1)

app.config.update(
    SESSION_COOKIE_NAME="rockbank_platform_session",
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PLATFORM_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=28800,
)


def _load_or_create_secret():
    env_key = os.environ.get("PLATFORM_SECRET_KEY")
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
DEFAULT_INSTRUCTOR_PASS = os.environ.get("ROCKBANK_INSTRUCTOR_PASS", "Instructor@2026!")
DEFAULT_STUDENT_PASS = os.environ.get("ROCKBANK_STUDENT_PASS", "Student@2026!")
GOOGLE_OAUTH_ONLY_SENTINEL = "!GOOGLE_OAUTH_ONLY!"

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
    conn = sqlite3.connect(DB, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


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
    if "auth_provider" not in cols:
        c.execute("ALTER TABLE platform_users ADD COLUMN auth_provider TEXT NOT NULL DEFAULT 'local'")
    if "google_sub" not in cols:
        c.execute("ALTER TABLE platform_users ADD COLUMN google_sub TEXT")
    if "avatar_url" not in cols:
        c.execute("ALTER TABLE platform_users ADD COLUMN avatar_url TEXT DEFAULT ''")
    c.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_platform_users_google_sub "
        "ON platform_users(google_sub) WHERE google_sub IS NOT NULL"
    )


def ensure_schema_and_seed():
    now = utcnow()
    with closing(db()) as c:
        c.executescript(SCHEMA)
        _migrate_existing_columns(c)
        if c.execute("SELECT COUNT(*) n FROM cohorts").fetchone()["n"] == 0:
            c.execute(
                "INSERT INTO cohorts (name, code, description, created_at) VALUES (?, ?, ?, ?)",
                ("Cohort 2026 -- Foundations", "ROCK2026", "Default cybersecurity lab cohort", now),
            )
        default_cohort = c.execute("SELECT id FROM cohorts ORDER BY id ASC LIMIT 1").fetchone()["id"]

        for obj in OBJECTIVES:
            c.execute(
                "INSERT OR IGNORE INTO lab_settings (slug, is_active, updated_at) VALUES (?, 1, ?)",
                (obj["slug"], now),
            )

        if c.execute("SELECT COUNT(*) n FROM platform_users WHERE role='instructor'").fetchone()["n"] == 0:
            c.execute(
                "INSERT INTO platform_users (username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, created_at) "
                "VALUES (?, ?, ?, ?, 'instructor', NULL, 1, 'local', ?)",
                ("instructor", hash_password(DEFAULT_INSTRUCTOR_PASS), "Lead Lab Instructor", "instructor@rockbank.local", now),
            )

        if c.execute("SELECT COUNT(*) n FROM platform_users WHERE role='student'").fetchone()["n"] == 0:
            cur = c.execute(
                "INSERT INTO platform_users (username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, created_at) "
                "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?)",
                ("student.demo", hash_password(DEFAULT_STUDENT_PASS), "Demo Student", "student.demo@rockbank.local", default_cohort, now),
            )
            c.execute(
                "INSERT INTO notifications (user_id, title, body, level, is_read, created_at) VALUES (?, ?, ?, 'info', 0, ?)",
                (cur.lastrowid, "Welcome to ROCK BANK LAB", "Start with Beginner objectives or explore a Career Path.", now),
            )
        c.commit()


def reset_platform_db():
    if os.path.exists(DB):
        os.remove(DB)
    ensure_schema_and_seed()


def get_csrf_token() -> str:
    tok = session.get("_csrf_token")
    if not tok:
        tok = secrets.token_urlsafe(32)
        session["_csrf_token"] = tok
    return tok


@app.before_request
def enforce_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("_csrf_token", "")
        if not expected or not sent or not hmac.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token.")


@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:;"
    )
    return resp


def current_user():
    uid = session.get("platform_user_id")
    if not uid:
        return None
    row = get_db().execute(
        "SELECT u.*, c.name AS cohort_name, c.code AS cohort_code "
        "FROM platform_users u LEFT JOIN cohorts c ON c.id = u.cohort_id "
        "WHERE u.id = ? AND u.is_active = 1",
        (uid,),
    ).fetchone()
    if not row:
        session.clear()
        return None
    return row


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
    bank_url = os.environ.get("BANK_URL", "http://127.0.0.1:5000").rstrip("/")
    bank_public_url = os.environ.get("BANK_PUBLIC_URL", bank_url).rstrip("/")
    gateway_port = os.environ.get("GATEWAY_PORT", "8080")
    bank_gateway_url = os.environ.get("BANK_GATEWAY_URL", f"http://bank.localhost:{gateway_port}").rstrip("/")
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
    }


@app.context_processor
def inject_globals():
    u = current_user()
    unread_count = 0
    if u:
        unread_count = get_db().execute(
            "SELECT COUNT(*) n FROM notifications WHERE user_id = ? AND is_read = 0",
            (u["id"],),
        ).fetchone()["n"]
    return {
        "u": u,
        "csrf_token": get_csrf_token,
        "bank_url": os.environ.get("BANK_PUBLIC_URL", os.environ.get("BANK_URL", "http://127.0.0.1:5000")).rstrip("/"),
        "unread_notifications": unread_count,
        "google_oauth_enabled": google_oauth_config()["enabled"],
    }


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper


def student_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            return redirect(url_for("login"))
        if u["role"] != "student":
            return redirect(url_for("instructor_dashboard"))
        return fn(*args, **kwargs)
    return wrapper


def instructor_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        u = current_user()
        if not u:
            return redirect(url_for("instructor_login"))
        if u["role"] != "instructor":
            return render_template("error.html", code=403, message="Instructor authorization required."), 403
        return fn(*args, **kwargs)
    return wrapper


def get_lab_status_map():
    rows = get_db().execute("SELECT slug, is_active FROM lab_settings").fetchall()
    return {r["slug"]: bool(r["is_active"]) for r in rows}


def get_leaderboard_rows(limit=None):
    c = get_db()
    rows = c.execute(
        """
        SELECT u.id, u.username, u.full_name, u.cohort_id, ch.name AS cohort_name,
               COALESCE(SUM(sc.points_awarded), 0) AS total_score,
               COUNT(DISTINCT sc.slug) AS completed_count,
               (SELECT COUNT(*) FROM student_achievements sa WHERE sa.user_id = u.id) AS badge_count,
               MIN(sc.completed_at) AS first_solve_at
        FROM platform_users u
        LEFT JOIN cohorts ch ON ch.id = u.cohort_id
        LEFT JOIN student_completions sc ON sc.user_id = u.id
        WHERE u.role = 'student' AND u.is_active = 1
        GROUP BY u.id
        ORDER BY total_score DESC, completed_count DESC, badge_count DESC, u.id ASC
        """
    ).fetchall()
    ranked = []
    for idx, r in enumerate(rows, 1):
        d = dict(r)
        d["rank"] = idx
        ranked.append(d)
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

    total_score = sum(r["points_awarded"] for r in completed_rows)
    active_objectives = [o for o in OBJECTIVES if lab_map.get(o["slug"], True)]
    max_score = sum(o["points"] for o in active_objectives) or sum(o["points"] for o in OBJECTIVES)
    completed_active = sum(1 for o in active_objectives if o["slug"] in completed_by_slug)
    total_active = len(active_objectives)
    pct = int(round((completed_active / total_active) * 100)) if total_active else 0

    lessons_viewed = c.execute(
        "SELECT COUNT(*) n FROM lesson_views WHERE user_id = ?",
        (user_id,),
    ).fetchone()["n"]
    lessons_pct = int(round((lessons_viewed / len(OBJECTIVES)) * 100)) if OBJECTIVES else 0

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

    lb = get_leaderboard_rows()
    rank_entry = next((r for r in lb if r["id"] == user_id), None)
    student_rank = rank_entry["rank"] if rank_entry else "-"
    total_students = len(lb)

    by_category = []
    for cat in CATEGORIES:
        cat_objs = [o for o in active_objectives if o["category"] == cat]
        cat_done = sum(1 for o in cat_objs if o["slug"] in completed_by_slug)
        by_category.append({"name": cat, "done": cat_done, "total": len(cat_objs)})

    career_paths = []
    for cp in CAREER_PATHS:
        cp_total = len(cp["modules"])
        cp_done = sum(1 for m in cp["modules"] if m in completed_by_slug)
        cp_pct = int(round((cp_done / cp_total) * 100)) if cp_total else 0
        career_paths.append({**cp, "done": cp_done, "total": cp_total, "percent": cp_pct})

    return {
        "completed_by_slug": completed_by_slug,
        "completed_count": completed_active,
        "total_active": total_active,
        "pending_count": max(0, total_active - completed_active),
        "total_score": total_score,
        "max_score": max_score,
        "percent": pct,
        "lessons_viewed": lessons_viewed,
        "lessons_total": len(OBJECTIVES),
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
    }


# ================================================================ Public & Auth
@app.route("/")
def home():
    u = current_user()
    if u:
        return redirect(url_for("instructor_dashboard" if u["role"] == "instructor" else "dashboard"))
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
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        full_name = request.form.get("full_name", "").strip()
        email = request.form.get("email", "").strip().lower()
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
                        "(username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, created_at) "
                        "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?)",
                        (username, hash_password(password), full_name, email, cohort["id"] if cohort else None, now),
                    )
                    create_notification(
                        cur.lastrowid,
                        "Welcome to ROCK BANK LAB",
                        "Explore Career Paths or launch the Attack Box to begin investigating the 20 banking objectives.",
                        "info",
                    )
                    c.commit()
                    flash("Registration complete. Please sign in.", "ok")
                    return redirect(url_for("login"))
                except sqlite3.IntegrityError:
                    error = "That username is already registered."
    return render_template("register.html", cohorts=cohorts, error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    u = current_user()
    if u:
        return redirect(url_for("instructor_dashboard" if u["role"] == "instructor" else "dashboard"))
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute(
            "SELECT * FROM platform_users WHERE username = ?",
            (username,),
        ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            error = "Invalid username or password."
        elif not row["is_active"]:
            error = "This account has been deactivated by an instructor."
        else:
            session.clear()
            session["platform_user_id"] = row["id"]
            session["_last_activity_ts"] = int(time.time())
            session.permanent = True
            get_csrf_token()
            if row["role"] == "instructor":
                return redirect(url_for("instructor_dashboard"))
            return redirect(url_for("dashboard"))
    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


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
        flash("This account has been deactivated by an instructor.", "err")
        return redirect(url_for("login"))

    session.clear()
    session["platform_user_id"] = user_row["id"]
    session["_last_activity_ts"] = int(time.time())
    session.permanent = True
    get_csrf_token()
    if user_row["role"] == "instructor":
        return redirect(url_for("instructor_dashboard"))
    return redirect(url_for("dashboard"))


# ================================================================ Student Academy (ProCyberLab UI)
@app.route("/dashboard")
@student_required
def dashboard():
    u = current_user()
    record_study_activity(u["id"], "dashboard_view")
    stats = get_student_stats(u["id"])
    recent = get_db().execute(
        "SELECT slug, submitted_value, is_correct, points_awarded, submitted_at "
        "FROM submissions WHERE user_id = ? AND is_archived = 0 ORDER BY id DESC LIMIT 6",
        (u["id"],),
    ).fetchall()
    return render_template(
        "dashboard.html",
        stats=stats,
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
    rows = get_leaderboard_rows()
    return render_template(
        "leaderboard.html",
        rows=rows,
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

    return render_template(
        "labs.html",
        items=items,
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
        evaluate_achievements(u["id"])
    c.commit()
    return redirect(url_for("lab_detail", slug=slug))


@app.route("/profile", methods=["GET", "POST"])
@student_required
def profile():
    u = current_user()
    c = get_db()
    if request.method == "POST":
        action = request.form.get("action", "update_info")
        if action == "update_info":
            full_name = request.form.get("full_name", "").strip()
            email = request.form.get("email", "").strip().lower()
            if not full_name or "@" not in email:
                flash("Valid full name and email are required.", "err")
            else:
                c.execute(
                    "UPDATE platform_users SET full_name = ?, email = ? WHERE id = ?",
                    (full_name, email, u["id"]),
                )
                c.commit()
                flash("Profile updated.", "ok")
        elif action == "change_password":
            cur_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            has_local_pw = u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL
            if has_local_pw and not verify_password(cur_pw, u["password_hash"]):
                flash("Current password is incorrect.", "err")
            elif len(new_pw) < 8:
                flash("New password must be at least 8 characters.", "err")
            else:
                new_prov = "linked" if u["google_sub"] else "local"
                c.execute(
                    "UPDATE platform_users SET password_hash = ?, auth_provider = ? WHERE id = ?",
                    (hash_password(new_pw), new_prov, u["id"]),
                )
                c.commit()
                flash("Password updated.", "ok")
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
        history=history,
        by_slug=OBJECTIVES_BY_SLUG,
        has_local_password=(u["password_hash"] != GOOGLE_OAUTH_ONLY_SENTINEL),
        active_nav="profile",
    )


@app.route("/certificate")
@student_required
def certificate():
    u = current_user()
    stats = get_student_stats(u["id"])
    eligible = stats["total_active"] > 0 and stats["completed_count"] == stats["total_active"]
    cert_code = None
    if eligible:
        digest = hashlib.sha256(f"{u['id']}:{u['username']}:{stats['total_score']}".encode()).hexdigest()[:12].upper()
        cert_code = f"RBL-{digest}"
    return render_template(
        "certificate.html",
        stats=stats,
        eligible=eligible,
        cert_code=cert_code,
        issued_date=utcnow(),
        active_nav="certificate",
    )


# ================================================================ Instructor Panel
@app.route("/instructor/login", methods=["GET", "POST"])
def instructor_login():
    u = current_user()
    if u:
        if u["role"] == "instructor":
            return redirect(url_for("instructor_dashboard"))
        return render_template("error.html", code=403, message="Instructor authorization required."), 403
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        row = get_db().execute("SELECT * FROM platform_users WHERE username = ?", (username,)).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            error = "Invalid instructor credentials."
        elif row["role"] != "instructor":
            error = "Access denied: instructor role required."
        elif not row["is_active"]:
            error = "Account is inactive."
        else:
            session.clear()
            session["platform_user_id"] = row["id"]
            session.permanent = True
            get_csrf_token()
            return redirect(url_for("instructor_dashboard"))
    return render_template("instructor_login.html", error=error)


@app.route("/instructor")
@instructor_required
def instructor_dashboard():
    c = get_db()
    cohort_id = request.args.get("cohort_id", type=int)
    cohorts = c.execute("SELECT * FROM cohorts ORDER BY id ASC").fetchall()

    if cohort_id:
        students = c.execute(
            "SELECT u.*, ch.name AS cohort_name FROM platform_users u "
            "LEFT JOIN cohorts ch ON ch.id = u.cohort_id "
            "WHERE u.role = 'student' AND u.cohort_id = ? ORDER BY u.id ASC",
            (cohort_id,),
        ).fetchall()
    else:
        students = c.execute(
            "SELECT u.*, ch.name AS cohort_name FROM platform_users u "
            "LEFT JOIN cohorts ch ON ch.id = u.cohort_id "
            "WHERE u.role = 'student' ORDER BY u.id ASC"
        ).fetchall()

    lab_map = get_lab_status_map()
    active_labs = sum(1 for v in lab_map.values() if v)
    student_summaries = []
    for st in students:
        s = get_student_stats(st["id"])
        student_summaries.append({"user": st, "stats": s})

    avg_score = round(sum(x["stats"]["total_score"] for x in student_summaries) / len(student_summaries), 1) if student_summaries else 0
    full_completions = sum(1 for x in student_summaries if x["stats"]["total_active"] > 0 and x["stats"]["completed_count"] == x["stats"]["total_active"])

    lab_counts = []
    for obj in OBJECTIVES:
        cnt = c.execute(
            "SELECT COUNT(*) n FROM student_completions sc "
            "JOIN platform_users u ON u.id = sc.user_id "
            "WHERE sc.slug = ? AND u.role = 'student'" + (" AND u.cohort_id = ?" if cohort_id else ""),
            (obj["slug"], cohort_id) if cohort_id else (obj["slug"],),
        ).fetchone()["n"]
        lab_counts.append({**obj, "enabled": lab_map.get(obj["slug"], True), "completions": cnt})

    resets = c.execute(
        "SELECT r.*, u.username AS by_user FROM reset_events r "
        "JOIN platform_users u ON u.id = r.reset_by_user_id ORDER BY r.id DESC LIMIT 8"
    ).fetchall()

    return render_template(
        "instructor_dashboard.html",
        cohorts=cohorts,
        cohort_id=cohort_id,
        student_summaries=student_summaries,
        active_labs=active_labs,
        total_labs=len(OBJECTIVES),
        avg_score=avg_score,
        full_completions=full_completions,
        lab_counts=lab_counts,
        resets=resets,
        active_nav="instructor_dashboard",
    )


@app.route("/instructor/students")
@instructor_required
def instructor_students():
    c = get_db()
    cohort_id = request.args.get("cohort_id", type=int)
    q = request.args.get("q", "").strip()
    cohorts = c.execute("SELECT * FROM cohorts ORDER BY id ASC").fetchall()

    sql = (
        "SELECT u.*, ch.name AS cohort_name FROM platform_users u "
        "LEFT JOIN cohorts ch ON ch.id = u.cohort_id WHERE u.role = 'student'"
    )
    params = []
    if cohort_id:
        sql += " AND u.cohort_id = ?"
        params.append(cohort_id)
    if q:
        sql += " AND (u.username LIKE ? OR u.full_name LIKE ? OR u.email LIKE ?)"
        params.extend([f"%{q}%", f"%{q}%", f"%{q}%"])
    sql += " ORDER BY u.id ASC"

    rows = c.execute(sql, params).fetchall()
    items = [{"user": r, "stats": get_student_stats(r["id"])} for r in rows]
    return render_template(
        "instructor_students.html",
        items=items,
        cohorts=cohorts,
        cohort_id=cohort_id,
        q=q,
        active_nav="instructor_students",
    )


@app.route("/instructor/students/<int:student_id>")
@instructor_required
def instructor_student_detail(student_id):
    c = get_db()
    st = c.execute(
        "SELECT u.*, ch.name AS cohort_name, ch.code AS cohort_code "
        "FROM platform_users u LEFT JOIN cohorts ch ON ch.id = u.cohort_id "
        "WHERE u.id = ? AND u.role = 'student'",
        (student_id,),
    ).fetchone()
    if not st:
        return render_template("error.html", code=404, message="Student not found."), 404
    stats = get_student_stats(st["id"])
    cohorts = c.execute("SELECT * FROM cohorts ORDER BY id ASC").fetchall()
    submissions = c.execute(
        "SELECT * FROM submissions WHERE user_id = ? ORDER BY id DESC LIMIT 50",
        (st["id"],),
    ).fetchall()
    hints = c.execute(
        "SELECT slug, hint_index, unlocked_at FROM hint_unlocks WHERE user_id = ? ORDER BY unlocked_at DESC",
        (st["id"],),
    ).fetchall()
    snapshots = c.execute(
        "SELECT * FROM reset_events WHERE target_user_id = ? ORDER BY id DESC LIMIT 10",
        (st["id"],),
    ).fetchall()
    return render_template(
        "instructor_student_detail.html",
        student=st,
        stats=stats,
        objectives=OBJECTIVES,
        by_slug=OBJECTIVES_BY_SLUG,
        cohorts=cohorts,
        submissions=submissions,
        hints=hints,
        snapshots=snapshots,
        active_nav="instructor_students",
    )


@app.route("/instructor/students/<int:student_id>/toggle", methods=["POST"])
@instructor_required
def instructor_toggle_student(student_id):
    c = get_db()
    st = c.execute("SELECT id, is_active FROM platform_users WHERE id = ? AND role = 'student'", (student_id,)).fetchone()
    if not st:
        return render_template("error.html", code=404, message="Student not found."), 404
    new_val = 0 if st["is_active"] else 1
    c.execute("UPDATE platform_users SET is_active = ? WHERE id = ?", (new_val, student_id))
    c.commit()
    flash("Student status updated.", "ok")
    return redirect(request.referrer or url_for("instructor_students"))


@app.route("/instructor/students/<int:student_id>/cohort", methods=["POST"])
@instructor_required
def instructor_assign_cohort(student_id):
    c = get_db()
    cohort_id = request.form.get("cohort_id", type=int)
    st = c.execute("SELECT id FROM platform_users WHERE id = ? AND role = 'student'", (student_id,)).fetchone()
    ch = c.execute("SELECT id FROM cohorts WHERE id = ?", (cohort_id,)).fetchone() if cohort_id else None
    if not st or not ch:
        flash("Invalid student or cohort.", "err")
        return redirect(url_for("instructor_students"))
    c.execute("UPDATE platform_users SET cohort_id = ? WHERE id = ?", (cohort_id, student_id))
    c.commit()
    flash("Cohort assignment updated.", "ok")
    return redirect(url_for("instructor_student_detail", student_id=student_id))


@app.route("/instructor/cohorts", methods=["GET", "POST"])
@instructor_required
def instructor_cohorts():
    c = get_db()
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        code = request.form.get("code", "").strip().upper()
        desc = request.form.get("description", "").strip()
        if not name or not code:
            flash("Cohort name and code are required.", "err")
        else:
            try:
                c.execute(
                    "INSERT INTO cohorts (name, code, description, created_at) VALUES (?, ?, ?, ?)",
                    (name, code, desc, utcnow()),
                )
                c.commit()
                flash(f"Cohort '{name}' ({code}) created.", "ok")
            except sqlite3.IntegrityError:
                flash("Cohort name or code already exists.", "err")
        return redirect(url_for("instructor_cohorts"))

    cohorts = c.execute(
        "SELECT ch.*, COUNT(u.id) AS student_count "
        "FROM cohorts ch LEFT JOIN platform_users u ON u.cohort_id = ch.id AND u.role = 'student' "
        "GROUP BY ch.id ORDER BY ch.id ASC"
    ).fetchall()
    return render_template("instructor_cohorts.html", cohorts=cohorts, active_nav="instructor_cohorts")


@app.route("/instructor/labs")
@instructor_required
def instructor_labs():
    lab_map = get_lab_status_map()
    items = [{**obj, "enabled": lab_map.get(obj["slug"], True)} for obj in OBJECTIVES]
    return render_template("instructor_labs.html", items=items, active_nav="instructor_labs")


@app.route("/instructor/labs/<slug>/toggle", methods=["POST"])
@instructor_required
def instructor_toggle_lab(slug):
    if slug not in OBJECTIVES_BY_SLUG:
        return render_template("error.html", code=404, message="Lab not found."), 404
    c = get_db()
    row = c.execute("SELECT is_active FROM lab_settings WHERE slug = ?", (slug,)).fetchone()
    new_val = 0 if (row and row["is_active"]) else 1
    c.execute(
        "INSERT INTO lab_settings (slug, is_active, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(slug) DO UPDATE SET is_active = excluded.is_active, updated_at = excluded.updated_at",
        (slug, new_val, utcnow()),
    )
    c.commit()
    flash(f"Updated availability for {OBJECTIVES_BY_SLUG[slug]['title']}.", "ok")
    return redirect(url_for("instructor_labs"))


@app.route("/instructor/solutions")
@instructor_required
def instructor_solutions():
    return render_template(
        "instructor_solutions.html",
        objectives=OBJECTIVES,
        solutions=INSTRUCTOR_SOLUTIONS,
        active_nav="instructor_solutions",
    )


@app.route("/instructor/reset-progress", methods=["POST"])
@instructor_required
def instructor_reset_progress():
    instructor = current_user()
    c = get_db()
    scope = request.form.get("scope", "")
    student_id = request.form.get("student_id", type=int)
    cohort_id = request.form.get("cohort_id", type=int)

    if scope == "student" and student_id:
        targets = c.execute(
            "SELECT id, username FROM platform_users WHERE id = ? AND role = 'student'",
            (student_id,),
        ).fetchall()
    elif scope == "cohort" and cohort_id:
        targets = c.execute(
            "SELECT id, username FROM platform_users WHERE cohort_id = ? AND role = 'student'",
            (cohort_id,),
        ).fetchall()
    elif scope == "all":
        targets = c.execute("SELECT id, username FROM platform_users WHERE role = 'student'").fetchall()
    else:
        flash("Invalid reset scope.", "err")
        return redirect(url_for("instructor_dashboard"))

    now = utcnow()
    for t in targets:
        prior = [
            dict(r)
            for r in c.execute(
                "SELECT slug, points_awarded, completed_at FROM student_completions WHERE user_id = ?",
                (t["id"],),
            ).fetchall()
        ]
        snapshot = json.dumps({"username": t["username"], "completions": prior})
        c.execute(
            "INSERT INTO reset_events (reset_by_user_id, scope, target_user_id, snapshot_json, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (instructor["id"], scope, t["id"], snapshot, now),
        )
        c.execute("DELETE FROM student_completions WHERE user_id = ?", (t["id"],))
        c.execute("DELETE FROM hint_unlocks WHERE user_id = ?", (t["id"],))
        c.execute("DELETE FROM lesson_views WHERE user_id = ?", (t["id"],))
        c.execute("DELETE FROM student_achievements WHERE user_id = ?", (t["id"],))
        c.execute("UPDATE submissions SET is_archived = 1 WHERE user_id = ? AND is_archived = 0", (t["id"],))

    c.commit()
    flash(f"Reset active lab progress for {len(targets)} student(s). Accounts and historical records preserved.", "ok")
    if scope == "student" and student_id:
        return redirect(url_for("instructor_student_detail", student_id=student_id))
    return redirect(url_for("instructor_dashboard"))


def _csv_safe(val):
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@app.route("/instructor/reports/export.csv")
@instructor_required
def instructor_export_csv():
    c = get_db()
    cohort_id = request.args.get("cohort_id", type=int)
    sql = (
        "SELECT u.id, u.username, u.full_name, u.email, u.is_active, ch.name AS cohort_name "
        "FROM platform_users u LEFT JOIN cohorts ch ON ch.id = u.cohort_id "
        "WHERE u.role = 'student'"
    )
    params = []
    if cohort_id:
        sql += " AND u.cohort_id = ?"
        params.append(cohort_id)
    sql += " ORDER BY u.id ASC"
    students = c.execute(sql, params).fetchall()

    buf = io.StringIO()
    writer = csv.writer(buf)
    header = [
        "student_id", "username", "full_name", "email", "cohort", "active",
        "completed_labs", "total_active_labs", "completion_pct", "score", "max_score",
    ] + [o["slug"] for o in OBJECTIVES]
    writer.writerow(header)

    for st in students:
        s = get_student_stats(st["id"])
        row = [
            st["id"],
            _csv_safe(st["username"]),
            _csv_safe(st["full_name"]),
            _csv_safe(st["email"]),
            _csv_safe(st["cohort_name"] or ""),
            "yes" if st["is_active"] else "no",
            s["completed_count"],
            s["total_active"],
            s["percent"],
            s["total_score"],
            s["max_score"],
        ] + ["DONE" if o["slug"] in s["completed_by_slug"] else "PENDING" for o in OBJECTIVES]
        writer.writerow(row)

    return Response(
        buf.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=rockbank_student_progress.csv"},
    )


ensure_schema_and_seed()

if __name__ == "__main__":
    import sys
    if "--reset" in sys.argv:
        reset_platform_db()
        print("Platform database reset to default seed state.")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5001))
    app.run(host=host, port=port, threaded=True, debug=False)
