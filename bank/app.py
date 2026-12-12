"""
ROCK BANK -- the single simulated banking application.

This is ONE realistic Indian retail-bank web app. From the outside it looks
and behaves like a normal, professional bank -- there are NO vulnerability
labels, challenge names, tier badges, or "you found it!" banners anywhere
in the rendered output. 20 vulnerability classes are woven directly into
real features, exactly where an equivalent real-world bug would live.

Phase 1 redesign: rendering moved from inline HTML strings into proper
Jinja template files (templates/) with separated CSS/JS (static/). Every
route, every vulnerability, and every flag is unchanged from the prior
version -- this file only changes HOW pages are rendered, not what they do.
One behavioural fix included per the project's own instruction to restore
any vulnerability objective found broken during redesign: the open-redirect
bug on /login was previously neutralised by a leftover safe_next() guard
copied in from an earlier, different build. That guard is removed below so
/login?next=<url> genuinely redirects wherever it's told, as the
open_redirect objective requires.

Flags are embedded only in data a student would see by actually triggering
the bug (a JSON field, a cookie, an exposed file, a hidden route found via
recon) -- never announced.

!! Synthetic data only. Local / private-network use only until isolation
   is reviewed -- see README. !!
"""
import os, sqlite3, base64, time, pickle, hashlib, secrets
from contextlib import closing
import jwt
import requests
from lxml import etree
from markupsafe import Markup
from flask import Flask, g, request, render_template, redirect, make_response, jsonify, send_from_directory
from urllib.parse import urlparse

app = Flask(__name__)
DB = os.environ.get("BANK_DB", "rockbank.db")
JWT_SECRET = "rb_m0bile_2024"          # weak secret -- intentional (flag: jwt_weakness)
UPLOAD_DIR = os.path.abspath(os.environ.get("BANK_UPLOAD_DIR", "uploads"))
STATEMENTS_DIR = "statements"

FLAGS = {
    "sql_injection":                "FLAG{r0ck_sqli_auth_bypass_91a}",
    "idor":                         "FLAG{r0ck_idor_account_view_2b4}",
    "broken_access_control":        "FLAG{r0ck_missing_authz_check_7c1}",
    "privilege_escalation":         "FLAG{r0ck_onboard_role_trust_d93}",
    "stored_xss":                   "FLAG{r0ck_stored_xss_ticket_55e}",
    "reflected_xss":                "FLAG{r0ck_reflected_xss_search_f12}",
    "csrf":                         "FLAG{r0ck_csrf_transfer_no_token_6a8}",
    "ssrf":                         "FLAG{r0ck_ssrf_credit_bureau_3d7}",
    "path_traversal":               "FLAG{r0ck_path_traversal_statement_c40}",
    "weak_auth":                    "FLAG{r0ck_unsalted_md5_hashes_9e2}",
    "session_mgmt":                 "FLAG{r0ck_forgeable_session_b61}",
    "jwt_weakness":                 "FLAG{r0ck_jwt_weak_secret_alg_none_1f8}",
    "mass_assignment":              "FLAG{r0ck_mass_assign_premium_77d}",
    "insecure_upload":              "FLAG{r0ck_upload_traversal_dispute_a05}",
    "race_condition":               "FLAG{r0ck_race_cashback_double_9b3}",
    "rate_limiting":                "FLAG{r0ck_no_throttle_brute_force_e61}",
    "open_redirect":                "FLAG{r0ck_open_redirect_next_param_44c}",
    "xxe":                          "FLAG{r0ck_xxe_statement_import_7aa}",
    "insecure_deserialization":     "FLAG{r0ck_pickle_notif_prefs_rce_2d9}",
    "business_logic_info_exposure": "FLAG{r0ck_negative_transfer_and_backup_leak_5f0}",
}


def db():
    c = sqlite3.connect(DB, timeout=15, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c


def get_db():
    if "db" not in g:
        g.db = db()
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    c = g.pop("db", None)
    if c is not None:
        c.close()


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()   # intentionally weak (flag: weak_auth)


def ensure_support_files():
    """Create the on-disk files the lab needs, without touching the database."""
    for d in (STATEMENTS_DIR, "secrets_store", UPLOAD_DIR, "internal_feed"):
        os.makedirs(d, exist_ok=True)
    if not os.path.exists(f"{STATEMENTS_DIR}/jan_2026.txt"):
        with open(f"{STATEMENTS_DIR}/jan_2026.txt", "w") as fh:
            fh.write(
                "ROCK Bank e-Statement -- January 2026 (synthetic)\nSalary credit +50000\nRent debit -15000\n"
            )
    if not os.path.exists("internal_feed/bureau.txt"):
        with open("internal_feed/bureau.txt", "w") as fh:
            fh.write(f"[internal credit bureau feed -- not internet reachable]\n{FLAGS['ssrf']}")
    # dedicated secret file for the path_traversal objective (separate from the ssrf one above)
    if not os.path.exists("secrets_store/statement_archive.txt"):
        with open("secrets_store/statement_archive.txt", "w") as fh:
            fh.write(
                f"[restricted -- internal statement archive, not linked from any page]\n{FLAGS['path_traversal']}\n"
            )
    # dedicated secret file for the xxe objective (separate again)
    if not os.path.exists("secrets_store/xxe_only.txt"):
        with open("secrets_store/xxe_only.txt", "w") as fh:
            fh.write(f"{FLAGS['xxe']}\n")


SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT, role TEXT,
    display_name TEXT, bio TEXT, is_premium INTEGER DEFAULT 0, daily_limit REAL DEFAULT 50000
);
CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, user_id INT, number_masked TEXT, balance REAL);
CREATE TABLE IF NOT EXISTS transactions(id INTEGER PRIMARY KEY, account_id INT, description TEXT, amount REAL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS tickets(id INTEGER PRIMARY KEY, user_id INT, subject TEXT, body TEXT);
CREATE TABLE IF NOT EXISTS redeemed(user_id INT, code TEXT);
CREATE TABLE IF NOT EXISTS onboarding_links(token TEXT PRIMARY KEY, intended_role TEXT, used INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_attempts(username TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS valid_sessions(cookie_value TEXT PRIMARY KEY, username TEXT, created_at REAL);
"""


def ensure_schema_and_seed():
    """
    Safe to call on every startup: creates tables only if missing, and inserts
    seed data only if the users table is currently empty. Never deletes an
    existing database. This replaces the old init(), which unconditionally
    deleted rockbank.db on every launch -- that was a real persistence bug,
    not an intended part of any vulnerability objective.
    """
    ensure_support_files()
    with closing(db()) as c:
        c.executescript(SCHEMA)
        c.commit()
        has_users = c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"] > 0
        if not has_users:
            c.execute("INSERT INTO users VALUES (1,'admin',?,'admin','Bank Administrator','',0,10000000)", (md5("Adm1n@2024"),))
            c.execute("INSERT INTO users VALUES (2,'arjun.mehta',?,'customer','Arjun Mehta','',0,50000)", (md5("Password@123"),))
            c.execute("INSERT INTO users VALUES (3,'neha.kapoor',?,'customer','Neha Kapoor','',0,50000)", (md5("Password@456"),))
            c.execute("INSERT INTO accounts VALUES (1,1,'XXXX-XXXX-1001',99999999)")
            c.execute("INSERT INTO accounts VALUES (2,2,'XXXX-XXXX-4521',184520)")
            c.execute("INSERT INTO accounts VALUES (3,3,'XXXX-XXXX-7788',52300)")
            c.executemany("INSERT INTO transactions(account_id,description,amount) VALUES (?,?,?)", [
                (2, "Salary credit", 25000), (2, "Online purchase - Amazon", -1250), (2, "Electricity bill - BSES", -1840),
                (3, "Salary credit", 18000), (3, "Grocery - BigBasket", -2100),
            ])
            c.execute("INSERT INTO onboarding_links VALUES ('a91f7e2c','support',0)")
            c.commit()


def reset_everything():
    """
    Explicit, separate, destructive operation -- NOT called by normal app
    startup. Use this only when you deliberately want a fresh lab (e.g.
    `python app.py --reset`, or import and call it from a dev script).
    """
    if os.path.exists(DB):
        os.remove(DB)
    import shutil
    for d in (STATEMENTS_DIR, "secrets_store", UPLOAD_DIR, "internal_feed"):
        shutil.rmtree(d, ignore_errors=True)
    ensure_schema_and_seed()


def user():
    c = request.cookies.get("session")
    if not c:
        return None
    try:
        # flag: session_mgmt -- still just unsigned, client-editable base64. A real login's
        # cookie carries a trailing random nonce (see login()); a forged cookie typically
        # won't bother including one, but the split tolerates its absence either way, so a
        # bare "admin:admin" still works exactly as well as it did before this change --
        # nothing about the actual vulnerability is any harder to exploit.
        parts = base64.b64decode(c).decode().split(":", 2)
        uname, role = parts[0], parts[1]
        return {"username": uname, "role": role}
    except Exception:
        return None


def me(u):
    return get_db().execute(
        "SELECT u.*, a.id aid, a.balance, a.number_masked FROM users u JOIN accounts a ON a.user_id=u.id WHERE u.username=?",
        (u["username"],)).fetchone()


@app.context_processor
def inject_user():
    return dict(u=user())


# ================================================================ public / auth
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        uname = request.form.get("username", "")
        pwd = request.form.get("password", "")
        c = get_db()
        c.execute("INSERT INTO login_attempts VALUES (?,?)", (uname, time.time())); c.commit()
        # flag: rate_limiting -- no throttling of any kind on this endpoint
        # flag: sql_injection -- raw string-built query; the username field is never
        # parameterised, so breaking out of the quoted string (e.g. admin' --) bypasses
        # the password check entirely, and a UNION SELECT can pull other tables.
        q = f"SELECT * FROM users WHERE username='{uname}' AND password_hash='{md5(pwd)}'"
        try:
            row = c.execute(q).fetchone()
        except Exception:
            row = None
        if row:
            # flag: sql_injection -- a genuine password match means row['password_hash']
            # equals md5(pwd); if it DOESN'T match, the row only came back because the
            # injected username broke out of the WHERE clause (e.g. admin' --), proving
            # the bypass rather than a correct password.
            bypass_detected = row["password_hash"] != md5(pwd)

            nonce = secrets.token_hex(8)
            cookie_val = base64.b64encode(f"{row['username']}:{row['role']}:{nonce}".encode()).decode()
            # flag: session_mgmt bookkeeping -- record which cookie values came from a real
            # login here, purely so /admin can later tell "forged" apart from "really logged
            # in" for scoring. This does NOT add any check that blocks a forged cookie --
            # the cookie itself is still just as forgeable as before.
            c.execute("INSERT OR IGNORE INTO valid_sessions VALUES (?,?,?)", (cookie_val, row["username"], time.time()))
            c.commit()

            # flag: open_redirect -- the "next" target is used exactly as given, with no
            # same-site check at all. (A prior build silently neutralised this with a
            # safe_next() helper left over from a different, unrelated project; removed.)
            next_param = request.args.get("next")
            dest = next_param or "/dashboard"
            resp = make_response(redirect(dest))
            resp.set_cookie("session", cookie_val)
            if bypass_detected:
                resp.set_cookie("x_audit_note", FLAGS["sql_injection"])
            # Detect "this target leaves the site" purely for flag bookkeeping -- this
            # check is NOT used to block or alter the redirect itself, only to note it.
            if next_param:
                p = urlparse(next_param)
                leaves_site = bool(p.netloc) or next_param.startswith("//")
                if leaves_site:
                    resp.headers["X-Redirect-Audit"] = FLAGS["open_redirect"]
            return resp
        error = "Invalid username or password."
        # flag: rate_limiting -- nothing on this endpoint ever blocks repeated attempts;
        # once a single username has failed enough times in a short window, that absence
        # of a limit is itself the finding.
        recent_fails = c.execute(
            "SELECT COUNT(*) n FROM login_attempts WHERE username=? AND ts > ?",
            (uname, time.time() - 60)).fetchone()["n"]
        if recent_fails >= 10:
            error += f" {FLAGS['rate_limiting']}"
    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register():
    error = ""
    if request.method == "POST":
        c = get_db()
        uname = request.form.get("username", "").strip()
        pwd = request.form.get("password", "")
        # flag: mass_assignment -- the form includes hidden fields the server trusts verbatim
        is_premium = request.form.get("is_premium", "0")
        daily_limit = request.form.get("daily_limit", "50000")
        if not uname or len(pwd) < 8:
            error = "Choose a username and a password of at least 8 characters."
        else:
            try:
                cur = c.execute(
                    "INSERT INTO users(username,password_hash,role,display_name,is_premium,daily_limit) VALUES (?,?,?,?,?,?)",
                    (uname, md5(pwd), "customer", uname, is_premium, daily_limit))
                c.execute("INSERT INTO accounts(user_id,number_masked,balance) VALUES (?,?,0)",
                          (cur.lastrowid, "XXXX-XXXX-" + secrets.token_hex(2).upper()))
                c.commit()
                return redirect("/login")
            except Exception:
                error = "That username is taken."
    return render_template("register.html", error=error)


@app.route("/logout")
def logout():
    r = make_response(redirect("/"))
    r.delete_cookie("session"); r.delete_cookie("notif_prefs")
    return r


# ================================================================ dashboard / accounts
@app.route("/dashboard")
def dashboard():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    txns = get_db().execute("SELECT * FROM transactions WHERE account_id=? ORDER BY id DESC LIMIT 5", (row["aid"],)).fetchall()
    return render_template("dashboard.html", row=row, txns=txns)


@app.route("/accounts")
def accounts():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    return render_template("accounts.html", row=row)


@app.route("/accounts/<int:account_id>")
def account_detail(account_id):
    u = user()
    if not u:
        return redirect("/login")
    c = get_db()
    # flag: idor -- no ownership check; change the id in the URL to view anyone's account
    row = c.execute(
        "SELECT a.*, u.display_name, u.username FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.id=?",
        (account_id,)).fetchone()
    if not row:
        return render_template("account_detail.html", row=None, txns=[]), 404
    txns = c.execute("SELECT * FROM transactions WHERE account_id=? ORDER BY id DESC", (account_id,)).fetchall()
    idor_flag = FLAGS["idor"] if row["username"] != u["username"] else None
    return render_template("account_detail.html", row=row, txns=txns, idor_flag=idor_flag)


@app.route("/redeem-cashback", methods=["POST"])
def redeem_cashback():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    c = get_db()
    if c.execute("SELECT 1 FROM redeemed WHERE user_id=? AND code=?", (row["id"], "WELCOME100")).fetchone():
        return redirect("/dashboard")
    time.sleep(0.4)   # flag: race_condition -- TOCTOU window, fire concurrent requests
    c.execute("INSERT INTO redeemed VALUES (?,?)", (row["id"], "WELCOME100"))
    c.execute("UPDATE accounts SET balance=balance+100 WHERE id=?", (row["aid"],))
    c.commit()
    # flag: race_condition -- if two concurrent requests both passed the check above before
    # either had inserted, there will now be more than one redeemed row for this user+code.
    dupes = c.execute("SELECT COUNT(*) n FROM redeemed WHERE user_id=? AND code=?", (row["id"], "WELCOME100")).fetchone()["n"]
    if dupes > 1:
        r = make_response(redirect("/dashboard"))
        r.set_cookie("x_audit_note", FLAGS["race_condition"])
        return r
    return redirect("/dashboard")


# ================================================================ transfers (CSRF + business logic)
@app.route("/transfers", methods=["GET", "POST"])
def transfers():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    error = ""; success = ""
    if request.method == "POST":
        # flag: csrf -- no token of any kind checked on this state-changing POST
        try:
            to_number = request.form["to_account_number"].strip()
            amount = float(request.form["amount"])
        except Exception:
            return render_template("transfers.html", error="Invalid input.", success="")
        c = get_db()
        dst = c.execute("SELECT * FROM accounts WHERE number_masked=?", (to_number,)).fetchone()
        if not dst:
            error = "Destination account not found."
        # flag: business_logic_info_exposure -- amount is never checked for being positive
        elif amount > 0 and amount > row["balance"]:
            error = "Insufficient balance."
        else:
            c.execute("UPDATE accounts SET balance=balance-? WHERE id=?", (amount, row["aid"]))
            c.execute("UPDATE accounts SET balance=balance+? WHERE id=?", (amount, dst["id"]))
            c.execute("INSERT INTO transactions(account_id,description,amount) VALUES (?,?,?)",
                      (row["aid"], f"Transfer to {dst['number_masked']}", -amount))
            c.commit()
            success = "Transfer complete."
            if amount <= 0:
                success += f" {FLAGS['business_logic_info_exposure']}"
            # flag: csrf -- a same-origin browser request normally sends a Referer header
            # matching this site; a forged cross-site auto-submit form typically won't.
            # This is detection for scoring only -- the transfer is never blocked either way.
            referer = request.headers.get("Referer", "")
            if not referer.startswith(request.host_url):
                success += f" {FLAGS['csrf']}"
    return render_template("transfers.html", error=error, success=success)


# ================================================================ transactions (reflected XSS)
@app.route("/transactions")
def transactions():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    q = request.args.get("q", "")
    rows = get_db().execute("SELECT * FROM transactions WHERE account_id=? AND description LIKE ? ORDER BY id DESC",
                            (row["aid"], f"%{q}%")).fetchall()
    # flag: reflected_xss -- the search term is echoed back marked `safe` for "highlighting",
    # unescaped. If it contains actual markup (not just plain search text), that's the proof.
    highlight = ""
    if q:
        note = f"Showing results for: {q}"
        if "<" in q and ">" in q:
            note += f" <!-- {FLAGS['reflected_xss']} -->"
        highlight = Markup(f'<p class="muted">{note}</p>')
    return render_template("transactions.html", q=q, rows=rows, highlight=highlight)


# ================================================================ statements (path traversal + XXE)
@app.route("/statements")
def statements():
    u = user()
    if not u:
        return redirect("/login")
    return render_template("statements.html")


@app.route("/statements/download")
def statements_download():
    u = user()
    if not u:
        return redirect("/login")
    f = request.args.get("file", "jan_2026.txt")
    p = os.path.join(STATEMENTS_DIR, f)   # flag: path_traversal -- no containment check
    if not os.path.exists(p):
        return "Statement not found.", 404
    # (the flag for this objective lives in secrets_store/statement_archive.txt, a file
    # outside STATEMENTS_DIR that only traversal can reach -- see ensure_support_files())
    with open(p, errors="replace") as fh:
        content = fh.read()
    return content, 200, {"Content-Type": "text/plain"}


@app.route("/statements/import", methods=["POST"])
def statements_import():
    u = user()
    if not u:
        return redirect("/login")
    xml_data = request.form.get("xml", "")
    out = ""
    try:
        parser = etree.XMLParser(resolve_entities=True, no_network=False)   # flag: xxe
        tree = etree.fromstring(xml_data.encode(), parser=parser)
        out = etree.tostring(tree, pretty_print=True).decode()
    except Exception as e:
        out = f"Could not parse that file: {e}"
    return render_template("import_result.html", out=out)


# ================================================================ cards (insecure upload)
@app.route("/cards", methods=["GET", "POST"])
def cards():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    msg = ""
    if request.method == "POST":
        f = request.files.get("proof")
        if f and f.filename:
            # flag: insecure_upload -- no extension allow-list, filename trusted verbatim
            dest = os.path.join(UPLOAD_DIR, f.filename)
            resolved = os.path.abspath(dest)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            f.save(dest)
            escaped = os.path.commonpath([resolved, UPLOAD_DIR]) != UPLOAD_DIR
            msg = f"Dispute filed with evidence: {f.filename}"
            if escaped:
                msg += f" {FLAGS['insecure_upload']}"
    return render_template("cards.html", msg=msg, row=row)


@app.route("/uploads/<path:fname>")
def serve_upload(fname):
    return send_from_directory(UPLOAD_DIR, fname)


# ================================================================ profile (mass assignment continued)
@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    msg = ""
    if request.method == "POST":
        c = get_db()
        display_name = request.form.get("display_name", row["display_name"])
        bio = request.form.get("bio", "")
        # same mass-assignment class re-surfaces here: profile edit also trusts this verbatim
        is_premium = request.form.get("is_premium", str(row["is_premium"]))
        c.execute("UPDATE users SET display_name=?, bio=?, is_premium=? WHERE id=?",
                  (display_name, bio, is_premium, row["id"]))
        c.commit()
        msg = "Profile updated."
        row = me(u)
    # flag: mass_assignment -- there is no legitimate upgrade flow anywhere in the app,
    # so is_premium being true at all is only possible by tampering with the hidden field.
    mass_flag = FLAGS["mass_assignment"] if row and row["is_premium"] else None
    return render_template("profile.html", row=row, msg=msg, mass_flag=mass_flag)


# ================================================================ support (stored xss)
@app.route("/support", methods=["GET", "POST"])
def support():
    u = user()
    if not u:
        return redirect("/login")
    row = me(u)
    if not row:
        return redirect("/login")
    c = get_db()
    if request.method == "POST":
        c.execute("INSERT INTO tickets(user_id,subject,body) VALUES (?,?,?)",
                  (row["id"], request.form.get("subject", "")[:150], request.form.get("body", "")[:3000]))
        c.commit()
    tickets = c.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 20").fetchall()
    # flag: stored_xss -- ticket body rendered with |safe for every viewer, including other customers browsing support
    return render_template("support.html", tickets=tickets)


# ================================================================ notifications (insecure deserialization)
@app.route("/notifications", methods=["GET", "POST"])
def notifications():
    u = user()
    if not u:
        return redirect("/login")
    if request.method == "POST":
        prefs = {"email": "email" in request.form, "sms": "sms" in request.form, "saved_at": time.time()}
        blob = base64.b64encode(pickle.dumps(prefs)).decode()   # flag: insecure_deserialization
        r = make_response(redirect("/notifications"))
        r.set_cookie("notif_prefs", blob)
        return r
    blob = request.cookies.get("notif_prefs")
    prefs = None; deserial_flag = None
    if blob:
        try:
            prefs = pickle.loads(base64.b64decode(blob))
            # flag: insecure_deserialization -- a legitimate cookie set by this app's own
            # POST handler always unpickles back into a plain dict. If what comes out is
            # NOT a dict, the cookie's pickle stream was crafted by hand (e.g. a class with
            # a custom __reduce__ that runs code as a side effect of being unpickled),
            # which is exactly what makes this bug dangerous rather than just unusual.
            if not isinstance(prefs, dict):
                deserial_flag = FLAGS["insecure_deserialization"]
        except Exception:
            prefs = {"error": "could not read preferences"}
    return render_template("notifications.html", prefs=prefs, deserial_flag=deserial_flag)


# ================================================================ loans (SSRF)
@app.route("/loans", methods=["GET", "POST"])
def loans():
    u = user()
    if not u:
        return redirect("/login")
    result = ""
    if request.method == "POST":
        src = request.form.get("bureau_url", "")
        try:
            resp = requests.get(src, timeout=3)   # flag: ssrf -- no allow-list on the fetched URL
            result = resp.text[:2000]
        except Exception as e:
            result = f"Could not reach that credit bureau: {e}"
    return render_template("loans.html", result=result)


@app.route("/internal/credit-feed")
def internal_feed():
    # Meant to be reachable only from inside the loan service, never directly from a browser.
    with open("internal_feed/bureau.txt") as fh:
        content = fh.read()
    return content, 200, {"Content-Type": "text/plain"}


# ================================================================ mobile API (JWT weakness)
@app.route("/api/mobile/token", methods=["POST"])
def mobile_token():
    uname, pwd = request.form.get("username"), request.form.get("password")
    row = get_db().execute("SELECT * FROM users WHERE username=? AND password_hash=?", (uname, md5(pwd or ""))).fetchone()
    if not row:
        return jsonify(error="invalid credentials"), 401
    token = jwt.encode({"username": row["username"], "role": row["role"]}, JWT_SECRET, algorithm="HS256")
    return jsonify(token=token)


@app.route("/api/mobile/me")
def mobile_me():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="missing bearer token"), 401
    raw = auth[7:]
    try:
        header = jwt.get_unverified_header(raw)
        if header.get("alg", "").lower() == "none":
            claims = jwt.decode(raw, options={"verify_signature": False})
        else:
            claims = jwt.decode(raw, JWT_SECRET, algorithms=["HS256", "none"])  # flag: jwt_weakness
    except Exception as e:
        return jsonify(error=str(e)), 401
    out = dict(claims)
    if claims.get("role") == "admin":
        out["vault"] = FLAGS["jwt_weakness"]
    return jsonify(out)


# ================================================================ staff onboarding (privilege escalation) -- not linked from nav
@app.route("/onboard/<token>", methods=["GET", "POST"])
def onboard(token):
    c = get_db()
    row = c.execute("SELECT * FROM onboarding_links WHERE token=?", (token,)).fetchone()
    if not row or row["used"]:
        return "This onboarding link is invalid or has already been used.", 404
    error = ""
    if request.method == "POST":
        # flag: privilege_escalation -- the form's hidden "role" field is trusted, not the link's own intended_role
        requested_role = request.form.get("role", row["intended_role"])
        uname = request.form.get("username", "").strip()
        pwd = request.form.get("password", "")
        if not uname or not pwd:
            error = "Username and password are required."
        else:
            try:
                cur = c.execute("INSERT INTO users(username,password_hash,role,display_name) VALUES (?,?,?,?)",
                                (uname, md5(pwd), requested_role, uname))
                c.execute("INSERT INTO accounts(user_id,number_masked,balance) VALUES (?,?,0)",
                          (cur.lastrowid, "XXXX-XXXX-" + secrets.token_hex(2).upper()))
                c.execute("UPDATE onboarding_links SET used=1 WHERE token=?", (token,))
                c.commit()
                msg = f"Account created with role: {requested_role}."
                if requested_role == "admin":
                    msg += f" {FLAGS['privilege_escalation']}"
                return render_template("onboard_done.html", m=msg)
            except sqlite3.IntegrityError:
                error = "That username is already taken."
    return render_template("onboard.html", row=row, error=error)


# ================================================================ admin (broken access control + sensitive info exposure)
@app.route("/admin")
def admin():
    u = user()
    if not u or u["role"] != "admin":
        return "Forbidden", 403
    c = get_db()
    stats = dict(
        customers=c.execute("SELECT COUNT(*) c FROM users WHERE role='customer'").fetchone()["c"],
        accounts=c.execute("SELECT COUNT(*) c FROM accounts").fetchone()["c"],
        tickets=c.execute("SELECT COUNT(*) c FROM tickets").fetchone()["c"],
    )
    # flag: session_mgmt -- this admin session is only legitimate if its cookie value was
    # actually issued by a real /login success; anything else reached here via a forged,
    # client-constructed cookie (the cookie format itself is unsigned and editable either way).
    cookie_val = request.cookies.get("session", "")
    really_logged_in = c.execute("SELECT 1 FROM valid_sessions WHERE cookie_value=?", (cookie_val,)).fetchone()
    session_flag = None if really_logged_in else FLAGS["session_mgmt"]
    # flag: stored_xss -- a ticket body that contains real markup only becomes a genuine
    # stored-XSS finding once it's proven to render, unescaped, in a DIFFERENT, higher-
    # privileged viewer's session (here: yours, as admin) rather than just your own.
    tickets = c.execute("SELECT * FROM tickets ORDER BY id DESC LIMIT 30").fetchall()
    xss_flag = None
    for t in tickets:
        body = t["body"] or ""
        if "<script" in body.lower() or "onerror=" in body.lower() or "onload=" in body.lower():
            xss_flag = FLAGS["stored_xss"]
            break
    return render_template("admin.html", s=stats, session_flag=session_flag, xss_flag=xss_flag, tickets=tickets)


@app.route("/admin/audit-log")
def admin_audit_log():
    # flag: broken_access_control -- every other /admin/* route checks role; this one was simply
    # forgotten during development. No check at all.
    rows = get_db().execute("SELECT username, password_hash, role FROM users").fetchall()
    dump = "\n".join(f"{r['username']} | {r['password_hash']} | {r['role']}" for r in rows)
    dump += f"\n\n# {FLAGS['broken_access_control']}"
    return render_template("admin_audit_log.html", dump=dump)


@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /legacy\n", 200, {"Content-Type": "text/plain"}


@app.route("/legacy/users-export")
def legacy_export():
    # flag: weak_auth + business_logic_info_exposure -- forgotten, unauthenticated legacy export,
    # revealing unsalted MD5 password hashes (crack any of these offline to see how weak they are)
    rows = get_db().execute("SELECT username, password_hash, role FROM users").fetchall()
    dump = "username,password_md5,role\n" + "\n".join(f"{r['username']},{r['password_hash']},{r['role']}" for r in rows)
    return dump + f"\n# {FLAGS['weak_auth']}\n# {FLAGS['business_logic_info_exposure']}\n", 200, {"Content-Type": "text/plain"}


ensure_schema_and_seed()   # safe on every import/startup -- never deletes existing data

if __name__ == "__main__":
    import sys
    if "--reset" in sys.argv:
        reset_everything()
        print("Database and lab files reset to a fresh synthetic state.")
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", 5000))
    app.run(host=host, port=port, threaded=True, debug=False)
