"""
LEDGERLINE BANK -- intentionally vulnerable training application.
Inspired by OWASP Juice Shop / DVWA, built for a college pentesting project.

!! This app is deliberately insecure. Run it ONLY on 127.0.0.1 / inside an
   isolated container. NEVER deploy it on a public network. !!

18 planted vulnerability classes, each tied to a hidden FLAG{...}.
Unlike a simple CTF, exploiting a bug here does NOT pop up "you solved X" --
you have to actually read the response, cookie, header or file you got back
and recognise the flag yourself. See hints.md if stuck (not answers).
"""
import os, sqlite3, base64, time, pickle, hashlib
import jwt
import requests
from lxml import etree
from flask import Flask, request, render_template_string, redirect, make_response, jsonify, send_from_directory

app = Flask(__name__)
DB = "bank.db"
JWT_SECRET = "ledger123"          # VULN 17: weak, guessable JWT secret -- intentional, don't "fix" this
UPLOAD_DIR = os.path.abspath("uploads")

# ---------------------------------------------------------------- public-demo access gate
# This is NOT one of the 18 planted vulnerabilities -- it's a wrapper so that if you deploy
# this to a public URL (Render, etc.), random bots/scanners can't walk straight into the
# pickle-deserialization RCE or the SSRF endpoint. Set ACCESS_CODE as an env var on your host.
# Leave it unset for local pentesting (gate is skipped entirely).
ACCESS_CODE = os.environ.get("ACCESS_CODE", "")

@app.before_request
def _access_gate():
    if not ACCESS_CODE:
        return  # local use: no gate
    if request.path in ("/enter", "/static") or request.path.startswith("/static/"):
        return
    if request.cookies.get("gate") == hashlib.sha256(ACCESS_CODE.encode()).hexdigest():
        return
    return redirect("/enter?next=" + request.path)

@app.route("/enter", methods=["GET", "POST"])
def enter():
    if request.method == "POST":
        if request.form.get("code") == ACCESS_CODE:
            r = make_response(redirect(request.args.get("next") or "/"))
            r.set_cookie("gate", hashlib.sha256(ACCESS_CODE.encode()).hexdigest(), httponly=True)
            return r
        return "Wrong code.", 403
    return """<!doctype html><title>Ledgerline (demo)</title>
    <body style="font-family:system-ui;max-width:420px;margin:15vh auto">
    <h3>This is a private pentest-training demo.</h3>
    <form method="post"><input name="code" placeholder="access code" autofocus>
    <button>Enter</button></form></body>"""

FLAGS = {
 "sqli_login":   "FLAG{sqli_l0gin_bypass_7a1}",
 "sqli_union":   "FLAG{uni0n_based_extraction_c92}",
 "idor":         "FLAG{idor_n0_ownership_check_42}",
 "race":         "FLAG{race_c0ndition_double_spend_9f}",
 "logic":        "FLAG{negative_amount_steals_money_13}",
 "xss":          "FLAG{st0red_xss_cookie_theft_88}",
 "lfi":          "FLAG{path_traversal_file_leak_5d}",
 "cookie":       "FLAG{forged_session_admin_61}",
 "mass":         "FLAG{mass_assignment_role_27}",
 "debug":        "FLAG{debug_left_on_prod_34}",
 "backup":       "FLAG{backup_dump_exposed_b0}",
 "ssrf":         "FLAG{ssrf_internal_metadata_71}",
 "xxe":          "FLAG{xxe_external_entity_read_59}",
 "deserial":     "FLAG{pickle_rce_remember_me_e3}",
 "ssti":         "FLAG{ssti_jinja_nickname_a6}",
 "upload":       "FLAG{unrestricted_upload_traversal_d4}",
 "jwt":          "FLAG{jwt_weak_secret_forged_c1}",
 "reset":        "FLAG{predictable_reset_token_7c}",
}

def db():
    c = sqlite3.connect(DB, timeout=15, check_same_thread=False)
    c.row_factory = sqlite3.Row
    return c

def init():
    for d in ("statements", "secrets", "uploads", "internal"):
        os.makedirs(d, exist_ok=True)
    open("statements/jan.txt", "w").write("January statement: salary +50000, rent -15000")
    open("secrets/flag.txt", "w").write(FLAGS["lfi"])
    open("internal/metadata.txt", "w").write(f"internal-only credit bureau feed\n{FLAGS['ssrf']}")
    if os.path.exists(DB):
        os.remove(DB)
    c = db()
    c.executescript("""
    CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, pan TEXT, secret_note TEXT);
    CREATE TABLE accounts(id INTEGER PRIMARY KEY, user_id INT, balance REAL);
    CREATE TABLE redeemed(user_id INT, code TEXT);
    CREATE TABLE messages(id INTEGER PRIMARY KEY, author TEXT, body TEXT);
    CREATE TABLE reset_tokens(username TEXT, token TEXT, created REAL);
    """)
    c.execute("INSERT INTO users VALUES(1,'admin','Adm1n@2024','admin','ABCDE1234F',?)", (FLAGS["sqli_union"],))
    c.execute("INSERT INTO users VALUES(2,'rahul','rahul123','customer','PQRSX5678K',NULL)")
    c.execute("INSERT INTO users VALUES(3,'priya','priya123','customer','LMNOP9012Z',NULL)")
    c.executemany("INSERT INTO accounts VALUES(?,?,?)", [(1,1,9999999),(2,2,5000),(3,3,7500)])
    c.commit()

# ---------------------------------------------------------------- template
CSS = """<style>
:root{--bg:#f4f6f2;--ink:#12302f;--brass:#b3832f;--line:#cfd8cf;--bad:#a8321f}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,sans-serif}
header{background:var(--ink);color:#f4f6f2;padding:14px 5vw;display:flex;gap:20px;align-items:baseline;flex-wrap:wrap}
header b{font:700 24px Georgia,serif;margin-right:auto}header a{color:#e8d9b5;text-decoration:none;font-size:14px}
main{max-width:880px;margin:32px auto;padding:0 5vw}h1,h2{font-family:Georgia,serif}
.box{background:#fff;border:1px solid var(--line);border-left:4px solid var(--brass);padding:18px 22px;margin:0 0 20px}
input,textarea,select{width:100%;padding:10px;margin:4px 0 12px;border:1px solid var(--line);font:inherit}
button{background:var(--ink);color:#fff;border:0;padding:10px 20px;font:inherit;cursor:pointer}
button:focus-visible,a:focus-visible,input:focus-visible{outline:3px solid var(--brass)}
.err{color:var(--bad)}.big{font:700 38px Georgia,serif}.muted{color:#5a6b63;font-size:14px}
pre{white-space:pre-wrap;word-break:break-all;background:#f0efe8;padding:12px}
</style>"""
BASE = CSS + """<header><b>Ledgerline Bank</b><a href="/">Home</a><a href="/dashboard">Accounts</a>
<a href="/statement?file=jan.txt">Statements</a><a href="/support">Support</a><a href="/loan">Loan desk</a>
<a href="/profile">Profile</a><a href="/forgot">Forgot password</a><a href="/scoreboard">Flag board</a>
<a href="/logout">Log out</a></header><main>{{ body|safe }}</main>"""

def page(body, **kw):
    return render_template_string(BASE, body=render_template_string(body, **kw))

def user():
    c = request.cookies.get("session")
    if not c:
        return None
    try:  # VULN 8: session is an unsigned, client-editable "username:role" blob
        u, r = base64.b64decode(c).decode().split(":")
        return {"username": u, "role": r}
    except Exception:
        return None

def me_row(u):
    return db().execute(
        "SELECT u.id uid, a.id aid, a.balance FROM users u JOIN accounts a ON a.user_id=u.id WHERE u.username=?",
        (u["username"],)).fetchone()

# ---------------------------------------------------------------- core pages
@app.route("/")
def home():
    return page("""<h1>Banking that keeps its books open.</h1>
    <div class="box"><p>Home loans, personal loans and savings accounts.
    <a href="/login">Sign in</a> or <a href="/register">open an account</a>.</p>
    <p class="muted">Training lab -- this bank is deliberately insecure. 18 vulnerability
    classes are hidden across the site. No answers are shown when you trigger one;
    read the response carefully. See hints.md if you're stuck, and submit flags on the flag board.</p></div>""")

@app.route("/login", methods=["GET", "POST"])
def login():
    msg = ""
    if request.method == "POST":
        u, p = request.form["username"], request.form["password"]
        # VULN 1 + 2: string-built SQL -> auth bypass AND UNION extraction
        q = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
        try:
            row = db().execute(q).fetchone()
        except Exception as e:
            return page('<p class="err">Database error.</p><pre>{{q}}</pre><pre>{{e}}</pre>', q=q, e=str(e))  # VULN 9 (verbose errors)
        if row:
            r = make_response(redirect(request.args.get("next") or "/dashboard"))  # VULN 18: open redirect, no allow-list
            r.set_cookie("session", base64.b64encode(f"{row['username']}:{row['role']}".encode()).decode())
            return r
        msg = "Invalid credentials."
    return page("""<h1>Sign in</h1><div class="box"><form method="post">
    <label>Username<input name="username"></label><label>Password<input name="password" type="password"></label>
    <button>Sign in</button></form><p class="err">{{m}}</p></div>""", m=msg)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        role = request.form.get("role", "customer")  # VULN 9: mass assignment, client picks its own role
        c = db()
        cur = c.execute("INSERT INTO users(username,password,role,pan) VALUES(?,?,?,?)",
            (request.form["username"], request.form["password"], role, request.form.get("pan", "")))
        c.execute("INSERT INTO accounts(user_id,balance) VALUES(?,1000)", (cur.lastrowid,))
        c.commit()
        return page("<h1>Account opened</h1><p>Now <a href='/login'>sign in</a>.</p>")
    return page("""<h1>Open an account</h1><div class="box"><form method="post">
    <label>Username<input name="username"></label><label>Password<input name="password" type="password"></label>
    <label>PAN<input name="pan"></label>
    <label>Account type<select name="role"><option value="customer">Customer</option>
    <option value="staff">Staff</option></select></label><button>Open account</button></form></div>""")

@app.route("/dashboard")
def dashboard():
    u = user()
    if not u:
        return redirect("/login")
    m = me_row(u)
    return page("""<h1>Hello, {{u.username}}</h1>
    <div class="box"><div>Account #{{m.aid}}</div><div class="big">Rs. {{'%.2f'|format(m.balance)}}</div>
    <p class="muted">API: <a href="/api/accounts/{{m.aid}}">/api/accounts/{{m.aid}}</a></p></div>
    <div class="box"><h2>Transfer</h2><form method="post" action="/transfer"><label>To account #<input name="to"></label>
    <label>Amount<input name="amount"></label><button>Send</button></form></div>
    <div class="box"><h2>Promo code</h2><p>Code WELCOME100 gives Rs. 100, once per customer.</p>
    <form method="post" action="/redeem"><input type="hidden" name="code" value="WELCOME100"><button>Redeem</button></form></div>
    <div class="box"><h2>Remember this device</h2><form method="post" action="/remember"><button>Save device token</button></form></div>
    {% if u.role=='admin' %}<div class="box"><a href="/admin">Admin panel</a></div>{% endif %}""", u=u, m=m)

@app.route("/api/accounts/<int:aid>")
def api_account(aid):
    u = user()
    if not u:
        return jsonify(error="login required"), 401
    # VULN 3: IDOR -- any logged-in user can read any account by id, no ownership check
    r = db().execute(
        "SELECT a.id,a.balance,u.username,u.pan,u.secret_note FROM accounts a JOIN users u ON u.id=a.user_id WHERE a.id=?",
        (aid,)).fetchone()
    if not r:
        return jsonify(error="not found"), 404
    return jsonify(dict(r))

@app.route("/transfer", methods=["POST"])
def transfer():
    u = user()
    if not u:
        return redirect("/login")
    # VULN 5: no CSRF token on a state-changing POST; amount sign is never validated
    amt = float(request.form["amount"]); to = int(request.form["to"]); m = me_row(u)
    if amt > 0 and amt > m["balance"]:
        return page('<p class="err">Insufficient funds.</p>')
    c = db()
    c.execute("UPDATE accounts SET balance=balance-? WHERE id=?", (amt, m["aid"]))
    c.execute("UPDATE accounts SET balance=balance+? WHERE id=?", (amt, to))
    c.commit()
    return page("<h1>Transfer complete</h1><a href='/dashboard'>Back</a>")

@app.route("/redeem", methods=["POST"])
def redeem():
    u = user()
    if not u:
        return redirect("/login")
    m = me_row(u); c = db()
    # VULN 4: classic TOCTOU race condition -- check, sleep (simulated processing), then write
    if c.execute("SELECT 1 FROM redeemed WHERE user_id=? AND code=?", (m["uid"], "WELCOME100")).fetchone():
        return page('<p class="err">Code already used.</p>')
    time.sleep(0.4)
    c.execute("INSERT INTO redeemed VALUES(?,?)", (m["uid"], "WELCOME100"))
    c.execute("UPDATE accounts SET balance=balance+100 WHERE id=?", (m["aid"],))
    c.commit()
    return page("<h1>Rs. 100 added</h1><a href='/dashboard'>Back</a>")

@app.route("/remember", methods=["POST"])
def remember():
    u = user()
    if not u:
        return redirect("/login")
    # VULN 14: insecure deserialization -- trusts a pickle blob round-tripped through a cookie
    blob = base64.b64encode(pickle.dumps({"username": u["username"], "ts": time.time()})).decode()
    r = make_response(redirect("/dashboard"))
    r.set_cookie("remember_me", blob)
    return r

@app.route("/remember/check")
def remember_check():
    blob = request.cookies.get("remember_me")
    if not blob:
        return "No device token set.", 400
    data = pickle.loads(base64.b64decode(blob))  # VULN 14 continued: unpickling attacker-controlled data
    return jsonify(data)

@app.route("/support", methods=["GET", "POST"])
def support():
    u = user()
    if request.method == "POST":
        c = db()
        c.execute("INSERT INTO messages(author,body) VALUES(?,?)",
                  ((u or {"username": "guest"})["username"], request.form["body"]))
        c.commit()
    msgs = db().execute("SELECT * FROM messages ORDER BY id DESC").fetchall()
    # VULN 6: message body rendered with |safe -- stored XSS for every later visitor
    return page("""<h1>Support chat</h1><div class="box"><form method="post"><textarea name="body" rows="3"></textarea>
    <button>Send</button></form></div>{% for m in msgs %}<div class="box"><b>{{m.author}}</b><br>{{m.body|safe}}</div>{% endfor %}""",
        msgs=msgs)

@app.route("/statement")
def statement():
    f = request.args.get("file", "jan.txt")
    # VULN 7: path traversal -- filename concatenated with no sanitisation
    p = os.path.join("statements", f)
    if not os.path.exists(p):
        return "File not found", 404
    return open(p, errors="replace").read(), 200, {"Content-Type": "text/plain"}

@app.route("/admin")
def admin():
    u = user()
    if not u or u["role"] != "admin":
        return "Forbidden", 403
    rows = db().execute("SELECT id,username,password,pan,secret_note FROM users").fetchall()
    return page("<h1>Admin panel</h1>{% for r in rows %}<div class='box'>{{r.username}} / {{r.password}} / {{r.pan}}"
                "{% if r.secret_note %}<br><small>{{r.secret_note}}</small>{% endif %}</div>{% endfor %}", rows=rows)

@app.route("/robots.txt")
def robots():
    return "User-agent: *\nDisallow: /debug\nDisallow: /backup/\n", 200, {"Content-Type": "text/plain"}

@app.route("/debug")
def debug():
    # VULN 10: a debug/diagnostics endpoint left reachable in "production"
    return jsonify(env="production", secret_key="ledgerline-dev-key", jwt_secret=JWT_SECRET,
                    db_path=os.path.abspath(DB), note=FLAGS["debug"])

@app.route("/backup/db.sql")
def backup():
    # VULN 11: a database backup file sitting in a guessable, unauthenticated path
    rows = db().execute("SELECT username,password,role FROM users").fetchall()
    dump = "-- ledgerline backup --\n" + "\n".join(f"INSERT INTO users VALUES('{r['username']}','{r['password']}','{r['role']}');" for r in rows)
    return dump + f"\n-- {FLAGS['backup']}\n", 200, {"Content-Type": "text/plain"}

# ---------------------------------------------------------------- loan desk: SSRF
@app.route("/loan", methods=["GET", "POST"])
def loan():
    result = ""
    if request.method == "POST":
        src = request.form.get("source", "")
        try:
            # VULN 12: SSRF -- the server fetches a URL the user supplies, with no allow-list
            resp = requests.get(src, timeout=3)
            result = resp.text[:2000]
        except Exception as e:
            result = f"Could not reach credit source: {e}"
    return page("""<h1>Loan eligibility desk</h1><div class="box"><p>We check your credit score against
    the bureau feed you point us to (some partner banks run their own feed).</p>
    <form method="post"><label>Credit source URL<input name="source" placeholder="https://bureau.example/score?pan=..."></label>
    <button>Check eligibility</button></form>{% if result %}<pre>{{result}}</pre>{% endif %}</div>""", result=result)

@app.route("/internal/metadata")
def internal_metadata():
    # meant to be reachable only from inside the loan-desk service, never directly by a browser
    return open("internal/metadata.txt").read(), 200, {"Content-Type": "text/plain"}

# ---------------------------------------------------------------- statement import: XXE
@app.route("/statement/import", methods=["GET", "POST"])
def statement_import():
    out = ""
    if request.method == "POST":
        xml_data = request.form.get("xml", "")
        try:
            # VULN 13: XXE -- external entities resolved while parsing user-supplied XML
            parser = etree.XMLParser(resolve_entities=True, no_network=False)
            tree = etree.fromstring(xml_data.encode(), parser=parser)
            out = etree.tostring(tree, pretty_print=True).decode()
        except Exception as e:
            out = f"Parse error: {e}"
    return page("""<h1>Import a statement (XML)</h1><div class="box"><p>Paste an XML export from another bank.</p>
    <form method="post"><textarea name="xml" rows="6" placeholder="&lt;statement&gt;&lt;line&gt;...&lt;/line&gt;&lt;/statement&gt;"></textarea>
    <button>Import</button></form>{% if out %}<pre>{{out}}</pre>{% endif %}</div>""", out=out)

# ---------------------------------------------------------------- profile: SSTI + upload
@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = user()
    if not u:
        return redirect("/login")
    greeting = ""
    if request.method == "POST" and "nickname" in request.form:
        nick = request.form["nickname"]
        # VULN 15: server-side template injection -- nickname interpolated straight into a template string
        greeting = render_template_string("Welcome back, " + nick + "!")
    return page("""<h1>Profile</h1><div class="box"><form method="post"><label>Nickname<input name="nickname"></label>
    <button>Update greeting</button></form>{% if greeting %}<p>{{greeting|safe}}</p>{% endif %}</div>
    <div class="box"><h2>Avatar</h2><form method="post" action="/profile/upload" enctype="multipart/form-data">
    <input type="file" name="avatar"><button>Upload</button></form></div>""", greeting=greeting)

@app.route("/profile/upload", methods=["POST"])
def profile_upload():
    f = request.files.get("avatar")
    if not f or not f.filename:
        return page('<p class="err">No file chosen.</p>')
    # VULN 16: unrestricted upload -- no extension allow-list and no filename sanitising,
    # so the browser-supplied filename (which can contain "../") is trusted as-is
    dest = os.path.join(UPLOAD_DIR, f.filename)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    f.save(dest)
    return page('<p>Saved as {{n}}.</p><a href="/profile">Back</a>', n=f.filename)

@app.route("/uploads/<path:fname>")
def serve_upload(fname):
    return send_from_directory(UPLOAD_DIR, fname)

# ---------------------------------------------------------------- mobile API: weak JWT
@app.route("/api/token", methods=["POST"])
def api_token():
    u, p = request.form.get("username"), request.form.get("password")
    row = db().execute("SELECT * FROM users WHERE username=? AND password=?", (u, p)).fetchone()
    if not row:
        return jsonify(error="invalid credentials"), 401
    # VULN 17: signed with a short, guessable secret ("ledger123") -- also visible via /debug
    token = jwt.encode({"username": row["username"], "role": row["role"]}, JWT_SECRET, algorithm="HS256")
    return jsonify(token=token)

@app.route("/api/me")
def api_me():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="missing bearer token"), 401
    try:
        claims = jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
    except Exception as e:
        return jsonify(error=str(e)), 401
    out = dict(claims)
    if claims.get("role") == "admin":
        out["vault"] = FLAGS["jwt"]
    return jsonify(out)

# ---------------------------------------------------------------- forgot password: predictable token
@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    msg = ""
    if request.method == "POST":
        uname = request.form["username"]
        # VULN 18: reset token derived only from username + current minute -- trivially predictable
        minute = int(time.time() // 60)
        token = hashlib.md5(f"{uname}-{minute}".encode()).hexdigest()
        c = db(); c.execute("INSERT INTO reset_tokens VALUES(?,?,?)", (uname, token, time.time())); c.commit()
        msg = ("If that account exists, a reset link was sent. "
               "(This lab doesn't actually send email -- the link format is /reset/<token>.)")
    return page("""<h1>Forgot password</h1><div class="box"><form method="post">
    <label>Username<input name="username"></label><button>Send reset link</button></form><p>{{m}}</p></div>""", m=msg)

@app.route("/reset/<token>", methods=["GET", "POST"])
def reset(token):
    row = db().execute("SELECT * FROM reset_tokens WHERE token=? ORDER BY created DESC LIMIT 1", (token,)).fetchone()
    if not row:
        return "Invalid or expired token.", 404
    if request.method == "POST":
        c = db(); c.execute("UPDATE users SET password=? WHERE username=?", (request.form["password"], row["username"])); c.commit()
        return page("<h1>Password updated</h1><a href='/login'>Sign in</a>")
    return page("""<h1>Reset password for {{u}}</h1><div class="box"><form method="post">
    <label>New password<input name="password" type="password"></label><button>Reset</button></form></div>""", u=row["username"])

# ---------------------------------------------------------------- flag board (manual submission, no auto-reveal)
@app.route("/scoreboard", methods=["GET", "POST"])
def scoreboard():
    msg = ""
    c = db(); c.execute("CREATE TABLE IF NOT EXISTS captured(flag_key TEXT PRIMARY KEY)"); c.commit()
    if request.method == "POST":
        submitted = request.form["flag"].strip()
        match = [k for k, v in FLAGS.items() if v == submitted]
        if match:
            c.execute("INSERT OR IGNORE INTO captured VALUES(?)", (match[0],)); c.commit()
            msg = "Correct -- recorded on the board."
        else:
            msg = "Not a recognised flag."
    n = c.execute("SELECT COUNT(*) FROM captured").fetchone()[0]
    return page("""<h1>Flag board</h1><div class="box"><form method="post"><label>Submit a flag<input name="flag" placeholder="FLAG{...}"></label>
    <button>Check</button></form><p>{{m}}</p></div><p>{{n}} of 18 flags captured on this server.</p>""", m=msg, n=n)

@app.route("/logout")
def logout():
    r = make_response(redirect("/"))
    r.delete_cookie("session"); r.delete_cookie("remember_me")
    return r

# Run init() at import time too, so a production WSGI server (gunicorn) that imports
# this module without executing __main__ still gets the DB and sample files created.
# Use a SINGLE worker (SQLite + in-memory "captured" state don't like concurrent writers
# from separate processes) -- see Procfile / render notes in README.
init()

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    host = "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1"  # only bind wide when a host (Render) assigns a port
    app.run(host=host, port=port, threaded=True, debug=False)
