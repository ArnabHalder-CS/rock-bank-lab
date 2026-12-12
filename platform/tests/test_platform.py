"""
Security, workflow, and ProCyberLab 2.0 test suite for ROCK BANK LAB Platform.

Run with: python -m pytest -v tests/test_platform.py
"""
import os
import re
import sys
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
        assert conn.execute("SELECT role FROM platform_users WHERE username='instructor'").fetchone()[0] == "instructor"
        assert conn.execute("SELECT role FROM platform_users WHERE username='student.demo'").fetchone()[0] == "student"


def test_platform_persists_without_reset_and_resets_cleanly(pclient):
    c, app_mod = pclient
    tok = extract_csrf(c.get("/register").data)
    c.post("/register", data={
        "username": "persist_student",
        "full_name": "Persist Student",
        "email": "persist@example.edu",
        "password": "StrongPass@99",
        "csrf_token": tok,
    })
    app_mod.ensure_schema_and_seed()
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE username='persist_student'").fetchone() is not None

    app_mod.reset_platform_db()
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE username='persist_student'").fetchone() is None
        assert conn.execute("SELECT COUNT(*) FROM platform_users").fetchone()[0] == 2


def test_student_registration_forces_student_role_and_hashes_bcrypt(pclient):
    c, app_mod = pclient
    tok = extract_csrf(c.get("/register").data)
    r = c.post("/register", data={
        "username": "alice.sec",
        "full_name": "Alice <script>alert(1)</script>",
        "email": "alice@example.edu",
        "password": "AliceSecurePassword1!",
        "role": "instructor",
        "csrf_token": tok,
    })
    assert r.status_code == 302
    with closing(sqlite3.connect(app_mod.DB)) as conn:
        row = conn.execute("SELECT role, password_hash FROM platform_users WHERE username='alice.sec'").fetchone()
    assert row[0] == "student"
    assert row[1].startswith("$2b$") or row[1].startswith("$2a$")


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
        "csrf_token": tok,
    })
    r_login = login_student(c, "arnab.pro", "ArnabSecurePassword1!", app_mod)
    assert r_login.status_code == 302 and r_login.headers["Location"] == "/dashboard"

    dash = c.get("/dashboard").data.decode("utf-8")
    assert "Welcome Arnab" in dash
    assert "Lessons Viewed" in dash and "0 / 20" in dash
    assert "Homework Completed" in dash
    assert "Achievements Earned" in dash and "0 / 8" in dash
    assert "SOC Analyst" in dash
    assert "Junior Penetration Tester" in dash
    assert "Junior Defense Specialist" in dash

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
    assert "1 / 20" in dash2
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

    for obj in app_mod.OBJECTIVES:
        slug = obj["slug"]
        tok = extract_csrf(c.get(f"/labs/{slug}").data)
        c.post(f"/labs/{slug}/submit", data={"flag": app_mod.FLAGS[slug], "csrf_token": tok})

    r_cert = c.get("/certificate")
    assert r_cert.status_code == 200
    assert b"Certificate of Completion" in r_cert.data
    assert b"RBL-" in r_cert.data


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
    assert r_cb.status_code == 302 and r_cb.headers["Location"] == "/dashboard"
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


def test_student_blocked_from_all_instructor_routes(pclient):
    c, app_mod = pclient
    login_student(c, app_mod=app_mod)
    tok = extract_csrf(c.get("/dashboard").data)

    for path in ["/instructor", "/instructor/students", "/instructor/cohorts", "/instructor/labs", "/instructor/solutions", "/instructor/reports/export.csv"]:
        assert c.get(path).status_code == 403

    for post_path in ["/instructor/labs/sql_injection/toggle", "/instructor/reset-progress"]:
        assert c.post(post_path, data={"csrf_token": tok}).status_code == 403


def test_instructor_management_reports_and_non_destructive_reset(pclient):
    c, app_mod = pclient
    login_student(c, app_mod=app_mod)
    tok = extract_csrf(c.get("/labs/idor").data)
    c.post("/labs/idor/submit", data={"flag": app_mod.FLAGS["idor"], "csrf_token": tok})
    c.post("/logout", data={"csrf_token": extract_csrf(c.get("/dashboard").data)})

    r_inst = login_instructor(c, app_mod)
    assert r_inst.status_code == 302 and r_inst.headers["Location"] == "/instructor"
    assert app_mod.FLAGS["sql_injection"].encode() in c.get("/instructor/solutions").data

    csv_resp = c.get("/instructor/reports/export.csv")
    assert csv_resp.status_code == 200
    assert "DONE" in csv_resp.data.decode("utf-8")

    tok = extract_csrf(c.get("/instructor/students/2").data)
    c.post("/instructor/reset-progress", data={"scope": "student", "student_id": "2", "csrf_token": tok})

    with closing(sqlite3.connect(app_mod.DB)) as conn:
        assert conn.execute("SELECT 1 FROM platform_users WHERE id=2").fetchone() is not None
        assert conn.execute("SELECT COUNT(*) FROM student_completions WHERE user_id=2").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM submissions WHERE user_id=2 AND is_archived=1").fetchone()[0] >= 1
        assert conn.execute("SELECT COUNT(*) FROM reset_events WHERE target_user_id=2").fetchone()[0] == 1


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


def test_csv_export_neutralizes_formula_injection(pclient):
    c, app_mod = pclient
    tok = extract_csrf(c.get("/register").data)
    c.post("/register", data={
        "username": "formula.tester",
        "full_name": "=CMD|' /C calc'!A0",
        "email": "formula@rockbank.local",
        "password": "FormulaPassword@2026",
        "csrf_token": tok,
    })
    login_instructor(c, app_mod)
    csv_resp = c.get("/instructor/reports/export.csv")
    assert csv_resp.status_code == 200
    body = csv_resp.data.decode("utf-8")
    assert "'=CMD|' /C calc'!A0" in body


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
