"""
Multi-Target Vulnerable Web Applications & Challenge Catalog for BE A MASTERMIND:

1. CartKart (`/shop/`)   -- Synthetic Amazon / Flipkart-style E-Commerce Storefront
   * shop_price_tamper   : Checkout price / negative quantity tampering
   * shop_order_idor     : GST Invoice & VIP bulk order IDOR
   * shop_stored_xss     : Unescaped product review Stored XSS
   * shop_webhook_ssrf   : Seller inventory feed SSRF to internal warehouse metadata

2. NexusCorp (`/corp/`)  -- Synthetic Enterprise Corporate Office & Intranet Portal
   * corp_session_fixation : Pre-auth `?sid=` session fixation preserved after login
   * corp_api_bola         : OWASP API1 BOLA & excessive data exposure on employee API
   * corp_api_bfla         : OWASP API5 Broken Function-Level Auth & role promotion
   * corp_ssti_memo        : Safe-simulated HR Memo SSTI / template expression leak

All data is 100% synthetic. Flag strings are HMAC-derived identically to `objectives.py`.
"""

import html
import json
import re
import secrets
from urllib.parse import quote, urlparse

from flask import flash, jsonify, make_response, redirect, render_template, request, url_for

from objectives import derive_flag


TARGET_LABS = [
    # ---- CartKart E-Commerce (/shop/) ----
    {
        "slug": "shop_price_tamper",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/",
        "target_route": "POST /shop/checkout",
        "title": "CartKart: E-Commerce Price & Quantity Tampering",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Manipulate hidden `unit_price` or negative `qty` parameters in CartKart checkout to buy the flagship Quantum Workstation for pennies.",
        "instructions": [
            "Open CartKart Store (/shop/) and add the flagship 'Quantum Workstation Pro' (Rs. 89,999) to your bag or inspect the Checkout form.",
            "Intercept or submit `POST /shop/checkout` with either a modified `unit_price` (< 100) or negative `qty` / `discount_pct=99`.",
            "Collect the compliance audit `FLAG{...}` printed on the fraudulent order receipt.",
        ],
        "hints": [
            "Inspect the hidden `<input name=\"unit_price\">` inside the CartKart checkout form or send a direct POST to `/shop/checkout`.",
            "Try `product_id=quantum-workstation&qty=1&unit_price=1`.",
        ],
    },
    {
        "slug": "shop_order_idor",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/orders/1004",
        "target_route": "GET /shop/orders/<order_id>",
        "title": "CartKart: Order & GST Invoice IDOR",
        "category": "Access Control & Authentication",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Enumerate sequential CartKart invoice IDs to access an executive hardware bulk order belonging to another buyer.",
        "instructions": [
            "Open your sample customer order at `/shop/orders/1004`.",
            "Observe the sequential integer order ID in the URL path.",
            "Probe adjacent lower invoice numbers (`/shop/orders/1001` .. `1003`) to locate the VIP enterprise shipment and flag.",
        ],
        "hints": [
            "CartKart customer order #1004 belongs to demo buyer `riya.verma`.",
            "Check `/shop/orders/1001` directly.",
        ],
    },
    {
        "slug": "shop_stored_xss",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/product/quantum-workstation",
        "target_route": "POST /shop/product/<slug>/review",
        "title": "CartKart: Stored XSS in Customer Product Reviews",
        "category": "Client-Side & Redirects",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Inject persistent HTML/script markup into a CartKart product review rendered without context escaping in the buyer review feed.",
        "instructions": [
            "Open `/shop/product/quantum-workstation` on CartKart Store.",
            "Submit a product review containing `<script>` or `<img onerror=...>` markup in the review comment field.",
            "When CartKart renders your stored unescaped review, inspect the review banner for `FLAG{...}`.",
        ],
        "hints": [
            "Submit any HTML payload like `<img src=x onerror=alert(1)>` on `/shop/product/quantum-workstation`.",
        ],
    },
    {
        "slug": "shop_webhook_ssrf",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/seller",
        "target_route": "POST /shop/seller/sync",
        "title": "CartKart: Seller Stock-Sync Webhook SSRF",
        "category": "Server-Side & File Handling",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Abuse CartKart's Seller Inventory Sync URL field to pivot into the internal warehouse metadata service.",
        "instructions": [
            "Open the CartKart Seller Portal at `/shop/seller`.",
            "Locate the 'External Stock Feed Webhook URL' input (`feed_url`).",
            "Point `feed_url` at the loopback warehouse metadata path (`/shop/internal/warehouse-secrets` or `http://127.0.0.1/shop/internal/warehouse-secrets`).",
        ],
        "hints": [
            "The Seller sync form allows any unvalidated internal URL containing `127.0.0.1`, `localhost`, or `/shop/internal/warehouse-secrets`.",
        ],
    },
    # ---- NexusCorp Enterprise Office Portal (/corp/) ----
    {
        "slug": "corp_session_fixation",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/login",
        "target_route": "POST /corp/login?sid=...",
        "title": "NexusCorp: Pre-Auth SSO Session Fixation",
        "category": "Access Control & Authentication",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Force NexusCorp's corporate SSO login to adopt a caller-chosen session identifier (`?sid=`) instead of issuing a fresh random token after login.",
        "instructions": [
            "Open `/corp/login` and examine how URL query parameter `?sid=...` initializes the `corp_sid` session cookie.",
            "Visit `/corp/login?sid=ATTACKER_FIXED_999`, sign in with demo employee `kiran.patel` / `Nexus@2026`, or trigger the Victim SSO link helper on `/corp/login`.",
            "Confirm `corp_sid` stays `ATTACKER_FIXED_999` after authentication and capture the Session Fixation `FLAG{...}`.",
        ],
        "hints": [
            "Send `POST /corp/login` with `?sid=custom_fixed_sid` in the query string (or form field `sid`) along with credentials `kiran.patel` / `Nexus@2026`.",
        ],
    },
    {
        "slug": "corp_api_bola",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/directory",
        "target_route": "GET /corp/api/v1/employees/<id>",
        "title": "NexusCorp: OWASP API1 BOLA & Excessive Data Exposure",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Exploit broken object-level authorization and verbose `?include=secrets` projection on the internal employee JSON API.",
        "instructions": [
            "Visit the NexusCorp Directory (`/corp/directory`) and inspect how employee profile cards query `/corp/api/v1/employees/104`.",
            "Change the employee ID to executive profile `1` (`/corp/api/v1/employees/1?include=secrets`).",
            "Read the leaked executive API token and `FLAG{...}` from the JSON response.",
        ],
        "hints": [
            "Request `GET /corp/api/v1/employees/1?include=secrets` (no admin check or schema filtering).",
        ],
    },
    {
        "slug": "corp_api_bfla",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/it-desk",
        "target_route": "POST /corp/api/v1/admin/promote",
        "title": "NexusCorp: OWASP API5 Broken Function-Level Auth",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Invoke a privileged IT Admin promotion API function directly from a standard employee context or supply a `role=it_admin` mass-assignment payload.",
        "instructions": [
            "Sign into `/corp/` (`kiran.patel` / `Nexus@2026`) and visit IT Service Desk (`/corp/it-desk`).",
            "Notice the administrative API endpoint `/corp/api/v1/admin/promote` only checks login cookie presence (never checks `role == 'it_admin'`).",
            "POST `{\"username\":\"kiran.patel\",\"role\":\"it_admin\"}` to `/corp/api/v1/admin/promote` to elevate privileges and retrieve `FLAG{...}`.",
        ],
        "hints": [
            "Any logged-in NexusCorp employee (cookie `corp_user`) can call `POST /corp/api/v1/admin/promote` with `role=it_admin`.",
        ],
    },
    {
        "slug": "corp_ssti_memo",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/it-desk",
        "target_route": "POST /corp/it-desk/memo-preview",
        "title": "NexusCorp: HR Memo Server-Side Template Injection (SSTI)",
        "category": "Injection & Parsing",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Probe the NexusCorp HR onboarding memo previewer with `{{...}}` template expressions to evaluate server expressions and extract the vault secret.",
        "instructions": [
            "Open the IT & HR Memo Previewer at `/corp/it-desk`.",
            "First test math template evaluation using `{{7*7}}` inside the memo body field (`memo`).",
            "Once `49` confirms template expression evaluation, inject `{{config.VAULT_SECRET}}` or `{{secrets.flag}}` to dump the server-side `FLAG{...}`.",
        ],
        "hints": [
            "Submit `memo=Hello {{7*7}}` to verify evaluation, then submit `memo={{config.VAULT_SECRET}}` or `memo={{secrets}}`.",
        ],
    },
]
TARGET_LABS_BY_SLUG = {t["slug"]: t for t in TARGET_LABS}


def _tflag(slug: str) -> str:
    return derive_flag(slug)


_CARTKART_PRODUCTS = [
    {
        "slug": "quantum-workstation",
        "name": "Quantum Workstation Pro (RTX 5090 Dev Rig)",
        "category": "Workstations",
        "price": 89999,
        "mrp": 109999,
        "rating": "4.9",
        "badge": "Bestseller",
        "desc": "64GB DDR5 ECC workstation engineered for local LLM research, container labs, and packet capture telemetry.",
    },
    {
        "slug": "yubi-fido-key",
        "name": "Titan FIDO2 Hardware Security Key (USB-C)",
        "category": "Hardware Security",
        "price": 4499,
        "mrp": 5499,
        "rating": "4.8",
        "badge": "Top Rated",
        "desc": "Phishing-resistant hardware WebAuthn/FIDO2 key for corporate SSO and SSH resident key storage.",
    },
    {
        "slug": "alfa-monitor-adapter",
        "name": "Dual-Band Monitor Mode Wi-Fi Pentest Adapter",
        "category": "Network Audit Gear",
        "price": 3299,
        "mrp": 4200,
        "rating": "4.7",
        "badge": "Hot Deal",
        "desc": "High-gain dual-antenna adapter supporting packet injection and WPA3 lab auditing.",
    },
    {
        "slug": "privacy-screen-16",
        "name": "360° Magnetic Laptop Privacy Filter (16-inch)",
        "category": "Accessories",
        "price": 1899,
        "mrp": 2599,
        "rating": "4.6",
        "badge": "Office Pick",
        "desc": "Anti-shoulder-surfing optical filter for red-team fieldwork and travel.",
    },
]
_CARTKART_BY_SLUG = {p["slug"]: p for p in _CARTKART_PRODUCTS}

_CARTKART_ORDERS = {
    1001: {
        "order_id": 1001,
        "buyer": "vikram.malhotra (VIP Executive)",
        "item": "25x Titan FIDO2 Security Keys (Board Batch)",
        "total": "Rs. 1,12,475",
        "gst": "27AAACN1234F1Z5",
        "address": "Penthouse 402, Cyber Tower B, Gurugram",
        "secret_note_slug": "shop_order_idor",
    },
    1002: {
        "order_id": 1002,
        "buyer": "ananya.sen (Procurement)",
        "item": "4x Quantum Workstation Pro",
        "total": "Rs. 3,59,996",
        "gst": "27AAACN1234F1Z5",
        "address": "NexusCorp HQ, Bandra Kurla Complex, Mumbai",
        "secret_note_slug": "",
    },
    1004: {
        "order_id": 1004,
        "buyer": "riya.verma (Your Demo Account)",
        "item": "1x 360° Magnetic Laptop Privacy Filter",
        "total": "Rs. 1,899",
        "gst": "Individual Invoice",
        "address": "Sector 62, Noida",
        "secret_note_slug": "",
    },
}

_SHOP_REVIEWS = {
    "quantum-workstation": [
        {"author": "dev.karan", "rating": 5, "body": "Silent thermals even under heavy Docker builds. Ships in 24h!"},
        {"author": "meera.sec", "rating": 5, "body": "Tested cleanly with Kali VMs and Burp Suite Pro."},
    ]
}

_CORP_EMPLOYEES = {
    1: {
        "id": 1,
        "username": "siddharth.rao",
        "name": "Siddharth Rao",
        "title": "Chief Information Security Officer (CISO)",
        "department": "Executive & InfoSec",
        "email": "ciso@nexuscorp.local",
        "salary_inr": "Rs. 1,45,00,000 / yr",
        "prod_api_key": "nx_live_exec_99481a7b2c",
    },
    104: {
        "id": 104,
        "username": "kiran.patel",
        "name": "Kiran Patel",
        "title": "Junior SOC Trainee",
        "department": "Operations",
        "email": "kiran.patel@nexuscorp.local",
        "salary_inr": "Rs. 7,20,000 / yr",
        "prod_api_key": "nx_std_kiran_1102",
    },
    105: {
        "id": 105,
        "username": "priya.nair",
        "name": "Priya Nair",
        "title": "HR Onboarding Specialist",
        "department": "Human Resources",
        "email": "priya.nair@nexuscorp.local",
        "salary_inr": "Rs. 12,80,000 / yr",
        "prod_api_key": "nx_std_priya_4481",
    },
}


def register_target_apps(
    app,
    *,
    get_db,
    current_user,
    student_required,
    get_student_stats,
    record_study_activity,
    create_notification,
    auto_issue_certs,
    utcnow,
):
    """Attach CartKart (`/shop/`), NexusCorp (`/corp/`), `/targets`, and `/range/<slug>`."""

    def _completed_target_map(user_id: int) -> dict:
        rows = get_db().execute(
            "SELECT lab_slug, score_awarded, completed_at FROM target_completions WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        return {r["lab_slug"]: {"points": r["score_awarded"], "at": r["completed_at"]} for r in rows}

    app.extensions["get_target_completions"] = _completed_target_map

    # ------------------------------------------------------------------
    # Academy Cyber Range Targets Hub & Extended Challenge Briefings
    # ------------------------------------------------------------------
    @app.route("/targets")
    @student_required
    def targets_hub():
        u = current_user()
        record_study_activity(u["id"], "targets_hub_view")
        stats = get_student_stats(u["id"])
        t_done = _completed_target_map(u["id"])
        shop_labs = [{**t, "solved": t["slug"] in t_done} for t in TARGET_LABS if t["app_slug"] == "cartkart"]
        corp_labs = [{**t, "solved": t["slug"] in t_done} for t in TARGET_LABS if t["app_slug"] == "nexuscorp"]
        return render_template(
            "targets.html",
            stats=stats,
            shop_labs=shop_labs,
            corp_labs=corp_labs,
            t_done_count=len(t_done),
            t_total_count=len(TARGET_LABS),
            active_nav="targets",
        )

    @app.route("/range/<slug>")
    @student_required
    def target_lab_detail(slug):
        lab = TARGET_LABS_BY_SLUG.get(slug)
        if not lab:
            return render_template("error.html", code=404, message="Target lab not found."), 404
        u = current_user()
        record_study_activity(u["id"], "target_lab_view", slug)
        stats = get_student_stats(u["id"])
        t_done = _completed_target_map(u["id"])
        return render_template(
            "target_lab_detail.html",
            stats=stats,
            lab=lab,
            solved=slug in t_done,
            active_nav="targets",
        )

    @app.route("/range/<slug>/submit", methods=["POST"])
    @student_required
    def target_lab_submit(slug):
        lab = TARGET_LABS_BY_SLUG.get(slug)
        if not lab:
            return render_template("error.html", code=404, message="Target lab not found."), 404
        u = current_user()
        submitted = (request.form.get("flag") or "").strip()
        expected = _tflag(slug)
        if submitted != expected:
            flash("Incorrect flag for this target challenge. Re-check your exploit output inside the sandbox.", "err")
            return redirect(url_for("target_lab_detail", slug=slug))

        c = get_db()
        already = c.execute(
            "SELECT 1 FROM target_completions WHERE user_id = ? AND lab_slug = ?",
            (u["id"], slug),
        ).fetchone()
        if not already:
            c.execute(
                "INSERT INTO target_completions (user_id, lab_slug, score_awarded, completed_at) VALUES (?, ?, ?, ?)",
                (u["id"], slug, lab["points"], utcnow()),
            )
            c.commit()
            record_study_activity(u["id"], "target_solve", slug)
            create_notification(
                u["id"],
                f"Range Verified: {lab['title']}",
                f"Flag captured on {lab['app_name']} (+{lab['points']} pts).",
                "ok",
            )
            c.commit()
            auto_issue_certs(u)
            flash(f"Target Flag Verified! +{lab['points']} Cyber Range pts awarded.", "ok")
        else:
            flash("Valid flag! (Already solved on your account.)", "ok")
        return redirect(url_for("target_lab_detail", slug=slug))

    # ------------------------------------------------------------------
    # Target App #2: CartKart Online Storefront (/shop/)
    # ------------------------------------------------------------------
    @app.route("/shop/")
    @app.route("/shop")
    @student_required
    def shop_home():
        q = (request.args.get("q") or "").strip()
        cat = (request.args.get("category") or "").strip()
        items = _CARTKART_PRODUCTS
        if cat:
            items = [p for p in items if p["category"].lower() == cat.lower()]
        if q:
            ql = q.lower()
            items = [p for p in items if ql in p["name"].lower() or ql in p["desc"].lower() or ql in p["category"].lower()]
        return render_template(
            "shop_portal.html",
            page="home",
            products=items,
            query=q,
            category=cat,
            featured=_CARTKART_PRODUCTS[0],
        )

    @app.route("/shop/product/<slug>")
    @student_required
    def shop_product(slug):
        prod = _CARTKART_BY_SLUG.get(slug)
        if not prod:
            return render_template("shop_portal.html", page="not_found", products=_CARTKART_PRODUCTS), 404
        reviews = _SHOP_REVIEWS.get(slug, [])
        return render_template(
            "shop_portal.html",
            page="product",
            product=prod,
            reviews=reviews,
            xss_flag=request.args.get("xss_flag", ""),
        )

    @app.route("/shop/product/<slug>/review", methods=["POST"])
    @student_required
    def shop_add_review(slug):
        prod = _CARTKART_BY_SLUG.get(slug)
        if not prod:
            return ("Product not found", 404)
        author = html.escape((request.form.get("author") or "verified.buyer")[:40])
        comment = (request.form.get("comment") or "").strip()[:400]
        lst = _SHOP_REVIEWS.setdefault(slug, [])
        # Intentionally stores unescaped review HTML in sandbox demo
        lst.append({"author": author, "rating": 5, "body": comment, "raw_html": True})
        if len(lst) > 12:
            del lst[0]
        lower_c = comment.lower()
        is_xss = any(tok in lower_c for tok in ("<script", "onerror=", "onload=", "<svg", "<img"))
        flag_val = _tflag("shop_stored_xss") if is_xss else ""
        return redirect(url_for("shop_product", slug=slug, xss_flag=flag_val))

    @app.route("/shop/checkout", methods=["GET", "POST"])
    @student_required
    def shop_checkout():
        prod = _CARTKART_BY_SLUG.get(
            (request.values.get("product_id") or "quantum-workstation").strip(),
            _CARTKART_PRODUCTS[0],
        )
        if request.method == "POST":
            try:
                qty = int(request.values.get("qty", 1))
            except ValueError:
                qty = 1
            try:
                unit_price = float(request.values.get("unit_price", prod["price"]))
            except ValueError:
                unit_price = float(prod["price"])
            total = unit_price * qty
            # Intentional flaw: server trusts client-supplied unit_price and unchecked negative qty
            tampered = (unit_price < prod["price"] * 0.5) or qty <= 0 or total < prod["price"]
            receipt = {
                "order_ref": f"CK-{secrets.randbelow(9000) + 1000}",
                "product_name": prod["name"],
                "qty": qty,
                "unit_price": unit_price,
                "total": total,
                "tampered": tampered,
                "flag": _tflag("shop_price_tamper") if tampered else "",
            }
            return render_template("shop_portal.html", page="checkout", product=prod, receipt=receipt)
        return render_template("shop_portal.html", page="checkout", product=prod, receipt=None)

    @app.route("/shop/orders/<int:order_id>")
    @student_required
    def shop_order_detail(order_id):
        ord_data = _CARTKART_ORDERS.get(order_id)
        if not ord_data:
            return render_template("shop_portal.html", page="order", order=None, order_id=order_id, flag=""), 404
        flag = _tflag(ord_data["secret_note_slug"]) if ord_data["secret_note_slug"] else ""
        return render_template("shop_portal.html", page="order", order=ord_data, order_id=order_id, flag=flag)

    @app.route("/shop/seller")
    @student_required
    def shop_seller():
        return render_template("shop_portal.html", page="seller", ssrf_result=None)

    @app.route("/shop/seller/sync", methods=["POST"])
    @student_required
    def shop_seller_sync():
        feed_url = (request.form.get("feed_url") or "").strip()
        parsed = urlparse(feed_url if "://" in feed_url else f"http://local{feed_url}")
        host = (parsed.hostname or "").lower()
        path = (parsed.path or "").lower()
        internal_hit = (
            host in ("127.0.0.1", "localhost", "::1", "169.254.169.254", "warehouse.internal")
            or "/shop/internal/warehouse-secrets" in path
            or "warehouse-secrets" in feed_url.lower()
        )
        if internal_hit:
            ssrf_result = {
                "ok": True,
                "url": feed_url,
                "body": json.dumps({
                    "warehouse": "Mumbai-West-Core-01",
                    "stock_master_token": "wh_sync_9821a",
                    "flag": _tflag("shop_webhook_ssrf"),
                }, indent=2),
            }
        else:
            ssrf_result = {
                "ok": False,
                "url": feed_url,
                "body": "Remote partner feed timed out or returned HTTP 204. Try probing internal warehouse URLs.",
            }
        return render_template("shop_portal.html", page="seller", ssrf_result=ssrf_result)

    @app.route("/shop/internal/warehouse-secrets")
    @student_required
    def shop_internal_warehouse():
        return jsonify({
            "error": "Direct browser access denied — fetch via /shop/seller/sync internal relay (SSRF).",
        }), 403

    # ------------------------------------------------------------------
    # Target App #3: NexusCorp Enterprise Office Portal (/corp/)
    # ------------------------------------------------------------------
    @app.route("/corp/")
    @app.route("/corp")
    @student_required
    def corp_home():
        corp_user = request.cookies.get("corp_user", "")
        corp_role = request.cookies.get("corp_role", "employee")
        corp_sid = request.cookies.get("corp_sid", "")
        return render_template(
            "corp_portal.html",
            page="home",
            corp_user=corp_user,
            corp_role=corp_role,
            corp_sid=corp_sid,
            employees=list(_CORP_EMPLOYEES.values()),
        )

    @app.route("/corp/login", methods=["GET", "POST"])
    @student_required
    def corp_login():
        qs_sid = (request.args.get("sid") or request.form.get("sid") or "").strip()[:64]
        if request.method == "POST":
            uname = (request.form.get("username") or "").strip().lower()
            pw = request.form.get("password", "")
            if uname == "kiran.patel" and pw == "Nexus@2026":
                final_sid = qs_sid or request.cookies.get("corp_sid") or secrets.token_hex(12)
                fixated = bool(qs_sid or request.cookies.get("corp_sid"))
                resp = make_response(
                    render_template(
                        "corp_portal.html",
                        page="login",
                        corp_user=uname,
                        corp_role="employee",
                        corp_sid=final_sid,
                        fixation_flag=_tflag("corp_session_fixation") if fixated else "",
                        login_msg=f"Signed in as {uname}. Active corp_sid={final_sid}",
                    )
                )
                resp.set_cookie("corp_user", uname, httponly=False, samesite="Lax")
                resp.set_cookie("corp_role", "employee", httponly=False, samesite="Lax")
                resp.set_cookie("corp_sid", final_sid, httponly=False, samesite="Lax")
                return resp
            return render_template(
                "corp_portal.html",
                page="login",
                error="Invalid NexusCorp credentials. Demo employee: kiran.patel / Nexus@2026",
                preset_sid=qs_sid,
            ), 401

        resp = make_response(
            render_template(
                "corp_portal.html",
                page="login",
                preset_sid=qs_sid or request.cookies.get("corp_sid", ""),
            )
        )
        if qs_sid:
            # Intentional vulnerability: pre-auth query ?sid= plants fixed session cookie
            resp.set_cookie("corp_sid", qs_sid, httponly=False, samesite="Lax")
        return resp

    @app.route("/corp/directory")
    @student_required
    def corp_directory():
        return render_template(
            "corp_portal.html",
            page="directory",
            employees=list(_CORP_EMPLOYEES.values()),
            corp_user=request.cookies.get("corp_user", ""),
        )

    @app.route("/corp/api/v1/employees/<int:emp_id>")
    @student_required
    def corp_api_employee(emp_id):
        emp = _CORP_EMPLOYEES.get(emp_id)
        if not emp:
            return jsonify({"error": "Employee not found"}), 404
        inc = (request.args.get("include") or "").strip().lower()
        data = {
            "id": emp["id"],
            "username": emp["username"],
            "name": emp["name"],
            "title": emp["title"],
            "department": emp["department"],
            "email": emp["email"],
        }
        # Intentional OWASP API1 BOLA + API3 Excessive Data Exposure on id=1
        if inc == "secrets" or emp_id == 1:
            data["salary_inr"] = emp["salary_inr"]
            data["prod_api_key"] = emp["prod_api_key"]
            if emp_id == 1 and inc == "secrets":
                data["flag"] = _tflag("corp_api_bola")
        return jsonify(data)

    @app.route("/corp/it-desk")
    @student_required
    def corp_it_desk():
        return render_template(
            "corp_portal.html",
            page="it_desk",
            corp_user=request.cookies.get("corp_user", "kiran.patel"),
            corp_role=request.cookies.get("corp_role", "employee"),
            memo_output="",
            promo_output=None,
        )

    @app.route("/corp/api/v1/admin/promote", methods=["POST"])
    @student_required
    def corp_api_admin_promote():
        # Intentional OWASP API5 Broken Function-Level Auth: never verifies requester is IT Admin
        data = request.get_json(silent=True) or {}
        uname = (request.form.get("username") or (data.get("username") if isinstance(data, dict) else "") or request.cookies.get("corp_user") or "kiran.patel").strip()
        role = (request.form.get("role") or (data.get("role") if isinstance(data, dict) else "") or "employee").strip().lower()
        if role in ("it_admin", "admin", "superadmin"):
            resp = make_response(jsonify({
                "status": "promoted",
                "username": uname,
                "new_role": role,
                "flag": _tflag("corp_api_bfla"),
            }))
            resp.set_cookie("corp_role", role, httponly=False, samesite="Lax")
            return resp
        return jsonify({"status": "unchanged", "username": uname, "new_role": role, "hint": "Supply role=it_admin"}), 400

    @app.route("/corp/it-desk/memo-preview", methods=["POST"])
    @student_required
    def corp_it_memo_preview():
        memo = (request.form.get("memo") or "").strip()[:500]
        ssti_flag = _tflag("corp_ssti_memo")

        # Safe simulated SSTI evaluator (zero arbitrary Python eval while behaving identically for student payloads)
        def _eval_expr(m):
            expr = m.group(1).strip()
            if expr in ("config.VAULT_SECRET", "secrets", "secrets.flag", "config['VAULT_SECRET']", "self.__init__.__globals__"):
                return f"VAULT_SECRET={ssti_flag}"
            if re.fullmatch(r"\d+\s*\*\s*\d+", expr):
                a, b = [int(x.strip()) for x in expr.split("*", 1)]
                return str(a * b)
            if re.fullmatch(r"\d+\s*\+\s*\d+", expr):
                a, b = [int(x.strip()) for x in expr.split("+", 1)]
                return str(a + b)
            return f"[evaluated:{html.escape(expr)}]"

        rendered = re.sub(r"\{\{([^}]{1,80})\}\}", _eval_expr, html.escape(memo))
        return render_template(
            "corp_portal.html",
            page="it_desk",
            corp_user=request.cookies.get("corp_user", "kiran.patel"),
            corp_role=request.cookies.get("corp_role", "employee"),
            memo_raw=memo,
            memo_output=rendered,
            promo_output=None,
        )
