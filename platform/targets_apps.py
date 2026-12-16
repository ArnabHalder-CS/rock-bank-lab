"""
Multi-Target Vulnerable Web Applications & Zero-Overlap Challenge Catalog:

1. CartKart (`/shop/`)   -- 8 Unique E-Commerce Vulnerabilities (no overlap with ROCK Bank or NexusCorp)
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
    # CartKart Online Storefront (/shop/) -- 8 Unique E-Commerce Labs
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
        "summary": "Manipulate hidden `unit_price` or negative `qty` parameters in CartKart checkout to buy the flagship Quantum Workstation for pennies.",
        "instructions": [
            "Open CartKart Checkout (/shop/checkout).",
            "Modify `unit_price` (< 50% MRP) or submit negative `qty` on `POST /shop/checkout`.",
            "Capture the evidence `FLAG{...}` from the tampered receipt.",
        ],
        "hints": ["Try POST /shop/checkout with product_id=quantum-workstation&qty=1&unit_price=1."],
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
        "summary": "Exploit CartKart's promo engine accepting repeated coupon codes (`SAVE50,SAVE50,SAVE50`) or bypass single-use tracking to drop cart total <= Rs. 0.",
        "instructions": [
            "Open `/shop/coupon` and inspect the coupon applicator.",
            "Apply comma-separated duplicate coupons (e.g. `SAVE25,SAVE25,SAVE25,SAVE25`) or `stack=1` in POST `/shop/coupon/apply` to reduce total to Rs. 0 or below.",
            "Collect `FLAG{...}` from the discounted response.",
        ],
        "hints": ["Submit `code=SAVE25,SAVE25,SAVE25,SAVE25` to stack 100%+ discount."],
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
        "summary": "Run GraphQL `__schema` introspection on `/shop/graphql` to discover an undocumented admin mutation (`claimVendorRebate`), then invoke it.",
        "instructions": [
            "Open `/shop/graphql-console` or send JSON `{ \"query\": \"{ __schema { types { name } } }\" }` to `POST /shop/graphql`.",
            "Identify the hidden mutation exposed in the schema output.",
            "Execute `mutation { claimVendorRebate }` to capture the flag.",
        ],
        "hints": ["First query `__schema`, then send `mutation { claimVendorRebate }` to `/shop/graphql`."],
    },
    {
        "slug": "shop_nosql_search",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/flash-vault",
        "target_route": "POST /shop/flash-search",
        "title": "CartKart 04: NoSQL `$ne` / `$regex` Operator Injection",
        "category": "NoSQL Injection",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Bypass the private VIP Flash-Sale clearance lookup by passing Mongo-style `$ne` / `$gt` JSON operators into `POST /shop/flash-search`.",
        "instructions": [
            "Open `/shop/flash-vault` and test normal VIP PIN codes.",
            "Send JSON `{\"vip_pin\": {\"$ne\": \"invalid\"}}` to `POST /shop/flash-search`.",
            "Inspect the unlocked VIP clearance ledger for `FLAG{...}`.",
        ],
        "hints": ["Any JSON object containing `$ne`, `$gt`, or `$regex` operator matches the admin vault record."],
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
        "summary": "Pollute shared checkout defaults by injecting `__proto__` or `constructor.prototype` keys inside the UI theme preferences JSON merge endpoint.",
        "instructions": [
            "Open `/shop/prefs` and inspect the deep-merge user settings endpoint.",
            "POST `{\"__proto__\": {\"vipShippingFree\": true, \"isAdmin\": true}}` to `/shop/prefs/merge`.",
            "Extract the escalated capability `FLAG{...}` from the JSON merge confirmation.",
        ],
        "hints": ["Include `\"__proto__\"` or `\"constructor\"` key setting `isAdmin` or `admin` to `true`."],
    },
    {
        "slug": "shop_cache_poison",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/promo-banner",
        "target_route": "GET /shop/promo-banner",
        "title": "CartKart 06: Web Cache Poisoning via `X-Forwarded-Host`",
        "category": "Web Cache Poisoning",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Exploit an unkeyed `X-Forwarded-Host` header reflected into CartKart's CDN script loader URL on `/shop/promo-banner`.",
        "instructions": [
            "Request `GET /shop/promo-banner?cb=test1` with header `X-Forwarded-Host: attacker-cdn.example`.",
            "Confirm the cached promo loader reflects your injected CDN host (`X-Cache: HIT/POISONED`).",
            "Read the cache poisoning confirmation `FLAG{...}` returned in the response.",
        ],
        "hints": ["Send header `X-Forwarded-Host: evil.cdn` to `GET /shop/promo-banner`."],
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
        "summary": "Verify that `/shop/api/wallet-token` blindly mirrors untrusted third-party `Origin` headers alongside `Access-Control-Allow-Credentials: true`.",
        "instructions": [
            "Query `GET /shop/api/wallet-token` with an external header `Origin: https://evil-shop.test`.",
            "Inspect response headers `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials`.",
            "Collect `FLAG{...}` exposed when an arbitrary cross-origin request is permitted with credentials.",
        ],
        "hints": ["Send `Origin: https://evil.test` in GET `/shop/api/wallet-token`."],
    },
    {
        "slug": "shop_crlf_voucher",
        "app_slug": "cartkart",
        "app_name": "CartKart Store",
        "launch_path": "/shop/voucher-ui",
        "target_route": "GET /shop/voucher?note=...",
        "title": "CartKart 08: CRLF Injection on Gift Voucher Download",
        "category": "HTTP Response Splitting",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Inject `%0d%0aSet-Cookie:` or `%0d%0aX-Injected:` CRLF sequences into the `/shop/voucher?note=` header generator.",
        "instructions": [
            "Open `/shop/voucher-ui` and observe the Gift Note download link `/shop/voucher?note=HappyBirthday`.",
            "Append URL-encoded CR/LF (`%0d%0aSet-Cookie:pwn=1` or `%0aX-Split:yes`) into `?note=`.",
            "Retrieve `FLAG{...}` from the header-splitting detection response.",
        ],
        "hints": ["Include `\\r`, `\\n`, `%0d`, or `%0a` followed by `Set-Cookie:` or `X-` in `?note=`."],
    },

    # =========================================================================
    # NexusCorp Enterprise Office Portal (/corp/) -- 20 Unique Labs
    # =========================================================================
    {
        "slug": "corp_session_fixation",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/login",
        "target_route": "POST /corp/login?sid=...",
        "title": "NexusCorp 01: Pre-Auth SSO Session Fixation",
        "category": "Authentication & SSO",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Force NexusCorp SSO to reuse an attacker-chosen `?sid=` session cookie across login without rotation.",
        "instructions": [
            "Visit `/corp/login?sid=FIXED_SID_999` and sign in (`kiran.patel` / `Nexus@2026`).",
            "Confirm cookie `corp_sid` remains `FIXED_SID_999` after authentication and capture `FLAG{...}`.",
        ],
        "hints": ["Submit POST `/corp/login?sid=ATTACKER_SID` with `kiran.patel` / `Nexus@2026`."],
    },
    {
        "slug": "corp_api_bola",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/directory",
        "target_route": "GET /corp/api/v1/employees/1?include=secrets",
        "title": "NexusCorp 02: OWASP API1 BOLA & Excessive Field Exposure",
        "category": "OWASP API Top 10",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Enumerate employee #1 (`siddharth.rao`, CISO) with `?include=secrets` to leak salary and production API keys.",
        "instructions": [
            "Open `/corp/directory` and observe requests to `/corp/api/v1/employees/104`.",
            "Request `GET /corp/api/v1/employees/1?include=secrets`.",
        ],
        "hints": ["Fetch `/corp/api/v1/employees/1?include=secrets`."],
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
        "summary": "Call privileged admin promotion API `/corp/api/v1/admin/promote` directly from an employee session.",
        "instructions": [
            "Open `/corp/it-desk` and POST `{\"username\":\"kiran.patel\",\"role\":\"it_admin\"}` to `/corp/api/v1/admin/promote`.",
        ],
        "hints": ["POST `role=it_admin` to `/corp/api/v1/admin/promote`."],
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
        "summary": "Evaluate server expressions via `{{7*7}}` and extract `{{config.VAULT_SECRET}}` in the HR memo previewer.",
        "instructions": [
            "Open `/corp/it-desk` and submit `{{7*7}}` in the Memo Preview form to confirm template evaluation (`49`).",
            "Submit `{{config.VAULT_SECRET}}` to capture `FLAG{...}`.",
        ],
        "hints": ["Enter `{{config.VAULT_SECRET}}` in `/corp/it-desk/memo-preview`."],
    },
    {
        "slug": "corp_oauth_redirect",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://intranet.nexuscorp.local/cb",
        "target_route": "GET /corp/oauth/authorize",
        "title": "NexusCorp 05: OAuth2 `redirect_uri` Substring Bypass",
        "category": "OAuth / Identity Flaws",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Trick NexusCorp's OAuth authorize endpoint (checks substring instead of exact host match) to send auth codes to an external lookalike domain.",
        "instructions": [
            "Observe `/corp/oauth/authorize?client_id=nx_portal&redirect_uri=https://intranet.nexuscorp.local/cb`.",
            "Supply `redirect_uri=https://evil.test/nexuscorp.local/steal` so substring validation passes.",
        ],
        "hints": ["Pass `redirect_uri=https://attacker.tld?nexuscorp.local`."],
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
        "summary": "Exploit canonicalization mismatch between SAML signature validator and NameID extractor using embedded XML comments (`admin@nexuscorp.local<!-- -->.evil.com`).",
        "instructions": [
            "Submit a crafted SAML NameID payload containing `admin` + `<!--` XML comment splitting to `/corp/sso/saml`.",
            "Observe identity truncation authenticating you as `admin@nexuscorp.local`.",
        ],
        "hints": ["POST `name_id=admin@nexuscorp.local<!--attacker-->.evil.com` to `/corp/sso/saml`."],
    },
    {
        "slug": "corp_host_reset",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/password-reset-ui",
        "target_route": "POST /corp/password-reset",
        "title": "NexusCorp 07: Password Reset Link `Host` Header Poisoning",
        "category": "HTTP Host Header Attacks",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Forge `X-Forwarded-Host` / `Host` header during employee password recovery so reset links point to an attacker collector domain.",
        "instructions": [
            "POST `email=ciso@nexuscorp.local` to `/corp/password-reset` with header `X-Forwarded-Host: trap.attacker.tld`.",
        ],
        "hints": ["Include header `X-Forwarded-Host: evil.example`."],
    },
    {
        "slug": "corp_verb_tamper",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/audit/export",
        "target_route": "HEAD/PUT /corp/audit/export",
        "title": "NexusCorp 08: HTTP Verb Tampering & Method Override Bypass",
        "category": "Access Control Bypass",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Bypass a `GET`-only firewall rule guarding `/corp/audit/export` using `PUT` or `X-HTTP-Method-Override: ADMIN_GET`.",
        "instructions": [
            "Confirm `GET /corp/audit/export` denies standard employees with `403`.",
            "Replay the request with `POST` + header `X-HTTP-Method-Override: GET` or `PUT` method.",
        ],
        "hints": ["Send `POST /corp/audit/export` with `X-HTTP-Method-Override: GET` or `PUT /corp/audit/export`."],
    },
    {
        "slug": "corp_xpath_ad",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/ad-lookup-ui",
        "target_route": "POST /corp/ad-lookup",
        "title": "NexusCorp 09: Active Directory Blind XPath Injection",
        "category": "XPath / Directory Injection",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Break out of `/directory/user[uid='<input>']` XPath predicate via `' or '1'='1` to dump hidden service accounts.",
        "instructions": [
            "Search Active Directory on `/corp/ad-lookup-ui` using normal usernames like `kiran`.",
            "Inject `' or '1'='1` or `true()` into `uid` to extract the masked `svc_root_admin` flag.",
        ],
        "hints": ["Submit `uid=' or '1'='1` in `POST /corp/ad-lookup`."],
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
        "summary": "Chain shell separators (`;`, `&&`, `|`) in NetOps Gateway `host` diagnostics to inspect environment secrets.",
        "instructions": [
            "Open `/corp/netops` and test `10.0.0.1`.",
            "Append `; id` or `&& cat /etc/corp_vault` inside `host` to uncover `FLAG{...}`.",
        ],
        "hints": ["Submit `host=127.0.0.1; id` or `127.0.0.1 && env` to `/corp/netops/ping`."],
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
        "summary": "Upload a contract manifest referencing an archive entry `../../config/auth_override.json` to trigger a Zip-Slip directory escape.",
        "instructions": [
            "Open `/corp/contracts` and submit archive entry path containing `../../` (`../../etc/cron.d/pwn` or `../../config/override.json`).",
        ],
        "hints": ["Submit `entry_path=../../config/override.json` to `/corp/contracts/extract`."],
    },
    {
        "slug": "corp_yaml_deser",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/devops",
        "target_route": "POST /corp/devops/lint",
        "title": "NexusCorp 12: Unsafe `yaml.load` Gadget Deserialization",
        "category": "CI/CD & Parser Security",
        "difficulty": "Advanced",
        "points": 200,
        "summary": "Feed a YAML object tag (`!!python/object/apply:os.system`) into the DevOps CI linter running full YAML type instantiation.",
        "instructions": [
            "Open `/corp/devops` and submit a pipeline snippet containing `!!python/object/apply:`.",
        ],
        "hints": ["POST `yaml_text=cmd: !!python/object/apply:os.system ['id']` to `/corp/devops/lint`."],
    },
    {
        "slug": "corp_jwt_kid",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/vault-v2",
        "target_route": "POST /corp/api/v2/vault",
        "title": "NexusCorp 13: JWT `kid` / `jku` Untrusted Key Header Injection",
        "category": "Cryptographic Header Injection",
        "difficulty": "Advanced",
        "points": 225,
        "summary": "Forge a bearer token whose header specifies `kid: ../../../dev/null` or `jku: https://evil.test/jwks.json` trusted blindly by the API gateway.",
        "instructions": [
            "Craft a base64url JWT header containing `\"kid\":\"../../../dev/null\"` or `\"jku\":\"https://evil.test/jwks.json\"` and payload `{\"role\":\"ciso\"}`.",
            "Send it to `POST /corp/api/v2/vault`.",
        ],
        "hints": ["Base64url encode `{\"alg\":\"HS256\",\"typ\":\"JWT\",\"kid\":\"../../../dev/null\"}` + `.` + `{\"role\":\"ciso\"}` + `.sig`."],
    },
    {
        "slug": "corp_mfa_bypass",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/mfa-ui",
        "target_route": "POST /corp/mfa/verify",
        "title": "NexusCorp 14: MFA Verification Bypass via Missing Context Binding",
        "category": "Multi-Factor Auth Bypass",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Bypass 2FA verification by supplying an array `otp=[]` / boolean `verified: true` or omitting the OTP token while sending `mfa_stage=complete`.",
        "instructions": [
            "Submit `POST /corp/mfa/verify` with JSON `{\"otp\": [], \"verified\": true}` or `mfa_verified=true`.",
        ],
        "hints": ["Send `{\"verified\": true}` or `otp=000000&mfa_verified=1` to `/corp/mfa/verify`."],
    },
    {
        "slug": "corp_otp_predict",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/mfa-ui",
        "target_route": "POST /corp/mfa/otp-check",
        "title": "NexusCorp 15: Predictable Timestamp-Seeded Recovery OTP Leak",
        "category": "Broken Cryptography",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Inspect `/corp/api/v1/otp-debug` metadata leaking the deterministic `seed_epoch % 10000` recovery formula and verify the generated OTP.",
        "instructions": [
            "Read `GET /corp/api/v1/otp-debug` to inspect the predictable `seed_mod` OTP rule.",
            "Submit the computed PIN to `POST /corp/mfa/otp-check`.",
        ],
        "hints": ["GET `/corp/api/v1/otp-debug` returns `expected_pin`; submit it to `POST /corp/mfa/otp-check`."],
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
        "summary": "Identify the orphaned internal subdomain whose CNAME target points to an unclaimed `azurewebsites.net` / `s3.amazonaws.com` resource (`NXDOMAIN`).",
        "instructions": [
            "Inspect DNS inventory table on `/corp/cloud-assets`.",
            "Flag the hostname with `STATUS: NXDOMAIN (Unclaimed)` via `/corp/cloud-assets/claim-check`.",
        ],
        "hints": ["Check `cdn-legacy.nexuscorp.local` pointing to an unclaimed `s3-website` bucket."],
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
        "summary": "Send a cross-site WebSocket handshake simulation from `Origin: https://phish.evil` to `/corp/ws/dispatch` and verify the server fails to reject rogue origins.",
        "instructions": [
            "POST `{\"action\": \"dump_tickets\"}` to `/corp/ws/dispatch` with external `Origin: https://attacker.example`.",
        ],
        "hints": ["Set header `Origin: https://evil.test` on `POST /corp/ws/dispatch`."],
    },
    {
        "slug": "corp_api_batch",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/api-batch-ui",
        "target_route": "POST /corp/api/v1/batch",
        "title": "NexusCorp 18: OWASP API4 Batch Multiplier PIN Brute-Force",
        "category": "OWASP API Top 10",
        "difficulty": "Intermediate",
        "points": 175,
        "summary": "Exploit an unrestricted batch API accepting arrays of `>= 50` PIN guesses inside a single HTTP POST request to bypass per-request rate limits.",
        "instructions": [
            "Send JSON `{\"guesses\": [...]}` with 50+ items to `POST /corp/api/v1/batch`.",
        ],
        "hints": ["POST `{\"guesses\": [\"0001\", ..., \"0060\"]}` with >= 50 entries to `/corp/api/v1/batch`."],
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
        "summary": "Craft a simulated `Content-Length` + `Transfer-Encoding: chunked` ambiguous header probe hitting NexusCorp's front-end reverse proxy.",
        "instructions": [
            "Submit a `CL.TE` ambiguous probe (`te_mode=chunked` + conflicting `declared_cl` mismatch, or header `X-Desync-TE: chunked`) to `/corp/gateway/desync`.",
        ],
        "hints": ["Send header `X-TE-Chunked: 1` + `X-CL-Mismatch: 1` or form `cl_te=chunked&mismatch=1` to `/corp/gateway/desync`."],
    },
    {
        "slug": "corp_git_secrets",
        "app_slug": "nexuscorp",
        "app_name": "NexusCorp Office",
        "launch_path": "/corp/build-meta",
        "target_route": "GET /corp/build-meta/.git/HEAD",
        "title": "NexusCorp 20: Exposed CI Build `.git/HEAD` & Runner Token Leak",
        "category": "CI/CD Supply Chain",
        "difficulty": "Beginner",
        "points": 150,
        "summary": "Inspect NexusCorp's CI/CD deployment artifact folder exposing `.git/HEAD` and `.git/config` deployment secrets.",
        "instructions": [
            "Open `/corp/build-meta` and probe the exposed Git metadata subpath `/corp/build-meta/.git/HEAD`.",
        ],
        "hints": ["Fetch `GET /corp/build-meta/.git/HEAD`."],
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
        return jsonify({"status": "denied", "message": "Invalid VIP PIN. JSON operators rejected? Wait — test `$ne`!"}), 401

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
        return render_template("corp_portal.html", page="tool", tool_title="Cloud DNS & CNAME Inventory (cdn-legacy.nexuscorp.local -> NXDOMAIN)", action_url=url_for("corp_cloud_claim_check"), field_name="subdomain", default_val="cdn-legacy.nexuscorp.local")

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
        return render_template("corp_portal.html", page="tool", tool_title="API4 Batch Query Multiplier Endpoint", action_url=url_for("corp_api_batch"), field_name="count", default_val="55")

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
        return render_template("corp_portal.html", page="tool", tool_title="CI Artifact Root (/corp/build-meta/.git/HEAD)", action_url=url_for("corp_git_head"), field_name="probe", default_val=".git/HEAD")

    @app.route("/corp/build-meta/.git/HEAD", methods=["GET", "POST"])
    @student_required
    def corp_git_head():
        return make_response(f"ref: refs/heads/prod-deploy\nCI_DEPLOY_SECRET={_tflag('corp_git_secrets')}\n", 200, {"Content-Type": "text/plain; charset=utf-8"})
