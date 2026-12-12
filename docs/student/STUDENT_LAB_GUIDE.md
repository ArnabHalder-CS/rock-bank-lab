# ROCK BANK LAB — Student Lab Guide (20 Objectives)

Use this guide alongside the **Student Academy** (`http://127.0.0.1:5001`) and **ROCK Bank Target** (`http://127.0.0.1:5000`).
Instructor solutions and answer keys are intentionally excluded from this document.

---

## 01. SQL Injection Authentication Bypass
- **Category:** Injection & Parsing  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `POST /login`

**What It Means:** SQL Injection occurs when untrusted user input is concatenated directly into a database query rather than separated as bound parameters, allowing an attacker to alter the query's logic.

**Why It Happens:** The authentication handler builds its SQL SELECT statement using raw string formatting on the username field instead of parameterized placeholders.

**How to Identify It:** Test login inputs with SQL syntax characters such as single quotes and comment delimiters, and inspect how authentication behavior or error handling changes.

**Lab Instructions:**
1. Open the ROCK Bank Sign-In page (/login).
2. Examine how the username and password form submits credentials.
3. Craft a username input that terminates the SQL string literal and comments out the password check.
4. After bypassing authentication, inspect the Set-Cookie headers or browser cookies for an audit flag cookie.

**Learning Objectives:**
- Understand how string-concatenated SQL breaks query boundaries.
- Explain why parameterized queries prevent SQL injection.

**Hints:**
- *Hint 1:* Focus on the username field on /login rather than the password field.
- *Hint 2:* When SQL injection bypasses the password check, inspect the cookies set on the login redirect (look for x_audit_note).

**Expected Evidence:** FLAG{...} recorded in the x_audit_note cookie upon bypassed login.

**Remediation:** Always use parameterized queries (prepared statements with ? placeholders in SQLite) and never interpolate user input into SQL strings.

**Relevant Concepts:** OWASP A03:2021 Injection, CWE-89, Prepared Statements

---

## 02. Insecure Direct Object Reference (IDOR)
- **Category:** Access Control & Authentication  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `GET /accounts/<account_id>`

**What It Means:** IDOR happens when an application exposes direct database identifiers (like numeric account IDs) in URLs or parameters and fetches records without verifying that the logged-in user owns them.

**Why It Happens:** The account detail route checks that a user is logged in, then queries the accounts table by the URL integer ID without filtering by user_id.

**How to Identify It:** Log in as a standard customer, visit your account detail page, and observe numeric identifiers in the URL path.

**Lab Instructions:**
1. Sign in as customer arjun.mehta (Password@123) and navigate to Accounts.
2. Open your account detail page and note the numeric ID in the URL.
3. Request another customer's account ID to verify whether ownership is enforced.

**Learning Objectives:**
- Distinguish authentication (who you are) from authorization (what you own).
- Implement server-side ownership checks on object lookups.

**Hints:**
- *Hint 1:* Look at the URL when viewing your own account from /accounts.
- *Hint 2:* Try adjacent small integer IDs such as 1 or 3 while logged in as arjun.mehta.

**Expected Evidence:** FLAG{...} displayed in the compliance note when viewing another user's account.

**Remediation:** Enforce ownership on every record query (e.g., WHERE id = ? AND user_id = ?) or use non-guessable user-scoped references.

**Relevant Concepts:** OWASP A01:2021 Broken Access Control, CWE-639, Object-Level Authorization

---

## 03. Broken Access Control on Admin Endpoint
- **Category:** Access Control & Authentication  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `GET /admin/audit-log`

**What It Means:** Broken Access Control occurs when sensitive administrative endpoints fail to enforce role or authentication checks, exposing privileged data to unauthorized visitors.

**Why It Happens:** While the primary /admin dashboard validates the user's role, a secondary administrative route was left without any authentication or role guard.

**How to Identify It:** Enumerate common administrative sub-paths without an authenticated admin session and compare HTTP status codes.

**Lab Instructions:**
1. Verify that /admin blocks unauthenticated users with 403 Forbidden.
2. Probe common administrative sub-routes (such as audit or log endpoints) without admin privileges.
3. Inspect the exposed audit output for sensitive data and the flag.

**Learning Objectives:**
- Understand why route-level authorization must be centralized rather than ad hoc.
- Identify sensitive administrative endpoints left exposed during development.

**Hints:**
- *Hint 1:* The primary dashboard lives at /admin, which is protected. What sub-paths often sit under /admin/?
- *Hint 2:* Check /admin/audit-log directly in your browser or HTTP client.

**Expected Evidence:** FLAG{...} printed at the bottom of the exposed audit log dump.

**Remediation:** Apply centralized authentication and role-based access control decorators or middleware across all administrative routes by default.

**Relevant Concepts:** OWASP A01:2021 Broken Access Control, CWE-862, Deny-by-Default

---

## 04. Privilege Escalation via Onboarding Form
- **Category:** Access Control & Authentication  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `GET/POST /onboard/<token>`

**What It Means:** Privilege Escalation allows a user or invitee to obtain higher permissions (such as administrator access) than the server intended to grant.

**Why It Happens:** The staff onboarding endpoint trusts a hidden 'role' field submitted in the POST body instead of enforcing the intended_role bound to the invitation token in the database.

**How to Identify It:** Inspect hidden HTML form fields on account-creation or onboarding workflows and test whether the server validates them against server-side state.

**Lab Instructions:**
1. Locate the staff onboarding workflow (/onboard/<token>) using the lab's issued onboarding token (a91f7e2c).
2. Inspect the HTML source of the onboarding form for hidden role parameters.
3. Submit the onboarding form with an elevated role value and observe the created account role.

**Learning Objectives:**
- Recognize why hidden HTML form inputs are fully user-controlled.
- Bind authorization attributes strictly to server-side token metadata.

**Hints:**
- *Hint 1:* View page source on /onboard/a91f7e2c and examine the <input type='hidden'> element.
- *Hint 2:* Note that onboarding tokens are single-use; if you already consumed it during testing, reset the bank database with --reset.

**Expected Evidence:** FLAG{...} returned on the onboarding confirmation page when role is escalated to admin.

**Remediation:** Ignore client-supplied role parameters on registration/onboarding; read intended_role exclusively from the server-side token record.

**Relevant Concepts:** OWASP A01:2021 Broken Access Control, CWE-269, Server-Side Trust Boundaries

---

## 05. Stored Cross-Site Scripting (XSS)
- **Category:** Client-Side & Redirects  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `POST /support -> GET /admin`

**What It Means:** Stored XSS occurs when user-supplied input is saved to a database and later rendered in HTML pages without context-aware output encoding, executing scripts in other users' browsers.

**Why It Happens:** Support ticket bodies are persisted in SQLite and rendered in both customer support and admin views using Jinja's |safe filter, bypassing autoescaping.

**How to Identify It:** Submit benign HTML markup in persistent fields (tickets, profiles, comments) and check whether tags render as raw HTML instead of escaped text.

**Lab Instructions:**
1. Log in as a customer and open the Support page (/support).
2. Submit a support ticket containing HTML/JavaScript markup in the message body.
3. View the ticket as an administrator on /admin (using valid admin login or another objective) to observe cross-session rendering.

**Learning Objectives:**
- Explain why disabling template autoescaping (|safe) introduces Stored XSS.
- Understand how Stored XSS impacts higher-privileged viewers such as admins.

**Hints:**
- *Hint 1:* Submit a ticket on /support with standard script or event-handler markup.
- *Hint 2:* The Stored XSS flag is revealed on /admin once a privileged admin views the unescaped ticket.

**Expected Evidence:** Unescaped script execution in the DOM and FLAG{...} displayed in the /admin ticket review panel.

**Remediation:** Remove |safe on untrusted user data so Jinja2 autoescapes output, and enforce a strict Content-Security-Policy (CSP).

**Relevant Concepts:** OWASP A03:2021 Injection, CWE-79, Output Encoding, CSP

---

## 06. Reflected Cross-Site Scripting (XSS)
- **Category:** Client-Side & Redirects  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `GET /transactions?q=...`

**What It Means:** Reflected XSS occurs when an HTTP request parameter is immediately echoed back into the HTML response without sanitization or escaping.

**Why It Happens:** The transaction search route wraps the raw query parameter 'q' inside Markup(...) and renders it via |safe to highlight the search term.

**How to Identify It:** Pass special HTML characters (<, >, quotes) into search boxes or URL query parameters and inspect the resulting HTML source.

**Lab Instructions:**
1. Log in as a customer and open Transaction History (/transactions).
2. Search with HTML angle-bracket markup in the search input.
3. Inspect both the rendered DOM and the HTML page source around the search summary.

**Learning Objectives:**
- Understand why markupsafe.Markup must never wrap untrusted user strings.
- Contrast Reflected XSS with Stored XSS.

**Hints:**
- *Hint 1:* Try searching for a tag containing angle brackets on /transactions?q=...
- *Hint 2:* View the page source (Ctrl+U / DevTools Elements) around 'Showing results for:' to see an HTML comment.

**Expected Evidence:** Unescaped HTML reflected in the search banner and FLAG{...} inside an HTML comment.

**Remediation:** Pass raw query text to Jinja2 templates without Markup() or |safe so autoescaping neutralizes HTML characters.

**Relevant Concepts:** OWASP A03:2021 Injection, CWE-79, Reflected XSS

---

## 07. Cross-Site Request Forgery (CSRF)
- **Category:** Client-Side & Redirects  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `POST /transfers`

**What It Means:** CSRF forces an authenticated user's browser to execute unwanted state-changing actions (like transferring funds) on a web app where they are logged in, because cookies are attached automatically.

**Why It Happens:** The money transfer form does not require or validate an unpredictable per-session anti-CSRF token, and session cookies lack SameSite=Strict/Lax enforcement.

**How to Identify It:** Inspect state-changing POST forms for hidden CSRF tokens and test whether requests lacking a matching token or same-origin Referer still succeed.

**Lab Instructions:**
1. Sign in as arjun.mehta and inspect the Send Money form on /transfers.
2. Verify whether any anti-CSRF token exists in the form HTML.
3. Simulate a cross-site POST submission (for example, omitting or altering the Referer header) to transfer funds to another account.

**Learning Objectives:**
- Understand why cookie-based authentication alone does not prove user intent.
- Implement synchronizer CSRF tokens and SameSite cookie attributes.

**Hints:**
- *Hint 1:* Look closely at the form fields in /transfers — only destination account and amount exist.
- *Hint 2:* Submit a POST /transfers request without a same-site Referer header (or from an external HTML page) and inspect the confirmation message.

**Expected Evidence:** Transfer completes successfully and FLAG{...} is appended to the confirmation message.

**Remediation:** Require cryptographically random, per-session CSRF tokens on every state-changing request and configure SameSite=Lax/Strict on session cookies.

**Relevant Concepts:** OWASP A01:2021, CWE-352, Synchronizer Token Pattern, SameSite Cookies

---

## 08. Server-Side Request Forgery (SSRF)
- **Category:** Server-Side & File Handling  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `POST /loans`

**What It Means:** SSRF occurs when a server fetches a remote URL provided by a user without restricting destinations, letting attackers probe internal or loopback-only services.

**Why It Happens:** The loan eligibility checker calls requests.get(bureau_url) directly on the user-supplied URL with no domain allow-list or IP range blocking.

**How to Identify It:** Look for features accepting external URLs (webhooks, feeds, previews, importers) and test whether the server attempts connections to loopback or internal routes.

**Lab Instructions:**
1. Open the Loans page (/loans) while signed in.
2. Notice the 'Credit bureau URL' field that asks for a scoring partner URL.
3. Direct the server-side fetch to an internal-only credit feed endpoint hosted locally on the bank service.

**Learning Objectives:**
- Explain how SSRF turns the web server into a network proxy inside private environments.
- Design URL allow-lists and private-IP egress filters.

**Hints:**
- *Hint 1:* The bank runs an internal endpoint at /internal/credit-feed on localhost.
- *Hint 2:* Supply the full local URL (e.g., http://127.0.0.1:5000/internal/credit-feed) in the Credit bureau URL field.

**Expected Evidence:** The internal credit bureau feed contents and FLAG{...} rendered inside the loan eligibility output box.

**Remediation:** Enforce strict domain allow-lists, block loopback/link-local/RFC1918 IP ranges after DNS resolution, and disable HTTP redirects.

**Relevant Concepts:** OWASP A10:2021 SSRF, CWE-918, Network Segmentation

---

## 09. Path Traversal in Statement Downloads
- **Category:** Server-Side & File Handling  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `GET /statements/download?file=...`

**What It Means:** Path Traversal allows an attacker to read files outside an intended directory by injecting relative path sequences (like ../) into a filename parameter.

**Why It Happens:** The download handler concatenates os.path.join('statements', file) without canonicalizing the path or checking that it remains inside STATEMENTS_DIR.

**How to Identify It:** Observe query parameters that take filenames (file=, doc=, path=) and test relative parent-directory segments.

**Lab Instructions:**
1. Open Statements (/statements) and click the January 2026 e-statement link.
2. Observe the ?file= parameter in /statements/download.
3. Use relative directory traversal to access the restricted statement archive stored under secrets_store/statement_archive.txt.

**Learning Objectives:**
- Understand why os.path.join() alone does not sandbox user-supplied filenames.
- Implement canonical path containment checks using os.path.realpath / commonpath.

**Hints:**
- *Hint 1:* Statements live inside statements/, one level below the bank root.
- *Hint 2:* Try traversing up one directory into secrets_store/statement_archive.txt.

**Expected Evidence:** Contents of statement_archive.txt including FLAG{...} returned as plain text.

**Remediation:** Map requested filenames via an allow-list ID lookup or validate that os.path.realpath(path) starts inside os.path.realpath(base_dir).

**Relevant Concepts:** OWASP A01:2021, CWE-22, Canonicalization

---

## 10. Weak Password Hashing & Legacy Exposure
- **Category:** Access Control & Authentication  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `GET /robots.txt -> GET /legacy/users-export`

**What It Means:** Weak Authentication covers storing passwords with fast, unsalted cryptographic hashes (such as MD5) and leaking credential material via forgotten endpoints.

**Why It Happens:** The application uses bare hashlib.md5() with no salt or work factor, and an unauthenticated legacy CSV export was left online and referenced in robots.txt.

**How to Identify It:** Inspect /robots.txt for disallowed paths, check exported hash formats (32 hex chars = MD5), and verify password policies.

**Lab Instructions:**
1. Inspect /robots.txt on the banking application.
2. Investigate any disallowed legacy paths revealed there.
3. Examine the exported password hashes and observe how easily unsalted MD5 digests can be identified or cracked.

**Learning Objectives:**
- Explain why MD5/SHA1 are unsuitable for password storage compared to bcrypt/Argon2.
- Understand why robots.txt is public reconnaissance information, not a security control.

**Hints:**
- *Hint 1:* Visit /robots.txt first.
- *Hint 2:* The disallowed /legacy path hosts /legacy/users-export.

**Expected Evidence:** CSV dump of usernames and MD5 hashes containing FLAG{...}.

**Remediation:** Hash passwords with memory-hard salted algorithms (Argon2id or bcrypt), remove legacy exports, and enforce strong password policies.

**Relevant Concepts:** OWASP A07:2021 Identification & Auth Failures, CWE-328, Salted Slow Hashing

---

## 11. Forgeable Unsigned Session Cookies
- **Category:** Access Control & Authentication  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `Cookie: session -> GET /admin`

**What It Means:** Weak Session Management occurs when session cookies store user identity or role directly in an unsigned, client-editable format rather than an opaque random token or cryptographically signed payload.

**Why It Happens:** The bank encodes session cookies simply as Base64('username:role:nonce') and trusts the decoded username and role without verifying an HMAC signature.

**How to Identify It:** Decode the session cookie value with Base64 after logging in and test whether modifying the decoded role changes server authorization.

**Lab Instructions:**
1. Sign in as a regular customer and inspect your 'session' cookie in browser DevTools.
2. Decode the Base64 value to observe its internal structure.
3. Construct a forged Base64 session cookie claiming admin identity/role and visit /admin.

**Learning Objectives:**
- Distinguish encoding (Base64) from cryptographic integrity (HMAC / signed tokens).
- Understand server-side session storage vs. signed stateless cookies.

**Hints:**
- *Hint 1:* Decode the 'session' cookie using Base64 — it is colon-separated text.
- *Hint 2:* Replace username and role with admin:admin, re-encode to Base64, set the cookie, and visit /admin.

**Expected Evidence:** Access granted to /admin with 'Session audit: FLAG{...}' displayed.

**Remediation:** Use cryptographically random server-side session IDs or Flask signed cookies with a strong secret, HttpOnly, SameSite, and Secure flags.

**Relevant Concepts:** OWASP A07:2021, CWE-565, Cryptographic Integrity

---

## 12. JWT Weak Secret & 'alg: none' Bypass
- **Category:** API, Business Logic & Concurrency  
- **Difficulty:** Advanced (200 pts)  
- **Target Feature:** `POST /api/mobile/token -> GET /api/mobile/me`

**What It Means:** JWT Vulnerabilities allow attackers to forge tokens by either accepting unsigned tokens ('alg': 'none') or brute-forcing a weak HMAC signing secret.

**Why It Happens:** The mobile API endpoint explicitly skips signature verification when header.alg is 'none', and signs HS256 tokens using a short, guessable secret.

**How to Identify It:** Obtain a JWT from /api/mobile/token, inspect its decoded header and claims, and test algorithm manipulation or offline secret cracking.

**Lab Instructions:**
1. Request a mobile JWT via POST /api/mobile/token using a customer account.
2. Decode the JWT header and payload.
3. Either forge an unsigned token with alg='none' and role='admin', or crack the weak HS256 secret and re-sign an admin token, then call GET /api/mobile/me.

**Learning Objectives:**
- Explain why 'alg: none' must never be accepted in production JWT validation.
- Understand minimum key entropy requirements for HMAC-SHA256 JWTs.

**Hints:**
- *Hint 1:* Call /api/mobile/token with username=arjun.mehta and password=Password@123.
- *Hint 2:* In /api/mobile/me, sending Authorization: Bearer <token> with role='admin' returns a 'vault' JSON field.

**Expected Evidence:** JSON response from /api/mobile/me containing 'vault': 'FLAG{...}'.

**Remediation:** Reject alg='none', enforce a single explicit algorithm allow-list (e.g., ['HS256']), and use a >=256-bit randomly generated secret.

**Relevant Concepts:** OWASP A02:2021 Cryptographic Failures, CWE-347, JWT Security

---

## 13. Mass Assignment of Privilege Fields
- **Category:** API, Business Logic & Concurrency  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `POST /register & POST /profile`

**What It Means:** Mass Assignment occurs when a server binds client-supplied parameters directly to internal model attributes (such as premium flags or transaction limits) without field allow-listing.

**Why It Happens:** Both /register and /profile include hidden inputs (is_premium, daily_limit) and persist whatever values the client POSTs directly to the users table.

**How to Identify It:** Inspect registration and profile-edit forms for hidden fields representing account tier, limits, or privileges.

**Lab Instructions:**
1. Inspect the HTML source of /register or /profile.
2. Identify hidden form inputs that control account status or limits.
3. Tamper with the submitted POST parameter to set is_premium=1, then view /profile.

**Learning Objectives:**
- Understand why UI-hidden fields provide zero server-side enforcement.
- Allow-list editable user fields explicitly on every update endpoint.

**Hints:**
- *Hint 1:* Look at hidden <input> tags on /register and /profile.
- *Hint 2:* Set is_premium=1 when registering or updating your profile, then load /profile.

**Expected Evidence:** Profile shows Premium status: Yes along with FLAG{...}.

**Remediation:** Never accept privilege, tier, or limit columns from user input; only update explicitly allow-listed profile fields.

**Relevant Concepts:** OWASP A01:2021, CWE-915, Input Allow-Listing

---

## 14. Insecure File Upload & Filename Path Escape
- **Category:** Server-Side & File Handling  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `POST /cards`

**What It Means:** Insecure File Upload occurs when an application trusts user-supplied filenames and file types verbatim, enabling arbitrary file writes outside the upload directory or hosting active web content.

**Why It Happens:** The card dispute handler passes f.filename directly to os.path.join(UPLOAD_DIR, f.filename) without stripping directory segments, generating safe filenames, or checking extensions.

**How to Identify It:** Test uploading non-image extensions and filenames containing relative traversal sequences in the multipart filename header.

**Lab Instructions:**
1. Sign in and open the Cards page (/cards).
2. Intercept or craft a multipart/form-data upload for the 'proof' field.
3. Submit a filename containing parent-directory traversal so the saved destination resolves outside the uploads directory.

**Learning Objectives:**
- Explain why uploaded filenames must be discarded or passed through secure_filename/UUID naming.
- Understand risks of serving user uploads from the primary application origin.

**Hints:**
- *Hint 1:* Standard browsers strip ../ from file inputs; use an HTTP proxy or script to set filename in Content-Disposition.
- *Hint 2:* Use a filename such as ../dispute_escape.txt (avoid overwriting application source files).

**Expected Evidence:** Upload confirmation message on /cards containing FLAG{...}.

**Remediation:** Generate random UUID filenames server-side, validate file magic bytes/extensions against a strict allow-list, and serve uploads from a separate sandboxed domain.

**Relevant Concepts:** OWASP A04:2021 Insecure Design, CWE-434, CWE-22

---

## 15. TOCTOU Race Condition on Cashback
- **Category:** API, Business Logic & Concurrency  
- **Difficulty:** Advanced (200 pts)  
- **Target Feature:** `POST /redeem-cashback`

**What It Means:** A Time-of-Check to Time-of-Use (TOCTOU) race condition happens when concurrent requests pass a pre-check before any request commits its state change, allowing single-use rewards to be redeemed multiple times.

**Why It Happens:** The cashback handler checks if 'WELCOME100' was already redeemed, pauses 0.4s before inserting into redeemed and crediting the balance, and uses no database lock or unique constraint.

**How to Identify It:** Look for single-use actions (coupons, cashback, withdrawals) and test sending synchronized parallel requests.

**Lab Instructions:**
1. Sign in as a customer who has not yet claimed the ₹100 welcome cashback (e.g., neha.kapoor or a newly registered user).
2. Capture the POST /redeem-cashback request and session cookie.
3. Fire two or more synchronized concurrent POST requests simultaneously so both pass the check before the first commits.

**Learning Objectives:**
- Understand TOCTOU concurrency windows in multi-threaded web servers.
- Use atomic SQL transactions and UNIQUE constraints to prevent double-spend bugs.

**Hints:**
- *Hint 1:* Sequential requests are blocked after the first redemption; requests must overlap within the 0.4s window.
- *Hint 2:* When duplicate redemptions succeed, check the x_audit_note cookie returned on the redirect.

**Expected Evidence:** Account balance increases by ₹200+ and x_audit_note cookie contains FLAG{...}.

**Remediation:** Enforce a database UNIQUE(user_id, code) constraint and perform check-and-insert atomically inside an exclusive transaction.

**Relevant Concepts:** OWASP A04:2021 Insecure Design, CWE-362, Database Atomicity

---

## 16. Missing Rate Limiting on Login
- **Category:** Access Control & Authentication  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `POST /login`

**What It Means:** Missing Rate Limiting lets automated scripts attempt unlimited login guesses without lockouts, delays, or CAPTCHA challenges.

**Why It Happens:** The /login handler logs failed attempts to login_attempts for auditing but never throttles, locks, or delays subsequent requests.

**How to Identify It:** Send rapid consecutive failed authentication attempts for a target username and verify responses remain HTTP 200 without 429 Too Many Requests.

**Lab Instructions:**
1. Select a test username (valid or synthetic).
2. Send 10 or more failed POST /login attempts within 60 seconds for that same username.
3. Observe the login error message once the failure threshold is crossed.

**Learning Objectives:**
- Understand why brute-force and credential-stuffing defenses require rate limiting.
- Contrast per-account throttling, IP throttling, and exponential backoff.

**Hints:**
- *Hint 1:* Attempt at least 10 failed logins for the same username within 60 seconds.
- *Hint 2:* Watch the error banner returned below the Sign in button on /login.

**Expected Evidence:** Error message on /login appends FLAG{...} after 10+ rapid failures without any throttling.

**Remediation:** Implement sliding-window rate limits per IP and per account, temporary exponential backoff, and account anomaly alerting.

**Relevant Concepts:** OWASP A07:2021, CWE-307, Brute-Force Mitigation

---

## 17. Unvalidated Open Redirect on Login
- **Category:** Client-Side & Redirects  
- **Difficulty:** Beginner (100 pts)  
- **Target Feature:** `POST /login?next=...`

**What It Means:** An Open Redirect allows attackers to craft a trusted-domain link that redirects users after login to an arbitrary external phishing site.

**Why It Happens:** After successful authentication, /login reads the 'next' query parameter and redirects directly to it without validating that the destination is relative or same-origin.

**How to Identify It:** Test login URLs with ?next=https://example.com or protocol-relative //example.com and inspect the 302 Location header.

**Lab Instructions:**
1. Append ?next=https://example.com to the /login URL.
2. Sign in with valid customer credentials while intercepting or inspecting HTTP response headers (with redirects disabled or in Network DevTools).
3. Verify the 302 Location header and audit header.

**Learning Objectives:**
- Understand how open redirects facilitate phishing and OAuth token theft.
- Validate redirect targets safely using URL parsing and host allow-lists.

**Hints:**
- *Hint 1:* Pass ?next=https://evil.example when submitting POST /login.
- *Hint 2:* Inspect the 302 response headers (specifically X-Redirect-Audit) before your browser follows the redirect.

**Expected Evidence:** HTTP 302 Location pointing to the external URL and X-Redirect-Audit header containing FLAG{...}.

**Remediation:** Accept only internal route keys or verify urlparse(next) has empty scheme/netloc and does not start with // or \.

**Relevant Concepts:** OWASP A01:2021, CWE-601, URL Validation

---

## 18. XML External Entity (XXE) Injection
- **Category:** Injection & Parsing  
- **Difficulty:** Advanced (200 pts)  
- **Target Feature:** `POST /statements/import`

**What It Means:** XXE occurs when an XML parser resolves external entity declarations in untrusted XML input, allowing local file disclosure or SSRF.

**Why It Happens:** The statement importer initializes lxml.etree.XMLParser(resolve_entities=True, no_network=False), enabling DTD and external SYSTEM entity expansion.

**How to Identify It:** Test XML upload/import forms with a harmless custom DOCTYPE internal entity declaration to see if the parser expands entities in the output.

**Lab Instructions:**
1. Sign in and go to Statements (/statements).
2. Examine the 'Import a statement from another bank' XML form.
3. Submit an XML payload defining an external entity pointing to secrets_store/xxe_only.txt (using an appropriate file:// URI or relative path).

**Learning Objectives:**
- Understand how XML DTDs and external SYSTEM entities work.
- Learn how to harden XML parsers or use defusedxml.

**Hints:**
- *Hint 1:* First test an internal entity in <!DOCTYPE ...> to confirm entity expansion is enabled.
- *Hint 2:* The target file is secrets_store/xxe_only.txt relative to the bank application working directory.

**Expected Evidence:** Parsed XML output rendered on /statements/import containing FLAG{...}.

**Remediation:** Disable DTDs and external entity resolution (resolve_entities=False, no_network=True) or use defusedxml.

**Relevant Concepts:** OWASP A05:2021 Security Misconfiguration, CWE-611, XML Hardening

---

## 19. Insecure Deserialization via Pickle Cookie
- **Category:** Server-Side & File Handling  
- **Difficulty:** Advanced (200 pts)  
- **Target Feature:** `Cookie: notif_prefs -> GET /notifications`

**What It Means:** Insecure Deserialization occurs when untrusted binary object streams (such as Python pickle) are deserialized without signature verification, enabling arbitrary code execution via __reduce__.

**Why It Happens:** The /notifications page serializes user preferences into a Base64-encoded pickle cookie and passes client cookies directly to pickle.loads().

**How to Identify It:** Save notification preferences, inspect the Base64-decoded 'notif_prefs' cookie for Python pickle opcodes, and test how non-dict objects are handled.

**Lab Instructions:**
1. Open Notifications (/notifications), save preferences, and inspect the 'notif_prefs' cookie.
2. Decode the Base64 cookie to recognize Python pickle serialization.
3. Craft a safe custom object with __reduce__ (e.g., returning a harmless string rather than a dict), Base64-encode it into notif_prefs, and reload /notifications.

**Learning Objectives:**
- Understand why Python pickle must never deserialize untrusted client data.
- Replace binary object serialization with signed JSON.

**Hints:**
- *Hint 1:* Saving preferences on /notifications creates the notif_prefs cookie.
- *Hint 2:* If pickle.loads() returns anything other than a Python dict (for instance via a safe __reduce__ returning a str), the page flags the exploit.

**Expected Evidence:** Rendered preference output showing the deserialized object and FLAG{...}.

**Remediation:** Use JSON for structured client preferences and sign/MAC cookies (or store preferences server-side in SQLite).

**Relevant Concepts:** OWASP A08:2021 Software & Data Integrity, CWE-502, Safe Serialization

---

## 20. Negative Transfer Logic & Info Exposure
- **Category:** API, Business Logic & Concurrency  
- **Difficulty:** Intermediate (150 pts)  
- **Target Feature:** `POST /transfers or GET /legacy/users-export`

**What It Means:** Business Logic flaws arise when application rules fail to enforce domain invariants (such as positive transfer amounts), while Information Exposure leaks sensitive internal data.

**Why It Happens:** The transfer endpoint checks balance only when amount > 0, allowing negative amounts to debit the recipient and credit the sender; additionally, the legacy export leaks user hashes.

**How to Identify It:** Test boundary and invalid business values (0, negative numbers) in monetary workflows and check legacy endpoints for leaked operational records.

**Lab Instructions:**
1. Sign in as arjun.mehta and open Send Money (/transfers).
2. Enter another valid account number (such as XXXX-XXXX-7788) and submit a negative transfer amount.
3. Observe both the account balance shift and the response confirmation (or inspect /legacy/users-export).

**Learning Objectives:**
- Understand why client-side HTML input constraints do not enforce financial invariants.
- Validate strict positive ranges, decimal precision, and authorization on financial transactions.

**Hints:**
- *Hint 1:* HTML <input type='number'> does not prevent negative numbers from being typed or sent in a POST request.
- *Hint 2:* Send a negative amount like -50 to XXXX-XXXX-7788 on /transfers.

**Expected Evidence:** Sender balance increases, recipient balance decreases, and FLAG{...} is shown.

**Remediation:** Enforce strict server-side domain validation (amount > 0, Decimal arithmetic, daily limits) and remove legacy data exports.

**Relevant Concepts:** OWASP A04:2021 Insecure Design, CWE-840, CWE-200

---
