/* ==========================================================================
   ROCK BANK LAB — Public Catalog Data
   Educational metadata only. Contains no flags, exploit payloads, or secrets.
   ========================================================================== */

window.ROCK_BANK_DATA = {
  tiers: [
    {
      id: "rockbank",
      label: "ROCK Bank · Retail Banking",
      range: "Modules 01 — 20",
      dotClass: "tier-dot--foundation",
      badgeClass: "objective-tier--foundation",
      items: [
        { num: "01", name: "SQL Injection (Authentication Bypass)", desc: "Examine how unsanitized user input in query construction alters database lookups and authentication checks." },
        { num: "02", name: "IDOR / Broken Object Level Access", desc: "Investigate how predictable object identifiers allow unauthorized access to another customer's account or statement records." },
        { num: "03", name: "Broken Access Control", desc: "Assess administrative audit endpoints that fail to verify caller permissions consistently across requests." },
        { num: "04", name: "Privilege Escalation", desc: "Understand how weak role validation allows standard onboarding callers to reach elevated staff capabilities." },
        { num: "05", name: "Stored XSS", desc: "Analyze how persistent user-supplied content renders without contextual escaping inside admin views." },
        { num: "06", name: "Reflected XSS", desc: "Trace how request parameters echoed back into HTTP responses can execute unintended script contexts in a browser." },
        { num: "07", name: "Cross-Site Request Forgery (CSRF)", desc: "Study how state-changing banking transfer requests without anti-forgery tokens can be triggered across origins." },
        { num: "08", name: "Server-Side Request Forgery (SSRF)", desc: "Inspect server-side URL fetching features that fail to restrict loopback hosts, internal services, or unsafe schemes." },
        { num: "09", name: "Path Traversal", desc: "Evaluate file-retrieval parameters that permit directory-climbing sequences beyond intended statement folders." },
        { num: "10", name: "Weak Authentication", desc: "Identify credential handling, legacy secrets, and verification gaps that weaken customer sign-in boundaries." },
        { num: "11", name: "Session Management Weakness", desc: "Examine predictable session identifiers, missing rotation, and insufficient cookie security attributes." },
        { num: "12", name: "JWT Validation Weakness", desc: "Review token verification flaws including weak signing secrets, missing algorithm checks, or unvalidated claims." },
        { num: "13", name: "Mass Assignment", desc: "Observe how binding raw request payloads directly to internal models lets callers alter protected attributes." },
        { num: "14", name: "Insecure File Upload", desc: "Test upload workflows that lack strict content-type inspection, extension allowlists, and isolated storage rules." },
        { num: "15", name: "Race Condition", desc: "Analyze concurrent balance or cashback operations where missing atomic locks allow unintended double-processing." },
        { num: "16", name: "Rate Limiting Weakness", desc: "Assess sensitive verification and login endpoints that lack effective request throttling or abuse controls." },
        { num: "17", name: "Open Redirect", desc: "Trace unvalidated redirect targets that can forward visitors from trusted banking routes to external destinations." },
        { num: "18", name: "XXE Injection", desc: "Investigate XML parsers configured with external entity resolution enabled during statement or data imports." },
        { num: "19", name: "Insecure Deserialization", desc: "Examine untrusted serialized pickle payloads processed without integrity signatures or strict type allowlists." },
        { num: "20", name: "Business Logic & Sensitive Exposure", desc: "Uncover negative monetary invariants and verbose internal debug exports that bypass surface checks." }
      ]
    },
    {
      id: "cartkart",
      label: "CartKart Store · E-Commerce",
      range: "Modules 21 — 34",
      dotClass: "tier-dot--practitioner",
      badgeClass: "objective-tier--practitioner",
      items: [
        { num: "21", name: "Checkout Price & Negative Quantity Tampering", desc: "Audit express checkout hidden pricing fields and negative item counts against server-side product catalog totals." },
        { num: "22", name: "Promo Coupon Stacking Bypass", desc: "Test comma-separated promotional code parsers for duplicate coupon redemption pushing payable amounts to zero." },
        { num: "23", name: "GraphQL Introspection & Hidden Mutation", desc: "Query exposed GraphQL __schema introspection metadata to uncover and invoke unguarded vendor rebate mutations." },
        { num: "24", name: "NoSQL Operator Injection", desc: "Exploit JSON-backed VIP flash-sale lookup APIs accepting $ne and $gt comparison query operators." },
        { num: "25", name: "Prototype Pollution via Recursive JSON Merge", desc: "Test deep object merge preferences handlers for unsanitized __proto__ and constructor.prototype property injection." },
        { num: "26", name: "Web Cache Poisoning via Proxy Headers", desc: "Probe unkeyed X-Forwarded-Host proxy headers reflected into cached storefront asset URLs." },
        { num: "27", name: "Permissive Origin-Reflected CORS + Credentials", desc: "Audit wallet token APIs echoing arbitrary Origin headers alongside Access-Control-Allow-Credentials: true." },
        { num: "28", name: "CRLF Header Injection on Gift Vouchers", desc: "Test URL-encoded %0d%0a sequences injected into downloadable voucher response headers." },
        { num: "29", name: "Seller Invoice Previewer SSRF", desc: "Exploit unvalidated internal URL fetching on vendor invoice previews to reach loopback and cloud metadata endpoints." },
        { num: "30", name: "One-Click Shipping & Payout CSRF", desc: "Forge state-changing delivery address and UPI payout updates across origins due to missing anti-CSRF verification." },
        { num: "31", name: "Flash-Sale Cashback Double-Spend Race", desc: "Bypass single-use festive cashback reward locks via concurrent parallel redemption bursts." },
        { num: "32", name: "Customer Order Receipt IDOR Enumeration", desc: "Enumerate sequential storefront order receipt IDs to access VIP corporate invoices across buyers." },
        { num: "33", name: "Seller Bulk Inventory XML XXE", desc: "Evaluate XML catalog feed parsers allowing <!DOCTYPE ... SYSTEM> external entity exfiltration." },
        { num: "34", name: "Stored XSS in Verified Product Reviews", desc: "Test unescaped HTML/JS script payloads inside verified customer product reviews executed by store moderators." }
      ]
    },
    {
      id: "nexuscorp",
      label: "NexusCorp Office · Enterprise & APIs",
      range: "Modules 35 — 54",
      dotClass: "tier-dot--advanced",
      badgeClass: "objective-tier--advanced",
      items: [
        { num: "35", name: "Pre-Auth SSO Session Fixation", desc: "Verify whether corporate SSO honors pre-planted ?sid= query session identifiers instead of rotating tokens on login." },
        { num: "36", name: "OWASP API1 BOLA & Field Exposure", desc: "Inspect employee REST APIs leaking CISO salary and production API keys on cross-user lookups." },
        { num: "37", name: "OWASP API5 Broken Function-Level Auth", desc: "Test administrative promotion endpoints accessible to standard employees without IT Admin role enforcement." },
        { num: "38", name: "Server-Side Template Injection (SSTI)", desc: "Evaluate IT memo template engines interpreting untrusted expression blocks into secret configuration dumps." },
        { num: "39", name: "OAuth2 redirect_uri Substring Bypass", desc: "Exploit loose substring validation on corporate SSO OAuth authorize callback URIs." },
        { num: "40", name: "SAML XML Comment-Splitting Auth Bypass", desc: "Test SAML XML NameID parsers vulnerable to canonicalization comment truncation before domain validation." },
        { num: "41", name: "Password Reset Host Header Poisoning", desc: "Tamper X-Forwarded-Host headers during password reset flows to hijack recovery links." },
        { num: "42", name: "HTTP Verb Tampering & Method Override", desc: "Bypass audit export route restrictions using X-HTTP-Method-Override headers." },
        { num: "43", name: "XPath Injection in Active Directory Lookup", desc: "Break out of corporate LDAP/XPath user filters to enumerate hidden executive accounts." },
        { num: "44", name: "OS Command Injection in NetOps Diagnostic", desc: "Chain shell metacharacters inside corporate internal ping diagnostic tools." },
        { num: "45", name: "Archive Zip-Slip Path Traversal", desc: "Craft ../../ archive entry paths extracting past intended contract workspace directories." },
        { num: "46", name: "Unsafe YAML Deserialization Linter", desc: "Audit DevOps pipeline config linters evaluating unsafe Python/YAML object constructor tags." },
        { num: "47", name: "JWT kid Path Traversal Signing Bypass", desc: "Point JWT kid headers at predictable empty system files to forge CISO signatures." },
        { num: "48", name: "Type Confusion MFA Verification Bypass", desc: "Exploit loose JSON array vs scalar OTP validation in corporate MFA checks." },
        { num: "49", name: "Predictable 4-Digit OTP Leakage", desc: "Identify deterministic seed formulas and leaked debug endpoints predicting active OTP codes." },
        { num: "50", name: "Dangling CNAME Cloud Asset Takeover", desc: "Detect unclaimed legacy cloud bucket DNS CNAME pointers across corporate subdomains." },
        { num: "51", name: "Cross-Site WebSocket Origin Hijack", desc: "Test internal real-time ticket buses accepting arbitrary cross-origin WebSocket dispatches." },
        { num: "52", name: "OWASP API4 Batch Resource Multiplier", desc: "Exploit uncapped verification batch API arrays permitting brute-force amplification per HTTP request." },
        { num: "53", name: "HTTP Request Smuggling (CL.TE Desync)", desc: "Simulate front-end Content-Length vs back-end Transfer-Encoding proxy desynchronization." },
        { num: "54", name: "Exposed CI Build .git/HEAD Secret Leak", desc: "Discover leaked VCS metadata repositories inside static enterprise build artifacts." }
      ]
    },
    {
      id: "soc",
      label: "SOC Blue Team · Phishing & Defense",
      range: "Modules 55 — 62",
      dotClass: "tier-dot--expert",
      badgeClass: "objective-tier--expert",
      items: [
        { num: "55", name: "Phishing Email Header & DMARC Spoof Triage", desc: "Analyze Return-Path, Reply-To, SPF, DKIM, and DMARC authentication failures in executive wire-fraud emails." },
        { num: "56", name: "Lookalike Domain & Credential Phishing URL Triage", desc: "Spot punycode/typosquatted corporate SSO login lures, registrar risk, and phishing kit IOCs." },
        { num: "57", name: "Malicious Office Macro Dropper Alert Triage", desc: "Correlate Excel WINWORD child cmd.exe/PowerShell execution trees, SHA-256 dropper hashes, and C2 beacons." },
        { num: "58", name: "Credential Stuffing & Account Takeover Forensics", desc: "Differentiate human typo failures from automated Hydra spraying and isolate breached session timestamps." },
        { num: "59", name: "WAF Bypass & SQLi Exfiltration Audit", desc: "Identify obfuscated inline-comment SQLi WAF evasion traffic and compute exfiltrated table & byte impact." },
        { num: "60", name: "DNS Exfiltration & High-Entropy Tunneling", desc: "Pinpoint compromised build servers hex-encoding credentials over repetitive DNS TXT queries." },
        { num: "61", name: "Kubernetes Privileged Pod & Secret Audit", desc: "Investigate anomalous hostPath root mounts and production secret enumeration in cluster API audit logs." },
        { num: "62", name: "Ransomware Breach Timeline & IR Containment", desc: "Reconstruct Patient Zero endpoint timeline and apply immediate SOAR host isolation containment controls." }
      ]
    }
  ],

  environments: [
    {
      id: "windows",
      name: "Windows 10 / 11 (PC & Laptop)",
      label: "ZERO INSTALL · INSTANT",
      recommended: true,
      icon: "monitor",
      description: "Launch BE A MASTERMIND and the sandboxed ROCK BANK target directly inside Chrome, Edge, or Brave on Windows — no Python setup, ZIP extracts, or firewall prompts.",
      platform: "Chrome, Edge, Firefox & Brave on Windows 10 / 11",
      requirements: "Browser + Internet only · Works on any low-spec laptop",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    },
    {
      id: "linux",
      name: "Kali Linux, Ubuntu & Parrot OS",
      label: "BURP & ZAP READY",
      recommended: false,
      icon: "terminal",
      description: "Route your Kali or Ubuntu browser through Burp Suite or OWASP ZAP straight against our live cloud `/bank`, `/shop`, and `/corp` targets without managing local ports.",
      platform: "Kali Linux, Ubuntu, Debian, Parrot OS & Arch",
      requirements: "Any Linux browser (optional Burp Suite / curl / Python)",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    },
    {
      id: "macos",
      name: "macOS (Apple Silicon M1–M4 & Intel)",
      label: "ZERO BUILD SETUP",
      recommended: false,
      icon: "cpu",
      description: "Practise all 62 multi-range Red Team & SOC Blue Team modules seamlessly in Safari, Chrome, or Firefox on Mac with zero Homebrew installs.",
      platform: "macOS Apple Silicon (M-series) & Intel Macs",
      requirements: "Safari / Chrome / Firefox — zero Terminal commands required",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    },
    {
      id: "android",
      name: "Android Mobile & Tablets",
      label: "MOBILE READY",
      recommended: false,
      icon: "smartphone",
      description: "Learn cybersecurity on the move — read walkthroughs, solve challenges, message friends, track streaks, and inspect web routes right from your Android phone.",
      platform: "Android Chrome, Firefox Mobile, iOS Safari & iPadOS",
      requirements: "Any mobile web browser — responsive UI",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    },
    {
      id: "docker-cloud",
      name: "Docker-Powered Cloud Isolation",
      label: "PRE-SANDBOXED",
      recommended: false,
      icon: "layers",
      description: "Our cloud platform already runs inside isolated Docker containers backed by Neon PostgreSQL — no local Docker Desktop or heavy RAM usage needed on your PC.",
      platform: "Managed Cloud Infrastructure (Always-On)",
      requirements: "Zero local RAM or CPU overhead on your device",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    },
    {
      id: "chromebook",
      name: "Chromebooks & Campus Labs",
      label: "CLASSROOM READY",
      recommended: false,
      icon: "book",
      description: "Locked school computer or Chromebook with no admin rights? Every student gets full access to Academy Books, Multi-Target Ranges, SOC Defense & Leaderboard in one browser tab.",
      platform: "ChromeOS, College Lab PCs & Restricted Workstations",
      requirements: "Standard HTTPS web access only",
      version: "Cloud Live v2.0",
      launchUrl: "https://rockbank-academy.onrender.com/"
    }
  ],

  docs: [
    {
      type: "CLOUD",
      title: "Launch Online Academy",
      desc: "Open the live BE A MASTERMIND Cyber Academy, register free, and explore 62+ hands-on labs across Web, E-Commerce, Enterprise APIs & SOC Defense.",
      status: "available",
      href: "https://rockbank-academy.onrender.com/",
      external: true,
      ctaLabel: "Launch Academy →"
    },
    {
      type: "TARGET",
      title: "Cloud-Safe ROCK BANK Target",
      desc: "Access the live simulated Indian banking environment safely inside your browser with per-visitor XSS & SSRF isolation.",
      status: "available",
      href: "https://rockbank-academy.onrender.com/bank/",
      external: true,
      ctaLabel: "Open Bank Lab →"
    },
    {
      type: "METHOD",
      title: "Browser, DevTools & Burp Guides",
      desc: "Domain-tabbed walkthroughs (Chrome DevTools, Burp Suite, curl & SOC triage) for all 62+ Academy challenges.",
      status: "available",
      href: "https://rockbank-academy.onrender.com/solutions",
      external: true,
      ctaLabel: "View Walkthroughs →"
    },
    {
      type: "SOCIAL",
      title: "Student Community & Friend Chat",
      desc: "Follow peers, track mutual friends, browse live solve feeds, and message learners directly inside the Academy.",
      status: "available",
      href: "https://rockbank-academy.onrender.com/community",
      external: true,
      ctaLabel: "Open Community →"
    },
    {
      type: "SUPPORT",
      title: "Customer Service & Ticket Desk",
      desc: "Raise any issue or lab question to generate an instant Ticket Token Number (RBL-...) with automated email updates.",
      status: "available",
      href: "support.html",
      ctaLabel: "Open Support Desk →"
    },
    {
      type: "CHANGELOG",
      title: "Release Notes",
      desc: "Platform overview, multi-range cloud changelog, and upcoming Digital Forensics, Python & Ethical Hacking books.",
      status: "available",
      href: "docs/release-notes.html",
      ctaLabel: "Read Release Notes ↗"
    },
    {
      type: "SAFETY",
      title: "Lab Safety & Rules of Engagement",
      desc: "Authorized educational scope, simulated data boundaries, and responsible security practice guidelines.",
      status: "available",
      href: "legal/lab-safety.html",
      ctaLabel: "Read Safety Policy ↗"
    }
  ]
};
