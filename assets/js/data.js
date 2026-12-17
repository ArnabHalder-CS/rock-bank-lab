/* ==========================================================================
   ROCK BANK LAB — Public Catalog Data
   Educational metadata only. Contains no flags, exploit payloads, or secrets.
   ========================================================================== */

window.ROCK_BANK_DATA = {
  tiers: [
    {
      id: "foundation",
      label: "Foundation",
      range: "Objectives 01 — 05",
      dotClass: "tier-dot--foundation",
      badgeClass: "objective-tier--foundation",
      items: [
        {
          num: "01",
          name: "SQL Injection",
          desc: "Examine how unsanitized user input in query construction alters database lookups and authentication checks."
        },
        {
          num: "02",
          name: "IDOR / BOLA",
          desc: "Investigate how predictable object identifiers allow unauthorized access to another customer's account or statement records."
        },
        {
          num: "03",
          name: "Broken Access Control",
          desc: "Assess endpoints and administrative actions that fail to verify caller permissions consistently across requests."
        },
        {
          num: "04",
          name: "Privilege Escalation",
          desc: "Understand how weak role validation allows standard customer accounts to reach elevated staff capabilities."
        },
        {
          num: "05",
          name: "Stored XSS",
          desc: "Analyze how persistent user-supplied content renders without contextual escaping inside shared banking views."
        }
      ]
    },
    {
      id: "practitioner",
      label: "Practitioner",
      range: "Objectives 06 — 10",
      dotClass: "tier-dot--practitioner",
      badgeClass: "objective-tier--practitioner",
      items: [
        {
          num: "06",
          name: "Reflected XSS",
          desc: "Trace how request parameters echoed back into HTTP responses can execute unintended script contexts in a browser."
        },
        {
          num: "07",
          name: "CSRF",
          desc: "Study how state-changing banking requests without anti-forgery tokens can be triggered across origins."
        },
        {
          num: "08",
          name: "SSRF",
          desc: "Inspect server-side URL fetching features that fail to restrict loopback hosts, internal services, or unsafe schemes."
        },
        {
          num: "09",
          name: "Path Traversal",
          desc: "Evaluate file-retrieval parameters that permit directory-climbing sequences beyond intended statement folders."
        },
        {
          num: "10",
          name: "Weak Authentication",
          desc: "Identify credential handling, password policy, and verification gaps that weaken customer sign-in boundaries."
        }
      ]
    },
    {
      id: "advanced",
      label: "Advanced",
      range: "Objectives 11 — 15",
      dotClass: "tier-dot--advanced",
      badgeClass: "objective-tier--advanced",
      items: [
        {
          num: "11",
          name: "Session Management Weakness",
          desc: "Examine predictable session identifiers, missing token rotation, and insufficient cookie security attributes."
        },
        {
          num: "12",
          name: "JWT Validation Weakness",
          desc: "Review token verification flaws including weak signing secrets, missing algorithm checks, or unvalidated claims."
        },
        {
          num: "13",
          name: "Mass Assignment",
          desc: "Observe how binding raw request payloads directly to internal models lets callers alter protected attributes."
        },
        {
          num: "14",
          name: "Insecure File Upload",
          desc: "Test upload workflows that lack strict content-type inspection, extension allowlists, and isolated storage rules."
        },
        {
          num: "15",
          name: "Race Condition",
          desc: "Analyze concurrent balance or transfer operations where missing atomic locks allow unintended double-processing."
        }
      ]
    },
    {
      id: "expert",
      label: "Expert",
      range: "Objectives 16 — 20",
      dotClass: "tier-dot--expert",
      badgeClass: "objective-tier--expert",
      items: [
        {
          num: "16",
          name: "Rate Limiting Weakness",
          desc: "Assess sensitive verification and transfer endpoints that lack effective request throttling or abuse controls."
        },
        {
          num: "17",
          name: "Open Redirect",
          desc: "Trace unvalidated redirect targets that can forward visitors from trusted banking routes to external destinations."
        },
        {
          num: "18",
          name: "XXE",
          desc: "Investigate XML parsers configured with external entity resolution enabled during statement or data imports."
        },
        {
          num: "19",
          name: "Insecure Deserialization",
          desc: "Examine untrusted serialized payloads processed without integrity signatures or strict type allowlists."
        },
        {
          num: "20",
          name: "Business Logic Vulnerability / Sensitive Information Exposure",
          desc: "Uncover multi-step banking workflow flaws and verbose internal data leaks that bypass surface-level checks."
        }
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
      description: "Route your Kali or Ubuntu browser through Burp Suite or OWASP ZAP straight against our live cloud `/bank` target without managing containers or local ports.",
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
      description: "Practise all 20 OWASP banking challenges seamlessly in Safari, Chrome, or Firefox on Mac with zero Homebrew installs or native wheel compilation.",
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
      description: "Locked school computer or Chromebook with no admin rights? Every student gets full access to Academy, Leaderboard, DMs, and ROCK BANK straight in one browser tab.",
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
