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
      manifestKey: "windows",
      name: "Windows / Unified Lab Package",
      label: "VERIFIED RELEASE",
      recommended: true,
      icon: "monitor",
      description: "Complete Windows 10/11 distribution with one-step installer (install_windows.bat), unified gateway (:8080), CyberLab Academy, Attack Box, and isolated ROCK BANK target.",
      platform: "Windows 10 / 11 (64-bit) with Python 3.10+",
      requirements: "Python 3.10+, 2 GB RAM free, loopback-only binding (127.0.0.1)",
      version: "v2.0.0",
      size: "136.2 KB",
      guideTitle: "Windows Setup Guide",
      guideSummary: "Extract the ZIP, run install_windows.bat to create .venv and clean databases, then launch start_lab.bat to open http://127.0.0.1:8080.",
      status: "available"
    },
    {
      id: "linux",
      manifestKey: "linux",
      name: "Linux Native Package",
      label: "RELEASE ARCHIVE READY",
      recommended: false,
      icon: "terminal",
      description: "Non-root Linux setup archive (install_linux.sh, start_lab.sh, stop_lab.sh, reset_lab.sh) for Kali Linux and Ubuntu distributions.",
      platform: "Kali Linux 2024+ / Ubuntu 22.04 LTS & 24.04 LTS",
      requirements: "Python 3.10+, python3-venv, pip, 2 GB RAM free, loopback-only binding",
      version: "v2.0.0",
      size: "96.7 KB",
      guideTitle: "Linux Native Setup Overview",
      guideSummary: "Extract the tar.gz archive in a non-root workspace, run ./install_linux.sh, then ./start_lab.sh.",
      status: "available"
    },
    {
      id: "docker",
      manifestKey: "docker",
      name: "Docker / Docker Compose",
      label: "RELEASE ARCHIVE READY",
      recommended: false,
      icon: "layers",
      description: "Three-container Compose stack (bank, platform, gateway) with non-root containers, persistent SQLite volumes, and 127.0.0.1 loopback binding.",
      platform: "Linux, Windows (Docker Desktop), macOS",
      requirements: "Docker Engine 24+, Compose v2, 2 GB RAM, localhost port binding",
      version: "v2.0.0",
      size: "127.1 KB",
      guideTitle: "Docker Compose Setup Overview",
      guideSummary: "Extract the ZIP, copy .env.example to .env, and run docker compose up -d --build.",
      status: "available"
    },
    {
      id: "macos",
      manifestKey: "macos",
      name: "macOS Package",
      label: "RELEASE ARCHIVE READY",
      recommended: false,
      icon: "cpu",
      description: "Native macOS setup package (install_macos.sh, start_macos.sh, stop_macos.sh, reset_macos.sh) for Intel and Apple Silicon systems.",
      platform: "macOS 13+ (Apple Silicon M-series & Intel x86_64)",
      requirements: "Python 3.10+, Xcode Command Line Tools (if compiling native wheels)",
      version: "v2.0.0",
      size: "126.0 KB",
      guideTitle: "macOS Setup Guidance",
      guideSummary: "Extract the ZIP, run chmod +x install_macos.sh start_macos.sh stop_macos.sh reset_macos.sh && ./install_macos.sh.",
      status: "available"
    },
    {
      id: "docs-bundle",
      name: "Documentation & Checksums",
      label: "AVAILABLE",
      recommended: false,
      icon: "book",
      description: "Installation PDFs, student quickstart commands, troubleshooting guide, release notes, and SHA-256 verification checksums.",
      platform: "All supported student platforms",
      requirements: "Modern web browser or PDF reader",
      version: "v2.0.0",
      size: "7 PDFs + SHA256SUMS",
      guideTitle: "Documentation Centre",
      guideSummary: "Browse the Documentation Centre below to open or download verified PDF guides and SHA-256 checksums.",
      status: "scroll_docs"
    }
  ],

  docs: [
    {
      manifestKey: "installation_guide",
      type: "PDF GUIDE",
      title: "Installation Guide PDF",
      desc: "Complete environment selection checklist, unified gateway overview, safety boundaries, and first-run steps.",
      status: "available"
    },
    {
      manifestKey: "windows_guide",
      type: "PDF GUIDE",
      title: "Windows Setup Guide PDF",
      desc: "Automated install_windows.bat walkthrough, start/stop/reset commands, and optional Google OAuth setup.",
      status: "available"
    },
    {
      manifestKey: "linux_guide",
      type: "PDF GUIDE",
      title: "Linux Setup Guide PDF",
      desc: "Non-root setup steps for Kali Linux and Ubuntu virtual environments with Python venv configuration.",
      status: "available"
    },
    {
      manifestKey: "docker_guide",
      type: "PDF GUIDE",
      title: "Docker Setup Guide PDF",
      desc: "Container orchestration guide, loopback port binding, persistent volumes, and reset commands.",
      status: "available"
    },
    {
      manifestKey: "macos_guide",
      type: "PDF GUIDE",
      title: "macOS Setup Guide PDF",
      desc: "Native Apple Silicon and Intel macOS setup walkthrough, brew prerequisites, and stop/reset commands.",
      status: "available"
    },
    {
      manifestKey: "commands_guide",
      type: "REFERENCE",
      title: "Commands and Examples PDF",
      desc: "Seven-step student workflow, gateway health checks, custom port flags, and safe reset commands.",
      status: "available"
    },
    {
      manifestKey: "troubleshooting_guide",
      type: "TROUBLESHOOTING",
      title: "Troubleshooting Guide PDF",
      desc: "Fixes for port conflicts, Windows SQLite locks during reset, missing dependencies, and single-use lab resets.",
      status: "available"
    },
    {
      type: "CHANGELOG",
      title: "Release Notes",
      desc: "v2.0.0 release summary, separated documentation overview, and platform package list.",
      status: "available",
      href: "docs/release-notes.html",
      ctaLabel: "Read Release Notes ↗"
    },
    {
      manifestKey: "checksums",
      type: "INTEGRITY",
      title: "SHA-256 Checksums",
      desc: "Cryptographic SHA-256 verification manifest for all v2.0.0 downloadable archives and PDFs.",
      status: "available",
      ctaLabel: "Download SHA256SUMS.txt ↓"
    }
  ]
};
