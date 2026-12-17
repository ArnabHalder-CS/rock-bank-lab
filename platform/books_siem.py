"""
Academy Books Catalog & Pure Blue Team SOC / Phishing Defense Labs
for BE A MASTERMIND Cybersecurity Academy.

Design guarantees:
- Zero Splunk UI or vendor clutter: SOC labs focus on Phishing Forensics, Header/DMARC
  inspection, Auth/WAF triage, Threat Hunting, Cloud/K8s Audit & Incident Response.
- Zero Red/Blue overlap: Red Team modules target exploitation across ROCK Bank, CartKart,
  and NexusCorp; SOC Blue Team modules focus strictly on defensive triage and containment.
- Zero answer spoiling: challenge briefings expose raw telemetry artifacts & clues only;
  full walkthroughs live strictly inside the Solutions Hub (`/solutions?tab=soc`).
"""

import hashlib
import os
import re
from collections import Counter


ACADEMY_BOOKS = [
    {
        "slug": "red-team",
        "title": "Red Team & Offensive VAPT",
        "subtitle": "Web, Auth, E-Commerce, Enterprise API & Cloud Exploitation",
        "badge": "RED TEAM BOOK",
        "level": "Beginner -> Expert",
        "status": "active",
        "accent": "#F43F5E",
        "accent2": "#FB923C",
        "description": (
            "Hands-on offensive security across 3 isolated target applications: ROCK Bank (20 classic web labs), "
            "CartKart Store (14 e-commerce SSRF, CSRF, Race, IDOR & API flaws), and NexusCorp Workplace (20 SSO, OWASP API, DevOps & cloud labs)."
        ),
        "completion_cert_slug": "book-red-team",
        "exam_slug": "cpt",
        "exam_title": "Certified Web & API Penetration Tester (BAM-CPT)",
        "bank_modules": [
            "sql_injection",
            "idor",
            "broken_access_control",
            "privilege_escalation",
            "stored_xss",
            "reflected_xss",
            "csrf",
            "ssrf",
            "path_traversal",
            "weak_auth",
            "session_mgmt",
            "jwt_weakness",
            "mass_assignment",
            "insecure_upload",
            "race_condition",
            "rate_limiting",
            "open_redirect",
            "xxe",
            "insecure_deserialization",
            "business_logic_info_exposure",
        ],
        "siem_modules": [],
        "target_modules": [
            "shop_price_tamper",
            "shop_coupon_stack",
            "shop_graphql_introspect",
            "shop_nosql_search",
            "shop_proto_pollution",
            "shop_cache_poison",
            "shop_cors_wallet",
            "shop_crlf_voucher",
            "shop_invoice_ssrf",
            "shop_csrf_address",
            "shop_flash_race",
            "shop_order_idor",
            "shop_xml_xxe",
            "shop_review_xss",
            "corp_session_fixation",
            "corp_api_bola",
            "corp_api_bfla",
            "corp_ssti_memo",
            "corp_oauth_redirect",
            "corp_saml_comment",
            "corp_host_reset",
            "corp_verb_tamper",
            "corp_xpath_ad",
            "corp_cmd_ping",
            "corp_zip_slip",
            "corp_yaml_deser",
            "corp_jwt_kid",
            "corp_mfa_bypass",
            "corp_otp_predict",
            "corp_cloud_cname",
            "corp_ws_hijack",
            "corp_api_batch",
            "corp_smuggle_clte",
            "corp_git_secrets",
        ],
    },
    {
        "slug": "soc-blue-team",
        "title": "SOC Blue Team & Phishing Defense",
        "subtitle": "Phishing Triage, Email Forensics, Alert Hunting & Incident Response",
        "badge": "BLUE TEAM BOOK",
        "level": "Beginner -> Expert",
        "status": "active",
        "accent": "#38BDF8",
        "accent2": "#2563EB",
        "description": (
            "100% defensive Blue Team track: dissect spoofed phishing headers (SPF/DKIM/DMARC), analyze typosquatting links "
            "& invoice macros, hunt WAF/DNS/Kubernetes alerts, and lead ransomware containment playbooks."
        ),
        "completion_cert_slug": "book-soc-blue-team",
        "exam_slug": "csoc",
        "exam_title": "Certified SOC Analyst & Incident Responder (BAM-CSOC)",
        "bank_modules": [],
        "siem_modules": [
            "soc-phishing-headers",
            "soc-phishing-lookalike",
            "soc-phishing-macro",
            "soc-bruteforce-triage",
            "soc-waf-sqli-bypass",
            "soc-dns-c2-beacon",
            "soc-k8s-escape",
            "soc-ir-containment",
        ],
        "target_modules": [],
    },
    {
        "slug": "digital-forensics",
        "title": "Digital Forensics & DFIR",
        "subtitle": "Memory Triage, Disk Artifacts & Malware Timeline Analysis",
        "badge": "COMING SOON",
        "level": "Intermediate -> Expert",
        "status": "upcoming",
        "accent": "#10B981",
        "accent2": "#06B6D4",
        "description": "Acquire volatile memory, recover deleted filesystem artifacts, inspect MFT timelines, and reconstruct breach chains.",
        "completion_cert_slug": "",
        "exam_slug": "",
        "exam_title": "Certified Digital Forensics Examiner (BAM-CDFE)",
        "bank_modules": [],
        "siem_modules": [],
        "target_modules": [],
    },
    {
        "slug": "networking-os",
        "title": "Networking & OS Security",
        "subtitle": "TCP/IP Packet Analysis, Linux Hardening & Firewall Engineering",
        "badge": "COMING SOON",
        "level": "Beginner -> Advanced",
        "status": "upcoming",
        "accent": "#8B5CF6",
        "accent2": "#6366F1",
        "description": "Dissect PCAP captures, troubleshoot DNS/TLS handshakes, lock down systemd services, and build nftables rulesets.",
        "completion_cert_slug": "",
        "exam_slug": "",
        "exam_title": "Certified Network Defense Engineer (BAM-CNDE)",
        "bank_modules": [],
        "siem_modules": [],
        "target_modules": [],
    },
    {
        "slug": "python-cyber",
        "title": "Python for Cybersecurity",
        "subtitle": "Log Parsers, Scanners, YARA Automation & Defense Tooling",
        "badge": "COMING SOON",
        "level": "Beginner -> Advanced",
        "status": "upcoming",
        "accent": "#F59E0B",
        "accent2": "#EAB308",
        "description": "Write concurrent scanners, Threat-Intel API enrichers, alert forwarders, and automated security test harnesses.",
        "completion_cert_slug": "",
        "exam_slug": "",
        "exam_title": "Certified Python Security Engineer (BAM-CPSE)",
        "bank_modules": [],
        "siem_modules": [],
        "target_modules": [],
    },
    {
        "slug": "ethical-hacking",
        "title": "Ethical Hacking Mastery",
        "subtitle": "Full-Scope Recon, Active Directory & Privilege Escalation",
        "badge": "COMING SOON",
        "level": "Beginner -> Expert",
        "status": "upcoming",
        "accent": "#EC4899",
        "accent2": "#F43F5E",
        "description": "End-to-end adversary emulation covering OSINT, service enumeration, Kerberoasting, pivoting, and executive reporting.",
        "completion_cert_slug": "",
        "exam_slug": "",
        "exam_title": "Certified Ethical Security Professional (BAM-CESP)",
        "bank_modules": [],
        "siem_modules": [],
        "target_modules": [],
    },
]
BOOKS_BY_SLUG = {b["slug"]: b for b in ACADEMY_BOOKS}


# ---------------------------------------------------------------------------
# 8 Pure Blue Team SOC & Phishing Defense Investigations
# ---------------------------------------------------------------------------

SOC_LABS = [
    {
        "slug": "soc-phishing-headers",
        "title": "SOC 01: Phishing Email Header & DMARC Spoof Triage",
        "category": "Phishing Forensics",
        "difficulty": "Beginner",
        "points": 125,
        "estimated_mins": 15,
        "scenario": (
            "An urgent wire-transfer email claiming to be from the CFO landed in Finance. Inspect the captured "
            "SMTP gateway headers and compare the display `From`, envelope `Return-Path`, `Reply-To`, and authentication verdicts."
        ),
        "artifact": (
            "--- EMAIL HEADER CAPTURE #1 (SUSPICIOUS) ---\n"
            "Received: from smtp-out.mailer-promo88.xyz (194.26.135.77) by mx.rockbank.local\n"
            "Return-Path: <bounce@mailer-promo88.xyz>\n"
            "From: \"Vikram CFO\" <cfo@rockbank-corp.com>\n"
            "Reply-To: treasury-desk@fastmail-secure.cc\n"
            "Subject: Urgent Wire Release Approval #8821\n"
            "Authentication-Results: spf=fail smtp.mailfrom=mailer-promo88.xyz; dkim=none; dmarc=fail\n\n"
            "--- EMAIL HEADER CAPTURE #2 (LEGITIMATE BASELINE) ---\n"
            "Received: from mail.be-a-mastermind.onrender.com (54.186.10.22) by mx.rockbank.local\n"
            "Return-Path: <security@be-a-mastermind.onrender.com>\n"
            "From: security@be-a-mastermind.onrender.com\n"
            "Authentication-Results: spf=pass; dkim=pass; dmarc=pass"
        ),
        "logs": [
            {
                "_time": "2026-12-16T16:05:11Z",
                "index": "mail_gateway",
                "header_from": "cfo@rockbank-corp.com",
                "return_path": "bounce@mailer-promo88.xyz",
                "reply_to": "treasury-desk@fastmail-secure.cc",
                "origin_ip": "194.26.135.77",
                "spf": "fail",
                "dkim": "none",
                "dmarc": "fail",
            },
            {
                "_time": "2026-12-16T16:09:45Z",
                "index": "mail_gateway",
                "header_from": "security@be-a-mastermind.onrender.com",
                "return_path": "security@be-a-mastermind.onrender.com",
                "reply_to": "security@be-a-mastermind.onrender.com",
                "origin_ip": "54.186.10.22",
                "spf": "pass",
                "dkim": "pass",
                "dmarc": "pass",
            },
        ],
        "hints": [
            "Look at the Return-Path domain after '@' in the email where dmarc=fail.",
            "Compare the Display From address against the hidden Reply-To destination.",
        ],
        "questions": [
            {"id": "q1", "prompt": "True envelope Return-Path domain sending the spoofed email?", "placeholder": "domain", "answer": "mailer-promo88.xyz"},
            {"id": "q2", "prompt": "External Reply-To address hijacking Finance replies?", "placeholder": "email", "answer": "treasury-desk@fastmail-secure.cc"},
            {"id": "q3", "prompt": "Originating SMTP server IPv4 on the failed DMARC capture?", "placeholder": "x.x.x.x", "answer": "194.26.135.77"},
        ],
        "solution": (
            "1. Examine `Authentication-Results` on Capture #1: SPF=`fail`, DKIM=`none`, DMARC=`fail`.\n"
            "2. Envelope sender `Return-Path` shows domain `mailer-promo88.xyz` sent from `194.26.135.77`.\n"
            "3. `Reply-To` diverts victim responses to `treasury-desk@fastmail-secure.cc`.\n"
            "Remediation: Enforce DMARC `p=reject` and tag external Reply-To mismatches in quarantine."
        ),
    },
    {
        "slug": "soc-phishing-lookalike",
        "title": "SOC 02: Typosquatted Phishing URL & Credential Harvester Triage",
        "category": "Phishing Forensics",
        "difficulty": "Beginner",
        "points": 125,
        "estimated_mins": 15,
        "scenario": (
            "Three employees clicked a fake HR Benefits renewal link from their inbox. Analyze the captured proxy click telemetry "
            "to isolate the homograph/typosquatted domain, phishing path, and credential drop endpoint."
        ),
        "artifact": (
            "--- SECURE WEB GATEWAY URL LOG ---\n"
            "10:02:11Z ALLOW user=priya.nair url=https://intranet.nexuscorp.local/benefits (category=internal)\n"
            "10:04:19Z ALERT user=rohit.sharma referer=webmail url=hxxps://nxuscorp-hr-portal[.]top/sso/verify.php?r=login dst_ip=185.174.136.42\n"
            "10:04:31Z ALERT user=rohit.sharma method=POST url=hxxps://nxuscorp-hr-portal[.]top/api/collect_creds.php status=200 bytes_out=412\n"
            "10:05:02Z ALERT user=neha.kapoor method=GET url=hxxps://nxuscorp-hr-portal[.]top/sso/verify.php status=200"
        ),
        "logs": [
            {"_time": "2026-12-16T10:04:19Z", "user": "rohit.sharma", "domain": "nxuscorp-hr-portal.top", "uri": "/sso/verify.php", "dst_ip": "185.174.136.42", "method": "GET"},
            {"_time": "2026-12-16T10:04:31Z", "user": "rohit.sharma", "domain": "nxuscorp-hr-portal.top", "uri": "/api/collect_creds.php", "dst_ip": "185.174.136.42", "method": "POST"},
        ],
        "hints": [
            "Remove defanging brackets `[.]` when reporting the real indicator domain.",
            "Look at which employee submitted a POST request to `/api/collect_creds.php`.",
        ],
        "questions": [
            {"id": "q1", "prompt": "Refanged typosquatted phishing domain name?", "placeholder": "domain.tld", "answer": "nxuscorp-hr-portal.top"},
            {"id": "q2", "prompt": "Employee username who submitted credentials via POST?", "placeholder": "username", "answer": "rohit.sharma"},
            {"id": "q3", "prompt": "Server endpoint path collecting stolen credentials?", "placeholder": "/path/file", "answer": "/api/collect_creds.php"},
        ],
        "solution": (
            "1. Notice `nxuscorp-hr-portal.top` drops the 'e' from NexusCorp (classic typosquatting).\n"
            "2. `rohit.sharma` executed a POST request to `/api/collect_creds.php` hosted on `185.174.136.42`.\n"
            "Remediation: Immediately reset `rohit.sharma` sessions/passwords, sinkhole `nxuscorp-hr-portal.top`, and sweep mail for matching URLs."
        ),
    },
    {
        "slug": "soc-phishing-macro",
        "title": "SOC 03: Malicious Invoice Macro & PowerShell C2 Beacon",
        "category": "Endpoint & Phishing",
        "difficulty": "Intermediate",
        "points": 150,
        "estimated_mins": 20,
        "scenario": (
            "EDR raised a medium-severity alert on a Finance workstation after an employee opened an email invoice attachment. "
            "Review the mail gateway trace and Sysmon process lineage below to extract every C2 indicator."
        ),
        "artifact": (
            "--- MAIL TRACE ---\n"
            "time=09:10:02Z sender=billing@rnicrosoft-invoices.com recipient=vikram.joshi@rockbank.local attachment=Invoice_88412_Final.xlsm dmarc=fail\n\n"
            "--- EDR PROCESS TREE (HOST: FIN-WS-014 | USER: vikram.joshi) ---\n"
            "09:14:08Z PID=4102 Parent=EXPLORER.EXE -> Image=EXCEL.EXE Cmd='EXCEL.EXE Invoice_88412_Final.xlsm'\n"
            "09:14:15Z PID=4988 Parent=EXCEL.EXE -> Image=powershell.exe Cmd='powershell.exe -NoP -W Hidden -Enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=' DstIP=45.142.214.99:443\n"
            "09:15:20Z PID=5120 Parent=powershell.exe -> Image=rundll32.exe Cmd='rundll32.exe C:\\ProgramData\\update_svc.dll,Start' DstIP=45.142.214.99:443"
        ),
        "logs": [
            {"_time": "2026-12-16T09:10:02Z", "sender": "billing@rnicrosoft-invoices.com", "attachment": "Invoice_88412_Final.xlsm", "dmarc": "fail"},
            {"_time": "2026-12-16T09:14:15Z", "host": "FIN-WS-014", "parent_process": "EXCEL.EXE", "process_name": "powershell.exe", "dst_ip": "45.142.214.99"},
        ],
        "hints": [
            "Look closely at the homoglyph spelling in the sender domain (`rn` mimicking `m`).",
            "Inspect the remote IP contacted on port 443 by `powershell.exe` and `rundll32.exe`.",
        ],
        "questions": [
            {"id": "q1", "prompt": "Spoofed lookalike sender domain in the malicious email?", "placeholder": "domain", "answer": "rnicrosoft-invoices.com"},
            {"id": "q2", "prompt": "Malicious macro-enabled attachment filename?", "placeholder": "file.xlsm", "answer": "Invoice_88412_Final.xlsm"},
            {"id": "q3", "prompt": "Compromised workstation hostname?", "placeholder": "HOST", "answer": "FIN-WS-014"},
            {"id": "q4", "prompt": "External C2 IPv4 contacted over TLS?", "placeholder": "x.x.x.x", "answer": "45.142.214.99"},
        ],
        "solution": (
            "1. Sender impersonates Microsoft using `rn` (`rnicrosoft-invoices.com`) with failed DMARC.\n"
            "2. `EXCEL.EXE` spawning hidden encoded `powershell.exe` is high-confidence macro execution.\n"
            "3. Both stages beacon out to `45.142.214.99` on workstation `FIN-WS-014`."
        ),
    },
    {
        "slug": "soc-bruteforce-triage",
        "title": "SOC 04: Credential Stuffing & Account Takeover Forensics",
        "category": "Auth Monitoring",
        "difficulty": "Beginner",
        "points": 120,
        "estimated_mins": 15,
        "scenario": (
            "Authentication logs show multiple failed logins against `/login` followed by an unusual successful session opening `/admin/vault`. "
            "Separate normal user typos from the automated password-spraying attacker."
        ),
        "artifact": (
            "02:11:04Z src=103.42.19.88 user=arjun.mehta POST /login status=200 ua='Mozilla/5.0'\n"
            "02:12:10Z src=185.220.101.47 user=admin POST /login status=401 ua='Hydra/9.5'\n"
            "02:12:11Z src=185.220.101.47 user=root POST /login status=401 ua='Hydra/9.5'\n"
            "02:12:12Z src=185.220.101.47 user=priya.nair POST /login status=401 ua='Hydra/9.5'\n"
            "02:14:33Z src=185.220.101.47 user=priya.nair POST /login status=200 bytes=5480 ua='Hydra/9.5'\n"
            "02:15:02Z src=185.220.101.47 user=priya.nair GET /admin/vault status=200 bytes=18240 ua='Hydra/9.5'\n"
            "02:16:40Z src=49.36.212.14 user=rohit.sharma POST /login status=401 ua='Chrome/131.0'"
        ),
        "logs": [
            {"_time": "2026-12-16T02:12:10Z", "src_ip": "185.220.101.47", "user": "admin", "status": "401", "user_agent": "Hydra/9.5"},
            {"_time": "2026-12-16T02:14:33Z", "src_ip": "185.220.101.47", "user": "priya.nair", "status": "200", "user_agent": "Hydra/9.5"},
        ],
        "hints": [
            "Filter out normal browser user-agents (`Mozilla`, `Chrome`).",
            "Note the exact ISO timestamp on the 200 OK login from the brute-force tool.",
        ],
        "questions": [
            {"id": "q1", "prompt": "External IPv4 executing the brute-force attack?", "placeholder": "x.x.x.x", "answer": "185.220.101.47"},
            {"id": "q2", "prompt": "Staff account compromised by the attack?", "placeholder": "username", "answer": "priya.nair"},
            {"id": "q3", "prompt": "Automated attack tool User-Agent signature?", "placeholder": "Tool/Version", "answer": "Hydra/9.5"},
            {"id": "q4", "prompt": "ISO-8601 UTC timestamp of the successful breach (YYYY-MM-DDTHH:MM:SSZ)?", "placeholder": "2026-...", "answer": "2026-12-16T02:14:33Z"},
        ],
        "solution": (
            "Attacker `185.220.101.47` sprayed credentials using `Hydra/9.5`, compromised `priya.nair` at `2026-12-16T02:14:33Z`, "
            "and accessed `/admin/vault` 29 seconds later."
        ),
    },
    {
        "slug": "soc-waf-sqli-bypass",
        "title": "SOC 05: WAF Bypass & Database Exfiltration Audit",
        "category": "Web Defense & WAF",
        "difficulty": "Intermediate",
        "points": 150,
        "estimated_mins": 20,
        "scenario": (
            "The reverse proxy WAF blocked automated scanner noise (`403`) but allowed one obfuscated request returning nearly 1 MB of data. "
            "Inspect the HTTP inspection telemetry to extract the attacker IP, exfiltrated table, and byte count."
        ),
        "artifact": (
            "04:01:12Z src=198.51.100.22 uri='/.env' status=403 bytes=284 ua='Nuclei/3.2' waf='BLOCKED'\n"
            "04:02:05Z src=91.199.118.73 uri='/api/statements/search?q=test\\'' status=403 bytes=310 ua='sqlmap/1.8' waf='BLOCKED'\n"
            "04:04:19Z src=91.199.118.73 uri='/api/statements/search?q=x%27/**/UnIoN/**/SeLeCt/**/1,username,aadhaar_hash,balance/**/FrOm/**/kyc_vault--' status=200 bytes=984210 ua='curl/8.6.0' waf='ALLOWED_BYPASS'\n"
            "04:05:11Z src=103.42.19.88 uri='/api/statements/search?q=salary' status=200 bytes=2410 ua='Mozilla/5.0' waf='ALLOWED'"
        ),
        "logs": [
            {"_time": "2026-12-16T04:04:19Z", "src_ip": "91.199.118.73", "status": "200", "bytes_out": "984210", "user_agent": "curl/8.6.0"},
        ],
        "hints": [
            "Focus on the `ALLOWED_BYPASS` line with mixed-case SQL keywords separated by `/**/`.",
        ],
        "questions": [
            {"id": "q1", "prompt": "IPv4 address that bypassed the WAF using inline comments?", "placeholder": "x.x.x.x", "answer": "91.199.118.73"},
            {"id": "q2", "prompt": "Database table targeted in the `FrOm` clause?", "placeholder": "table_name", "answer": "kyc_vault"},
            {"id": "q3", "prompt": "Exact HTTP response byte count (`bytes=`) dumped?", "placeholder": "number", "answer": "984210"},
            {"id": "q4", "prompt": "HTTP User-Agent used on the bypassed request?", "placeholder": "agent", "answer": "curl/8.6.0"},
        ],
        "solution": (
            "`91.199.118.73` used SQL inline comments `/**/` with alternating case (`UnIoN SeLeCt`) to evade naive regex rules, "
            "dumping `984210` bytes from table `kyc_vault` via `curl/8.6.0`."
        ),
    },
    {
        "slug": "soc-dns-c2-beacon",
        "title": "SOC 06: DNS Exfiltration & High-Entropy Tunnel Detection",
        "category": "Network Defense",
        "difficulty": "Intermediate",
        "points": 175,
        "estimated_mins": 20,
        "scenario": (
            "DNS resolver telemetry recorded repetitive high-entropy subdomain lookups leaving a build server. "
            "Analyze the DNS query table to pinpoint the compromised internal host, tunnel domain, and query record type."
        ),
        "artifact": (
            "20:01:02Z host=HR-LT-02 qtype=A domain=microsoft.com query=login.microsoft.com bytes=64\n"
            "20:04:10Z host=DEV-SRV-08 qtype=TXT domain=cdn-telemetry88.xyz query=4a6f686e5f64625f70617373.cdn-telemetry88.xyz bytes=1420\n"
            "20:04:12Z host=DEV-SRV-08 qtype=TXT domain=cdn-telemetry88.xyz query=7373685f707269765f6b6579.cdn-telemetry88.xyz bytes=1490\n"
            "20:04:14Z host=DEV-SRV-08 qtype=TXT domain=cdn-telemetry88.xyz query=524f434b42414e4b5f4b4559.cdn-telemetry88.xyz bytes=1440"
        ),
        "logs": [
            {"_time": "2026-12-16T20:04:10Z", "src_host": "DEV-SRV-08", "qtype": "TXT", "root_domain": "cdn-telemetry88.xyz"},
        ],
        "hints": [
            "Hex-encoded strings before the root domain signal DNS data staging.",
        ],
        "questions": [
            {"id": "q1", "prompt": "Internal host exfiltrating hex chunks over DNS?", "placeholder": "HOST", "answer": "DEV-SRV-08"},
            {"id": "q2", "prompt": "External tunnel root domain receiving the queries?", "placeholder": "domain", "answer": "cdn-telemetry88.xyz"},
            {"id": "q3", "prompt": "DNS record type (`qtype`) abused by the tunnel?", "placeholder": "TYPE", "answer": "TXT"},
        ],
        "solution": (
            "`DEV-SRV-08` is hex-encoding secrets (such as `ssh_priv_key`) into subdomain labels sent via `TXT` queries to `cdn-telemetry88.xyz`."
        ),
    },
    {
        "slug": "soc-k8s-escape",
        "title": "SOC 07: Kubernetes Privileged Pod & Secret Audit",
        "category": "Cloud Defense",
        "difficulty": "Advanced",
        "points": 200,
        "estimated_mins": 25,
        "scenario": (
            "Cluster API Server audit logs alerted on an anomalous pod creation mounting the underlying worker node root filesystem, "
            "followed immediately by secret enumeration in a production namespace."
        ),
        "artifact": (
            "21:10:00Z verb=create user='system:serviceaccount:ci:deployer-sa' namespace=prod-vault resource=pods name=debug-shell-escape hostPath=/ action=privileged_hostpath_mount\n"
            "21:11:15Z verb=get user='system:serviceaccount:ci:deployer-sa' namespace=prod-vault resource=secrets/db-master-creds action=secret_exfiltration\n"
            "21:12:00Z verb=watch user='kube-scheduler' namespace=kube-system resource=nodes action=normal"
        ),
        "logs": [
            {"_time": "2026-12-16T21:10:00Z", "user": "system:serviceaccount:ci:deployer-sa", "namespace": "prod-vault", "pod_name": "debug-shell-escape"},
        ],
        "hints": [
            "Look at the exact `user=` service account string creating `pods` with `hostPath=/`.",
        ],
        "questions": [
            {"id": "q1", "prompt": "Over-privileged Kubernetes service account (`user=`) abused?", "placeholder": "system:serviceaccount:...", "answer": "system:serviceaccount:ci:deployer-sa"},
            {"id": "q2", "prompt": "Rogue pod name deployed with hostPath access?", "placeholder": "pod", "answer": "debug-shell-escape"},
            {"id": "q3", "prompt": "Production namespace targeted for secret exfiltration?", "placeholder": "ns", "answer": "prod-vault"},
        ],
        "solution": (
            "Service account `system:serviceaccount:ci:deployer-sa` created `debug-shell-escape` in `prod-vault` to dump `secrets/db-master-creds`. "
            "Fix via Pod Security Admission (`restricted`) and RBAC least privilege."
        ),
    },
    {
        "slug": "soc-ir-containment",
        "title": "SOC 08: Ransomware Breach Timeline & Containment Playbook",
        "category": "Incident Response",
        "difficulty": "Advanced",
        "points": 225,
        "estimated_mins": 25,
        "scenario": (
            "A P1 containment incident is underway after dropper activity appeared on Finance endpoints. Review the SOAR timeline "
            "and identify Patient Zero, the recurring dropper hash, and the immediate Step 1 isolation control."
        ),
        "artifact": (
            "Step 1 (23:00:10Z) | Host=ACCT-PC-19 | Event=Initial Dropper | SHA256=e3b0c44298fc1c149afbf4c8996fb924 | Playbook=edr_host_isolate\n"
            "Step 2 (23:02:45Z) | Host=ACCT-PC-19 | Event=LSASS Credential Dump | SHA256=9f86d081884c7d659a2feaa0c55ad015 | Playbook=krbtgt_double_reset\n"
            "Step 3 (23:05:19Z) | Host=FILE-SRV-01 | Event=SMB Lateral Staging | SHA256=e3b0c44298fc1c149afbf4c8996fb924 | Playbook=smb_egress_block"
        ),
        "logs": [
            {"_time": "2026-12-16T23:00:10Z", "step": "1_initial_access", "host": "ACCT-PC-19", "ioc_sha256": "e3b0c44298fc1c149afbf4c8996fb924", "containment_action": "edr_host_isolate"},
        ],
        "hints": [
            "Match the hostname and SHA256 hash on Step 1 before lateral movement to FILE-SRV-01.",
        ],
        "questions": [
            {"id": "q1", "prompt": "Patient Zero workstation hostname in Step 1?", "placeholder": "HOST", "answer": "ACCT-PC-19"},
            {"id": "q2", "prompt": "Dropper hash seen in both Step 1 and Step 3?", "placeholder": "hash", "answer": "e3b0c44298fc1c149afbf4c8996fb924"},
            {"id": "q3", "prompt": "Immediate Step 1 containment action (`Playbook=`)?", "placeholder": "action_name", "answer": "edr_host_isolate"},
        ],
        "solution": (
            "Patient Zero is `ACCT-PC-19` infected by `e3b0c44298fc1c149afbf4c8996fb924`; isolate immediately via `edr_host_isolate` before lateral staging hits `FILE-SRV-01`."
        ),
    },
]

# Backward-compatible aliases so existing imports stay clean
SIEM_LABS = SOC_LABS
SOC_LABS_BY_SLUG = {lab["slug"]: lab for lab in SOC_LABS}
SIEM_LABS_BY_SLUG = SOC_LABS_BY_SLUG


def _match_clause(event: dict, token: str) -> bool:
    if "=" in token:
        key, _, val = token.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        ev_val = str(event.get(key, ""))
        if val.endswith("*") and len(val) > 1:
            return ev_val.lower().startswith(val[:-1].lower())
        if "*" in val:
            pat = "^" + re.escape(val).replace(r"\*", ".*") + "$"
            return bool(re.match(pat, ev_val, flags=re.IGNORECASE))
        return ev_val.lower() == val.lower()
    needle = token.strip().strip('"').strip("'").lower()
    if not needle or needle == "*":
        return True
    blob = " ".join(f"{k}={v}" for k, v in event.items()).lower()
    return needle in blob


def run_spl_query(events: list, query: str) -> dict:
    """Filter and tabulate synthetic incident telemetry records cleanly."""
    raw_q = (query or "").strip() or "*"
    stages = [s.strip() for s in raw_q.split("|") if s.strip()]
    first = stages[0]
    if first.lower().startswith("search "):
        first = first[7:].strip()

    tokens = re.findall(r'[^\s"]+="[^"]*"|[^\s\']+\'[^\']*\'|\S+', first)
    current = [dict(ev) for ev in events if all(_match_clause(ev, tok) for tok in tokens)]
    total_matched = len(current)

    field_counts = {}
    for ev in current:
        for k, v in ev.items():
            if str(v) == "-":
                continue
            field_counts.setdefault(k, Counter())[str(v)] += 1
    interesting_fields = [
        {"name": k, "unique": len(cnt), "top": cnt.most_common(4)}
        for k, cnt in sorted(field_counts.items())
    ]

    mode = "events"
    columns = []
    rows = current

    for pipe_stage in stages[1:]:
        low = pipe_stage.lower()
        if low.startswith("search "):
            sub_toks = re.findall(r'[^\s"]+="[^"]*"|\S+', pipe_stage[7:].strip())
            rows = [r for r in rows if all(_match_clause(r, tok) for tok in sub_toks)]
        elif low.startswith("stats count"):
            m_by = re.search(r"\bby\s+(.+)$", pipe_stage, flags=re.IGNORECASE)
            group_fields = [f.strip() for f in m_by.group(1).split(",") if f.strip()] if m_by else []
            if not group_fields:
                rows = [{"count": len(rows)}]
                columns = ["count"]
            else:
                grp = Counter()
                for r in rows:
                    key = tuple(str(r.get(gf, "-")) for gf in group_fields)
                    grp[key] += 1
                rows = []
                for key_tup, cnt in grp.most_common(50):
                    item = {gf: val for gf, val in zip(group_fields, key_tup)}
                    item["count"] = cnt
                    rows.append(item)
                columns = group_fields + ["count"]
            mode = "table"
        elif low.startswith("top "):
            parts = pipe_stage.split()
            limit = 10
            fld = parts[-1] if len(parts) >= 2 else "_time"
            if len(parts) >= 3 and parts[1].isdigit():
                limit = max(1, min(int(parts[1]), 50))
            cnt = Counter(str(r.get(fld, "-")) for r in rows)
            total = max(1, len(rows))
            rows = [
                {fld: val, "count": c, "percent": f"{(c * 100.0 / total):.1f}%"}
                for val, c in cnt.most_common(limit)
            ]
            columns = [fld, "count", "percent"]
            mode = "table"
        elif low.startswith("table "):
            flds = [f.strip() for f in pipe_stage[6:].split(",") if f.strip()]
            if flds:
                columns = flds
                rows = [{f: r.get(f, "-") for f in flds} for r in rows]
                mode = "table"
        elif low.startswith("sort "):
            spec = pipe_stage[5:].strip().split(",")[0].strip()
            desc = spec.startswith("-")
            fld = spec.lstrip("-+").strip()
            if fld:
                def _sort_key(item):
                    v = item.get(fld, "")
                    try:
                        return (0, float(v), str(v))
                    except (TypeError, ValueError):
                        return (1, 0.0, str(v).lower())
                rows = sorted(rows, key=_sort_key, reverse=desc)
        elif low.startswith("head"):
            parts = pipe_stage.split()
            n = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
            rows = rows[:max(1, min(n, 100))]

    if not columns and rows:
        columns = list(rows[0].keys())

    return {
        "mode": mode,
        "columns": columns,
        "rows": rows[:100],
        "fields": interesting_fields,
        "total_matched": total_matched,
    }


def book_completion_flag(book_slug: str, salt: str = "") -> str:
    key = (salt or os.environ.get("PLATFORM_SECRET_KEY") or "rockbank-local-dev-range").encode("utf-8")
    digest = hashlib.sha256(key + f"|book:{book_slug}".encode("utf-8")).hexdigest()[:12]
    return f"FLAG{{book_{digest}}}"
