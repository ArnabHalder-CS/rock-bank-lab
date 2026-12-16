"""
Academy Books Catalog & In-Built Splunk-Style SIEM Investigation Engine
for BE A MASTERMIND Cybersecurity Academy.

Provides:
- Domain Books (Red Team, SOC Blue Team, plus upcoming modular books)
- Real interactive SPL parser (`index=`, `sourcetype=`, field filters, `| stats`, `| top`, `| table`, `| sort`, `| head`)
- 6 SOC / Splunk hands-on investigation labs with realistic telemetry datasets
"""

import hashlib
import os
import re
from collections import Counter


ACADEMY_BOOKS = [
    {
        "slug": "red-team",
        "title": "Red Team & Offensive VAPT",
        "subtitle": "Web, Auth, SSRF, Session Fixation & API Exploitation",
        "badge": "OFFENSIVE TRACK",
        "level": "Beginner -> Expert",
        "status": "active",
        "accent": "#F43F5E",
        "accent2": "#FB923C",
        "description": (
            "Master practical offensive web and API exploitation across banking and enterprise "
            "targets — from SQL Injection and IDOR to JWT forgery, SSRF, XXE, Deserialization, and Session Fixation."
        ),
        "completion_cert_slug": "book-red-team",
        "exam_slug": "cpt",
        "exam_title": "Certified Web & API Penetration Tester (BAM-CPT)",
        "bank_modules": [
            "sql_injection",
            "idor",
            "broken_access_control",
            "weak_auth",
            "reflected_xss",
            "stored_xss",
            "csrf",
            "privilege_escalation",
            "path_traversal",
            "ssrf",
            "insecure_upload",
            "jwt_weakness",
            "mass_assignment",
            "race_condition",
            "xxe",
            "insecure_deserialization",
        ],
        "siem_modules": [],
        "target_modules": [
            "shop_price_tamper",
            "shop_order_idor",
            "shop_stored_xss",
            "shop_webhook_ssrf",
            "corp_session_fixation",
            "corp_api_bola",
            "corp_api_bfla",
            "corp_ssti_memo",
        ],
    },
    {
        "slug": "soc-blue-team",
        "title": "SOC Blue Team & Splunk SIEM",
        "subtitle": "Splunk SPL Hunting, Phishing Forensics & Defense Operations",
        "badge": "DEFENSIVE TRACK",
        "level": "Beginner -> Expert",
        "status": "active",
        "accent": "#38BDF8",
        "accent2": "#2563EB",
        "description": (
            "Investigate live multi-index attacks inside our built-in Splunk-style SIEM workbench, "
            "triage phishing email headers (SPF/DKIM/DMARC), track PowerShell C2 beacons, and harden app trust boundaries."
        ),
        "completion_cert_slug": "book-soc-blue-team",
        "exam_slug": "csoc",
        "exam_title": "Certified SOC Analyst & SIEM Responder (BAM-CSOC)",
        "bank_modules": [
            "rate_limiting",
            "weak_auth",
            "broken_access_control",
            "session_mgmt",
            "open_redirect",
            "business_logic_info_exposure",
        ],
        "siem_modules": [
            "splunk-brute-force",
            "splunk-sqli-exfil",
            "splunk-phishing-c2",
            "splunk-privesc-lateral",
            "splunk-api-insider",
            "soc-phishing-headers",
        ],
    },
    {
        "slug": "digital-forensics",
        "title": "Digital Forensics & DFIR",
        "subtitle": "Memory Triage, Disk Artifacts & Malware Timeline Analysis",
        "badge": "COMING NEXT",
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
    },
    {
        "slug": "networking-os",
        "title": "Networking & OS Security",
        "subtitle": "TCP/IP Packet Analysis, Linux Hardening & Firewall Engineering",
        "badge": "COMING NEXT",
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
    },
    {
        "slug": "python-cyber",
        "title": "Python for Cybersecurity",
        "subtitle": "Log Parsers, Scanners, YARA Automation & Exploit Tooling",
        "badge": "COMING NEXT",
        "level": "Beginner -> Advanced",
        "status": "upcoming",
        "accent": "#F59E0B",
        "accent2": "#EAB308",
        "description": "Write concurrent scanners, Threat-Intel API enrichers, SIEM alert forwarders, and automated security test harnesses.",
        "completion_cert_slug": "",
        "exam_slug": "",
        "exam_title": "Certified Python Security Engineer (BAM-CPSE)",
        "bank_modules": [],
        "siem_modules": [],
    },
    {
        "slug": "ethical-hacking",
        "title": "Ethical Hacking Mastery",
        "subtitle": "Full-Scope Recon, Active Directory & Privilege Escalation",
        "badge": "COMING NEXT",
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
    },
]
BOOKS_BY_SLUG = {b["slug"]: b for b in ACADEMY_BOOKS}


# ---------------------------------------------------------------------------
# In-Built Splunk-Style SIEM Datasets & 6 Hands-On SOC Investigation Labs
# ---------------------------------------------------------------------------

SIEM_LABS = [
    {
        "slug": "splunk-brute-force",
        "title": "Splunk 01: Brute-Force & Account Takeover Triage",
        "difficulty": "Beginner",
        "points": 120,
        "estimated_mins": 20,
        "default_query": "index=web_auth | stats count by src_ip, status | sort -count",
        "scenario": (
            "SOC Tier-1 alerts spiked on ROCK Bank's authentication gateway between 02:10 and 02:25 UTC. "
            "Multiple automated password-spraying and credential-stuffing waves struck `/login`. "
            "Use SPL queries in the SIEM workbench to identify the true attacker IP, the compromised staff account, "
            "the automated User-Agent tool string, and the exact UTC timestamp when authentication finally succeeded."
        ),
        "sample_queries": [
            "index=web_auth | stats count by src_ip, status | sort -count",
            "index=web_auth src_ip=185.220.101.47 status=200",
            "index=web_auth user=priya.nair | table _time, src_ip, status, user_agent",
        ],
        "logs": [
            {"_time": "2026-12-16T02:11:04Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "103.42.19.88", "user": "arjun.mehta", "uri": "/login", "method": "POST", "status": "200", "bytes_out": "4120", "user_agent": "Mozilla/5.0", "action": "login_success"},
            {"_time": "2026-12-16T02:12:10Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "admin", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Hydra/9.5", "action": "login_failed"},
            {"_time": "2026-12-16T02:12:11Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "root", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Hydra/9.5", "action": "login_failed"},
            {"_time": "2026-12-16T02:12:12Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "priya.nair", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Hydra/9.5", "action": "login_failed"},
            {"_time": "2026-12-16T02:12:14Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "priya.nair", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Hydra/9.5", "action": "login_failed"},
            {"_time": "2026-12-16T02:12:19Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "neha.kapoor", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Hydra/9.5", "action": "login_failed"},
            {"_time": "2026-12-16T02:14:33Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "priya.nair", "uri": "/login", "method": "POST", "status": "200", "bytes_out": "5480", "user_agent": "Hydra/9.5", "action": "login_success"},
            {"_time": "2026-12-16T02:15:02Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "185.220.101.47", "user": "priya.nair", "uri": "/admin/vault", "method": "GET", "status": "200", "bytes_out": "18240", "user_agent": "Hydra/9.5", "action": "vault_read"},
            {"_time": "2026-12-16T02:16:40Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "49.36.212.14", "user": "rohit.sharma", "uri": "/login", "method": "POST", "status": "401", "bytes_out": "612", "user_agent": "Chrome/131.0", "action": "login_failed"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Attacker external IPv4 address executing the Hydra brute force?", "placeholder": "e.g. 1.2.3.4", "answer": "185.220.101.47"},
            {"id": "q2", "prompt": "Which user account was successfully compromised (status=200 from attacker IP)?", "placeholder": "username", "answer": "priya.nair"},
            {"id": "q3", "prompt": "Exact User-Agent string reported by the attacking tool?", "placeholder": "Tool/Version", "answer": "Hydra/9.5"},
            {"id": "q4", "prompt": "UTC timestamp (_time) of the successful compromised login?", "placeholder": "YYYY-MM-DDTHH:MM:SSZ", "answer": "2026-12-16T02:14:33Z"},
        ],
    },
    {
        "slug": "splunk-sqli-exfil",
        "title": "Splunk 02: WAF Evasion SQLi & Data Exfiltration Hunt",
        "difficulty": "Intermediate",
        "points": 150,
        "estimated_mins": 25,
        "default_query": "index=waf_logs | table _time, src_ip, uri, status, bytes_out | sort -bytes_out",
        "scenario": (
            "The web firewall logged noisy vulnerability scanner probes mixed with a stealthy UNION-based SQL injection attempt "
            "against `/api/statements/search`. Correlate HTTP response sizes (`bytes_out`) to separate blocked 403 probes from the one "
            "bypassed query that dumped customer records."
        ),
        "sample_queries": [
            "index=waf_logs | table _time, src_ip, uri, status, bytes_out | sort -bytes_out",
            "index=waf_logs status=200 | stats count by src_ip, uri",
            "index=waf_logs UNION | table _time, src_ip, uri, bytes_out, user_agent",
        ],
        "logs": [
            {"_time": "2026-12-16T04:01:12Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": "198.51.100.22", "uri": "/.env", "status": "403", "bytes_out": "284", "user_agent": "Nuclei/3.2", "action": "blocked"},
            {"_time": "2026-12-16T04:02:05Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": "91.199.118.73", "uri": "/api/statements/search?q=test'", "status": "403", "bytes_out": "310", "user_agent": "sqlmap/1.8", "action": "blocked"},
            {"_time": "2026-12-16T04:04:19Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": "91.199.118.73", "uri": "/api/statements/search?q=x%27/**/UnIoN/**/SeLeCt/**/1,username,aadhaar_hash,balance/**/FrOm/**/kyc_vault--", "status": "200", "bytes_out": "984210", "user_agent": "curl/8.6.0", "action": "allowed_bypass"},
            {"_time": "2026-12-16T04:05:11Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": "103.42.19.88", "uri": "/api/statements/search?q=salary", "status": "200", "bytes_out": "2410", "user_agent": "Mozilla/5.0", "action": "allowed"},
            {"_time": "2026-12-16T04:06:00Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": "198.51.100.22", "uri": "/wp-login.php", "status": "403", "bytes_out": "284", "user_agent": "Nuclei/3.2", "action": "blocked"},
        ],
        "questions": [
            {"id": "q1", "prompt": "IPv4 address that successfully bypassed the WAF using inline SQL comments?", "placeholder": "x.x.x.x", "answer": "91.199.118.73"},
            {"id": "q2", "prompt": "Database table exfiltrated in the bypassed UNION SELECT query?", "placeholder": "table_name", "answer": "kyc_vault"},
            {"id": "q3", "prompt": "Exact response size (bytes_out) returned during the exfiltration request?", "placeholder": "bytes", "answer": "984210"},
            {"id": "q4", "prompt": "User-Agent header used when the WAF bypass succeeded?", "placeholder": "agent", "answer": "curl/8.6.0"},
        ],
    },
    {
        "slug": "splunk-phishing-c2",
        "title": "Splunk 03: Phishing Attachment & PowerShell C2 Beacon Hunt",
        "difficulty": "Intermediate",
        "points": 175,
        "estimated_mins": 25,
        "default_query": "index=sysmon_edr | table _time, host, user, parent_process, process_name, command_line",
        "scenario": (
            "An accounting employee opened a fraudulent vendor invoice delivered via email. Minutes later, EDR sensors reported "
            "an unusual process chain launching encoded PowerShell and calling out to a remote Command-and-Control endpoint. "
            "Correlate `index=mail_gateway` and `index=sysmon_edr` to trace the full infection chain."
        ),
        "sample_queries": [
            "index=mail_gateway | table _time, sender, recipient, subject, attachment, dmarc_result",
            "index=sysmon_edr | table _time, host, user, parent_process, process_name, command_line",
            "index=sysmon_edr | top 5 dst_ip",
        ],
        "logs": [
            {"_time": "2026-12-16T09:10:02Z", "index": "mail_gateway", "sourcetype": "email_trace", "sender": "billing@rnicrosoft-invoices.com", "recipient": "vikram.joshi@rockbank.local", "subject": "Urgent Overdue Invoice #88412", "attachment": "Invoice_88412_Final.xlsm", "dmarc_result": "fail", "action": "delivered_quarantine_bypass"},
            {"_time": "2026-12-16T09:11:40Z", "index": "mail_gateway", "sourcetype": "email_trace", "sender": "noreply@rbi.org.in", "recipient": "audit@rockbank.local", "subject": "Monthly Circular", "attachment": "none", "dmarc_result": "pass", "action": "delivered"},
            {"_time": "2026-12-16T09:14:08Z", "index": "sysmon_edr", "sourcetype": "XmlWinEventLog:Sysmon", "host": "FIN-WS-014", "user": "vikram.joshi", "parent_process": "EXPLORER.EXE", "process_name": "EXCEL.EXE", "command_line": "EXCEL.EXE Invoice_88412_Final.xlsm", "dst_ip": "-", "action": "process_create"},
            {"_time": "2026-12-16T09:14:15Z", "index": "sysmon_edr", "sourcetype": "XmlWinEventLog:Sysmon", "host": "FIN-WS-014", "user": "vikram.joshi", "parent_process": "EXCEL.EXE", "process_name": "powershell.exe", "command_line": "powershell.exe -NoP -W Hidden -Enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=", "dst_ip": "45.142.214.99", "action": "network_connect"},
            {"_time": "2026-12-16T09:15:20Z", "index": "sysmon_edr", "sourcetype": "XmlWinEventLog:Sysmon", "host": "FIN-WS-014", "user": "vikram.joshi", "parent_process": "powershell.exe", "process_name": "rundll32.exe", "command_line": "rundll32.exe C:\\ProgramData\\update_svc.dll,Start", "dst_ip": "45.142.214.99", "action": "c2_beacon"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Spoofed lookalike sender domain in the malicious phishing email?", "placeholder": "domain", "answer": "rnicrosoft-invoices.com"},
            {"id": "q2", "prompt": "Malicious macro attachment filename opened by the victim?", "placeholder": "filename.xlsm", "answer": "Invoice_88412_Final.xlsm"},
            {"id": "q3", "prompt": "Infected employee workstation hostname?", "placeholder": "HOST-ID", "answer": "FIN-WS-014"},
            {"id": "q4", "prompt": "External C2 callback IPv4 contacted by encoded PowerShell?", "placeholder": "x.x.x.x", "answer": "45.142.214.99"},
        ],
    },
    {
        "slug": "splunk-privesc-lateral",
        "title": "Splunk 04: Privilege Escalation & Persistence Hunt",
        "difficulty": "Advanced",
        "points": 200,
        "estimated_mins": 30,
        "default_query": "index=windows_security | stats count by EventCode, user, host | sort -count",
        "scenario": (
            "Following initial workstation compromise, Windows Security auditing captured lateral RDP logons, special privilege assignments "
            "(EventCode 4672), and a new scheduled task persistence entry (EventCode 4698) on a Domain Member Server. "
            "Hunt the attacker's lateral source host, compromised service account, and persistence task name."
        ),
        "sample_queries": [
            "index=windows_security | stats count by EventCode, user, host | sort -count",
            "index=windows_security EventCode=4698 | table _time, host, user, task_name, command_line",
            "index=windows_security EventCode=4624 | table _time, src_ip, host, user, logon_type",
        ],
        "logs": [
            {"_time": "2026-12-16T10:02:11Z", "index": "windows_security", "sourcetype": "WinEventLog:Security", "EventCode": "4625", "host": "APP-SRV-02", "src_ip": "10.20.4.14", "user": "svc_backup", "logon_type": "3", "task_name": "-", "command_line": "failed_logon"},
            {"_time": "2026-12-16T10:04:09Z", "index": "windows_security", "sourcetype": "WinEventLog:Security", "EventCode": "4624", "host": "APP-SRV-02", "src_ip": "10.20.4.14", "user": "svc_deploy", "logon_type": "10", "task_name": "-", "command_line": "rdp_logon_success"},
            {"_time": "2026-12-16T10:04:10Z", "index": "windows_security", "sourcetype": "WinEventLog:Security", "EventCode": "4672", "host": "APP-SRV-02", "src_ip": "10.20.4.14", "user": "svc_deploy", "logon_type": "10", "task_name": "-", "command_line": "SeDebugPrivilege_assigned"},
            {"_time": "2026-12-16T10:06:51Z", "index": "windows_security", "sourcetype": "WinEventLog:Security", "EventCode": "4698", "host": "APP-SRV-02", "src_ip": "10.20.4.14", "user": "svc_deploy", "logon_type": "10", "task_name": "\\Microsoft\\Windows\\CoreHealthUpdater", "command_line": "C:\\Windows\\Temp\\beacon64.exe --silent"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Compromised privileged service account used for successful lateral logon (4624/4672)?", "placeholder": "account", "answer": "svc_deploy"},
            {"id": "q2", "prompt": "Target server hostname where persistence was created?", "placeholder": "host", "answer": "APP-SRV-02"},
            {"id": "q3", "prompt": "Internal source IP pivoting into the server?", "placeholder": "10.x.x.x", "answer": "10.20.4.14"},
            {"id": "q4", "prompt": "Scheduled task name registered in EventCode 4698?", "placeholder": "exact task name", "answer": "\\Microsoft\\Windows\\CoreHealthUpdater"},
        ],
    },
    {
        "slug": "splunk-api-insider",
        "title": "Splunk 05: Stolen JWT API Abuse & Archive Exfiltration",
        "difficulty": "Advanced",
        "points": 200,
        "estimated_mins": 30,
        "default_query": "index=proxy_egress | table _time, user, src_ip, geo_country, uri, bytes_out | sort -bytes_out",
        "scenario": (
            "Outbound API gateway & egress proxy telemetry flagged an employee's Bearer JWT suddenly authenticating from an overseas ASN "
            "and uploading a large encrypted archive to an anonymous file-drop host. Identify the token ID, offending ASN country, "
            "exfiltrated archive filename, and external drop domain."
        ),
        "sample_queries": [
            "index=proxy_egress | table _time, user, src_ip, geo_country, uri, bytes_out | sort -bytes_out",
            "index=proxy_egress geo_country=RO | table _time, user, token_id, dst_host, uri, bytes_out",
        ],
        "logs": [
            {"_time": "2026-12-16T14:12:00Z", "index": "proxy_egress", "sourcetype": "api_gateway", "user": "ananya.rao", "token_id": "jti_8831a", "src_ip": "49.36.80.12", "geo_country": "IN", "dst_host": "api.rockbank.internal", "uri": "/api/v2/ledger/summary", "bytes_out": "3200"},
            {"_time": "2026-12-16T14:19:44Z", "index": "proxy_egress", "sourcetype": "api_gateway", "user": "ananya.rao", "token_id": "jti_9940x", "src_ip": "89.40.181.209", "geo_country": "RO", "dst_host": "api.rockbank.internal", "uri": "/api/v2/customers/export_all", "bytes_out": "4829100"},
            {"_time": "2026-12-16T14:22:18Z", "index": "proxy_egress", "sourcetype": "squid_proxy", "user": "ananya.rao", "token_id": "jti_9940x", "src_ip": "89.40.181.209", "geo_country": "RO", "dst_host": "anonfiles-mirror.top", "uri": "/upload/vault_dump_dec26.7z", "bytes_out": "148920448"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Abused JWT Token ID (token_id) replayed from outside India?", "placeholder": "jti_...", "answer": "jti_9940x"},
            {"id": "q2", "prompt": "Anomalous source country code (geo_country) where token was replayed?", "placeholder": "2-letter code", "answer": "RO"},
            {"id": "q3", "prompt": "Destination file-drop domain (dst_host) receiving the 148MB upload?", "placeholder": "domain", "answer": "anonfiles-mirror.top"},
            {"id": "q4", "prompt": "Exact archive filename uploaded during exfiltration?", "placeholder": "file.7z", "answer": "vault_dump_dec26.7z"},
        ],
    },
    {
        "slug": "soc-phishing-headers",
        "title": "SOC Forensics 06: Email Header & Spoofed DMARC Triage",
        "difficulty": "Beginner",
        "points": 125,
        "estimated_mins": 15,
        "default_query": "index=mail_forensics | table _time, envelope_from, reply_to, spf, dkim, dmarc",
        "scenario": (
            "Inspect raw SMTP gateway metadata for a suspicious wire-transfer approval request impersonating the CFO. "
            "Notice the mismatch between `From` display domain, `Return-Path`, `Reply-To`, and failed DKIM/SPF alignment."
        ),
        "sample_queries": [
            "index=mail_forensics | table _time, header_from, reply_to, return_path, spf, dkim, dmarc",
            "index=mail_forensics dmarc=fail",
        ],
        "logs": [
            {
                "_time": "2026-12-16T16:05:11Z",
                "index": "mail_forensics",
                "sourcetype": "smtp_headers",
                "header_from": "cfo@rockbank-corp.com",
                "return_path": "bounce@mailer-promo88.xyz",
                "reply_to": "treasury-desk@fastmail-secure.cc",
                "origin_ip": "194.26.135.77",
                "spf": "fail",
                "dkim": "none",
                "dmarc": "fail",
                "phish_url": "hxxps://rockbank-sso-verify[.]top/auth",
            },
            {
                "_time": "2026-12-16T16:09:45Z",
                "index": "mail_forensics",
                "sourcetype": "smtp_headers",
                "header_from": "security@be-a-mastermind.onrender.com",
                "return_path": "security@be-a-mastermind.onrender.com",
                "reply_to": "security@be-a-mastermind.onrender.com",
                "origin_ip": "54.186.10.22",
                "spf": "pass",
                "dkim": "pass",
                "dmarc": "pass",
                "phish_url": "none",
            },
        ],
        "questions": [
            {"id": "q1", "prompt": "True envelope Return-Path domain sending the spoofed CFO message?", "placeholder": "domain", "answer": "mailer-promo88.xyz"},
            {"id": "q2", "prompt": "Suspicious external Reply-To email address where replies would be hijacked?", "placeholder": "email", "answer": "treasury-desk@fastmail-secure.cc"},
            {"id": "q3", "prompt": "Originating SMTP server IPv4 (origin_ip) on the failed DMARC message?", "placeholder": "x.x.x.x", "answer": "194.26.135.77"},
        ],
    },
]
SIEM_LABS_BY_SLUG = {lab["slug"]: lab for lab in SIEM_LABS}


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
    """
    Execute a safe subset of Splunk SPL against synthetic list-of-dicts logs.
    Supports:
      - Search stage: space-separated field=val & keyword predicates (AND logic)
      - `| search <predicates>`
      - `| stats count [by f1, f2]`
      - `| top [N] <field>`
      - `| table f1, f2, ...`
      - `| sort [-]<field>`
      - `| head [N]`
    Returns {"mode": "events"|"table", "columns": [...], "rows": [...], "fields": {...}, "total_matched": int}
    """
    raw_q = (query or "").strip() or "*"
    stages = [s.strip() for s in raw_q.split("|") if s.strip()]
    first = stages[0]
    if first.lower().startswith("search "):
        first = first[7:].strip()

    tokens = re.findall(r'[^\s"]+="[^"]*"|[^\s\']+\'[^\']*\'|\S+', first)
    current = [dict(ev) for ev in events if all(_match_clause(ev, tok) for tok in tokens)]
    total_matched = len(current)

    # Field discovery summary for Splunk-style left sidebar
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
