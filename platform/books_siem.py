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
        "title": "SOC Blue Team & Splunk SIEM",
        "subtitle": "Pure Defensive Operations: Splunk SPL, Forensics, Sigma Rules & IR",
        "badge": "100% BLUE TEAM",
        "level": "Beginner -> Expert",
        "status": "active",
        "accent": "#38BDF8",
        "accent2": "#2563EB",
        "description": (
            "100% defensive cybersecurity operations inside our built-in Splunk-style SIEM workbench — zero offensive red-team repeats. "
            "Hunt credential stuffing, DNS tunneling, Kubernetes container escapes, SAML/API anomalies, Sigma rules, and incident containment."
        ),
        "completion_cert_slug": "book-soc-blue-team",
        "exam_slug": "csoc",
        "exam_title": "Certified SOC Analyst & SIEM Responder (BAM-CSOC)",
        "bank_modules": [],
        "siem_modules": [
            "splunk-brute-force",
            "splunk-sqli-exfil",
            "splunk-phishing-c2",
            "splunk-privesc-lateral",
            "splunk-api-insider",
            "soc-phishing-headers",
            "splunk-cartkart-fraud",
            "splunk-nexus-ssrf-api",
            "splunk-dns-tunnel",
            "splunk-k8s-container",
            "soc-sigma-detection",
            "soc-ir-containment",
        ],
        "target_modules": [],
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
    {
        "slug": "splunk-cartkart-fraud",
        "title": "Splunk 07: E-Commerce Checkout Tampering & Coupon Replay Triage",
        "difficulty": "Intermediate",
        "points": 160,
        "estimated_mins": 20,
        "default_query": "index=shop_orders | table _time, user, src_ip, sku, coupon_code, paid_inr, list_inr | sort paid_inr",
        "scenario": (
            "CartKart Risk Operations detected sudden revenue loss on high-value workstation orders alongside GraphQL schema probes. "
            "Use Splunk SPL to isolate tampered checkout transactions (`paid_inr` << `list_inr`), promo coupon stacking abuse, and the attacker's IP."
        ),
        "sample_queries": [
            "index=shop_orders | table _time, user, src_ip, sku, coupon_code, paid_inr, list_inr | sort paid_inr",
            "index=shop_orders | stats count by src_ip, action | sort -count",
        ],
        "logs": [
            {"_time": "2026-12-16T18:10:01Z", "index": "shop_orders", "sourcetype": "cartkart_txn", "user": "diya.mehta", "src_ip": "49.36.91.11", "sku": "yubi-fido-key", "coupon_code": "NONE", "paid_inr": "4499", "list_inr": "4499", "action": "order_ok"},
            {"_time": "2026-12-16T18:12:44Z", "index": "shop_orders", "sourcetype": "cartkart_txn", "user": "ghost.buyer", "src_ip": "193.149.176.82", "sku": "quantum-workstation", "coupon_code": "MEGA50x8", "paid_inr": "-890", "list_inr": "89999", "action": "price_anomaly"},
            {"_time": "2026-12-16T18:13:02Z", "index": "shop_orders", "sourcetype": "cartkart_graphql", "user": "ghost.buyer", "src_ip": "193.149.176.82", "sku": "__Schema", "coupon_code": "-", "paid_inr": "0", "list_inr": "0", "action": "introspection_dump"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Fraudulent buyer IPv4 executing coupon stacking and GraphQL schema dumps?", "placeholder": "x.x.x.x", "answer": "193.149.176.82"},
            {"id": "q2", "prompt": "Compromised CartKart account handle placing the negative-total order?", "placeholder": "username", "answer": "ghost.buyer"},
            {"id": "q3", "prompt": "Stacked promo code observed in `coupon_code` on the anomalous order?", "placeholder": "CODE", "answer": "MEGA50x8"},
        ],
    },
    {
        "slug": "splunk-nexus-ssrf-api",
        "title": "Splunk 08: Corporate SSO Fixation & BOLA API Correlation",
        "difficulty": "Intermediate",
        "points": 175,
        "estimated_mins": 25,
        "default_query": "index=corp_sso | table _time, user, src_ip, event_type, corp_sid, uri, status",
        "scenario": (
            "NexusCorp Identity Protection flagged an anomalous pre-seeded session identifier followed by unauthorized executive HR JSON API harvesting "
            "and an unauthenticated role-promotion call. Reconstruct the attack timeline in `index=corp_sso`."
        ),
        "sample_queries": [
            "index=corp_sso | table _time, user, src_ip, event_type, corp_sid, uri, status",
            "index=corp_sso event_type=api_bola_read",
        ],
        "logs": [
            {"_time": "2026-12-16T19:01:00Z", "index": "corp_sso", "sourcetype": "nexus_iam", "user": "kiran.patel", "src_ip": "103.55.12.90", "event_type": "sso_fixation_login", "corp_sid": "sid_deadbeef99", "uri": "/corp/login?sid=sid_deadbeef99", "status": "200"},
            {"_time": "2026-12-16T19:02:18Z", "index": "corp_sso", "sourcetype": "nexus_api", "user": "kiran.patel", "src_ip": "45.95.147.200", "event_type": "api_bola_read", "corp_sid": "sid_deadbeef99", "uri": "/corp/api/v1/employees/1?include=secrets", "status": "200"},
            {"_time": "2026-12-16T19:03:05Z", "index": "corp_sso", "sourcetype": "nexus_api", "user": "kiran.patel", "src_ip": "45.95.147.200", "event_type": "bfla_promote", "corp_sid": "sid_deadbeef99", "uri": "/corp/api/v1/admin/promote", "status": "200"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Fixated session cookie value (`corp_sid`) hijacked by attacker IP?", "placeholder": "sid_...", "answer": "sid_deadbeef99"},
            {"id": "q2", "prompt": "Hijacker external IPv4 replaying the fixated session?", "placeholder": "x.x.x.x", "answer": "45.95.147.200"},
            {"id": "q3", "prompt": "Privileged URI invoked last to escalate privileges?", "placeholder": "/corp/...", "answer": "/corp/api/v1/admin/promote"},
        ],
    },
    {
        "slug": "splunk-dns-tunnel",
        "title": "Splunk 09: High-Entropy DNS Exfiltration & DGA Beacon Triage",
        "difficulty": "Advanced",
        "points": 200,
        "estimated_mins": 25,
        "default_query": "index=dns_logs | stats count by src_host, root_domain, qtype | sort -count",
        "scenario": (
            "Zero-Trust Egress Firewall detected unusually long TXT/A subdomains leaving a clean-room workstation. "
            "Use Splunk SPL to spot the high-entropy DNS tunneling domain, workstation host, and record type (`qtype`)."
        ),
        "sample_queries": [
            "index=dns_logs | stats count by src_host, root_domain, qtype | sort -count",
            "index=dns_logs qtype=TXT | table _time, src_host, query_name, bytes_out",
        ],
        "logs": [
            {"_time": "2026-12-16T20:01:02Z", "index": "dns_logs", "sourcetype": "stream:dns", "src_host": "HR-LT-02", "qtype": "A", "root_domain": "microsoft.com", "query_name": "login.microsoft.com", "bytes_out": "64"},
            {"_time": "2026-12-16T20:04:10Z", "index": "dns_logs", "sourcetype": "stream:dns", "src_host": "DEV-SRV-08", "qtype": "TXT", "root_domain": "cdn-telemetry88.xyz", "query_name": "4a6f686e5f64625f70617373.cdn-telemetry88.xyz", "bytes_out": "1420"},
            {"_time": "2026-12-16T20:04:12Z", "index": "dns_logs", "sourcetype": "stream:dns", "src_host": "DEV-SRV-08", "qtype": "TXT", "root_domain": "cdn-telemetry88.xyz", "query_name": "7373685f707269765f6b6579.cdn-telemetry88.xyz", "bytes_out": "1490"},
            {"_time": "2026-12-16T20:04:14Z", "index": "dns_logs", "sourcetype": "stream:dns", "src_host": "DEV-SRV-08", "qtype": "TXT", "root_domain": "cdn-telemetry88.xyz", "query_name": "524f434b42414e4b5f4b4559.cdn-telemetry88.xyz", "bytes_out": "1440"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Compromised internal host exfiltrating hex chunks over DNS?", "placeholder": "HOST", "answer": "DEV-SRV-08"},
            {"id": "q2", "prompt": "Malicious root domain receiving the DNS tunnel traffic?", "placeholder": "domain", "answer": "cdn-telemetry88.xyz"},
            {"id": "q3", "prompt": "DNS record type (`qtype`) used by the tunneling channel?", "placeholder": "TYPE", "answer": "TXT"},
        ],
    },
    {
        "slug": "splunk-k8s-container",
        "title": "Splunk 10: Kubernetes Secret Dump & Privileged Pod Escape Triage",
        "difficulty": "Advanced",
        "points": 225,
        "estimated_mins": 30,
        "default_query": "index=k8s_audit | table _time, user, namespace, pod_name, verb, resource, action",
        "scenario": (
            "Cloud-Native Security monitoring alerted on a compromised CI runner launching a privileged hostPath pod inside Kubernetes and reading production secrets. "
            "Audit `index=k8s_audit` to identify the abused service account, rogue pod name, and targeted namespace."
        ),
        "sample_queries": [
            "index=k8s_audit | table _time, user, namespace, pod_name, verb, resource, action",
            "index=k8s_audit action=privileged_hostpath_mount",
        ],
        "logs": [
            {"_time": "2026-12-16T21:10:00Z", "index": "k8s_audit", "sourcetype": "kube:apiserver", "user": "system:serviceaccount:ci:deployer-sa", "namespace": "prod-vault", "pod_name": "debug-shell-escape", "verb": "create", "resource": "pods", "action": "privileged_hostpath_mount"},
            {"_time": "2026-12-16T21:11:15Z", "index": "k8s_audit", "sourcetype": "kube:apiserver", "user": "system:serviceaccount:ci:deployer-sa", "namespace": "prod-vault", "pod_name": "debug-shell-escape", "verb": "get", "resource": "secrets/db-master-creds", "action": "secret_exfiltration"},
            {"_time": "2026-12-16T21:12:00Z", "index": "k8s_audit", "sourcetype": "kube:apiserver", "user": "kube-scheduler", "namespace": "kube-system", "pod_name": "coredns-01", "verb": "watch", "resource": "nodes", "action": "normal"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Over-privileged Kubernetes service account string (`user`) used in the escape?", "placeholder": "system:serviceaccount:...", "answer": "system:serviceaccount:ci:deployer-sa"},
            {"id": "q2", "prompt": "Malicious pod name deployed with `hostPath` privileges?", "placeholder": "pod", "answer": "debug-shell-escape"},
            {"id": "q3", "prompt": "Production namespace (`namespace`) targeted during secret access?", "placeholder": "ns", "answer": "prod-vault"},
        ],
    },
    {
        "slug": "soc-sigma-detection",
        "title": "SOC Engineering 11: Sigma & WAF Alert Signature Tuning",
        "difficulty": "Intermediate",
        "points": 175,
        "estimated_mins": 20,
        "default_query": "index=waf_rules | table rule_id, false_positives, true_positives, process_match, regex_signature",
        "scenario": (
            "Your SOC team is drowning in noisy false positives from rule SIG-101. Inspect `index=waf_rules` performance telemetry "
            "to find the exact Sigma rule ID catching LOLBins (`certutil.exe -urlcache`) with 0 false positives, plus the noisy rule to suppress."
        ),
        "sample_queries": [
            "index=waf_rules | table rule_id, false_positives, true_positives, process_match, regex_signature",
            "index=waf_rules false_positives=0",
        ],
        "logs": [
            {"_time": "2026-12-16T22:00:00Z", "index": "waf_rules", "sourcetype": "sigma_eval", "rule_id": "SIG-101", "false_positives": "4120", "true_positives": "1", "process_match": "curl.exe", "regex_signature": "*http*"},
            {"_time": "2026-12-16T22:01:00Z", "index": "waf_rules", "sourcetype": "sigma_eval", "rule_id": "SIG-404", "false_positives": "0", "true_positives": "18", "process_match": "certutil.exe", "regex_signature": "*-urlcache*-split*"},
            {"_time": "2026-12-16T22:02:00Z", "index": "waf_rules", "sourcetype": "sigma_eval", "rule_id": "SIG-509", "false_positives": "0", "true_positives": "9", "process_match": "vssadmin.exe", "regex_signature": "*delete*shadows*"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Rule ID detecting `certutil.exe` LOLBin staging with 0 false positives?", "placeholder": "SIG-...", "answer": "SIG-404"},
            {"id": "q2", "prompt": "Ransomware shadow-copy deletion binary targeted by rule SIG-509?", "placeholder": "binary.exe", "answer": "vssadmin.exe"},
            {"id": "q3", "prompt": "Over-broad noisy rule ID causing 4,120 false positives?", "placeholder": "SIG-...", "answer": "SIG-101"},
        ],
    },
    {
        "slug": "soc-ir-containment",
        "title": "SOC Incident Response 12: Active Breach Timeline & Containment",
        "difficulty": "Advanced",
        "points": 225,
        "estimated_mins": 25,
        "default_query": "index=ir_timeline | table step, _time, host, ioc_sha256, containment_action",
        "scenario": (
            "Lead the P1 Incident Response desk during a live ransomware staging incident. Correlate `index=ir_timeline` to extract "
            "Patient Zero host, dropper binary SHA-256 hash, and the mandatory first network isolation action."
        ),
        "sample_queries": [
            "index=ir_timeline | table step, _time, host, ioc_sha256, containment_action",
            "index=ir_timeline step=1_initial_access",
        ],
        "logs": [
            {"_time": "2026-12-16T23:00:10Z", "index": "ir_timeline", "sourcetype": "soar_case", "step": "1_initial_access", "host": "ACCT-PC-19", "ioc_sha256": "e3b0c44298fc1c149afbf4c8996fb924", "containment_action": "edr_host_isolate"},
            {"_time": "2026-12-16T23:02:45Z", "index": "ir_timeline", "sourcetype": "soar_case", "step": "2_credential_dump", "host": "ACCT-PC-19", "ioc_sha256": "9f86d081884c7d659a2feaa0c55ad015", "containment_action": "krbtgt_double_reset"},
            {"_time": "2026-12-16T23:05:19Z", "index": "ir_timeline", "sourcetype": "soar_case", "step": "3_staging_block", "host": "FILE-SRV-01", "ioc_sha256": "e3b0c44298fc1c149afbf4c8996fb924", "containment_action": "smb_egress_block"},
        ],
        "questions": [
            {"id": "q1", "prompt": "Patient Zero workstation hostname where Step 1 initial access occurred?", "placeholder": "HOST", "answer": "ACCT-PC-19"},
            {"id": "q2", "prompt": "Primary dropper `ioc_sha256` hash observed in both Step 1 and Step 3?", "placeholder": "32-char hash", "answer": "e3b0c44298fc1c149afbf4c8996fb924"},
            {"id": "q3", "prompt": "SOAR containment action triggered on Step 1 to stop spread immediately?", "placeholder": "action_name", "answer": "edr_host_isolate"},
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
