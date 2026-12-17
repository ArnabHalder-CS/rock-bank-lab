"""
OffSec / SOC-Style 60-Minute Practical Certification Exam Engine
for BE A MASTERMIND Cybersecurity Academy.

Design principles:
- Optional "Highest Prestige" role-declaring exams (separate from Lab Completion certificates).
- Industry-recognized titles & distinct visual certificate styles:
  * `cpt`  -> BAM-CPT  (Certified Web & API Penetration Tester)  [cert_style: "exam-crimson"]
  * `csoc` -> BAM-CSOC (Certified SOC Analyst & SIEM Responder)  [cert_style: "exam-azure"]
- Unique per-attempt cryptographic seeds (static AI answers / friend writeups cannot work).
- Strict 2-attempt lifetime policy:
  * Pass (>= 75% on finish or timer expiry) -> PASSED & Certificate minted (0 retries).
  * Fail or Rule Violation on Attempt #1 -> 7-day cooldown before Attempt #2.
  * Fail or Rule Violation on Attempt #2 -> PERMANENTLY_LOCKED (0 chances left).
"""

import hashlib
import hmac
import json
import os
import secrets
import time

EXAM_DURATION_SECONDS = 3600  # 60 minutes
RETRY_COOLDOWN_SECONDS = 7 * 24 * 3600  # 7 days
MAX_ATTEMPTS = 2
PASS_PERCENT = 75  # 3 of 4 stages (75%) minimum to earn certified credential

EXAM_SPECS = [
    {
        "slug": "cpt",
        "code_prefix": "BAM-CPT",
        "track_badge": "BAM-CPT",
        "title": "Certified Penetration Tester (Web & API)",
        "role_declared": "Certified Web & API Penetration Tester",
        "book_slug": "red-team",
        "crest": "jpt",
        "crest_top": "CPT",
        "crest_sub": "PENETRATION TESTER",
        "cert_style": "exam-crimson",
        "accent": "#E11D48",
        "accent2": "#F59E0B",
        "duration_minutes": 60,
        "pass_percent": PASS_PERCENT,
        "summary": (
            "60-minute black-box offensive practical assessment against a unique live sandbox target. "
            "Chain reconnaissance, session fixation, API BOLA/mass assignment, and internal SSRF pivot under live proctoring."
        ),
        "skills": [
            "Black-Box Recon",
            "Session Fixation & Auth",
            "OWASP API Exploitation",
            "Internal SSRF Pivot",
        ],
    },
    {
        "slug": "csoc",
        "code_prefix": "BAM-CSOC",
        "track_badge": "BAM-CSOC",
        "title": "Certified SOC Analyst & Incident Responder",
        "role_declared": "Certified SOC Analyst & Incident Responder",
        "book_slug": "soc-blue-team",
        "crest": "soc",
        "crest_top": "CSOC",
        "crest_sub": "SOC ANALYST",
        "cert_style": "exam-azure",
        "accent": "#0EA5E9",
        "accent2": "#22D3EE",
        "duration_minutes": 60,
        "pass_percent": PASS_PERCENT,
        "summary": (
            "60-minute live Blue Team incident response practical exam inside an isolated per-attempt telemetry workbench. "
            "Investigate authentication compromise, WAF evasion, C2 beaconing, and data exfiltration under live proctoring."
        ),
        "skills": [
            "SOC Log Correlation",
            "Intrusion & C2 Hunting",
            "WAF Evasion Forensics",
            "Exfiltration Attribution",
        ],
    },
]
EXAMS_BY_SLUG = {e["slug"]: e for e in EXAM_SPECS}


def _seed_bytes(attempt_seed: str, label: str) -> str:
    secret = (os.environ.get("PLATFORM_SECRET_KEY") or "rockbank-local-dev-range").encode("utf-8")
    return hmac.new(secret, f"{attempt_seed}:{label}".encode("utf-8"), hashlib.sha256).hexdigest()


def generate_attempt_payload(exam_slug: str, user_id: int, attempt_number: int) -> tuple[str, dict]:
    """Build unique deterministic per-attempt challenge parameters, flags, or SIEM dataset."""
    seed = secrets.token_hex(16)
    prefix = "BAM-CPT" if exam_slug == "cpt" else "BAM-CSOC"

    def make_flag(stage_idx: int) -> str:
        tok = _seed_bytes(seed, f"u{user_id}:a{attempt_number}:s{stage_idx}")[:10].upper()
        return f"FLAG{{{prefix}-{tok}}}"

    if exam_slug == "cpt":
        doc_path = f"/api-docs-{_seed_bytes(seed, 'doc')[:6]}"
        sso_key = f"fx_{_seed_bytes(seed, 'sso')[:8]}"
        admin_oid = str(1040 + (int(_seed_bytes(seed, "oid")[:4], 16) % 850))
        vault_host = f"vault-{_seed_bytes(seed, 'vh')[:6]}.internal"
        stages = [
            {
                "id": "stage1",
                "title": "Stage 1 — Recon & Hidden OpenAPI Manifest",
                "points": 25,
                "brief": (
                    "Probe the target's crawler exclusions (`robots.txt`) on the sandbox host to locate the hidden "
                    "developer specification endpoint and extract the diagnostic token."
                ),
                "flag": make_flag(1),
            },
            {
                "id": "stage2",
                "title": "Stage 2 — Session Fixation & Support Elevation",
                "points": 25,
                "brief": (
                    "Exploit the `/sso/fixate` workflow that accepts a caller-chosen `sid` parameter and trusts the "
                    "`role=analyst` override header unlocked using Stage 1's diagnostic key."
                ),
                "flag": make_flag(2),
            },
            {
                "id": "stage3",
                "title": "Stage 3 — OWASP API BOLA & Mass Assignment",
                "points": 25,
                "brief": (
                    "Query `/api/v3/records/<id>` and mutate `tier=executive` across executive order records to uncover "
                    "the restricted internal SSRF bridge hostname."
                ),
                "flag": make_flag(3),
            },
            {
                "id": "stage4",
                "title": "Stage 4 — Internal Vault SSRF Capture",
                "points": 25,
                "brief": (
                    "Use `/webhook-probe` to pivot into the private metadata address discovered in Stage 3 and extract the final Root Flag."
                ),
                "flag": make_flag(4),
            },
        ]
        payload = {
            "seed": seed,
            "doc_path": doc_path,
            "sso_key": sso_key,
            "admin_oid": admin_oid,
            "vault_host": vault_host,
            "stages": stages,
        }
        return seed, payload

    # csoc — randomized multi-index SIEM telemetry unique to this attempt
    h1 = _seed_bytes(seed, "ip1")
    h2 = _seed_bytes(seed, "ip2")
    attacker_ip = f"185.{100 + (int(h1[:2], 16) % 140)}.{10 + (int(h1[2:4], 16) % 230)}.{20 + (int(h1[4:6], 16) % 200)}"
    c2_ip = f"45.{80 + (int(h2[:2], 16) % 150)}.{10 + (int(h2[2:4], 16) % 230)}.{30 + (int(h2[4:6], 16) % 200)}"
    emp_names = ["arjun.kulkarni", "meera.iyer", "kabir.sen", "tanya.bose", "dev.malhotra"]
    victim_user = emp_names[int(h1[6:8], 16) % len(emp_names)]
    leaked_tbl = f"payroll_{_seed_bytes(seed, 'tbl')[:5]}"
    exfil_archive = f"backup_{_seed_bytes(seed, 'arc')[:6]}.tar.gz"
    beacon_host = f"cdn-sync-{_seed_bytes(seed, 'c2h')[:5]}.ru"

    logs = [
        {"_time": "2026-12-16T11:02:10Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": "103.22.41.10", "user": "rahul.das", "uri": "/login", "status": "200", "bytes_out": "3910", "action": "login_success"},
        {"_time": "2026-12-16T11:04:01Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": attacker_ip, "user": victim_user, "uri": "/login", "status": "401", "bytes_out": "540", "action": "login_failed"},
        {"_time": "2026-12-16T11:04:03Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": attacker_ip, "user": victim_user, "uri": "/login", "status": "401", "bytes_out": "540", "action": "login_failed"},
        {"_time": "2026-12-16T11:04:19Z", "index": "web_auth", "sourcetype": "access_combined", "src_ip": attacker_ip, "user": victim_user, "uri": "/login", "status": "200", "bytes_out": "5820", "action": "login_success"},
        {"_time": "2026-12-16T11:07:11Z", "index": "waf_logs", "sourcetype": "nginx_waf", "src_ip": attacker_ip, "uri": f"/api/hr/export?q=x%27/**/UNION/**/SELECT/**/1,2,3/**/FROM/**/{leaked_tbl}--", "status": "200", "bytes_out": "1492000", "action": "waf_bypass"},
        {"_time": "2026-12-16T11:09:44Z", "index": "sysmon_edr", "sourcetype": "XmlWinEventLog:Sysmon", "host": "CORP-FIN-09", "user": victim_user, "parent_process": "WINWORD.EXE", "process_name": "powershell.exe", "dst_ip": c2_ip, "dst_host": beacon_host, "action": "c2_beacon"},
        {"_time": "2026-12-16T11:14:22Z", "index": "proxy_egress", "sourcetype": "squid_proxy", "user": victim_user, "src_ip": "10.8.20.41", "dst_ip": c2_ip, "dst_host": beacon_host, "uri": f"/drop/{exfil_archive}", "bytes_out": "289401200", "action": "egress_upload"},
    ]
    stages = [
        {"id": "stage1", "title": "Q1 — External Attacker IPv4 Attribution", "points": 25, "brief": "Identify the external attacker IPv4 that brute-forced authentication (`index=web_auth`) and bypassed the WAF.", "flag": attacker_ip},
        {"id": "stage2", "title": "Q2 — Compromised Employee Account & Exfiltrated Table", "points": 25, "brief": "Enter the exact database table name dumped via UNION SQLi in `index=waf_logs` (`status=200`).", "flag": leaked_tbl},
        {"id": "stage3", "title": "Q3 — Post-Exploitation C2 Callback Domain", "points": 25, "brief": "Locate the Command-and-Control `dst_host` contacted by PowerShell in `index=sysmon_edr`.", "flag": beacon_host},
        {"id": "stage4", "title": "Q4 — Exfiltrated Archive Filename", "points": 25, "brief": "Identify the exact archive filename uploaded to the C2 host in `index=proxy_egress`.", "flag": exfil_archive},
    ]
    payload = {
        "seed": seed,
        "logs": logs,
        "stages": stages,
        "victim_user": victim_user,
        "attacker_ip": attacker_ip,
    }
    return seed, payload


def evaluate_attempt_state(attempt_row: dict, now_ts: int | None = None) -> dict:
    """Compute remaining seconds, cooldown state, and parsed payload for an exam_attempts row."""
    now = int(now_ts or time.time())
    payload = json.loads(attempt_row["payload_json"])
    solved_ids = set(json.loads(attempt_row["solved_stages_json"] or "[]"))
    stages = payload.get("stages", [])
    total_pts = sum(s["points"] for s in stages)
    earned_pts = sum(s["points"] for s in stages if s["id"] in solved_ids)
    score_pct = int((earned_pts * 100) / total_pts) if total_pts > 0 else 0
    remaining_sec = max(0, int(attempt_row["expires_ts"]) - now)
    retry_after = int(attempt_row["retry_after_ts"] or 0)
    cooldown_sec = max(0, retry_after - now)
    return {
        "payload": payload,
        "stages": stages,
        "solved_ids": solved_ids,
        "solved_count": len(solved_ids),
        "total_stages": len(stages),
        "score_pct": score_pct,
        "remaining_sec": remaining_sec,
        "cooldown_sec": cooldown_sec,
        "cooldown_days": round(cooldown_sec / 86400.0, 1) if cooldown_sec > 0 else 0,
    }
