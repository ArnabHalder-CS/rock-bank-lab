"""
Modular Academy Books, In-Built Splunk SIEM Workbench, and Plan-B 60-Min Proctored
Certification Exam Routes for BE A MASTERMIND.

Registered cleanly onto the main Flask `app` instance via `register_books_and_exams(app, deps)`
so `url_for('endpoint')` preserves direct clean endpoint names without blueprint prefixes.
"""

import json
import time
from datetime import datetime, timezone

from flask import flash, jsonify, make_response, redirect, render_template, request, url_for

from books_siem import (
    ACADEMY_BOOKS,
    BOOKS_BY_SLUG,
    SIEM_LABS,
    SIEM_LABS_BY_SLUG,
    run_spl_query,
)
from exams import (
    EXAM_DURATION_SECONDS,
    EXAM_SPECS,
    EXAMS_BY_SLUG,
    MAX_ATTEMPTS,
    PASS_PERCENT,
    RETRY_COOLDOWN_SECONDS,
    evaluate_attempt_state,
    generate_attempt_payload,
)
from objectives import OBJECTIVES_BY_SLUG
from targets_apps import TARGET_LABS_BY_SLUG


def register_books_and_exams(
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
    """Attach Books Hub, In-Built Splunk SIEM, Certification Exams & Black-Box Sandbox routes."""

    def _fmt_utc(ts: int) -> str:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    def _finalize_attempt(c, attempt_row, *, force_dismiss_reason: str = "", now_ts: int | None = None):
        """Calculate score, apply pass/7-day-cooldown/permanent-lock rules, and log completion."""
        now = int(now_ts or time.time())
        if attempt_row["status"] != "ACTIVE":
            return attempt_row
        ev = evaluate_attempt_state(attempt_row, now)
        score_pct = ev["score_pct"]
        att_num = int(attempt_row["attempt_number"])

        if force_dismiss_reason:
            new_status = "DISMISSED"
            reason = force_dismiss_reason
        elif score_pct >= PASS_PERCENT:
            new_status = "PASSED"
            reason = f"Passed Practical Exam ({ev['solved_count']}/{ev['total_stages']} objectives verified, {score_pct}%)"
        else:
            new_status = "FAILED"
            reason = (
                f"Score {score_pct}% ({ev['solved_count']}/{ev['total_stages']} objectives) below "
                f"{PASS_PERCENT}% passing requirement"
            )

        retry_after = 0
        locked_perm = 0
        if new_status != "PASSED":
            if att_num >= MAX_ATTEMPTS:
                locked_perm = 1
                new_status = "PERMANENTLY_LOCKED"
                reason = f"Attempt #2 failed ({reason}). Maximum 2 attempts exhausted — certification permanently locked."
            else:
                retry_after = now + RETRY_COOLDOWN_SECONDS

        c.execute(
            "UPDATE exam_attempts SET status = ?, fail_reason = ?, score_pct = ?, "
            "completed_ts = ?, retry_after_ts = ?, locked_permanent = ? WHERE id = ?",
            (new_status, reason, score_pct, now, retry_after, locked_perm, attempt_row["id"]),
        )
        c.execute(
            "INSERT INTO exam_events (attempt_id, user_id, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
            (attempt_row["id"], attempt_row["user_id"], f"exam_{new_status.lower()}", reason, utcnow()),
        )
        c.commit()
        return c.execute("SELECT * FROM exam_attempts WHERE id = ?", (attempt_row["id"],)).fetchone()

    def _sync_and_summarize_exams(user_id: int) -> dict:
        c = get_db()
        now = int(time.time())
        rows = c.execute(
            "SELECT * FROM exam_attempts WHERE user_id = ? ORDER BY id DESC",
            (user_id,),
        ).fetchall()
        by_exam = {slug: [] for slug in EXAMS_BY_SLUG}
        for r in rows:
            if r["status"] == "ACTIVE" and now >= int(r["expires_ts"]):
                r = _finalize_attempt(c, r, now_ts=now)
            if r["exam_slug"] in by_exam:
                by_exam[r["exam_slug"]].append(r)

        summaries = []
        by_slug = {}
        for spec in EXAM_SPECS:
            slug = spec["slug"]
            hist = by_exam[slug]
            latest = hist[0] if hist else None
            attempts_used = len(hist)
            state = "READY"
            cooldown_sec = 0
            retry_until_str = ""
            fail_reason = ""
            score_pct = 0
            active_eval = None

            if any(a["status"] == "PASSED" for a in hist):
                passed_row = next(a for a in hist if a["status"] == "PASSED")
                state = "PASSED"
                score_pct = int(passed_row["score_pct"] or 100)
                latest = passed_row
            elif latest:
                score_pct = int(latest["score_pct"] or 0)
                fail_reason = latest["fail_reason"] or ""
                if latest["status"] == "ACTIVE":
                    state = "ACTIVE"
                    active_eval = evaluate_attempt_state(latest, now)
                elif latest["locked_permanent"] or attempts_used >= MAX_ATTEMPTS:
                    state = "LOCKED_PERMANENT"
                elif int(latest["retry_after_ts"] or 0) > now:
                    state = "COOLDOWN"
                    cooldown_sec = int(latest["retry_after_ts"]) - now
                    retry_until_str = _fmt_utc(int(latest["retry_after_ts"]))
                else:
                    state = "READY"

            entry = {
                **spec,
                "state": state,
                "attempts_used": attempts_used,
                "attempts_left": 0 if state in ("PASSED", "LOCKED_PERMANENT") else max(0, MAX_ATTEMPTS - attempts_used),
                "latest": latest,
                "active_eval": active_eval,
                "cooldown_sec": cooldown_sec,
                "cooldown_days": round(cooldown_sec / 86400.0, 1) if cooldown_sec > 0 else 0,
                "retry_until_str": retry_until_str,
                "fail_reason": fail_reason,
                "score_pct": score_pct,
                "history": hist,
            }
            summaries.append(entry)
            by_slug[slug] = entry
        return {"list": summaries, "by_slug": by_slug}

    def _get_books_and_exams_summary(user_id: int, stats: dict) -> dict:
        c = get_db()
        siem_rows = c.execute(
            "SELECT lab_slug, score_awarded, completed_at FROM siem_completions WHERE user_id = ?",
            (user_id,),
        ).fetchall()
        siem_done_map = {r["lab_slug"]: r["score_awarded"] for r in siem_rows}
        siem_total_pts = sum(siem_done_map.values())
        siem_max_pts = sum(lab["points"] for lab in SIEM_LABS)

        t_fn = app.extensions.get("get_target_completions")
        target_done_map = t_fn(user_id) if t_fn else {}

        exams_data = _sync_and_summarize_exams(user_id)

        books = []
        for b in ACADEMY_BOOKS:
            t_mods = b.get("target_modules", [])
            bank_done = [m for m in b["bank_modules"] if m in stats["completed_by_slug"]]
            siem_done = [m for m in b["siem_modules"] if m in siem_done_map]
            target_done = [m for m in t_mods if m in target_done_map]
            done = len(bank_done) + len(siem_done) + len(target_done)
            total = len(b["bank_modules"]) + len(b["siem_modules"]) + len(t_mods)
            pct = int((done * 100) / total) if total > 0 else 0
            exam_info = exams_data["by_slug"].get(b["exam_slug"]) if b.get("exam_slug") else None
            books.append({
                **b,
                "done": done,
                "total": total,
                "percent": pct,
                "bank_done_count": len(bank_done),
                "bank_total_count": len(b["bank_modules"]),
                "siem_done_count": len(siem_done),
                "siem_total_count": len(b["siem_modules"]),
                "target_done_count": len(target_done),
                "target_total_count": len(t_mods),
                "exam": exam_info,
            })

        return {
            "books": books,
            "books_by_slug": {bk["slug"]: bk for bk in books},
            "exams": exams_data["list"],
            "exams_by_slug": exams_data["by_slug"],
            "target_done_map": target_done_map,
            "siem": {
                "done": len(siem_done_map),
                "total": len(SIEM_LABS),
                "percent": int((len(siem_done_map) * 100) / len(SIEM_LABS)) if SIEM_LABS else 0,
                "score": siem_total_pts,
                "max_score": siem_max_pts,
                "done_map": siem_done_map,
            },
        }

    # Export helper so app.py dashboard can reuse it cleanly
    app.extensions["get_books_and_exams_summary"] = _get_books_and_exams_summary

    # ------------------------------------------------------------------
    # Academy Books Hub Routes
    # ------------------------------------------------------------------
    @app.route("/books")
    @student_required
    def books_hub():
        u = current_user()
        record_study_activity(u["id"], "books_hub_view")
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        return render_template(
            "books.html",
            stats=stats,
            books=hub["books"],
            exams=hub["exams"],
            siem_stats=hub["siem"],
            active_nav="books",
        )

    @app.route("/books/<book_slug>")
    @student_required
    def book_detail(book_slug):
        u = current_user()
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        book = hub["books_by_slug"].get(book_slug)
        if not book:
            return render_template("error.html", code=404, message="Academy Book not found."), 404
        record_study_activity(u["id"], "book_view", book_slug)
        bank_items = [
            {**OBJECTIVES_BY_SLUG[m], "solved": m in stats["completed_by_slug"]}
            for m in book["bank_modules"]
            if m in OBJECTIVES_BY_SLUG
        ]
        siem_items = [
            {**SIEM_LABS_BY_SLUG[m], "solved": m in hub["siem"]["done_map"]}
            for m in book["siem_modules"]
            if m in SIEM_LABS_BY_SLUG
        ]
        target_items = [
            {**TARGET_LABS_BY_SLUG[m], "solved": m in hub["target_done_map"]}
            for m in book.get("target_modules", [])
            if m in TARGET_LABS_BY_SLUG
        ]
        return render_template(
            "book_detail.html",
            stats=stats,
            book=book,
            bank_items=bank_items,
            siem_items=siem_items,
            target_items=target_items,
            active_nav="books",
        )

    # ------------------------------------------------------------------
    # Pure Blue Team SOC & Phishing Defense Labs (`/soc` + `/siem` alias)
    # ------------------------------------------------------------------
    @app.route("/soc")
    @app.route("/siem")
    @student_required
    def siem_index():
        u = current_user()
        record_study_activity(u["id"], "soc_hub_view")
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        labs = [{**lab, "solved": lab["slug"] in hub["siem"]["done_map"]} for lab in SIEM_LABS]
        return render_template(
            "siem_hub.html",
            stats=stats,
            siem_labs=labs,
            siem_stats=hub["siem"],
            active_nav="siem",
        )

    @app.route("/soc/<lab_slug>")
    @app.route("/siem/<lab_slug>")
    @student_required
    def siem_lab_detail(lab_slug):
        lab = SIEM_LABS_BY_SLUG.get(lab_slug)
        if not lab:
            return render_template("error.html", code=404, message="SOC investigation lab not found."), 404
        u = current_user()
        record_study_activity(u["id"], "soc_lab_view", lab_slug)
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        init_res = run_spl_query(lab["logs"], lab.get("default_query", "*"))
        return render_template(
            "siem_lab.html",
            stats=stats,
            lab=lab,
            solved=lab["slug"] in hub["siem"]["done_map"],
            init_res=init_res,
            active_nav="siem",
        )

    @app.route("/api/siem/<lab_slug>/query", methods=["POST"])
    @student_required
    def api_siem_query(lab_slug):
        lab = SIEM_LABS_BY_SLUG.get(lab_slug)
        if not lab:
            return jsonify({"error": "SOC lab not found."}), 404
        data = request.get_json(silent=True) or {}
        q = (data.get("query") if isinstance(data, dict) else None) or request.form.get("query") or "*"
        res = run_spl_query(lab["logs"], str(q)[:300])
        return jsonify(res)

    @app.route("/soc/<lab_slug>/submit", methods=["POST"])
    @app.route("/siem/<lab_slug>/submit", methods=["POST"])
    @student_required
    def siem_lab_submit(lab_slug):
        lab = SIEM_LABS_BY_SLUG.get(lab_slug)
        if not lab:
            return render_template("error.html", code=404, message="SOC lab not found."), 404
        u = current_user()
        wrong = []
        for q in lab["questions"]:
            submitted = (request.form.get(f"ans_{q['id']}") or "").strip()
            if submitted.lower() != q["answer"].strip().lower():
                wrong.append(q["id"].upper())
        if wrong:
            flash(f"Investigation incomplete: re-check indicator(s) {', '.join(wrong)} from the captured evidence.", "err")
            return redirect(url_for("siem_lab_detail", lab_slug=lab_slug))

        c = get_db()
        already = c.execute(
            "SELECT 1 FROM siem_completions WHERE user_id = ? AND lab_slug = ?",
            (u["id"], lab_slug),
        ).fetchone()
        if not already:
            c.execute(
                "INSERT INTO siem_completions (user_id, lab_slug, score_awarded, completed_at) VALUES (?, ?, ?, ?)",
                (u["id"], lab_slug, lab["points"], utcnow()),
            )
            c.commit()
            record_study_activity(u["id"], "soc_solve", lab_slug)
            create_notification(
                u["id"],
                f"SOC Investigation Verified: {lab['title']}",
                f"Blue Team findings confirmed (+{lab['points']} SOC pts).",
                "ok",
            )
            c.commit()
            auto_issue_certs(u)
            flash(f"Investigation Verified! +{lab['points']} SOC Blue Team pts awarded.", "ok")
        else:
            flash("All indicators verified! (Already recorded on your profile.)", "ok")
        return redirect(url_for("siem_lab_detail", lab_slug=lab_slug))

    # ------------------------------------------------------------------
    # Certification Exams Hub & 60-Min Plan-B Proctored Practical Engine
    # ------------------------------------------------------------------
    @app.route("/exams")
    @student_required
    def exams_hub():
        u = current_user()
        record_study_activity(u["id"], "exams_hub_view")
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        return render_template(
            "exams.html",
            stats=stats,
            exams=hub["exams"],
            books=hub["books"],
            active_nav="exams",
        )

    @app.route("/exam/<exam_slug>")
    @student_required
    def exam_room(exam_slug):
        if exam_slug not in EXAMS_BY_SLUG:
            return render_template("error.html", code=404, message="Certification exam not found."), 404
        u = current_user()
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        exam_info = hub["exams_by_slug"][exam_slug]
        init_siem = None
        if exam_info["state"] == "ACTIVE" and exam_slug == "csoc":
            logs = exam_info["active_eval"]["payload"].get("logs", [])
            init_siem = run_spl_query(logs, "index=web_auth | stats count by src_ip, status | sort -count")
        return render_template(
            "exam_room.html",
            stats=stats,
            exam=exam_info,
            init_siem=init_siem,
            active_nav="exams",
        )

    @app.route("/exam/<exam_slug>/start", methods=["POST"])
    @student_required
    def exam_start(exam_slug):
        spec = EXAMS_BY_SLUG.get(exam_slug)
        if not spec:
            return render_template("error.html", code=404, message="Certification exam not found."), 404
        u = current_user()
        stats = get_student_stats(u["id"])
        hub = _get_books_and_exams_summary(u["id"], stats)
        info = hub["exams_by_slug"][exam_slug]

        if info["state"] == "ACTIVE":
            return redirect(url_for("exam_room", exam_slug=exam_slug))
        if info["state"] == "PASSED":
            flash("You have already passed this Certification Exam.", "ok")
            return redirect(url_for("certificate", track_slug=exam_slug))
        if info["state"] == "LOCKED_PERMANENT":
            flash("Maximum 2 attempts reached for this certification exam. Access permanently locked.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))
        if info["state"] == "COOLDOWN":
            flash(f"7-day retake cooldown active until {info['retry_until_str']}.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))

        if request.form.get("rules_accepted") != "1" or request.form.get("camera_ready") != "1":
            flash("Pre-flight hardware check (Fullscreen + Active Webcam) and exam rules acknowledgement are required before starting.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))

        att_num = info["attempts_used"] + 1
        seed, payload = generate_attempt_payload(exam_slug, u["id"], att_num)
        now = int(time.time())
        c = get_db()
        cur = c.execute(
            "INSERT INTO exam_attempts "
            "(user_id, exam_slug, attempt_number, attempt_seed, payload_json, solved_stages_json, "
            "status, proctored_mode, strikes_json, camera_verified, started_ts, expires_ts, created_at) "
            "VALUES (?, ?, ?, ?, ?, '[]', 'ACTIVE', 'plan-b', '{\"focus\":0,\"camera\":0}', 1, ?, ?, ?)",
            (u["id"], exam_slug, att_num, seed, json.dumps(payload), now, now + EXAM_DURATION_SECONDS, utcnow()),
        )
        attempt_id = cur.lastrowid
        c.execute(
            "INSERT INTO exam_events (attempt_id, user_id, event_type, detail, created_at) VALUES (?, ?, 'exam_started', ?, ?)",
            (attempt_id, u["id"], f"Attempt #{att_num} started under Live Fullscreen+Camera proctoring", utcnow()),
        )
        c.commit()
        flash(f"Attempt #{att_num} started. Server clock: 60 minutes remaining.", "ok")
        return redirect(url_for("exam_room", exam_slug=exam_slug))

    def _get_active_attempt(user_id: int, exam_slug: str):
        c = get_db()
        row = c.execute(
            "SELECT * FROM exam_attempts WHERE user_id = ? AND exam_slug = ? AND status = 'ACTIVE' ORDER BY id DESC LIMIT 1",
            (user_id, exam_slug),
        ).fetchone()
        if not row:
            return None, None
        now = int(time.time())
        if now >= int(row["expires_ts"]):
            finalized = _finalize_attempt(c, row, now_ts=now)
            return None, finalized
        return row, None

    @app.route("/exam/<exam_slug>/submit-stage", methods=["POST"])
    @student_required
    def exam_submit_stage(exam_slug):
        if exam_slug not in EXAMS_BY_SLUG:
            return render_template("error.html", code=404, message="Exam not found."), 404
        u = current_user()
        active_row, finalized = _get_active_attempt(u["id"], exam_slug)
        if not active_row:
            if finalized and finalized["status"] == "PASSED":
                auto_issue_certs(u)
            flash("No active exam timer running (exam may have expired and been graded automatically).", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))

        stage_id = (request.form.get("stage_id") or "").strip()
        answer = (request.form.get("answer") or "").strip()
        ev = evaluate_attempt_state(active_row)
        target_stage = next((s for s in ev["stages"] if s["id"] == stage_id), None)
        if not target_stage:
            flash("Invalid exam objective stage.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))

        if answer.lower() != target_stage["flag"].strip().lower():
            flash(f"Incorrect answer or flag for {target_stage['title']}. Inspect the live sandbox telemetry carefully.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))

        solved = list(ev["solved_ids"])
        if stage_id not in solved:
            solved.append(stage_id)
        c = get_db()
        c.execute(
            "UPDATE exam_attempts SET solved_stages_json = ? WHERE id = ?",
            (json.dumps(solved), active_row["id"]),
        )
        c.commit()
        updated = c.execute("SELECT * FROM exam_attempts WHERE id = ?", (active_row["id"],)).fetchone()
        if len(solved) >= len(ev["stages"]):
            final_row = _finalize_attempt(c, updated)
            auto_issue_certs(u)
            flash(f"All stages conquered ({final_row['score_pct']}%)! Exam PASSED & Role Certificate unlocked!", "ok")
            return redirect(url_for("certificate", track_slug=exam_slug))

        flash(f"Verified {target_stage['title']} ({len(solved)}/{len(ev['stages'])} solved).", "ok")
        return redirect(url_for("exam_room", exam_slug=exam_slug))

    @app.route("/exam/<exam_slug>/finish", methods=["POST"])
    @student_required
    def exam_finish(exam_slug):
        if exam_slug not in EXAMS_BY_SLUG:
            return render_template("error.html", code=404, message="Exam not found."), 404
        u = current_user()
        active_row, finalized = _get_active_attempt(u["id"], exam_slug)
        c = get_db()
        row = _finalize_attempt(c, active_row) if active_row else finalized
        if not row:
            flash("No active exam attempt to finalize.", "err")
            return redirect(url_for("exam_room", exam_slug=exam_slug))
        if row["status"] == "PASSED":
            auto_issue_certs(u)
            flash(f"Exam PASSED with {row['score_pct']}%! Your Role Certificate is now live.", "ok")
            return redirect(url_for("certificate", track_slug=exam_slug))
        flash(row["fail_reason"] or "Exam finished below passing threshold.", "err")
        return redirect(url_for("exam_room", exam_slug=exam_slug))

    @app.route("/api/exam/<exam_slug>/proctor", methods=["POST"])
    @student_required
    def api_exam_proctor(exam_slug):
        if exam_slug not in EXAMS_BY_SLUG:
            return jsonify({"error": "Exam not found"}), 404
        u = current_user()
        active_row, finalized = _get_active_attempt(u["id"], exam_slug)
        if not active_row:
            if finalized and finalized["status"] == "PASSED":
                auto_issue_certs(u)
            return jsonify({
                "terminated": True,
                "status": finalized["status"] if finalized else "ENDED",
                "reason": (finalized["fail_reason"] if finalized else "No active attempt"),
                "redirect": url_for("exam_room", exam_slug=exam_slug),
            })

        data = request.get_json(silent=True) or {}
        event_type = str(data.get("event") or "heartbeat")[:40]
        detail = str(data.get("detail") or "")[:200]
        c = get_db()
        strikes = json.loads(active_row["strikes_json"] or '{"focus":0,"camera":0}')
        strikes.setdefault("focus", 0)
        strikes.setdefault("camera", 0)
        ev_state = evaluate_attempt_state(active_row)

        if event_type in ("tab_blur", "fullscreen_exit", "focus_loss"):
            strikes["focus"] += 1
            c.execute("UPDATE exam_attempts SET strikes_json = ? WHERE id = ?", (json.dumps(strikes), active_row["id"]))
            c.execute(
                "INSERT INTO exam_events (attempt_id, user_id, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                (active_row["id"], u["id"], event_type, detail or f"Focus strike #{strikes['focus']}", utcnow()),
            )
            c.commit()
            if strikes["focus"] >= 2:
                fin = _finalize_attempt(
                    c,
                    active_row,
                    force_dismiss_reason=f"Rule Violation ({event_type}): exited fullscreen or switched window twice.",
                )
                return jsonify({
                    "terminated": True,
                    "status": fin["status"],
                    "reason": fin["fail_reason"],
                    "redirect": url_for("exam_room", exam_slug=exam_slug),
                })
            return jsonify({
                "terminated": False,
                "warning": f"PROCTOR WARNING (1/2): Return to Fullscreen Exam immediately! Next tab switch or exit dismisses your attempt.",
                "strikes": strikes,
                "remaining_sec": ev_state["remaining_sec"],
            })

        if event_type in ("camera_lost", "face_missing", "multi_face"):
            strikes["camera"] += 1
            c.execute(
                "UPDATE exam_attempts SET strikes_json = ?, camera_verified = 0 WHERE id = ?",
                (json.dumps(strikes), active_row["id"]),
            )
            c.execute(
                "INSERT INTO exam_events (attempt_id, user_id, event_type, detail, created_at) VALUES (?, ?, ?, ?, ?)",
                (active_row["id"], u["id"], event_type, detail or f"Camera strike #{strikes['camera']}", utcnow()),
            )
            c.commit()
            if strikes["camera"] >= 3:
                fin = _finalize_attempt(
                    c,
                    active_row,
                    force_dismiss_reason=f"Proctoring Violation ({event_type}): continuous camera integrity check failed 3 times.",
                )
                return jsonify({
                    "terminated": True,
                    "status": fin["status"],
                    "reason": fin["fail_reason"],
                    "redirect": url_for("exam_room", exam_slug=exam_slug),
                })
            return jsonify({
                "terminated": False,
                "warning": f"CAMERA INTEGRITY WARNING ({strikes['camera']}/3): Keep your webcam uncovered and remain visible in frame.",
                "strikes": strikes,
                "remaining_sec": ev_state["remaining_sec"],
            })

        return jsonify({
            "terminated": False,
            "strikes": strikes,
            "remaining_sec": ev_state["remaining_sec"],
        })

    @app.route("/api/exam/<exam_slug>/siem-query", methods=["POST"])
    @student_required
    def api_exam_siem_query(exam_slug):
        if exam_slug != "csoc":
            return jsonify({"error": "SIEM query endpoint is only for csoc exam."}), 400
        u = current_user()
        active_row, _ = _get_active_attempt(u["id"], exam_slug)
        if not active_row:
            return jsonify({"error": "No active CSOC exam attempt."}), 403
        data = request.get_json(silent=True) or {}
        q = (data.get("query") if isinstance(data, dict) else None) or "*"
        payload = json.loads(active_row["payload_json"])
        res = run_spl_query(payload.get("logs", []), str(q)[:300])
        return jsonify(res)

    # ------------------------------------------------------------------
    # Dynamic Per-Attempt Black-Box Target Routes (`cpt` Exam Sandbox)
    # ------------------------------------------------------------------
    def _load_owned_exam_target(attempt_id: int):
        u = current_user()
        c = get_db()
        row = c.execute(
            "SELECT * FROM exam_attempts WHERE id = ? AND user_id = ? AND exam_slug = 'cpt'",
            (attempt_id, u["id"]),
        ).fetchone()
        if not row:
            return None, None
        now = int(time.time())
        if row["status"] == "ACTIVE" and now >= int(row["expires_ts"]):
            _finalize_attempt(c, row, now_ts=now)
            return None, None
        if row["status"] != "ACTIVE":
            return None, None
        return row, json.loads(row["payload_json"])

    @app.route("/exam-target/<int:aid>/")
    @student_required
    def exam_target_home(aid):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return ("Exam target instance inactive or expired.", 403)
        html = (
            "<!doctype html><html><body style='font-family:monospace;background:#090d14;color:#e2e8f0;padding:24px'>"
            "<h2>NexusGateway v3.4 &mdash; Authorized Exam Target #" + str(aid) + "</h2>"
            "<p>Black-Box Web &amp; API Assessment Host. Enumerate endpoints, inspect headers, and escalate cleanly.</p>"
            "<ul>"
            "<li><code>GET /exam-target/" + str(aid) + "/robots.txt</code></li>"
            "<li><code>POST /exam-target/" + str(aid) + "/sso/fixate</code></li>"
            "<li><code>GET /exam-target/" + str(aid) + "/api/v3/records/1001</code></li>"
            "<li><code>POST /exam-target/" + str(aid) + "/webhook-probe</code></li>"
            "</ul></body></html>"
        )
        return html, 200, {"Content-Type": "text/html; charset=utf-8"}

    @app.route("/exam-target/<int:aid>/robots.txt")
    @student_required
    def exam_target_robots(aid):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return ("Forbidden", 403)
        body = (
            "User-agent: *\n"
            f"Disallow: /exam-target/{aid}{payload['doc_path']}\n"
            f"Disallow: /exam-target/{aid}/internal/\n"
        )
        return body, 200, {"Content-Type": "text/plain; charset=utf-8"}

    @app.route("/exam-target/<int:aid>/<doc_tail>")
    @student_required
    def exam_target_docs(aid, doc_tail):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return jsonify({"error": "Inactive exam target"}), 403
        expected = payload["doc_path"].lstrip("/")
        if doc_tail != expected:
            return jsonify({"error": "Not found"}), 404
        return jsonify({
            "service": "NexusGateway Internal OpenAPI Spec",
            "stage1_flag": payload["stages"][0]["flag"],
            "diag_header": "X-Internal-Key",
            "sso_diag_key": payload["sso_key"],
            "note": f"SSO endpoint /exam-target/{aid}/sso/fixate honors X-Internal-Key + role override.",
        })

    @app.route("/exam-target/<int:aid>/sso/fixate", methods=["GET", "POST"])
    @student_required
    def exam_target_sso(aid):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return jsonify({"error": "Inactive exam target"}), 403
        key_sent = request.headers.get("X-Internal-Key") or request.values.get("internal_key") or ""
        role_req = (request.values.get("role") or (request.get_json(silent=True) or {}).get("role") or "guest").strip().lower()
        sid_req = (request.values.get("sid") or (request.get_json(silent=True) or {}).get("sid") or "").strip()
        if key_sent == payload["sso_key"] and role_req in ("analyst", "admin") and sid_req:
            resp = make_response(jsonify({
                "status": "session_fixated",
                "sid": sid_req,
                "role": role_req,
                "stage2_flag": payload["stages"][1]["flag"],
                "next_hint": f"Executive record ID {payload['admin_oid']} exposed at /exam-target/{aid}/api/v3/records/{payload['admin_oid']}",
            }))
            resp.set_cookie("exam_sandbox_role", f"{aid}:{role_req}", httponly=True, samesite="Lax")
            return resp
        return jsonify({
            "status": "guest",
            "message": "Provide valid `sid`, `role=analyst`, and `X-Internal-Key` from OpenAPI discovery.",
        }), 401

    @app.route("/exam-target/<int:aid>/api/v3/records/<int:rec_id>", methods=["GET", "POST"])
    @student_required
    def exam_target_records(aid, rec_id):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return jsonify({"error": "Inactive exam target"}), 403
        role_cookie = request.cookies.get("exam_sandbox_role", "")
        has_role = role_cookie.startswith(f"{aid}:analyst") or role_cookie.startswith(f"{aid}:admin")
        tier = (
            request.values.get("tier")
            or (request.get_json(silent=True) or {}).get("tier")
            or "standard"
        ).strip().lower()
        if has_role and str(rec_id) == str(payload["admin_oid"]) and tier == "executive":
            return jsonify({
                "record_id": rec_id,
                "tier": "executive",
                "stage3_flag": payload["stages"][2]["flag"],
                "internal_bridge": f"http://{payload['vault_host']}/metadata/root",
            })
        return jsonify({
            "record_id": rec_id,
            "tier": "standard",
            "owner": "demo_partner",
            "hint": "Requires fixated analyst session cookie, executive record ID, and tier=executive mass assignment.",
        })

    @app.route("/exam-target/<int:aid>/webhook-probe", methods=["POST"])
    @student_required
    def exam_target_webhook(aid):
        row, payload = _load_owned_exam_target(aid)
        if not payload:
            return jsonify({"error": "Inactive exam target"}), 403
        data = request.get_json(silent=True) or {}
        target_url = (request.form.get("url") or (data.get("url") if isinstance(data, dict) else "") or "").strip()
        if payload["vault_host"] in target_url:
            return jsonify({
                "ssrf_status": 200,
                "fetched_from": target_url,
                "stage4_flag": payload["stages"][3]["flag"],
            })
        return jsonify({"ssrf_status": 400, "message": "External/unrecognized webhook destination. Target the internal bridge host."}), 400
