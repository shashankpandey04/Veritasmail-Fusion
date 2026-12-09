"""Flask routes: Landing Page, Investigation Studio, SSE API, Case Archive & Knowledge Base."""

import json
import queue
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from flask import Blueprint, Response, flash, jsonify, redirect, render_template, request, stream_with_context, url_for
from pymongo.errors import PyMongoError

from app.db import check_db_connection, get_collections
from app.engine import run_investigation
from app.seed import KNOWLEDGE_BASE_DEFAULT, ensure_seeded

bp = Blueprint("main", __name__)

_executor = ThreadPoolExecutor(max_workers=4)
_jobs = {}


def _get_kb_doc():
    ok, _ = check_db_connection()
    if ok:
        cols = get_collections()
        doc = cols["knowledge_base"].find_one({"_id": "kb_main_v1"})
        if doc:
            return doc, True
    return KNOWLEDGE_BASE_DEFAULT, False


def _log_audit(action_type, detail):
    ok, _ = check_db_connection()
    if not ok:
        return
    try:
        get_collections()["audit_logs"].insert_one({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "action_type": action_type,
            "detail": detail,
        })
    except PyMongoError:
        pass


@bp.context_processor
def inject_db_status():
    ok, msg = check_db_connection()
    return {"db_connected": ok, "db_status_message": msg}


@bp.route("/")
def landing():
    """Colourful Product Landing Page."""
    ok, _ = check_db_connection()
    counts = {"investigations": 0, "dns_cache": 0, "infra_profiles": 0}
    kb_doc, _ = _get_kb_doc()
    counts["infra_profiles"] = len(kb_doc.get("infra_profiles", []))
    if ok:
        try:
            cols = get_collections()
            counts["investigations"] = cols["investigations"].count_documents({})
            counts["dns_cache"] = cols["dns_cache"].count_documents({})
        except PyMongoError:
            pass
    return render_template("landing.html", counts=counts)


@bp.route("/investigate")
def investigate():
    """Interactive .eml Investigation Studio (Upload / Paste Only, No Presets)."""
    return render_template("investigate.html")


# ==============================================================================
# Async / SSE Streaming Investigation API
# ==============================================================================
@bp.route("/api/investigate/start", methods=["POST"])
def api_investigate_start():
    title = request.form.get("title", "").strip()
    raw_eml = request.form.get("raw_eml", "")

    uploaded = request.files.get("eml_file")
    if uploaded and uploaded.filename:
        raw_eml = uploaded.read().decode("utf-8", errors="replace")
        if not title:
            title = uploaded.filename

    if not raw_eml.strip():
        return jsonify({"error": "Please upload a .eml file or paste raw .eml content."}), 400

    if not title:
        title = "Uploaded .eml Investigation"

    job_id = uuid.uuid4().hex
    q = queue.Queue()
    _jobs[job_id] = {
        "status": "running",
        "queue": q,
        "events": [],
        "result": None,
        "error": None,
    }

    kb_doc, _ = _get_kb_doc()
    ok, _ = check_db_connection()
    dns_col = get_collections()["dns_cache"] if ok else None

    def _emit(event_type, payload):
        evt = {"event": event_type, "data": payload, "ts": datetime.now(timezone.utc).isoformat()}
        _jobs[job_id]["events"].append(evt)
        q.put(evt)

    def _worker():
        try:
            res = run_investigation(
                raw_eml=raw_eml,
                kb=kb_doc,
                title=title,
                scenario_key="user_submission",
                dns_cache_col=dns_col,
                emit=_emit,
            )
            db_ok, _ = check_db_connection()
            if db_ok:
                try:
                    cols = get_collections()
                    ins = cols["investigations"].insert_one(dict(res))
                    res["_id"] = str(ins.inserted_id)
                except PyMongoError as exc:
                    res["_id"] = None
                    res["db_warning"] = str(exc)
            else:
                res["_id"] = None
                res["db_warning"] = "MongoDB offline (result not persisted)"

            _jobs[job_id]["result"] = res
            _jobs[job_id]["status"] = "done"
            _emit("done", {"investigation_id": res.get("_id"), "verdict": res["block_500_report"]["gateway_action"]})
        except Exception as exc:
            _jobs[job_id]["status"] = "error"
            _jobs[job_id]["error"] = str(exc)
            _emit("error", {"message": str(exc)})

    _executor.submit(_worker)
    return jsonify({"job_id": job_id})


@bp.route("/api/investigate/stream/<job_id>")
def api_investigate_stream(job_id):
    job = _jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404

    def _generate():
        q = job["queue"]
        while True:
            try:
                evt = q.get(timeout=15)
                yield f"event: {evt['event']}\ndata: {json.dumps(evt['data'])}\n\n"
                if evt["event"] in ("done", "error"):
                    break
            except queue.Empty:
                if job["status"] in ("done", "error"):
                    break
                yield ": keepalive\n\n"

    return Response(stream_with_context(_generate()), mimetype="text/event-stream")


@bp.route("/api/investigate/status/<job_id>")
def api_investigate_status(job_id):
    job = _jobs.get(job_id)
    if not job:
        return jsonify({"error": "Job not found"}), 404
    return jsonify({
        "status": job["status"],
        "events": job["events"],
        "result": job["result"],
        "error": job["error"],
    })


@bp.route("/api/cases/<case_id>/review", methods=["POST"])
def api_case_review(case_id):
    """Human-in-the-loop Approve / Reject feedback loop updating MongoDB knowledge_base."""
    ok, msg = check_db_connection()
    if not ok:
        return jsonify({"error": f"Database offline: {msg}"}), 503

    try:
        oid = ObjectId(case_id)
    except InvalidId:
        return jsonify({"error": "Invalid case ID."}), 400

    data = request.get_json(silent=True) or request.form.to_dict()
    decision = (data.get("decision") or "").strip().lower()
    if decision not in ("approved", "rejected"):
        return jsonify({"error": "Decision must be 'approved' or 'rejected'."}), 400

    note = (data.get("note") or "").strip()
    trust_sender = str(data.get("trust_sender", "")).lower() in ("true", "1", "yes", "on")

    cols = get_collections()
    case_doc = cols["investigations"].find_one({"_id": oid})
    if not case_doc:
        return jsonify({"error": "Case not found."}), 404

    b200 = case_doc.get("block_200", {})
    b204 = b200.get("block_204", {})
    default_urls = [{"indicator": u["indicator"], "type": "url"} for u in b204.get("urls", [])]
    default_hashes = [{"indicator": h["indicator"], "type": "sha256"} for h in b204.get("hashes", [])]

    raw_selected = data.get("indicators")
    if isinstance(raw_selected, list):
        selected_items = []
        hash_set = {h["indicator"].lower() for h in default_hashes}
        for ind in raw_selected:
            ind_s = str(ind).strip()
            if not ind_s:
                continue
            ind_type = "sha256" if ind_s.lower() in hash_set else "url"
            selected_items.append({"indicator": ind_s, "type": ind_type})
    else:
        selected_items = default_urls + default_hashes

    verdict = "benign_verified" if decision == "approved" else "malicious"
    source = "analyst_approved" if decision == "approved" else "analyst_rejected"
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        cols["investigations"].update_one(
            {"_id": oid},
            {"$set": {
                "review_status": decision,
                "reviewed_at": now_iso,
                "review_note": note,
                "triage_status": "APPROVED" if decision == "approved" else "REJECTED",
            }},
        )

        learned = []
        for item in selected_items:
            ind = item["indicator"]
            cols["knowledge_base"].update_one(
                {"_id": "kb_main_v1"},
                {"$pull": {"threat_intel": {"indicator": ind}}},
            )
            cols["knowledge_base"].update_one(
                {"_id": "kb_main_v1"},
                {"$push": {"threat_intel": {
                    "indicator": ind,
                    "type": item["type"],
                    "verdict": verdict,
                    "source": source,
                    "case_id": case_id,
                    "confidence": 0.95,
                    "updated_at": now_iso,
                }}},
            )
            learned.append(ind)

        sender_trusted = None
        if decision == "approved" and trust_sender:
            from_dom = (b200.get("block_201", {}).get("from_domain") or "").lower()
            if from_dom and from_dom != "unknown":
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$pull": {"infra_profiles": {"relay_signatures": from_dom}}},
                )
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$push": {"infra_profiles": {
                        "$each": [{
                            "asn": "VERIFIED",
                            "provider": f"Approved Sender ({from_dom})",
                            "tenant_type": "private",
                            "discount_gamma": 0.0,
                            "relay_signatures": [from_dom],
                            "notes": f"Trusted via analyst approval on case {case_id}",
                        }],
                        "$position": 0,
                    }}},
                )
                sender_trusted = from_dom

        # Re-evaluate this case with the newly updated Knowledge Base and apply explicit analyst decision
        updated_kb = cols["knowledge_base"].find_one({"_id": "kb_main_v1"}) or KNOWLEDGE_BASE_DEFAULT
        re_eval = run_investigation(
            raw_eml=case_doc.get("raw_eml", ""),
            kb=updated_kb,
            title=case_doc.get("title", "Reviewed Case"),
            scenario_key=case_doc.get("scenario_key", "custom"),
            dns_cache_col=cols["dns_cache"],
        )
        r5 = re_eval["block_500_report"]
        if decision == "approved":
            r5["gateway_action"] = "DELIVER"
            r5["friendly_action"] = "Safe to Deliver"
            r5["action_code"] = "501b_1"
            r5["badge"] = "deliver"
            r5["rationale"] = "Approved by you as safe. Its trusted links and sender preferences have been saved for future checks."
            r5["plain_english_report"] = f"Safe to Deliver (Approved by You) — {r5['rationale']}"
        else:
            r5["gateway_action"] = "BLOCK / DROP"
            r5["friendly_action"] = "Block / Do Not Trust"
            r5["action_code"] = "501b_3"
            r5["badge"] = "block"
            r5["rationale"] = "Rejected by you as unsafe / scam. Its links and file hashes have been added to your blocked list for future checks."
            r5["plain_english_report"] = f"Block / Do Not Trust (Rejected by You) — {r5['rationale']}"

        cols["investigations"].update_one(
            {"_id": oid},
            {"$set": {
                "block_200": re_eval["block_200"],
                "block_401_initial": re_eval["block_401_initial"],
                "block_300_trust": re_eval["block_300_trust"],
                "block_400_fusion": re_eval["block_400_fusion"],
                "block_500_report": r5,
            }},
        )
        re_eval["_id"] = case_id

        _log_audit(
            f"CASE_{decision.upper()}",
            f"Case {case_id} {decision}; learned {len(learned)} indicator(s): {learned[:5]}"
            + (f"; trusted sender {sender_trusted}" if sender_trusted else ""),
        )

        action_word = "trusted" if decision == "approved" else "blocked"
        msg_text = (
            f"Saved! Marked case as {'Approved by You' if decision == 'approved' else 'Rejected by You'}, "
            f"{action_word} {len(learned)} link(s)/file(s), and updated verdict to "
            f"{re_eval['block_500_report']['friendly_action']}."
        )
        return jsonify({
            "ok": True,
            "decision": decision,
            "learned_count": len(learned),
            "learned_indicators": learned,
            "sender_trusted": sender_trusted,
            "updated_verdict": re_eval["block_500_report"]["friendly_action"],
            "updated_result": re_eval,
            "message": msg_text,
        })
    except PyMongoError as exc:
        return jsonify({"error": str(exc)}), 500


@bp.route("/api/kb/quick-rule", methods=["POST"])
def api_kb_quick_rule():
    """Inline Add to Knowledge Base for unresolved domains/ASNs/URLs/hashes."""
    ok, msg = check_db_connection()
    if not ok:
        return jsonify({"error": f"MongoDB offline: {msg}"}), 503

    data = request.get_json(silent=True) or request.form.to_dict()
    rule_kind = data.get("rule_kind", "")
    cols = get_collections()

    try:
        if rule_kind == "infra":
            asn = (data.get("asn") or "").strip().upper()
            provider = (data.get("provider") or "").strip()
            tenant_type = data.get("tenant_type", "shared_saas")
            gamma = float(data.get("discount_gamma", 0.75 if tenant_type == "shared_saas" else 0.0))
            sigs = [s.strip() for s in (data.get("relay_signatures") or "").split(",") if s.strip()]
            cols["knowledge_base"].update_one(
                {"_id": "kb_main_v1"},
                {"$push": {"infra_profiles": {
                    "asn": asn or "CUSTOM",
                    "provider": provider or (sigs[0] if sigs else "Custom Relay"),
                    "tenant_type": tenant_type,
                    "discount_gamma": gamma,
                    "relay_signatures": sigs,
                    "notes": "Added from Investigation Studio",
                }}},
            )
            _log_audit("QUICK_KB_INFRA", f"Added infra profile {asn} ({tenant_type}, gamma={gamma})")
            return jsonify({"ok": True, "message": f"Saved infrastructure rule for {provider or asn}."})

        if rule_kind == "ti":
            indicator = (data.get("indicator") or "").strip()
            ind_type = data.get("ind_type", "url")
            verdict = data.get("verdict", "malicious")
            cols["knowledge_base"].update_one(
                {"_id": "kb_main_v1"},
                {"$push": {"threat_intel": {
                    "indicator": indicator,
                    "type": ind_type,
                    "verdict": verdict,
                    "source": "Analyst Quick Rule",
                }}},
            )
            _log_audit("QUICK_KB_TI", f"Added TI indicator {indicator} ({verdict})")
            return jsonify({"ok": True, "message": f"Saved TI rule for {indicator} as {verdict}."})

        return jsonify({"error": "Unsupported rule_kind"}), 400
    except (ValueError, PyMongoError) as exc:
        return jsonify({"error": str(exc)}), 500


# ==============================================================================
# Saved MongoDB Cases (/cases & /cases/<id>)
# ==============================================================================
@bp.route("/cases")
def cases_list():
    cases = []
    ok, _ = check_db_connection()
    if ok:
        try:
            cases = list(get_collections()["investigations"].find().sort("created_at", -1))
        except PyMongoError as exc:
            flash(f"Error loading cases: {exc}", "error")
    else:
        flash("MongoDB is offline. Start MongoDB to view persisted cases.", "warning")
    return render_template("cases.html", cases=cases)


@bp.route("/cases/<inv_id>")
def case_detail(inv_id):
    ok, _ = check_db_connection()
    if not ok:
        flash("MongoDB is offline.", "error")
        return redirect(url_for("main.cases_list"))

    try:
        oid = ObjectId(inv_id)
    except InvalidId:
        flash("Invalid case ID.", "error")
        return redirect(url_for("main.cases_list"))

    doc = get_collections()["investigations"].find_one({"_id": oid})
    if not doc:
        flash("Case not found.", "error")
        return redirect(url_for("main.cases_list"))

    raw_json = json.dumps(doc, indent=2, default=str)
    return render_template("case_detail.html", inv=doc, raw_json=raw_json)


@bp.route("/cases/<inv_id>/triage", methods=["POST"])
def case_triage(inv_id):
    ok, _ = check_db_connection()
    if not ok:
        flash("MongoDB is offline.", "error")
        return redirect(url_for("main.cases_list"))

    try:
        oid = ObjectId(inv_id)
        status = request.form.get("triage_status", "REVIEWED")
        notes = request.form.get("triage_notes", "").strip()
        get_collections()["investigations"].update_one(
            {"_id": oid},
            {"$set": {"triage_status": status, "triage_notes": notes}},
        )
        _log_audit("TRIAGE_UPDATE", f"Case {inv_id} updated to {status}")
        flash("Triage status & notes saved.", "success")
    except (InvalidId, PyMongoError) as exc:
        flash(f"Triage update failed: {exc}", "error")

    return redirect(url_for("main.case_detail", inv_id=inv_id))


@bp.route("/cases/<inv_id>/delete", methods=["POST"])
def case_delete(inv_id):
    ok, _ = check_db_connection()
    if not ok:
        flash("MongoDB is offline.", "error")
        return redirect(url_for("main.cases_list"))

    try:
        oid = ObjectId(inv_id)
        get_collections()["investigations"].delete_one({"_id": oid})
        _log_audit("CASE_DELETE", f"Deleted case {inv_id}")
        flash("Case deleted from MongoDB.", "success")
    except (InvalidId, PyMongoError) as exc:
        flash(f"Delete failed: {exc}", "error")

    return redirect(url_for("main.cases_list"))


@bp.route("/cases/<inv_id>/export")
def case_export(inv_id):
    ok, _ = check_db_connection()
    if not ok:
        return jsonify({"error": "MongoDB offline"}), 503

    try:
        oid = ObjectId(inv_id)
    except InvalidId:
        return jsonify({"error": "Invalid ID"}), 400

    doc = get_collections()["investigations"].find_one({"_id": oid})
    if not doc:
        return jsonify({"error": "Not found"}), 404

    return Response(
        json.dumps(doc, indent=2, default=str),
        mimetype="application/json",
        headers={"Content-Disposition": f"attachment; filename=case_{inv_id}.json"},
    )


# ==============================================================================
# Knowledge Base Manager (/kb) & Seeding
# ==============================================================================
@bp.route("/kb", methods=["GET", "POST"])
def kb_manager():
    kb_doc, from_db = _get_kb_doc()

    if request.method == "POST":
        ok, msg = check_db_connection()
        if not ok:
            flash(f"MongoDB offline: {msg}", "error")
            return redirect(url_for("main.kb_manager"))

        action = request.form.get("kb_action", "")
        cols = get_collections()
        try:
            if action == "add_infra":
                asn = request.form.get("asn", "").strip().upper()
                provider = request.form.get("provider", "").strip()
                tenant_type = request.form.get("tenant_type", "shared_saas")
                gamma = float(request.form.get("discount_gamma", 0.75))
                sigs = [s.strip() for s in request.form.get("relay_signatures", "").split(",") if s.strip()]
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$push": {"infra_profiles": {
                        "asn": asn,
                        "provider": provider,
                        "tenant_type": tenant_type,
                        "discount_gamma": gamma,
                        "relay_signatures": sigs,
                        "notes": "Added via KB Manager",
                    }}},
                )
                _log_audit("KB_ADD_INFRA", f"Added {asn} ({provider})")
                flash(f"Added infrastructure profile {asn}.", "success")
            elif action == "add_ti":
                indicator = request.form.get("indicator", "").strip()
                ind_type = request.form.get("ind_type", "url")
                verdict = request.form.get("verdict", "malicious")
                source = request.form.get("source", "Analyst").strip()
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$push": {"threat_intel": {
                        "indicator": indicator,
                        "type": ind_type,
                        "verdict": verdict,
                        "source": source,
                    }}},
                )
                _log_audit("KB_ADD_TI", f"Added {indicator} ({verdict})")
                flash(f"Added TI indicator {indicator}.", "success")
            elif action == "add_nlp":
                cat = request.form.get("category", "").strip()
                pat = request.form.get("pattern", "").strip()
                w = float(request.form.get("weight", 0.25))
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$push": {"nlp_rules": {"category": cat, "pattern": pat, "weight": w}}},
                )
                _log_audit("KB_ADD_NLP", f"Added NLP rule {cat}")
                flash(f"Added NLP rule '{cat}'.", "success")
            elif action == "update_policies":
                q_th = float(request.form.get("quarantine_threshold", 0.35))
                b_th = float(request.form.get("block_threshold", 0.70))
                u_th = float(request.form.get("high_uncertainty_threshold", 0.45))
                cols["knowledge_base"].update_one(
                    {"_id": "kb_main_v1"},
                    {"$set": {"policies": {
                        "quarantine_threshold": q_th,
                        "block_threshold": b_th,
                        "high_uncertainty_threshold": u_th,
                    }}},
                )
                _log_audit("KB_UPDATE_POLICIES", f"q={q_th}, b={b_th}, u={u_th}")
                flash("Policy thresholds updated.", "success")
        except (ValueError, PyMongoError) as exc:
            flash(f"Knowledge Base update failed: {exc}", "error")

        return redirect(url_for("main.kb_manager"))

    audit_logs = []
    ok, _ = check_db_connection()
    if ok:
        try:
            audit_logs = list(get_collections()["audit_logs"].find().sort("timestamp", -1).limit(20))
        except PyMongoError:
            pass

    return render_template("kb.html", kb=kb_doc, from_db=from_db, audit_logs=audit_logs)


@bp.route("/seed", methods=["POST"])
def seed_database():
    ok, msg = check_db_connection()
    if not ok:
        flash(f"Cannot seed MongoDB while offline: {msg}", "error")
        return redirect(request.referrer or url_for("main.landing"))

    try:
        ensure_seeded(force=True)
        _log_audit("KB_RESET", "Restored default Knowledge Base profiles & policies")
        flash("Default Knowledge Base rules restored in MongoDB.", "success")
    except PyMongoError as exc:
        flash(f"Seeding failed: {exc}", "error")

    return redirect(request.referrer or url_for("main.landing"))
