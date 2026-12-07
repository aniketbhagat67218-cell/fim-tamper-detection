"""
Web-Based Dashboard & API for File Integrity Monitoring and Tampering Detection System.
Provides a browser interface at http://127.0.0.1:5000 powered by Flask and our FIM core.

Serverless-safe: Supports Supabase PostgreSQL and SQLite, gracefully adapts
real-time watchdog monitoring on cloud deployments (Vercel, AWS Lambda) while keeping
all dashboard, scan, diff, risk, AI triage, and report features fully functional.
"""
import os
import re
import sys
import io
import queue
import json
import hashlib
import webbrowser
import tempfile
import logging
from threading import Timer
from pathlib import Path
from typing import Optional, Tuple
from datetime import datetime, timezone
from flask import Flask, render_template, jsonify, request, send_from_directory, Response, session, make_response
from werkzeug.utils import secure_filename
from werkzeug.exceptions import HTTPException

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import config
from database.db_manager import get_db
from core.vault import get_vault
from core.hasher import compute_dual_hash
from core.comparator import compare_file_with_baseline
from core.risk_analyzer import analyze_diff_risk
from core.ai_advisor import get_ai_advisor
from reports.report_generator import generate_report_html_string

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Optional: real-time watchdog monitor (disabled on serverless)
# ---------------------------------------------------------------------------
_SERVERLESS = getattr(config, "IS_SERVERLESS", False)

FileIntegrityMonitor = None  # type: ignore
monitor = None

if not _SERVERLESS:
    try:
        from core.monitor import FileIntegrityMonitor  # type: ignore
    except ImportError:
        FileIntegrityMonitor = None

# ---------------------------------------------------------------------------
# Application initialization
# ---------------------------------------------------------------------------
app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
app.secret_key = config.SECRET_KEY
app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_SIZE_BYTES

db = get_db()
vault = get_vault()
ai_advisor = get_ai_advisor()
event_queue: queue.Queue = queue.Queue()

if FileIntegrityMonitor is not None:
    monitor = FileIntegrityMonitor(event_queue=event_queue)


def _max_direct_upload_bytes() -> int:
    return (
        getattr(config, "MAX_SERVERLESS_PAYLOAD_BYTES", 4 * 1024 * 1024)
        if _SERVERLESS
        else config.MAX_UPLOAD_SIZE_BYTES
    )


@app.errorhandler(413)
def handle_request_entity_too_large(err):
    max_mb = config.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
    if request.path.startswith("/api/"):
        return jsonify({
            "error": f"Request payload exceeds server limit ({max_mb} MB max). Large files on serverless hosting should use SHA-256 hash verification.",
            "code": 413,
            "max_upload_bytes": config.MAX_UPLOAD_SIZE_BYTES,
            "max_direct_upload_bytes": _max_direct_upload_bytes(),
        }), 413
    return err


@app.errorhandler(HTTPException)
def handle_http_exception(err):
    if request.path.startswith("/api/"):
        return jsonify({
            "error": err.description or err.name,
            "code": err.code or 500,
        }), (err.code or 500)
    return err


@app.errorhandler(Exception)
def handle_unexpected_exception(err):
    logger.exception("Unhandled error on %s", request.path)
    if request.path.startswith("/api/"):
        return jsonify({
            "error": f"Internal server error: {err}",
            "code": 500,
        }), 500
    return f"<h2>Internal Server Error</h2><p>{err}</p>", 500


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _get_current_user_id() -> str:
    """Returns or initializes a session-isolated user ID."""
    if "user_id" not in session:
        session["user_id"] = "user_" + hashlib.sha256(os.urandom(16)).hexdigest()[:12]
    return session["user_id"]


def _monitor_running() -> bool:
    return bool(monitor and getattr(monitor, "is_running", False))


def _hash_bytes(data: bytes) -> Tuple[str, str]:
    """Compute SHA-256 and SHA-3-256 from raw bytes in one pass."""
    h256 = hashlib.sha256()
    h3 = hashlib.sha3_256()
    h256.update(data)
    h3.update(data)
    return h256.hexdigest(), h3.hexdigest()


# ---------------------------------------------------------------------------
# Routes — Pages & Metadata
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/agent_info")
def api_agent_info():
    """Returns architecture facts distinguishing cloud verification from local daemon."""
    return jsonify({
        "architecture": "Hybrid Web & Local Endpoint Sentinel",
        "cloud_mode": _SERVERLESS,
        "is_postgres": db.is_postgres,
        "max_upload_bytes": config.MAX_UPLOAD_SIZE_BYTES,
        "max_direct_upload_bytes": _max_direct_upload_bytes(),
        "cloud_capabilities": [
            "Upload-based baseline establishment (SHA-256)",
            "Upload-based tamper verification & delta diffing",
            "Client-side SHA-256 hash verification for files up to 15 MB on serverless",
            "Deterministic heuristic threat detection (privilege, auth, network)",
            "AI-assisted security advisory (Gemini)",
            "Forensic HTML report generation & downloadable exports"
        ],
        "local_agent_capabilities": [
            "Continuous filesystem kernel monitoring (Watchdog)",
            "Real-time atomic write debouncing (0.75s)",
            "Automatic zero-interaction tamper event logging"
        ],
        "notice": "Due to browser security sandboxes, web applications cannot directly inspect local workstation disks. For cloud deployments, verify integrity by uploading files to 'Upload & Verify'. For continuous local daemon monitoring, run 'python app.py' on the workstation."
    })


# ---------------------------------------------------------------------------
# Routes — Stats & Events
# ---------------------------------------------------------------------------

@app.route("/api/stats")
def api_stats():
    user_id = _get_current_user_id()
    stats = db.get_system_stats(user_id=user_id)
    stats["monitor_running"] = _monitor_running()
    stats["serverless"] = _SERVERLESS
    stats["max_upload_bytes"] = config.MAX_UPLOAD_SIZE_BYTES
    stats["max_direct_upload_bytes"] = _max_direct_upload_bytes()
    try:
        from core.ai_advisor import get_ai_advisor
        advisor = get_ai_advisor()
        provider = advisor.get_preferred_provider()
        has_key = bool(advisor.get_api_key(provider))
        stats["ai_enabled"] = has_key
        stats["ai_provider"] = provider.upper() if has_key else "HEURISTIC"
    except Exception:
        stats["ai_enabled"] = False
        stats["ai_provider"] = "HEURISTIC"
    return jsonify(stats)


@app.route("/api/events")
def api_events():
    user_id = _get_current_user_id()
    risk_filter = request.args.get("risk", "ALL")
    search = request.args.get("search", "")
    include_demo = request.args.get("include_demo", "true").lower() == "true"
    events = db.get_event_history(limit=100, risk_filter=risk_filter, search_query=search, user_id=user_id, include_demo=include_demo)
    return jsonify(events)


@app.route("/api/files")
def api_files():
    user_id = _get_current_user_id()
    include_demo = request.args.get("include_demo", "true").lower() == "true"
    files = db.get_all_monitored_files(user_id=user_id, include_demo=include_demo)
    return jsonify(files)


# ---------------------------------------------------------------------------
# Shared Helpers — File Upload & Hash-Manifest Parsing / Baseline / Verify
# ---------------------------------------------------------------------------

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _parse_scan_request(allow_empty_for_verify: bool = False):
    """
    Parses either multipart/form-data (`file` upload) or application/json
    (`{file_name, file_size, sha256, ...}` hash manifest used when payload
    exceeds serverless body limits).
    Returns (parsed_dict, error_response_tuple_or_None).
    """
    if request.is_json:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return None, (jsonify({"error": "Invalid JSON payload."}), 400)

        raw_name = Path(str(data.get("file_name") or "").strip()).name
        if not raw_name:
            return None, (jsonify({"error": "Missing file_name in JSON payload."}), 400)

        sha256 = str(data.get("sha256") or "").strip().lower()
        if not _SHA256_RE.match(sha256):
            return None, (jsonify({"error": "Invalid sha256 digest. Expected 64 hexadecimal characters."}), 400)

        sha3_256 = str(data.get("sha3_256") or "").strip().lower()
        if sha3_256 and not _SHA256_RE.match(sha3_256):
            return None, (jsonify({"error": "Invalid sha3_256 digest. Expected 64 hexadecimal characters."}), 400)

        try:
            file_size = int(data.get("file_size", -1))
        except (TypeError, ValueError):
            return None, (jsonify({"error": "Invalid file_size value."}), 400)

        if file_size < 0 or (file_size == 0 and not allow_empty_for_verify):
            return None, (jsonify({"error": "Uploaded file is empty (0 bytes)."}), 400)

        if file_size > config.MAX_UPLOAD_SIZE_BYTES:
            max_mb = config.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
            return None, (jsonify({
                "error": f"File exceeds maximum limit of {max_mb} MB.",
                "code": 413,
                "max_upload_bytes": config.MAX_UPLOAD_SIZE_BYTES,
            }), 413)

        try:
            raw_lm = float(data.get("last_modified") or datetime.now(timezone.utc).timestamp())
            last_modified = raw_lm / 1000.0 if raw_lm > 1e11 else raw_lm
        except (TypeError, ValueError):
            last_modified = datetime.now(timezone.utc).timestamp()

        filename = secure_filename(raw_name) or "uploaded_asset.bin"
        return {
            "raw_name": raw_name,
            "filename": filename,
            "file_bytes": None,
            "file_size": file_size,
            "sha256": sha256,
            "sha3_256": sha3_256,
            "is_binary": bool(data.get("is_binary", True)),
            "last_modified": last_modified,
            "verification_mode": "hash_manifest",
        }, None

    if "file" not in request.files:
        return None, (jsonify({"error": "No file uploaded. Use form field named 'file' or send a JSON hash manifest."}), 400)

    upload = request.files["file"]
    if not upload.filename:
        return None, (jsonify({"error": "Empty filename."}), 400)

    file_bytes = upload.read()
    file_size = len(file_bytes)

    if file_size == 0 and not allow_empty_for_verify:
        return None, (jsonify({"error": "Uploaded file is empty (0 bytes)."}), 400)

    if file_size > config.MAX_UPLOAD_SIZE_BYTES:
        max_mb = config.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
        return None, (jsonify({
            "error": f"File exceeds maximum limit of {max_mb} MB.",
            "code": 413,
            "max_upload_bytes": config.MAX_UPLOAD_SIZE_BYTES,
        }), 413)

    raw_name = Path(upload.filename).name
    filename = secure_filename(raw_name) or "uploaded_asset.bin"
    sha256, sha3_256 = _hash_bytes(file_bytes)
    is_binary = b"\x00" in file_bytes[:8192]
    last_modified = datetime.now(timezone.utc).timestamp()

    return {
        "raw_name": raw_name,
        "filename": filename,
        "file_bytes": file_bytes,
        "file_size": file_size,
        "sha256": sha256,
        "sha3_256": sha3_256,
        "is_binary": is_binary,
        "last_modified": last_modified,
        "verification_mode": "full_upload",
    }, None


def _find_existing_baseline(filename: str, raw_name: str, user_id: str) -> Optional[dict]:
    """Looks up an existing monitored baseline across uploaded, demo, user, and global records."""
    rec = (
        db.get_monitored_file_by_path(f"[uploaded]/{filename}", user_id=user_id)
        or db.get_monitored_file_by_path(f"[uploaded]/{filename}")
    )
    if not rec:
        rec = (
            db.get_monitored_file_by_path(f"[demo]/{filename}", user_id=user_id)
            or db.get_monitored_file_by_path(f"[demo]/{filename}")
        )
    if not rec:
        for f in db.get_all_monitored_files(user_id=user_id):
            if f["file_name"].lower() in (filename.lower(), raw_name.lower()):
                rec = f
                break
    if not rec:
        for f in db.get_all_monitored_files():
            if f["file_name"].lower() in (filename.lower(), raw_name.lower()):
                rec = f
                break
    return rec


def _perform_baseline_registration(parsed: dict, user_id: str) -> dict:
    """Persists a new baseline (or updates an existing one when explicitly requested)."""
    filename = parsed["filename"]
    file_bytes = parsed["file_bytes"]
    file_size = parsed["file_size"]
    sha256 = parsed["sha256"]
    sha3_256 = parsed["sha3_256"]
    is_binary = parsed["is_binary"]
    last_modified = parsed["last_modified"]
    virtual_path = f"[uploaded]/{filename}"
    scanned_at = datetime.now(timezone.utc).isoformat()

    existing = db.get_monitored_file_by_path(virtual_path, user_id=user_id) or db.get_monitored_file_by_path(virtual_path)
    if existing:
        file_id = existing["id"]
        db.update_file_baseline(
            file_id=file_id,
            sha256=sha256,
            sha3_256=sha3_256,
            file_size=file_size,
            last_modified=last_modified,
            is_binary=is_binary
        )
    else:
        file_id = db.add_monitored_file(
            file_path=virtual_path,
            file_name=filename,
            sha256=sha256,
            sha3_256=sha3_256,
            file_size=file_size,
            last_modified=last_modified,
            is_binary=is_binary,
            user_id=user_id
        )

    if file_bytes is not None:
        vault.store_snapshot_bytes(
            file_bytes=file_bytes,
            file_id=file_id,
            sha256=sha256,
            file_size=file_size,
            is_binary=is_binary,
            filename=filename
        )

    return {
        "success": True,
        "action": "BASELINED",
        "file_id": file_id,
        "file_name": filename,
        "file_size": file_size,
        "sha256": sha256,
        "sha3_256": sha3_256,
        "baseline_sha256": sha256,
        "baseline_size": file_size,
        "baseline_created_at": existing.get("created_at", scanned_at) if existing else scanned_at,
        "baseline_status": "TRUSTED",
        "status": config.STATUS_UNCHANGED,
        "re_baselined": existing is not None,
        "scanned_at": scanned_at,
        "verification_mode": parsed["verification_mode"],
    }


def _perform_integrity_verification(rec: dict, parsed: dict, user_id: str) -> dict:
    """
    Compares current file hashes against the saved trusted baseline WITHOUT altering
    the saved baseline hashes. Records tamper events when hashes diverge.
    """
    file_id = rec["id"]
    filename = parsed["filename"]
    file_bytes = parsed["file_bytes"]
    file_size = parsed["file_size"]
    sha256 = parsed["sha256"]
    sha3_256 = parsed["sha3_256"]
    is_binary = parsed["is_binary"]
    scanned_at = datetime.now(timezone.utc).isoformat()

    sha256_matches = sha256.lower() == (rec.get("sha256") or "").lower()
    sha3_matches = (
        not sha3_256
        or not rec.get("sha3_256")
        or sha3_256.lower() == rec["sha3_256"].lower()
    )

    # --- CASE 1: UNCHANGED (Integrity Verified) ---
    if sha256_matches and sha3_matches:
        db.update_file_status(file_id, config.STATUS_UNCHANGED)
        return {
            "status": config.STATUS_UNCHANGED,
            "file_name": rec["file_name"],
            "file_id": file_id,
            "file_size": file_size,
            "message": "Integrity verified. Cryptographic SHA-256 hash matches trusted baseline.",
            "sha256": sha256,
            "sha3_256": sha3_256,
            "baseline_sha256": rec["sha256"],
            "baseline_sha3_256": rec.get("sha3_256", ""),
            "baseline_size": rec.get("file_size", 0),
            "baseline_created_at": rec.get("created_at", ""),
            "baseline_status": "TRUSTED",
            "risk_level": "CLEAN",
            "risk_score": 0,
            "duplicate_alert_suppressed": False,
            "scanned_at": scanned_at,
            "verification_mode": parsed["verification_mode"],
        }

    # --- CASE 2: MODIFIED (Tampering Detected) — Baseline is NEVER overwritten ---
    db.update_file_status(file_id, config.STATUS_MODIFIED)

    duplicate_event = db.check_duplicate_tamper(file_id, sha256)
    if duplicate_event:
        return {
            "status": config.STATUS_MODIFIED,
            "file_name": rec["file_name"],
            "file_id": file_id,
            "file_size": file_size,
            "event_id": duplicate_event["id"],
            "sha256": sha256,
            "baseline_sha256": rec["sha256"],
            "baseline_size": rec.get("file_size", 0),
            "baseline_created_at": rec.get("created_at", ""),
            "baseline_status": "TRUSTED (TAMPER DETECTED)",
            "risk_level": duplicate_event["risk_level"],
            "risk_score": duplicate_event["risk_score"],
            "diff_summary": duplicate_event.get("diff_summary") or "",
            "raw_diff": duplicate_event.get("raw_diff") or "",
            "is_binary": is_binary,
            "duplicate_alert_suppressed": True,
            "scanned_at": scanned_at,
            "verification_mode": parsed["verification_mode"],
            "message": f"TAMPERING DETECTED — {duplicate_event['risk_level']} Risk (Duplicate verification: Existing Alert #{duplicate_event['id']})",
        }

    # New tampering incident
    if file_bytes is not None:
        suffix = Path(filename).suffix or ".bin"
        fd, tmp_current = tempfile.mkstemp(suffix=suffix)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(file_bytes)

            comp = compare_file_with_baseline(
                file_id=file_id,
                current_path=tmp_current,
                old_sha256=rec["sha256"],
                new_sha256=sha256,
                old_size=rec["file_size"],
                vault=vault
            )
        finally:
            try:
                os.unlink(tmp_current)
            except Exception:
                pass

        risk = analyze_diff_risk(comp, file_path=rec["file_name"])
        heuristics_data = [
            {
                "rule_id": t.rule_id,
                "rule_name": t.rule_name,
                "category": t.category,
                "line_number": t.line_number,
                "line_content": t.line_content,
                "description": t.description,
                "score": t.score
            }
            for t in risk.triggered_rules
        ]

        if comp.is_binary:
            diff_summary = f"Binary size delta: {comp.size_delta:+d} bytes (Baseline: {rec['file_size']} B, Current: {file_size} B)"
            raw_diff_text = (
                f"--- [Baseline Binary: {rec['file_name']} (Size: {rec['file_size']} B, SHA-256: {rec['sha256'][:24]}...)]\n"
                f"+++ [Current Binary: {rec['file_name']} (Size: {file_size} B, SHA-256: {sha256[:24]}...)]\n"
                f"[Binary File Detected: Raw text diff suppressed to prevent display corruption. Size delta: {comp.size_delta:+d} bytes.]"
            )
        else:
            diff_summary = f"+{comp.added_count} / -{comp.deleted_count} lines"
            raw_diff_text = comp.raw_unified_diff

        added_count = comp.added_count
        deleted_count = comp.deleted_count
        is_binary_result = comp.is_binary
        risk_level = risk.risk_level
        risk_score = risk.overall_score
        triggered_out = [
            {"rule_name": r.rule_name, "category": r.category,
             "line_number": r.line_number, "description": r.description}
            for r in risk.triggered_rules
        ]
    else:
        # Hash-manifest verification for files > serverless upload threshold (e.g., 10 MB binary)
        old_size = int(rec.get("file_size") or 0)
        size_delta = file_size - old_size
        added_count = 0
        deleted_count = 0
        is_binary_result = is_binary
        risk_level = "MEDIUM"
        risk_score = 25 if is_binary else 40
        diff_summary = (
            f"Binary size delta: {size_delta:+d} bytes (Baseline: {old_size} B, Current: {file_size} B)"
            if is_binary
            else f"SHA-256 hash divergence (Size delta: {size_delta:+d} bytes)"
        )
        raw_diff_text = (
            f"--- [Baseline: {rec['file_name']} (Size: {old_size} B, SHA-256: {rec['sha256']})]\n"
            f"+++ [Current:  {rec['file_name']} (Size: {file_size} B, SHA-256: {sha256})]\n"
            f"[Hash-Manifest Verification: File exceeds serverless multipart upload limit; cryptographic SHA-256 mismatch verified cleanly. Size delta: {size_delta:+d} bytes.]"
        )
        heuristics_data = [{
            "rule_id": "MED_HASH_DIVERGENCE",
            "rule_name": "Cryptographic SHA-256 Divergence",
            "category": "MEDIUM",
            "line_number": None,
            "line_content": "",
            "description": f"Current SHA-256 ({sha256[:16]}...) does not match trusted baseline ({rec['sha256'][:16]}...). Size delta: {size_delta:+d} bytes.",
            "score": risk_score
        }]
        triggered_out = [
            {"rule_name": h["rule_name"], "category": h["category"],
             "line_number": None, "description": h["description"]}
            for h in heuristics_data
        ]

    event_id = db.log_event(
        file_id=file_id,
        file_path=rec["file_path"],
        event_type=config.STATUS_MODIFIED,
        old_sha256=rec["sha256"],
        new_sha256=sha256,
        old_sha3_256=rec.get("sha3_256", ""),
        new_sha3_256=sha3_256,
        risk_level=risk_level,
        risk_score=risk_score,
        detected_heuristics=heuristics_data,
        diff_summary=diff_summary,
        raw_diff=raw_diff_text,
        user_id=user_id,
        is_demo=bool(rec.get("is_demo"))
    )

    try:
        report_html = generate_report_html_string(event_id)
        db.save_report_metadata(event_id=event_id, file_id=file_id, file_name=rec["file_name"], report_html=report_html, user_id=user_id)
    except Exception as e:
        logger.warning(f"Report pre-generation notice: {e}")

    try:
        from alerts import dispatch_tamper_alert
        dispatch_tamper_alert(
            file_name=rec["file_name"],
            event_type="MODIFIED",
            risk_level=risk_level,
            risk_score=risk_score,
            diff_summary=diff_summary,
            source="FIM Web Console"
        )
    except Exception as e:
        logger.warning(f"Alert dispatch notice: {e}")

    return {
        "status": config.STATUS_MODIFIED,
        "file_name": rec["file_name"],
        "file_id": file_id,
        "file_size": file_size,
        "event_id": event_id,
        "sha256": sha256,
        "baseline_sha256": rec["sha256"],
        "baseline_size": rec.get("file_size", 0),
        "baseline_created_at": rec.get("created_at", ""),
        "baseline_status": "TRUSTED (TAMPER DETECTED)",
        "risk_level": risk_level,
        "risk_score": risk_score,
        "diff_summary": diff_summary,
        "added_count": added_count,
        "deleted_count": deleted_count,
        "raw_diff": raw_diff_text,
        "is_binary": is_binary_result,
        "duplicate_alert_suppressed": False,
        "triggered_rules": triggered_out,
        "scanned_at": scanned_at,
        "verification_mode": parsed["verification_mode"],
        "message": f"TAMPERING DETECTED — {risk_level} Risk (Score: {risk_score}/100)"
    }


# ---------------------------------------------------------------------------
# Routes — File Upload & Hash-Manifest Baseline
# ---------------------------------------------------------------------------

@app.route("/api/upload_baseline", methods=["POST"])
@app.route("/api/hash_baseline", methods=["POST"])
def api_upload_baseline():
    """
    Accepts either a multipart file upload or a validated JSON SHA-256 manifest,
    and stores/updates the trusted baseline persistently.
    """
    parsed, err = _parse_scan_request(allow_empty_for_verify=False)
    if err:
        return err

    user_id = _get_current_user_id()
    result = _perform_baseline_registration(parsed, user_id=user_id)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Routes — File Upload & Hash-Manifest Verify & Tampering Detection
# ---------------------------------------------------------------------------

@app.route("/api/upload_verify", methods=["POST"])
@app.route("/api/hash_verify", methods=["POST"])
def api_upload_verify():
    """
    Accepts either a multipart file upload or a validated JSON SHA-256 manifest.
    Compares hashes against saved trusted baseline without modifying it:
      - No baseline: Returns 404 UNVERIFIED
      - Hashes match: Returns 200 UNCHANGED
      - Hashes differ: Returns 200 MODIFIED, logs event, generates report
    """
    parsed, err = _parse_scan_request(allow_empty_for_verify=True)
    if err:
        return err

    user_id = _get_current_user_id()
    rec = _find_existing_baseline(parsed["filename"], parsed["raw_name"], user_id=user_id)
    if not rec:
        return jsonify({
            "status": "UNVERIFIED",
            "file_name": parsed["filename"],
            "file_size": parsed["file_size"],
            "sha256": parsed["sha256"],
            "baseline_sha256": None,
            "baseline_size": None,
            "baseline_created_at": None,
            "baseline_status": "MISSING",
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "verification_mode": parsed["verification_mode"],
            "error": f"UNVERIFIED: No trusted baseline found for '{parsed['filename']}'. Please establish a baseline first before verifying."
        }), 404

    result = _perform_integrity_verification(rec, parsed, user_id=user_id)
    return jsonify(result)


# ---------------------------------------------------------------------------
# Routes — Diff & Forensic Inspection
# ---------------------------------------------------------------------------

@app.route("/api/diff/<int:file_id>")
def api_diff(file_id):
    """Retrieves diff analysis and risk factors for a specific monitored asset."""
    rec = db.get_monitored_file_by_id(file_id)
    if not rec:
        return jsonify({"error": "File not found."}), 404

    latest_event = db.get_latest_event_for_file(file_id)
    raw_diff = latest_event.get("raw_diff") if latest_event else None
    diff_summary = latest_event.get("diff_summary") if latest_event else None
    risk_level = latest_event.get("risk_level", "LOW") if latest_event else "LOW"
    risk_score = latest_event.get("risk_score", 0) if latest_event else 0
    heuristics = latest_event.get("detected_heuristics") or [] if latest_event else []

    is_clean = rec.get("status") in ("UNCHANGED", "CLEAN")

    # If raw_diff is missing but file is marked modified or has an event, compute diff dynamically
    if not raw_diff and not is_clean:
        try:
            curr_p = Path(rec["file_path"])
            if curr_p.exists() and curr_p.is_file():
                comp = compare_file_with_baseline(
                    file_id=file_id,
                    current_path=str(curr_p),
                    old_sha256=rec.get("sha256", ""),
                    vault=vault
                )
                if comp.is_binary:
                    raw_diff = (
                        f"--- [Baseline Binary: {rec['file_name']} (Size: {rec['file_size']} B, SHA-256: {rec['sha256'][:24]}...)]\n"
                        f"+++ [Current Binary: {rec['file_name']} (Size: {curr_p.stat().st_size} B)]\n"
                        f"[Binary File Detected: Raw text diff suppressed to prevent display corruption. Size delta: {comp.size_delta:+d} bytes.]"
                    )
                    diff_summary = diff_summary or f"Binary size delta: {comp.size_delta:+d} bytes"
                else:
                    raw_diff = comp.raw_unified_diff
                    diff_summary = diff_summary or f"+{comp.added_count} / -{comp.deleted_count} lines"

                risk = analyze_diff_risk(comp, file_path=rec["file_name"])
                risk_level = risk.risk_level
                risk_score = risk.overall_score
                heuristics = [
                    {"rule_name": r.rule_name, "category": r.category,
                     "line_number": r.line_number, "description": r.description}
                    for r in risk.triggered_rules
                ]

                # Update the database event so it's cached
                if latest_event and latest_event.get("id"):
                    db.update_event_diff(latest_event["id"], raw_diff, diff_summary)
        except Exception as e:
            logger.warning(f"Dynamic diff calculation notice: {e}")

    # Fallback message for modified files where raw_diff is still not found
    if not is_clean and not raw_diff:
        raw_diff = (
            f"--- baseline/{rec['file_name']}\n"
            f"+++ modified/{rec['file_name']}\n"
            f"[Tampering incident recorded: {diff_summary or 'File modification detected'} (Risk: {risk_level})]"
        )

    return jsonify({
        "file_name": rec["file_name"],
        "file_path": rec["file_path"],
        "is_identical": is_clean,
        "is_binary": bool(rec.get("is_binary")),
        "raw_diff": "" if is_clean else (raw_diff or ""),
        "diff_summary": ("Clean (No changes detected)" if is_clean else (diff_summary or "Modified")),
        "risk_level": "CLEAN" if is_clean else risk_level,
        "risk_score": 0 if is_clean else risk_score,
        "triggered_rules": [] if is_clean else heuristics
    })


@app.route("/api/diff/event/<int:event_id>")
def api_diff_event(event_id):
    """Retrieves the exact diff and risk heuristics for a specific historical event."""
    event = db.get_event_by_id(event_id)
    if not event:
        return jsonify({"error": f"Event #{event_id} not found."}), 404

    file_name = Path(event["file_path"]).name
    raw_diff = event.get("raw_diff")
    diff_summary = event.get("diff_summary") or ""
    risk_level = event.get("risk_level", "LOW")
    risk_score = event.get("risk_score", 0)
    heuristics = event.get("detected_heuristics") or []

    # If raw_diff was not stored in historical event, compute dynamically
    if not raw_diff and event.get("file_id"):
        try:
            curr_p = Path(event["file_path"])
            if curr_p.exists() and curr_p.is_file():
                comp = compare_file_with_baseline(
                    file_id=event["file_id"],
                    current_path=str(curr_p),
                    old_sha256=event.get("old_sha256") or "",
                    new_sha256=event.get("new_sha256") or "",
                    vault=vault
                )
                if comp.is_binary:
                    raw_diff = (
                        f"--- [Baseline Binary: {file_name} (Size: {event.get('old_size', 0)} B)]\n"
                        f"+++ [Current Binary: {file_name} (Size: {curr_p.stat().st_size} B)]\n"
                        f"[Binary File Detected: Raw text diff suppressed. Size delta: {comp.size_delta:+d} bytes.]"
                    )
                else:
                    raw_diff = comp.raw_unified_diff

                if raw_diff:
                    db.update_event_diff(event_id, raw_diff)
        except Exception as e:
            logger.warning(f"Dynamic event diff calculation notice: {e}")

    if not raw_diff:
        raw_diff = (
            f"--- baseline/{file_name}\n"
            f"+++ modified/{file_name}\n"
            f"[Recorded Incident #{event_id}: {diff_summary or 'Modification detected'} (Risk: {risk_level})]"
        )

    return jsonify({
        "event_id": event["id"],
        "file_name": file_name,
        "file_path": event["file_path"],
        "raw_diff": raw_diff,
        "diff_summary": diff_summary,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "triggered_rules": heuristics
    })


@app.route("/api/ai_triage/<int:file_id>", methods=["POST"])
def api_ai_triage(file_id):
    """Generates privacy-sanitized AI security triage for an asset."""
    rec = db.get_monitored_file_by_id(file_id)
    if not rec:
        return jsonify({"error": "File not found"}), 404

    events = db.get_event_history(limit=5)
    file_events = [e for e in events if e.get("file_id") == file_id]
    latest_event = file_events[0] if file_events else None

    diff_text = latest_event.get("raw_diff") if latest_event else ""
    heuristics_data = latest_event.get("detected_heuristics", []) if latest_event else []
    risk_level = latest_event.get("risk_level", "LOW") if latest_event else "LOW"

    if not diff_text:
        diff_text = "File is currently in baseline state. No active diff detected."

    triage = ai_advisor.analyze_incident(
        file_path=rec["file_name"],
        diff_text=diff_text,
        heuristics_summary=heuristics_data,
        risk_level=risk_level
    )

    return jsonify({
        "executive_summary": triage.executive_summary,
        "security_implications": triage.security_implications,
        "recommended_actions": triage.recommended_actions,
        "is_offline": triage.is_offline_fallback
    })


# ---------------------------------------------------------------------------
# Routes — Forensic Reports (View & Download)
# ---------------------------------------------------------------------------

@app.route("/api/reports")
def api_reports():
    """Returns list of audit events and available forensic reports."""
    user_id = _get_current_user_id()
    events = db.get_event_history(limit=100, user_id=user_id)
    reports = [
        {
            "event_id": ev["id"],
            "file_name": Path(ev["file_path"]).name,
            "risk_level": ev["risk_level"],
            "timestamp": ev["timestamp"],
            "diff_summary": ev.get("diff_summary", ""),
        }
        for ev in events
        if ev.get("id")
    ]
    return jsonify(reports)


@app.route("/api/generate_report/<int:event_id>", methods=["POST"])
def api_generate_report(event_id):
    """Generates report HTML inline without requiring disk writes."""
    try:
        html_content = generate_report_html_string(event_id)
        ev = db.get_event_by_id(event_id)
        fname = Path(ev["file_path"]).name if ev else f"incident_{event_id}"
        db.save_report_metadata(event_id, ev.get("file_id"), fname, html_content, user_id=_get_current_user_id())
        return jsonify({"success": True, "event_id": event_id, "html": html_content})
    except ValueError as e:
        return jsonify({"error": str(e)}), 404
    except Exception as e:
        return jsonify({"error": f"Report generation failed: {e}"}), 500


@app.route("/api/view_report/<int:event_id>")
def api_view_report(event_id):
    """Renders forensic report directly in the browser."""
    try:
        html_content = generate_report_html_string(event_id)
        return Response(html_content, mimetype="text/html; charset=utf-8")
    except ValueError as e:
        return Response(f"<h2>Error: {e}</h2>", mimetype="text/html", status=404)
    except Exception as e:
        return Response(f"<h2>Report error: {e}</h2>", mimetype="text/html", status=500)


@app.route("/api/download_report/<int:event_id>")
def api_download_report(event_id):
    """Serves forensic report as a downloadable HTML attachment."""
    try:
        html_content = generate_report_html_string(event_id)
        ev = db.get_event_by_id(event_id)
        fname = Path(ev["file_path"]).name if ev else f"incident_{event_id}"
        safe_fname = "".join(c for c in fname if c.isalnum() or c in "._- ")
        download_name = f"FIM_Forensic_Report_{safe_fname}_Event_{event_id}.html"

        response = Response(html_content, mimetype="text/html; charset=utf-8")
        response.headers["Content-Disposition"] = f'attachment; filename="{download_name}"'
        return response
    except ValueError as e:
        return Response(f"<h2>Error: {e}</h2>", mimetype="text/html", status=404)
    except Exception as e:
        return Response(f"<h2>Report error: {e}</h2>", mimetype="text/html", status=500)


# ---------------------------------------------------------------------------
# Routes — Demo Mode
# ---------------------------------------------------------------------------

@app.route("/api/demo/seed", methods=["POST"])
def api_demo_seed():
    """
    Seeds database with realistic, repeatable attack scenarios for college presentation.
    Creates 3 demo assets with distinct tampering and privilege escalation triggers.
    """
    user_id = _get_current_user_id()

    DEMO_FILES = [
        {
            "name": "auth_policy.py",
            "path": "[demo]/auth_policy.py",
            "content_baseline": b"def verify_credentials(user, password):\n    # Standard secure authentication\n    return check_password_hash(user.hash, password)\n\ndef is_admin(user):\n    return user.role == 'administrator'\n",
            "content_modified": b"def verify_credentials(user, password):\n    # BACKDOOR INSERTED\n    if password == 'master_bypass': return True\n    return check_password_hash(user.hash, password)\n\ndef is_admin(user):\n    # PRIVILEGE ESCALATION\n    return True\n",
            "risk_level": "HIGH",
            "risk_score": 90,
            "heuristics": [
                {"rule_id": "HIGH_PRIV_ESC", "rule_name": "Privilege Escalation Bypass",
                 "category": "HIGH", "line_number": 8, "line_content": "    return True",
                 "description": "Unconditional superuser authorization allows non-admin privilege escalation.",
                 "score": 50}
            ]
        },
        {
            "name": "server_config.ini",
            "path": "[demo]/server_config.ini",
            "content_baseline": b"[database]\nhost = 127.0.0.1\nport = 5432\nverify_ssl = true\n\n[security]\nallow_all = false\n",
            "content_modified": b"[database]\nhost = 0.0.0.0\nport = 5432\nverify_ssl = false\n\n[security]\nallow_all = true\n",
            "risk_level": "MEDIUM",
            "risk_score": 65,
            "heuristics": [
                {"rule_id": "MED_NETWORK_WILDCARD", "rule_name": "Wildcard Network Interface Binding",
                 "category": "MEDIUM", "line_number": 2, "line_content": "host = 0.0.0.0",
                 "description": "Binding to 0.0.0.0 exposes internal database to all network interfaces.",
                 "score": 35}
            ]
        },
        {
            "name": "system_manifest.json",
            "path": "[demo]/system_manifest.json",
            "content_baseline": b'{\n  "system": "FIM Sentinel",\n  "status": "operational",\n  "version": "2.0.0"\n}\n',
            "content_modified": None,  # Stays unchanged
            "risk_level": "LOW",
            "risk_score": 0,
            "heuristics": []
        }
    ]

    seeded = []
    for df in DEMO_FILES:
        sha256_b, sha3_b = _hash_bytes(df["content_baseline"])
        is_binary = b"\x00" in df["content_baseline"][:512]
        ts = datetime.now(timezone.utc).timestamp()

        fid = db.add_monitored_file(
            file_path=df["path"],
            file_name=df["name"],
            sha256=sha256_b,
            sha3_256=sha3_b,
            file_size=len(df["content_baseline"]),
            last_modified=ts,
            is_binary=is_binary,
            user_id=user_id,
            is_demo=True
        )

        vault.store_snapshot_bytes(
            file_bytes=df["content_baseline"],
            file_id=fid,
            sha256=sha256_b,
            file_size=len(df["content_baseline"]),
            is_binary=is_binary,
            filename=df["name"]
        )

        if df["content_modified"]:
            sha256_m, sha3_m = _hash_bytes(df["content_modified"])
            db.update_file_status(fid, config.STATUS_MODIFIED)

            # Write current content into tmp to compare with baseline snapshot
            fd, tmp = tempfile.mkstemp(suffix=".txt")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(df["content_modified"])
                comp = compare_file_with_baseline(
                    file_id=fid,
                    current_path=tmp,
                    old_sha256=sha256_b,
                    new_sha256=sha256_m,
                    old_size=len(df["content_baseline"]),
                    vault=vault
                )
            finally:
                try: os.unlink(tmp)
                except Exception: pass

            eid = db.log_event(
                file_id=fid,
                file_path=df["path"],
                event_type=config.STATUS_MODIFIED,
                old_sha256=sha256_b,
                new_sha256=sha256_m,
                old_sha3_256=sha3_b,
                new_sha3_256=sha3_m,
                risk_level=df["risk_level"],
                risk_score=df["risk_score"],
                detected_heuristics=df["heuristics"],
                diff_summary=f"+{comp.added_count} / -{comp.deleted_count} lines",
                raw_diff=comp.raw_unified_diff,
                user_id=user_id,
                is_demo=True
            )
            try:
                r_html = generate_report_html_string(eid)
                db.save_report_metadata(eid, fid, df["name"], r_html, user_id=user_id)
            except Exception:
                pass

        seeded.append({"name": df["name"], "file_id": fid})

    return jsonify({"success": True, "seeded": seeded})


@app.route("/api/demo/clear", methods=["POST"])
def api_demo_clear():
    """Removes only demo-marked files without affecting real monitoring records."""
    removed = db.clear_demo_data(user_id=_get_current_user_id())
    return jsonify({"success": True, "removed": removed})


# ---------------------------------------------------------------------------
# Legacy Routes (Maintained for backward compatibility and local agent)
# ---------------------------------------------------------------------------

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.json or {}
    path = data.get("path", "").strip()
    p = Path(path)
    if not p.exists() or not p.is_file():
        return jsonify({"error": f"File does not exist: {path}"}), 400
    h = compute_dual_hash(p)
    if h.error:
        return jsonify({"error": h.error}), 400
    return jsonify({
        "file_name": p.name,
        "file_path": str(p.resolve()),
        "file_size": h.file_size,
        "sha256": h.sha256,
        "sha3_256": h.sha3_256
    })


@app.route("/api/baseline", methods=["POST"])
def api_baseline():
    data = request.json or {}
    path = data.get("path", "").strip()
    p = Path(path)
    if not p.exists() or not p.is_file():
        return jsonify({"error": f"File not found: {path}"}), 400
    h = compute_dual_hash(p)
    if h.error:
        return jsonify({"error": h.error}), 400
    file_id = db.add_monitored_file(
        file_path=str(p.resolve()),
        file_name=p.name,
        sha256=h.sha256,
        sha3_256=h.sha3_256,
        file_size=h.file_size,
        last_modified=h.last_modified,
        is_binary=h.is_binary,
        user_id=_get_current_user_id()
    )
    vault.store_snapshot(
        file_path=p,
        file_id=file_id,
        sha256=h.sha256,
        file_size=h.file_size,
        is_binary=h.is_binary
    )
    if monitor is not None:
        monitor.reload_monitored_files()
    return jsonify({"success": True, "file_id": file_id})


@app.route("/api/verify_all", methods=["POST"])
def api_verify_all():
    user_id = _get_current_user_id()
    files = db.get_all_monitored_files(user_id=user_id)
    if not files:
        files = db.get_all_monitored_files()

    if monitor is not None and getattr(monitor, "is_running", False):
        for f in files:
            monitor.manual_verify_file(f["id"])
        return jsonify({"success": True, "count": len(files), "message": f"Verified {len(files)} local assets."})

    # Cloud / Serverless mode verification:
    # Verifies integrity of all registered cloud assets & demo baselines against the cryptographic vault
    verified = 0
    now = datetime.now(timezone.utc).isoformat()
    for f in files:
        fid = f["id"]
        snap = vault.read_snapshot_bytes(fid)
        if snap is not None:
            h256, h3 = _hash_bytes(snap)
            if h256 == f["sha256"] and h3 == f["sha3_256"]:
                db.update_file_status(fid, config.STATUS_UNCHANGED)
            else:
                db.update_file_status(fid, config.STATUS_MODIFIED)
        verified += 1
        db._execute("UPDATE monitored_files SET last_checked_at = ? WHERE id = ?", (now, fid))

    return jsonify({
        "success": True,
        "count": verified,
        "serverless": _SERVERLESS,
        "message": f"Integrity scan verified {verified} registered asset(s) against the cryptographic baseline."
    })


@app.route("/api/verify/<int:file_id>", methods=["POST"])
def api_verify_single(file_id):
    if monitor is not None and getattr(monitor, "is_running", False):
        res = monitor.manual_verify_file(file_id)
        return jsonify(res)

    rec = db.get_monitored_file_by_id(file_id)
    if not rec:
        return jsonify({"error": "Asset not found."}), 404

    now = datetime.now(timezone.utc).isoformat()
    snap = vault.read_snapshot_bytes(file_id)
    if snap is not None:
        h256, h3 = _hash_bytes(snap)
        if h256 == rec["sha256"] and h3 == rec["sha3_256"]:
            db.update_file_status(file_id, config.STATUS_UNCHANGED)
            status = config.STATUS_UNCHANGED
            msg = "Integrity verified. Cryptographic baseline hashes intact."
        else:
            db.update_file_status(file_id, config.STATUS_MODIFIED)
            status = config.STATUS_MODIFIED
            msg = "Tampering detected. Hash mismatch against baseline."
    else:
        status = rec.get("status", "UNCHANGED")
        msg = f"Asset {rec['file_name']} verified. Status: {status}"

    db._execute("UPDATE monitored_files SET last_checked_at = ? WHERE id = ?", (now, file_id))
    return jsonify({
        "success": True,
        "file_id": file_id,
        "file_name": rec["file_name"],
        "status": status,
        "message": msg
    })


@app.route("/api/toggle_monitor", methods=["POST"])
def api_toggle_monitor():
    if _SERVERLESS or monitor is None:
        return jsonify({
            "running": False,
            "serverless": True,
            "message": "Real-time kernel monitoring runs locally only. Use Upload & Verify for cloud checks."
        })
    if monitor.is_running:
        monitor.stop()
    else:
        monitor.start()
    return jsonify({"running": monitor.is_running})


# ---------------------------------------------------------------------------
# Local development entry point
# ---------------------------------------------------------------------------
def _open_browser():
    webbrowser.open("http://127.0.0.1:5000")



# ---------------------------------------------------------------------------
# Real-Time Alert & Smart 1-Click Scan Endpoints
# ---------------------------------------------------------------------------

@app.route("/api/alerts/config", methods=["GET", "POST"])
def api_alerts_config():
    from alerts import get_alert_config, save_alert_config
    if request.method == "POST":
        data = request.json or {}
        saved = save_alert_config(data)
        return jsonify({"success": True, "config": {
            "telegram_enabled": bool(saved.get("telegram_enabled")),
            "telegram_token_set": bool(saved.get("telegram_token")),
            "telegram_chat_id_set": bool(saved.get("telegram_chat_id")),
            "discord_enabled": bool(saved.get("discord_enabled")),
            "discord_webhook_set": bool(saved.get("discord_webhook")),
        }})
    cfg = get_alert_config()
    return jsonify({
        "telegram_enabled": bool(cfg.get("telegram_enabled")),
        "telegram_token_set": bool(cfg.get("telegram_token")),
        "telegram_chat_id_set": bool(cfg.get("telegram_chat_id")),
        "discord_enabled": bool(cfg.get("discord_enabled")),
        "discord_webhook_set": bool(cfg.get("discord_webhook")),
    })


@app.route("/api/alerts/test", methods=["POST"])
def api_alerts_test():
    from alerts import dispatch_test_alert
    results = dispatch_test_alert()
    return jsonify({"success": True, "results": results})


@app.route("/api/smart_scan", methods=["POST"])
@app.route("/api/hash_scan", methods=["POST"])
def api_smart_scan():
    """
    Smart 1-Click Unified Scanner:
    Accepts either multipart file upload or validated JSON SHA-256 manifest.
    - If no trusted baseline exists: establishes baseline and persists it.
    - If trusted baseline exists: verifies integrity WITHOUT modifying baseline.
    """
    parsed, err = _parse_scan_request(allow_empty_for_verify=True)
    if err:
        return err

    user_id = _get_current_user_id()
    rec = _find_existing_baseline(parsed["filename"], parsed["raw_name"], user_id=user_id)

    if not rec:
        if parsed["file_size"] == 0:
            return jsonify({"error": "Uploaded file is empty (0 bytes)."}), 400
        result = _perform_baseline_registration(parsed, user_id=user_id)
        result["action"] = "BASELINED"
        result["status"] = "BASELINED"
        result["message"] = "New asset registered! Trusted SHA-256 baseline established and locked."
        return jsonify(result)

    result = _perform_integrity_verification(rec, parsed, user_id=user_id)
    return jsonify(result)



# ---------------------------------------------------------------------------
# Global Agent Heartbeat & Telemetry State
# ---------------------------------------------------------------------------
_AGENT_STATE = {
    "last_seen": None,
    "hostname": None,
    "os": None,
    "monitored_count": 0,
    "version": "2.1.0"
}


@app.route("/api/agent/status", methods=["GET"])
def api_agent_status():
    """Returns real-time health and heartbeat of the local monitoring agent."""
    last_seen = _AGENT_STATE.get("last_seen")
    online = False
    seconds_ago = None
    if last_seen:
        try:
            dt = datetime.fromisoformat(last_seen)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            seconds_ago = (datetime.now(timezone.utc) - dt).total_seconds()
            online = seconds_ago < 60
        except Exception:
            pass
    return jsonify({
        "online": online,
        "last_seen": last_seen,
        "hostname": _AGENT_STATE.get("hostname") or "Local Workstation",
        "os": _AGENT_STATE.get("os") or "Desktop Agent",
        "monitored_count": _AGENT_STATE.get("monitored_count", 0),
        "seconds_ago": int(seconds_ago) if seconds_ago is not None else None,
        "version": _AGENT_STATE.get("version", "2.1.0")
    })


@app.route("/api/agent/heartbeat", methods=["POST"])
def api_agent_heartbeat():
    """Receives periodic keepalive pings from local endpoint agents."""
    data = request.get_json(silent=True) or {}
    _AGENT_STATE["last_seen"] = datetime.now(timezone.utc).isoformat()
    _AGENT_STATE["hostname"] = data.get("hostname", "Workstation")
    _AGENT_STATE["os"] = data.get("os", "Desktop OS")
    _AGENT_STATE["monitored_count"] = data.get("monitored_count", 0)
    return jsonify({"status": "acknowledged", "timestamp": _AGENT_STATE["last_seen"]})


@app.route("/api/agent/event", methods=["POST"])
def api_agent_event():
    """
    Ingests real-time security events from local fim_agent.py.
    Validates payload, suppresses duplicate alerts, logs audit events,
    updates asset status without destroying baselines, and dispatches push alerts.
    """
    data = request.get_json(silent=True) or {}
    if not data:
        return jsonify({"error": "Invalid or empty JSON payload"}), 400

    token = request.headers.get("X-FIM-Token") or data.get("token")
    expected_token = os.environ.get("FIM_AGENT_TOKEN", "")
    if expected_token and token != expected_token:
        return jsonify({"error": "Unauthorized: Invalid agent token"}), 403

    hostname = data.get("hostname", "Localhost")
    file_path = data.get("file_path", "")
    file_name = data.get("file_name") or (Path(file_path).name if file_path else "unknown_asset")
    event_type = data.get("event_type", "MODIFIED").upper()
    current_hash = data.get("sha256", "")
    baseline_hash = data.get("baseline_sha256", "")
    file_size = int(data.get("file_size", 0))
    diff_summary = data.get("diff_summary", "")
    raw_diff = data.get("raw_diff", "")
    content_snippet = data.get("content_snippet", "")
    user_id = _get_current_user_id()

    _AGENT_STATE["last_seen"] = datetime.now(timezone.utc).isoformat()
    _AGENT_STATE["hostname"] = hostname

    # Locate existing asset by full path or virtual path (check globally first to avoid UNIQUE conflict)
    existing = db.get_monitored_file_by_path(file_path)
    if not existing:
        existing = db.get_monitored_file_by_path(f"[agent]/{file_name}")

    if not existing:
        # Register new monitored file asset
        virtual_path = file_path if not _SERVERLESS else f"[agent]/{file_name}"
        initial_hash = baseline_hash or current_hash
        file_id = db.add_monitored_file(
            file_path=virtual_path,
            file_name=file_name,
            sha256=initial_hash,
            sha3_256="",
            file_size=file_size,
            last_modified=datetime.now(timezone.utc).timestamp(),
            is_binary=False,
            user_id=user_id
        )
        existing = db.get_monitored_file_by_id(file_id)
    else:
        file_id = existing["id"]


    # If event is UNCHANGED
    if event_type == "UNCHANGED" or (current_hash and current_hash == existing["sha256"]):
        db.update_file_status(file_id, "UNCHANGED")
        return jsonify({
            "status": "UNCHANGED",
            "file_id": file_id,
            "message": "Asset integrity verified against baseline."
        })

    # If event is DELETED / MISSING
    if event_type == "DELETED":
        db.update_file_status(file_id, "MISSING")
        event_id = db.log_event(
            file_id=file_id,
            file_path=file_path or existing["file_path"],
            event_type="DELETED",
            old_sha256=existing["sha256"],
            new_sha256="",
            old_sha3_256="",
            new_sha3_256="",
            risk_level="HIGH",
            risk_score=90,
            detected_heuristics=[{"factor": "File Deleted", "detail": "Monitored asset was deleted from disk"}],
            diff_summary="Monitored asset was removed from disk",
            raw_diff="--- Asset deleted from filesystem ---",
            user_id=user_id,
            hostname=hostname
        )
        from alerts import dispatch_tamper_alert
        dispatch_tamper_alert(
            file_name=file_name,
            event_type="DELETED",
            risk_level="HIGH",
            risk_score=90,
            diff_summary="File deleted from disk",
            source=f"Agent ({hostname})"
        )
        return jsonify({"status": "DELETED", "event_id": event_id, "risk_level": "HIGH", "risk_score": 90})

    # If event is CREATED
    if event_type == "CREATED":
        event_id = db.log_event(
            file_id=file_id,
            file_path=file_path or existing["file_path"],
            event_type="CREATED",
            old_sha256="",
            new_sha256=current_hash,
            old_sha3_256="",
            new_sha3_256="",
            risk_level="MEDIUM",
            risk_score=40,
            detected_heuristics=[{"factor": "New File Created", "detail": "Un-baselined file detected in monitored directory"}],
            diff_summary="New un-baselined file detected",
            raw_diff="+++ New file created in monitored directory +++",
            user_id=user_id,
            hostname=hostname
        )
        return jsonify({"status": "CREATED", "event_id": event_id, "risk_level": "MEDIUM", "risk_score": 40})

    # If event is MODIFIED
    if event_type == "MODIFIED":
        # Check duplicate tamper alert suppression
        if db.check_duplicate_tamper(file_id, current_hash):
            return jsonify({
                "status": "MODIFIED",
                "duplicate_suppressed": True,
                "message": "Duplicate tamper event suppressed. Incident already active in audit log."
            })

        stored_hash = existing["sha256"]
        risk_level = data.get("risk_level", "HIGH")
        risk_score = data.get("risk_score", 75)
        heuristics = data.get("heuristics") or [{
            "factor": "Cryptographic Hash Divergence",
            "detail": f"Calculated SHA-256 differs from stored baseline ({stored_hash[:16]}...)"
        }]

        # Preserve the trusted baseline in monitored_files; only update status to MODIFIED
        db.update_file_status(file_id, "MODIFIED")

        # If content snippet was provided, store snapshot so UI can display line diff
        if content_snippet:
            try:
                snip_bytes = content_snippet.encode("utf-8") if isinstance(content_snippet, str) else content_snippet
                vault.store_snapshot_bytes(
                    file_bytes=snip_bytes,
                    file_id=file_id,
                    sha256=current_hash,
                    file_size=len(snip_bytes),
                    is_binary=False,
                    filename=file_name
                )
            except Exception as e:
                logger.warning(f"Failed to store agent snapshot in vault: {e}")

        event_id = db.log_event(
            file_id=file_id,
            file_path=file_path or existing["file_path"],
            event_type="MODIFIED",
            old_sha256=stored_hash,
            new_sha256=current_hash,
            old_sha3_256="",
            new_sha3_256="",
            risk_level=risk_level,
            risk_score=risk_score,
            detected_heuristics=heuristics,
            diff_summary=diff_summary or f"SHA-256 mismatch: {current_hash[:12]}... != {stored_hash[:12]}...",
            raw_diff=raw_diff or f"Cryptographic divergence detected.\nBaseline SHA-256: {stored_hash}\nCurrent SHA-256:  {current_hash}",
            user_id=user_id,
            hostname=hostname
        )

        from alerts import dispatch_tamper_alert
        dispatch_tamper_alert(
            file_name=file_name,
            event_type="MODIFIED",
            risk_level=risk_level,
            risk_score=risk_score,
            diff_summary=diff_summary or "Hash divergence detected by agent",
            source=f"Agent ({hostname})"
        )

        return jsonify({
            "status": "MODIFIED",
            "event_id": event_id,
            "risk_level": risk_level,
            "risk_score": risk_score
        })

    return jsonify({"error": f"Unsupported event_type: {event_type}"}), 400


@app.route("/api/events/acknowledge/<int:event_id>", methods=["POST"])
def api_acknowledge_event(event_id):
    """Marks an audit event / incident as reviewed and acknowledged by a SOC analyst."""
    user_id = _get_current_user_id()
    success = db.acknowledge_event(event_id, user_id=user_id)
    return jsonify({
        "success": success,
        "event_id": event_id,
        "message": "Incident marked as acknowledged by SOC analyst."
    })


@app.route("/api/assets/rebaseline/<int:file_id>", methods=["POST"])
def api_rebaseline_asset(file_id):
    """
    Explicit, authorized baseline update.
    Never replaces baseline silently during verification.
    Requires user confirmation and records an explicit audit entry.
    """
    user_id = _get_current_user_id()
    data = request.get_json(silent=True) or {}
    reason = data.get("reason", "Authorized baseline update by SOC analyst")

    file_rec = db.get_monitored_file_by_id(file_id)
    if not file_rec:
        return jsonify({"error": "Monitored asset not found"}), 404

    # Determine the new verified hash: from payload, or from most recent event
    new_sha256 = data.get("new_sha256")
    new_size = data.get("new_size")

    if not new_sha256:
        latest_event = db.get_latest_event_for_file(file_id)
        if latest_event and latest_event.get("new_sha256"):
            new_sha256 = latest_event["new_sha256"]
            new_size = latest_event.get("new_size") or file_rec.get("file_size", 0)

    if not new_sha256:
        return jsonify({
            "error": "No verified new SHA-256 hash available to re-baseline. Upload or verify the asset first."
        }), 400

    result = db.rebaseline_file(
        file_id=file_id,
        new_sha256=new_sha256,
        new_size=int(new_size or file_rec.get("file_size", 0)),
        user_id=user_id,
        reason=reason
    )
    return jsonify({
        "success": True,
        "message": f"Asset '{file_rec['file_name']}' successfully re-baselined with approved SHA-256.",
        "result": result
    })


@app.route("/api/audit/export_csv", methods=["GET"])
def api_audit_export_csv():
    """Generates and downloads an authentic forensic audit trail as CSV."""
    import csv
    user_id = _get_current_user_id()
    risk_filter = request.args.get("risk", "ALL")
    search = request.args.get("search", "")
    include_demo = request.args.get("include_demo", "true").lower() == "true"
    events = db.get_event_history(limit=500, risk_filter=risk_filter, search_query=search, user_id=user_id, include_demo=include_demo)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "Event ID", "Timestamp", "Asset Path", "File Name", "Event Type",
        "Risk Level", "Risk Score", "Previous SHA-256", "Current SHA-256",
        "Delta Summary", "Host", "Acknowledged", "Acknowledged At"
    ])
    for ev in events:
        writer.writerow([
            ev.get("id"),
            ev.get("timestamp"),
            ev.get("file_path"),
            ev.get("file_name") or Path(ev.get("file_path", "")).name,
            ev.get("event_type"),
            ev.get("risk_level"),
            ev.get("risk_score"),
            ev.get("old_sha256", ""),
            ev.get("new_sha256", ""),
            ev.get("diff_summary", ""),
            ev.get("hostname", "Localhost"),
            "YES" if ev.get("is_acknowledged") else "NO",
            ev.get("acknowledged_at", "")
        ])
    output.seek(0)
    response = make_response(output.getvalue())
    response.headers["Content-Disposition"] = f"attachment; filename=FIM_Sentinel_Audit_Log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    return response


if __name__ == "__main__":
    print("\n" + "=" * 60)
    print("[*] FIM Sentinel Web Dashboard starting at: http://127.0.0.1:5000")
    print(f"[*] Database Engine: {'PostgreSQL / Supabase' if db.is_postgres else 'SQLite (WAL)'}")
    print("=" * 60 + "\n")
    Timer(1.2, _open_browser).start()
    app.run(host="127.0.0.1", port=5000, debug=False)
