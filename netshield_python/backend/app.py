"""
NetShield NIDS - Flask REST API & SOC Dashboard Server
Integrates Suricata EVE JSON ingestion, alert triage, analytics,
safe response guidance, and static frontend serving.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, Response, jsonify, render_template, request

from . import alert_manager, config, eve_parser, response_advisor, suricata_monitor

BASE_DIR = Path(__file__).resolve().parent.parent

app = Flask(
    __name__,
    template_folder=str(BASE_DIR / "frontend" / "templates"),
    static_folder=str(BASE_DIR / "frontend" / "static"),
)

# Active ingestion state: defaults strictly to REAL_SURICATA (no fake alerts).
# Users may explicitly switch to TEST_DATA or upload an eve.json capture for lab testing.
APP_STATE: Dict[str, Any] = {
    "mode": "real",  # "real" | "test" | "uploaded"
    "uploaded_lines": [],
    "uploaded_filename": None,
}


def _load_current_dataset():
    mode = APP_STATE["mode"]
    if mode == "test":
        alerts, events, skipped = eve_parser.parse_eve_file(
            config.SAMPLE_EVE_TEST_PATH, default_source="TEST_DATA"
        )
    elif mode == "uploaded":
        alerts, events, skipped = eve_parser.parse_eve_lines(
            APP_STATE["uploaded_lines"], default_source="REAL_SURICATA"
        )
    else:
        alerts, events, skipped = eve_parser.parse_eve_file(
            config.SURICATA_EVE_LOG, default_source="REAL_SURICATA"
        )
    enriched_alerts = alert_manager.enrich_alerts_with_reviews(alerts)
    return enriched_alerts, events, skipped


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status")
def api_status():
    status = suricata_monitor.check_suricata_status()
    status["active_mode"] = APP_STATE["mode"]
    status["uploaded_filename"] = APP_STATE["uploaded_filename"]
    return jsonify(status)


@app.route("/api/stats")
def api_stats():
    alerts, events, skipped = _load_current_dataset()
    analytics = eve_parser.compute_analytics(alerts, events)
    analytics["active_mode"] = APP_STATE["mode"]
    analytics["skipped_lines"] = skipped
    return jsonify(analytics)


@app.route("/api/alerts")
def api_alerts():
    alerts, _, _ = _load_current_dataset()
    severity = (request.args.get("severity") or "").strip().lower()
    ip_query = (request.args.get("ip") or "").strip().lower()
    reviewed_param = (request.args.get("reviewed") or "").strip().lower()

    filtered = []
    for alert in alerts:
        if severity and severity != "all" and alert["severity"].lower() != severity:
            continue
        if ip_query:
            haystack = f"{alert['src_ip']} {alert['dest_ip']} {alert['message']}".lower()
            if ip_query not in haystack:
                continue
        if reviewed_param == "true" and not alert["reviewed"]:
            continue
        if reviewed_param == "false" and alert["reviewed"]:
            continue
        filtered.append(
            {
                **alert,
                "response_guidance": response_advisor.build_response_guidance(alert),
            }
        )

    return jsonify({"alerts": filtered, "total": len(filtered), "active_mode": APP_STATE["mode"]})


@app.route("/api/events")
def api_events():
    _, events, _ = _load_current_dataset()
    event_type = (request.args.get("type") or "").strip().lower()
    if event_type and event_type != "all":
        events = [e for e in events if e["event_type"] == event_type]
    return jsonify({"events": events[:250], "total": len(events)})


@app.route("/api/alerts/<alert_id>/review", methods=["POST"])
def api_review_alert(alert_id: str):
    if not re.fullmatch(r"NS-[A-F0-9]{10}", alert_id):
        return jsonify({"error": "Invalid alert ID format"}), 400
    payload = request.get_json(silent=True) or {}
    reviewed = bool(payload.get("reviewed", True))
    note = str(payload.get("analyst_note", ""))
    result = alert_manager.set_alert_review(alert_id, reviewed, note)
    return jsonify(result)


@app.route("/api/alerts/<alert_id>/notify", methods=["POST"])
def api_notify_admin(alert_id: str):
    alerts, _, _ = _load_current_dataset()
    match = next((a for a in alerts if a["alert_id"] == alert_id), None)
    if not match:
        return jsonify({"error": "Alert not found"}), 404
    result = alert_manager.record_admin_notification(match)
    return jsonify(result)


@app.route("/api/alerts/export")
def api_export_csv():
    alerts, _, _ = _load_current_dataset()
    csv_body = alert_manager.export_alerts_csv(alerts)
    return Response(
        csv_body,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=netshield_alerts.csv"},
    )


@app.route("/api/mode", methods=["POST"])
def api_switch_mode():
    payload = request.get_json(silent=True) or {}
    mode = payload.get("mode", "real")
    if mode not in ("real", "test"):
        return jsonify({"error": "Mode must be 'real' or 'test'"}), 400
    APP_STATE["mode"] = mode
    return jsonify({"active_mode": APP_STATE["mode"]})


@app.route("/api/upload-eve", methods=["POST"])
def api_upload_eve():
    raw_text = ""
    filename = "uploaded_eve.json"
    if "file" in request.files:
        uploaded = request.files["file"]
        filename = uploaded.filename or filename
        raw_text = uploaded.read(5 * 1024 * 1024).decode("utf-8", errors="replace")
    else:
        payload = request.get_json(silent=True) or {}
        raw_text = str(payload.get("content", ""))[: 5 * 1024 * 1024]
        filename = str(payload.get("filename", filename))[:120]

    lines = raw_text.splitlines()
    if not lines:
        return jsonify({"error": "No EVE JSON lines provided"}), 400

    APP_STATE["mode"] = "uploaded"
    APP_STATE["uploaded_lines"] = lines[: config.MAX_EVE_LINES]
    APP_STATE["uploaded_filename"] = filename
    alerts, events, skipped = _load_current_dataset()
    return jsonify(
        {
            "active_mode": "uploaded",
            "filename": filename,
            "parsed_alerts": len(alerts),
            "parsed_events": len(events),
            "skipped_lines": skipped,
        }
    )


@app.route("/api/rules")
def api_rules():
    rules_path = Path(config.RULES_FILE_PATH)
    if not rules_path.is_file():
        return jsonify({"rules": []})
    rules: List[Dict[str, str]] = []
    for line in rules_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        msg_match = re.search(r'msg:"([^"]+)"', stripped)
        sid_match = re.search(r"sid:(\d+);", stripped)
        prio_match = re.search(r"priority:(\d+);", stripped)
        cls_match = re.search(r"classtype:([^;]+);", stripped)
        parts = stripped.split()
        rules.append(
            {
                "sid": sid_match.group(1) if sid_match else "N/A",
                "action": parts[0] if parts else "alert",
                "protocol": parts[1].upper() if len(parts) > 1 else "ANY",
                "message": msg_match.group(1) if msg_match else stripped[:80],
                "classtype": cls_match.group(1) if cls_match else "misc-activity",
                "priority": prio_match.group(1) if prio_match else "3",
                "raw": stripped,
            }
        )
    return jsonify({"rules": rules})


if __name__ == "__main__":
    alert_manager.init_db()
    app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=False)
