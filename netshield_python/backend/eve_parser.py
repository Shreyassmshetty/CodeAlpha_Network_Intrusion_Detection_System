"""
NetShield NIDS - Suricata EVE JSON Parser & Telemetry Aggregator
Parses authentic Suricata NDJSON (eve.json) records, normalizes alerts,
and preserves strict separation between REAL_SURICATA and TEST_DATA sources.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Tuple

from . import config


def map_severity(suricata_severity: int | None, category: str, signature: str) -> str:
    """
    Map Suricata numeric alert.severity (1=highest, 2=medium, 3=low, 4=info)
    into SOC four-tier severity labels (Critical, High, Medium, Low).
    """
    cat_lower = (category or "").lower()
    sig_lower = (signature or "").lower()

    if suricata_severity == 1:
        critical_keywords = (
            "trojan",
            "malware",
            "eicar",
            "sql injection",
            "exploit",
            "brute-force",
            "attempted-admin",
            "command and control",
        )
        if any(k in cat_lower or k in sig_lower for k in critical_keywords):
            return "Critical"
        return "High"
    if suricata_severity == 2:
        return "High" if "attack" in cat_lower or "brute" in sig_lower else "Medium"
    if suricata_severity == 3:
        return "Low"
    return "Low"


def build_alert_id(record: Dict[str, Any], line_index: int) -> str:
    """Create a deterministic, collision-resistant Alert ID from EVE fields."""
    alert_obj = record.get("alert") or {}
    fingerprint = "|".join(
        [
            str(record.get("timestamp", "")),
            str(record.get("src_ip", "")),
            str(record.get("src_port", "")),
            str(record.get("dest_ip", "")),
            str(record.get("dest_port", "")),
            str(alert_obj.get("signature_id", "")),
            str(line_index),
        ]
    )
    digest = hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:10].upper()
    return f"NS-{digest}"


def parse_eve_lines(
    lines: List[str],
    default_source: str = "REAL_SURICATA",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """
    Parse Suricata EVE JSON lines into (alerts, events, skipped_lines).
    Every record retains an explicit `data_source` field ('REAL_SURICATA' or 'TEST_DATA').
    """
    alerts: List[Dict[str, Any]] = []
    events: List[Dict[str, Any]] = []
    skipped = 0

    for idx, raw_line in enumerate(lines[: config.MAX_EVE_LINES]):
        line = raw_line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
            if not isinstance(record, dict):
                skipped += 1
                continue
        except json.JSONDecodeError:
            skipped += 1
            continue

        # Preserve explicit test tag if present in EVE record
        source_tag = (
            "TEST_DATA"
            if record.get("netshield_source") == "TEST_DATA" or default_source == "TEST_DATA"
            else "REAL_SURICATA"
        )

        event_type = str(record.get("event_type", "unknown")).lower()
        timestamp = str(record.get("timestamp", ""))
        src_ip = str(record.get("src_ip", "0.0.0.0"))
        dest_ip = str(record.get("dest_ip", "0.0.0.0"))
        src_port = record.get("src_port")
        dest_port = record.get("dest_port")
        proto = str(record.get("app_proto") or record.get("proto") or "UNKNOWN").upper()
        if proto == "FAILED":
            proto = str(record.get("proto", "UNKNOWN")).upper()

        event_entry = {
            "id": f"EVT-{idx + 1:05d}",
            "timestamp": timestamp,
            "event_type": event_type,
            "src_ip": src_ip,
            "src_port": src_port,
            "dest_ip": dest_ip,
            "dest_port": dest_port,
            "protocol": proto,
            "interface": record.get("in_iface", config.SURICATA_INTERFACE),
            "data_source": source_tag,
            "summary": _summarize_event(record, event_type),
        }
        events.append(event_entry)

        if event_type == "alert" and isinstance(record.get("alert"), dict):
            alert_obj = record["alert"]
            category = str(alert_obj.get("category") or "Uncategorized Alert")
            signature = str(alert_obj.get("signature") or "Suricata Detection Alert")
            suricata_sev = alert_obj.get("severity")
            severity = map_severity(
                int(suricata_sev) if isinstance(suricata_sev, int) else None,
                category,
                signature,
            )

            alerts.append(
                {
                    "alert_id": build_alert_id(record, idx),
                    "timestamp": timestamp,
                    "src_ip": src_ip,
                    "src_port": src_port,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    "protocol": proto,
                    "category": category,
                    "severity": severity,
                    "suricata_severity": suricata_sev,
                    "signature_id": alert_obj.get("signature_id"),
                    "message": signature,
                    "action": str(alert_obj.get("action", "allowed")),
                    "interface": record.get("in_iface", config.SURICATA_INTERFACE),
                    "data_source": source_tag,
                    "raw_event": record,
                }
            )

    alerts.sort(key=lambda a: a.get("timestamp", ""), reverse=True)
    events.sort(key=lambda e: e.get("timestamp", ""), reverse=True)
    return alerts, events, skipped


def parse_eve_file(
    filepath: str,
    default_source: str = "REAL_SURICATA",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], int]:
    """Read and parse a Suricata EVE JSON file safely."""
    path = Path(filepath)
    if not path.is_file():
        return [], [], 0
    with path.open("r", encoding="utf-8", errors="replace") as handle:
        lines = handle.readlines()
    return parse_eve_lines(lines, default_source=default_source)


def _summarize_event(record: Dict[str, Any], event_type: str) -> str:
    if event_type == "alert":
        return str((record.get("alert") or {}).get("signature", "Security alert"))
    if event_type == "dns":
        dns = record.get("dns") or {}
        return f"DNS {dns.get('type', 'query')}: {dns.get('rrname', 'unknown')}"
    if event_type == "http":
        http = record.get("http") or {}
        return f"HTTP {http.get('http_method', 'GET')} {http.get('hostname', '')}{http.get('url', '/')}"
    if event_type == "tls":
        tls = record.get("tls") or {}
        return f"TLS handshake SNI: {tls.get('sni', 'unknown')}"
    if event_type == "flow":
        flow = record.get("flow") or {}
        return f"Flow state={flow.get('state', 'established')} bytes={flow.get('bytes_toserver', 0)}/{flow.get('bytes_toclient', 0)}"
    return f"Suricata {event_type} telemetry event"


def compute_analytics(
    alerts: List[Dict[str, Any]], events: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """Compute dashboard KPI counts and chart datasets from parsed EVE records."""
    severity_counts = Counter(a["severity"] for a in alerts)
    protocol_counts = Counter(e["protocol"] for e in events)
    src_ip_counts = Counter(a["src_ip"] for a in alerts)
    dest_ip_counts = Counter(a["dest_ip"] for a in alerts)

    # Bucket alerts by hour/minute slice from ISO timestamp (YYYY-MM-DDTHH:MM)
    timeline_buckets: Dict[str, Dict[str, Any]] = {}
    for alert in alerts:
        ts = alert.get("timestamp", "")
        bucket = ts[:16].replace("T", " ") if len(ts) >= 16 else "Unknown"
        if bucket not in timeline_buckets:
            timeline_buckets[bucket] = {
                "time": bucket,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "low": 0,
            }
        timeline_buckets[bucket]["total"] += 1
        sev_key = alert["severity"].lower()
        if sev_key in timeline_buckets[bucket]:
            timeline_buckets[bucket][sev_key] += 1

    timeline = sorted(timeline_buckets.values(), key=lambda x: x["time"])

    return {
        "summary": {
            "total_alerts": len(alerts),
            "critical_alerts": severity_counts.get("Critical", 0),
            "high_alerts": severity_counts.get("High", 0),
            "medium_alerts": severity_counts.get("Medium", 0),
            "low_alerts": severity_counts.get("Low", 0),
            "total_monitored_events": len(events),
        },
        "alerts_over_time": timeline,
        "severity_distribution": [
            {"name": sev, "count": severity_counts.get(sev, 0)}
            for sev in ("Critical", "High", "Medium", "Low")
        ],
        "protocol_distribution": [
            {"protocol": proto, "count": count}
            for proto, count in protocol_counts.most_common(8)
        ],
        "top_source_ips": [
            {"ip": ip, "count": count} for ip, count in src_ip_counts.most_common(8)
        ],
        "top_destination_ips": [
            {"ip": ip, "count": count} for ip, count in dest_ip_counts.most_common(8)
        ],
    }
