"""
NetShield NIDS - Alert Review Persistence & Safe CSV Export Module
Uses SQLite with strictly parameterized queries to track reviewed alerts,
analyst notes, and administrator notifications.
"""

from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from . import config


def _get_connection() -> sqlite3.Connection:
    db_path = Path(config.SQLITE_DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initialize SQLite tables for alert reviews and notification logs."""
    with _get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alert_reviews (
                alert_id TEXT PRIMARY KEY,
                reviewed INTEGER NOT NULL DEFAULT 0,
                analyst_note TEXT NOT NULL DEFAULT '',
                reviewed_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admin_notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                dest_ip TEXT NOT NULL,
                summary TEXT NOT NULL,
                notified_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def enrich_alerts_with_reviews(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach stored review status and notification counts to parsed alerts."""
    init_db()
    with _get_connection() as conn:
        review_rows = conn.execute(
            "SELECT alert_id, reviewed, analyst_note, reviewed_at FROM alert_reviews"
        ).fetchall()
        notif_rows = conn.execute(
            "SELECT alert_id, COUNT(*) AS cnt FROM admin_notifications GROUP BY alert_id"
        ).fetchall()

    reviews = {row["alert_id"]: dict(row) for row in review_rows}
    notifs = {row["alert_id"]: row["cnt"] for row in notif_rows}

    enriched = []
    for alert in alerts:
        aid = alert["alert_id"]
        rev = reviews.get(aid)
        enriched.append(
            {
                **alert,
                "reviewed": bool(rev["reviewed"]) if rev else False,
                "analyst_note": rev["analyst_note"] if rev else "",
                "reviewed_at": rev["reviewed_at"] if rev else None,
                "admin_notified": notifs.get(aid, 0) > 0,
            }
        )
    return enriched


def set_alert_review(alert_id: str, reviewed: bool, analyst_note: str = "") -> Dict[str, Any]:
    """Mark an alert as reviewed or unreviewed using parameterized SQL."""
    init_db()
    now_iso = datetime.now(timezone.utc).isoformat() if reviewed else None
    clean_note = (analyst_note or "").strip()[:1000]
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO alert_reviews (alert_id, reviewed, analyst_note, reviewed_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(alert_id) DO UPDATE SET
                reviewed = excluded.reviewed,
                analyst_note = excluded.analyst_note,
                reviewed_at = excluded.reviewed_at
            """,
            (alert_id, 1 if reviewed else 0, clean_note, now_iso),
        )
        conn.commit()
    return {
        "alert_id": alert_id,
        "reviewed": reviewed,
        "analyst_note": clean_note,
        "reviewed_at": now_iso,
    }


def record_admin_notification(alert: Dict[str, Any]) -> Dict[str, Any]:
    """Record a safe administrator notification event (non-blocking audit trail)."""
    init_db()
    now_iso = datetime.now(timezone.utc).isoformat()
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO admin_notifications (alert_id, severity, src_ip, dest_ip, summary, notified_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                alert["alert_id"],
                alert["severity"],
                alert["src_ip"],
                alert["dest_ip"],
                alert["message"],
                now_iso,
            ),
        )
        conn.commit()
    return {
        "alert_id": alert["alert_id"],
        "notified_at": now_iso,
        "status": "Administrator notification logged",
    }


def _neutralize_csv_cell(value: Any) -> str:
    """Prevent spreadsheet formula injection in exported CSV files."""
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def export_alerts_csv(alerts: List[Dict[str, Any]]) -> str:
    """Serialize alerts to a safe RFC-4180 CSV string."""
    output = io.StringIO()
    fieldnames = [
        "alert_id",
        "timestamp",
        "severity",
        "category",
        "src_ip",
        "src_port",
        "dest_ip",
        "dest_port",
        "protocol",
        "signature_id",
        "message",
        "data_source",
        "reviewed",
        "analyst_note",
    ]
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    for alert in alerts:
        writer.writerow({k: _neutralize_csv_cell(alert.get(k, "")) for k in fieldnames})
    return output.getvalue()
