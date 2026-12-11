"""SQLite persistence layer for CAMPUS GUARD security alerts."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Iterable, Iterator

import pandas as pd

DEFAULT_DB_PATH = Path(__file__).resolve().parent / "campus_guard.db"

VALID_STATUSES = ("New", "Under Review", "Resolved")
VALID_SEVERITIES = ("Critical", "High", "Medium", "Low")


def _resolve_db_path(db_path: Path | str | None = None) -> Path:
    path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def _connect(db_path: Path | str | None = None) -> Iterator[sqlite3.Connection]:
    resolved = _resolve_db_path(db_path)
    conn = sqlite3.connect(str(resolved))
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()


def init_db(db_path: Path | str | None = None) -> Path:
    """Initialize SQLite schema automatically if it does not exist."""
    resolved = _resolve_db_path(db_path)
    with _connect(resolved) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT UNIQUE NOT NULL,
                fingerprint TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                principal TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                event_name TEXT NOT NULL,
                detection_rule TEXT NOT NULL,
                severity TEXT NOT NULL,
                detection_reason TEXT NOT NULL,
                log_record_ref TEXT NOT NULL,
                raw_log_json TEXT NOT NULL DEFAULT '{}',
                status TEXT NOT NULL DEFAULT 'New',
                dataset_source TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts (severity)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts (timestamp)"
        )
        conn.commit()
    return resolved


def _next_alert_number(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM alerts").fetchone()
    return int(row["max_id"]) + 1


def save_alerts(
    alerts: Iterable[dict[str, Any]],
    dataset_source: str = "",
    db_path: Path | str | None = None,
) -> tuple[int, int]:
    """Persist detected alerts while preventing duplicates via unique fingerprint.

    Returns:
        (inserted_count, skipped_duplicates_count)
    """
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    inserted = 0
    skipped = 0

    with _connect(db_path) as conn:
        next_num = _next_alert_number(conn)
        for alert in alerts:
            fingerprint = str(alert["fingerprint"]).strip()
            existing = conn.execute(
                "SELECT 1 FROM alerts WHERE fingerprint = ?",
                (fingerprint,),
            ).fetchone()
            if existing is not None:
                skipped += 1
                continue

            alert_id = f"ALT-{next_num:04d}"
            # Ensure alert_id uniqueness even if rows were deleted previously
            while (
                conn.execute(
                    "SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)
                ).fetchone()
                is not None
            ):
                next_num += 1
                alert_id = f"ALT-{next_num:04d}"

            severity = str(alert.get("severity", "Medium"))
            if severity not in VALID_SEVERITIES:
                severity = "Medium"

            status = str(alert.get("status", "New"))
            if status not in VALID_STATUSES:
                status = "New"

            conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, fingerprint, timestamp, principal, source_ip,
                    event_name, detection_rule, severity, detection_reason,
                    log_record_ref, raw_log_json, status, dataset_source,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    fingerprint,
                    str(alert.get("timestamp", "")),
                    str(alert.get("principal", "Unknown")),
                    str(alert.get("source_ip", "Unknown")),
                    str(alert.get("event_name", "Unknown")),
                    str(alert.get("detection_rule", "Unknown Rule")),
                    severity,
                    str(alert.get("detection_reason", "")),
                    str(alert.get("log_record_ref", "")),
                    str(alert.get("raw_log_json", "{}")),
                    status,
                    dataset_source,
                    now_iso,
                    now_iso,
                ),
            )
            next_num += 1
            inserted += 1

        conn.commit()

    return inserted, skipped


ALERT_COLUMNS = [
    "Alert ID",
    "Timestamp",
    "Principal",
    "Source IP",
    "Event Name",
    "Detection Rule",
    "Severity",
    "Detection Reason",
    "Investigation Status",
    "Log Record Ref",
    "Original JSON",
    "Dataset Source",
    "Updated At",
]


def get_alerts(
    status: str | None = None,
    severity: str | None = None,
    rule: str | None = None,
    db_path: Path | str | None = None,
) -> pd.DataFrame:
    """Fetch persisted alerts from SQLite as a clean DataFrame."""
    init_db(db_path)
    clauses: list[str] = []
    params: list[Any] = []

    if status and status != "All":
        clauses.append("status = ?")
        params.append(status)
    if severity and severity != "All":
        clauses.append("severity = ?")
        params.append(severity)
    if rule and rule != "All":
        clauses.append("detection_rule = ?")
        params.append(rule)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    query = f"""
        SELECT
            alert_id AS "Alert ID",
            timestamp AS "Timestamp",
            principal AS "Principal",
            source_ip AS "Source IP",
            event_name AS "Event Name",
            detection_rule AS "Detection Rule",
            severity AS "Severity",
            detection_reason AS "Detection Reason",
            status AS "Investigation Status",
            log_record_ref AS "Log Record Ref",
            raw_log_json AS "Original JSON",
            dataset_source AS "Dataset Source",
            updated_at AS "Updated At"
        FROM alerts
        {where_sql}
        ORDER BY timestamp DESC, id DESC
    """
    with _connect(db_path) as conn:
        df = pd.read_sql_query(query, conn, params=params)

    if df.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)
    return df


def update_alert_status(
    alert_id: str,
    new_status: str,
    db_path: Path | str | None = None,
) -> bool:
    """Update the investigation status of a single alert in SQLite."""
    if new_status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status '{new_status}'. Must be one of {VALID_STATUSES}."
        )
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    with _connect(db_path) as conn:
        cursor = conn.execute(
            "UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id = ?",
            (new_status, now_iso, alert_id),
        )
        conn.commit()
        return cursor.rowcount > 0


def bulk_update_alert_status(
    alert_ids: Iterable[str],
    new_status: str,
    db_path: Path | str | None = None,
) -> int:
    """Update the investigation status of multiple alerts in SQLite."""
    if new_status not in VALID_STATUSES:
        raise ValueError(
            f"Invalid status '{new_status}'. Must be one of {VALID_STATUSES}."
        )
    ids = [str(aid) for aid in alert_ids if str(aid).strip()]
    if not ids:
        return 0
    init_db(db_path)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    placeholders = ", ".join("?" for _ in ids)
    with _connect(db_path) as conn:
        cursor = conn.execute(
            f"UPDATE alerts SET status = ?, updated_at = ? WHERE alert_id IN ({placeholders})",
            [new_status, now_iso, *ids],
        )
        conn.commit()
        return int(cursor.rowcount)


def clear_alerts(db_path: Path | str | None = None) -> int:
    """Delete all stored alerts from the SQLite database."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM alerts")
        conn.commit()
        return int(cursor.rowcount)


def get_alert_counts_by_severity(db_path: Path | str | None = None) -> dict[str, int]:
    """Return counts for each severity level from persisted alerts."""
    init_db(db_path)
    counts = {sev: 0 for sev in VALID_SEVERITIES}
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
        ).fetchall()
    for row in rows:
        sev = row["severity"]
        if sev in counts:
            counts[sev] = int(row["cnt"])
    return counts
