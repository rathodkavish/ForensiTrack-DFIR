"""
ForensiTrack Audit Logging Module
Provides append-only audit trail recording and querying.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Optional

from database.db import db_session, generate_next_id
from utils.helpers import utc_now_iso

VALID_SEVERITIES = ("INFO", "WARNING", "ALERT")


def log_event(
    conn: sqlite3.Connection,
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    details: str,
    severity: str = "INFO",
) -> str:
    """Insert an immutable audit event within an existing database transaction."""
    clean_severity = severity.upper() if severity.upper() in VALID_SEVERITIES else "INFO"
    log_id = generate_next_id(conn, "audit_logs", "log_id", "AUD")
    conn.execute(
        """
        INSERT INTO audit_logs (
            log_id, event_timestamp, actor, action, entity_type, entity_id, details, severity
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            log_id,
            utc_now_iso(),
            (actor or "System").strip(),
            action.strip(),
            entity_type.strip(),
            entity_id.strip(),
            details.strip(),
            clean_severity,
        ),
    )
    return log_id


def record_audit_event(
    actor: str,
    action: str,
    entity_type: str,
    entity_id: str,
    details: str,
    severity: str = "INFO",
    db_path: Optional[Path] = None,
) -> str:
    """Standalone helper to persist an audit log entry."""
    with db_session(db_path) as conn:
        return log_event(conn, actor, action, entity_type, entity_id, details, severity)


def list_audit_logs(
    limit: int = 200,
    entity_type: Optional[str] = None,
    entity_id: Optional[str] = None,
    severity: Optional[str] = None,
    search: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Query audit logs newest-first with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if entity_type:
        clauses.append("entity_type = ?")
        params.append(entity_type)
    if entity_id:
        clauses.append("entity_id = ?")
        params.append(entity_id)
    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append("(action LIKE ? OR details LIKE ? OR actor LIKE ? OR entity_id LIKE ?)")
        params.extend([like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT * FROM audit_logs
        {where_sql}
        ORDER BY event_timestamp DESC, id DESC
        LIMIT ?
    """
    params.append(max(1, min(int(limit), 2000)))

    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]
