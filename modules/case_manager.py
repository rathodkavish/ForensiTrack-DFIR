"""
ForensiTrack Case Management Module
Manages forensic cases, investigation notes, and dashboard statistics.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from database.db import db_session, generate_next_id
from modules.audit import log_event
from utils.helpers import utc_now_iso
from utils.validators import (
    ValidationError,
    require_non_empty,
    validate_case_status,
    validate_note_category,
    validate_optional_text,
)


def create_case(
    title: str,
    description: str,
    lead_investigator: str,
    agency_unit: str = "",
    status: str = "Open",
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Create a new forensic case with a unique case ID and audit entry."""
    clean_title = require_non_empty(title, "Case title", max_length=200)
    clean_desc = require_non_empty(description, "Case description", max_length=4000)
    clean_inv = require_non_empty(lead_investigator, "Lead investigator", max_length=150)
    clean_unit = validate_optional_text(agency_unit, "Agency / Unit", max_length=150)
    clean_status = validate_case_status(status)
    now_iso = utc_now_iso()

    with db_session(db_path) as conn:
        case_id = generate_next_id(conn, "cases", "case_id", "CASE")
        conn.execute(
            """
            INSERT INTO cases (
                case_id, title, description, lead_investigator, agency_unit,
                status, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                clean_title,
                clean_desc,
                clean_inv,
                clean_unit,
                clean_status,
                now_iso,
                now_iso,
            ),
        )
        log_event(
            conn,
            actor=clean_inv,
            action="CASE_CREATED",
            entity_type="CASE",
            entity_id=case_id,
            details=f"Created case '{clean_title}' with status '{clean_status}'.",
            severity="INFO",
        )
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    return dict(row)


def get_case(case_id: str, db_path: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """Fetch a single case by its unique case ID."""
    with db_session(db_path) as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    return dict(row) if row else None


def list_cases(
    search: Optional[str] = None,
    status: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """List cases with optional keyword search and status filtering, including evidence counts."""
    clauses: list[str] = []
    params: list[Any] = []

    if status and status != "All":
        clauses.append("c.status = ?")
        params.append(validate_case_status(status))
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(c.case_id LIKE ? OR c.title LIKE ? OR c.description LIKE ? "
            "OR c.lead_investigator LIKE ? OR c.agency_unit LIKE ?)"
        )
        params.extend([like, like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT
            c.*,
            COUNT(DISTINCT e.evidence_id) AS evidence_count,
            SUM(CASE WHEN e.last_verification_status = 'VERIFIED' THEN 1 ELSE 0 END) AS verified_count,
            SUM(CASE WHEN e.last_verification_status IN ('INTEGRITY MISMATCH', 'FILE MISSING') THEN 1 ELSE 0 END) AS failure_count
        FROM cases c
        LEFT JOIN evidence e ON e.case_id = c.case_id
        {where_sql}
        GROUP BY c.id
        ORDER BY c.created_at DESC, c.id DESC
    """
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def update_case_status(
    case_id: str,
    new_status: str,
    actor: str,
    reason: str = "",
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Update a case's workflow status and record the change in the audit log."""
    clean_status = validate_case_status(new_status)
    clean_actor = require_non_empty(actor, "Investigator / Actor", max_length=150)
    clean_reason = validate_optional_text(reason, "Status change reason", max_length=1000)

    with db_session(db_path) as conn:
        existing = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if not existing:
            raise ValidationError(f"Case not found: {case_id}")
        old_status = existing["status"]
        if old_status == clean_status:
            return dict(existing)

        conn.execute(
            "UPDATE cases SET status = ?, updated_at = ? WHERE case_id = ?",
            (clean_status, utc_now_iso(), case_id),
        )
        detail = f"Status changed from '{old_status}' to '{clean_status}'."
        if clean_reason:
            detail += f" Reason: {clean_reason}"
        log_event(
            conn,
            actor=clean_actor,
            action="CASE_STATUS_UPDATED",
            entity_type="CASE",
            entity_id=case_id,
            details=detail,
            severity="INFO",
        )
        updated = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    return dict(updated)


def add_investigation_note(
    case_id: str,
    author: str,
    category: str,
    title: str,
    content: str,
    evidence_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Record an observation, finding, limitation, or examination note on a case."""
    clean_author = require_non_empty(author, "Author", max_length=150)
    clean_category = validate_note_category(category)
    clean_title = require_non_empty(title, "Note title", max_length=200)
    clean_content = require_non_empty(content, "Note content", max_length=5000)

    with db_session(db_path) as conn:
        if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
            raise ValidationError(f"Case not found: {case_id}")
        if evidence_id:
            ev_row = conn.execute(
                "SELECT case_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if not ev_row:
                raise ValidationError(f"Evidence not found: {evidence_id}")
            if ev_row["case_id"] != case_id:
                raise ValidationError(
                    f"Evidence {evidence_id} belongs to {ev_row['case_id']}, not {case_id}."
                )

        note_id = generate_next_id(conn, "investigation_notes", "note_id", "NOTE")
        conn.execute(
            """
            INSERT INTO investigation_notes (
                note_id, case_id, evidence_id, author, category, title, content, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                note_id,
                case_id,
                evidence_id or None,
                clean_author,
                clean_category,
                clean_title,
                clean_content,
                utc_now_iso(),
            ),
        )
        log_event(
            conn,
            actor=clean_author,
            action="NOTE_ADDED",
            entity_type="CASE",
            entity_id=case_id,
            details=f"Added {clean_category} note '{clean_title}' ({note_id}).",
            severity="INFO",
        )
        row = conn.execute(
            "SELECT * FROM investigation_notes WHERE note_id = ?", (note_id,)
        ).fetchone()
    return dict(row)


def list_investigation_notes(
    case_id: Optional[str] = None,
    evidence_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Retrieve investigation notes filtered by case and/or evidence."""
    clauses: list[str] = []
    params: list[Any] = []
    if case_id:
        clauses.append("case_id = ?")
        params.append(case_id)
    if evidence_id:
        clauses.append("evidence_id = ?")
        params.append(evidence_id)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"SELECT * FROM investigation_notes {where_sql} ORDER BY created_at DESC, id DESC"
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_dashboard_metrics(db_path: Optional[Path] = None) -> dict[str, Any]:
    """Compute summary metrics for the executive forensic dashboard."""
    with db_session(db_path) as conn:
        total_cases = int(conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0])
        total_evidence = int(conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0])
        verified_evidence = int(
            conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE last_verification_status = 'VERIFIED'"
            ).fetchone()[0]
        )
        integrity_failures = int(
            conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE last_verification_status IN ('INTEGRITY MISMATCH', 'FILE MISSING')"
            ).fetchone()[0]
        )
        unverified_evidence = int(
            conn.execute(
                "SELECT COUNT(*) FROM evidence WHERE last_verification_status = 'NOT_VERIFIED'"
            ).fetchone()[0]
        )
        mismatch_events = int(
            conn.execute(
                "SELECT COUNT(*) FROM verification_history WHERE result IN ('INTEGRITY MISMATCH', 'FILE MISSING')"
            ).fetchone()[0]
        )
        total_verifications = int(
            conn.execute("SELECT COUNT(*) FROM verification_history").fetchone()[0]
        )
        total_custody_events = int(
            conn.execute("SELECT COUNT(*) FROM custody_records").fetchone()[0]
        )

        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM cases GROUP BY status"
        ).fetchall()
        case_status_counts = {"Open": 0, "Under Investigation": 0, "Closed": 0}
        for row in status_rows:
            case_status_counts[row["status"]] = int(row["cnt"])

        recent_activity = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM audit_logs ORDER BY event_timestamp DESC, id DESC LIMIT 12"
            ).fetchall()
        ]
        recent_verifications = [
            dict(r)
            for r in conn.execute(
                """
                SELECT v.*, e.original_filename
                FROM verification_history v
                JOIN evidence e ON e.evidence_id = v.evidence_id
                ORDER BY v.verified_at DESC, v.id DESC
                LIMIT 8
                """
            ).fetchall()
        ]

    return {
        "total_cases": total_cases,
        "total_evidence": total_evidence,
        "verified_evidence": verified_evidence,
        "integrity_failures": integrity_failures,
        "unverified_evidence": unverified_evidence,
        "mismatch_events": mismatch_events,
        "total_verifications": total_verifications,
        "total_custody_events": total_custody_events,
        "case_status_counts": case_status_counts,
        "recent_activity": recent_activity,
        "recent_verifications": recent_verifications,
    }
