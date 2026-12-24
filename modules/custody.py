"""
ForensiTrack Chain-of-Custody Module
Maintains an immutable, chronological chain-of-custody ledger.
Previous records cannot be edited or deleted (enforced by SQLite triggers).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any, Optional

from database.db import db_session, generate_next_id
from modules.audit import log_event
from utils.helpers import utc_now_iso
from utils.validators import (
    ValidationError,
    require_non_empty,
    validate_custody_event_type,
    validate_optional_text,
)


def append_custody_record_in_tx(
    conn: sqlite3.Connection,
    evidence_id: str,
    case_id: str,
    event_type: str,
    previous_custodian: str,
    new_custodian: str,
    transfer_reason: str,
    recorded_by: str,
    location: str = "",
    notes: str = "",
    hash_at_event: Optional[str] = None,
    event_timestamp: Optional[str] = None,
) -> str:
    """Append a custody record inside an existing database transaction."""
    clean_event = validate_custody_event_type(event_type)
    clean_prev = require_non_empty(previous_custodian, "Previous custodian", max_length=150)
    clean_new = require_non_empty(new_custodian, "New custodian", max_length=150)
    clean_reason = require_non_empty(transfer_reason, "Transfer reason", max_length=500)
    clean_recorder = require_non_empty(recorded_by, "Recorded by", max_length=150)
    clean_location = validate_optional_text(location, "Location", max_length=200)
    clean_notes = validate_optional_text(notes, "Notes", max_length=2000)

    record_id = generate_next_id(conn, "custody_records", "record_id", "COC")
    now_iso = utc_now_iso()
    event_ts = event_timestamp or now_iso

    conn.execute(
        """
        INSERT INTO custody_records (
            record_id, evidence_id, case_id, event_type,
            previous_custodian, new_custodian, location, transfer_reason,
            notes, recorded_by, hash_at_event, event_timestamp, recorded_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record_id,
            evidence_id,
            case_id,
            clean_event,
            clean_prev,
            clean_new,
            clean_location,
            clean_reason,
            clean_notes,
            clean_recorder,
            hash_at_event,
            event_ts,
            now_iso,
        ),
    )
    return record_id


def record_custody_event(
    evidence_id: str,
    event_type: str,
    new_custodian: str,
    transfer_reason: str,
    recorded_by: str,
    previous_custodian: Optional[str] = None,
    location: str = "",
    notes: str = "",
    event_timestamp: Optional[str] = None,
    hash_at_event: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Append a new custody event (transfer, storage, return, archive, etc.)
    and update the evidence item's current custodian atomically.
    """
    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

        effective_prev = (previous_custodian or ev["current_custodian"]).strip()
        effective_hash = hash_at_event or ev["sha256_hash"]

        record_id = append_custody_record_in_tx(
            conn=conn,
            evidence_id=evidence_id,
            case_id=ev["case_id"],
            event_type=event_type,
            previous_custodian=effective_prev,
            new_custodian=new_custodian,
            transfer_reason=transfer_reason,
            recorded_by=recorded_by,
            location=location,
            notes=notes,
            hash_at_event=effective_hash,
            event_timestamp=event_timestamp,
        )

        clean_event = validate_custody_event_type(event_type)
        # Update current custodian for actual custody transitions (not examination copies).
        if clean_event != "EXAMINATION_COPY":
            conn.execute(
                "UPDATE evidence SET current_custodian = ? WHERE evidence_id = ?",
                (new_custodian.strip(), evidence_id),
            )

        log_event(
            conn,
            actor=recorded_by,
            action=f"CUSTODY_{clean_event}",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            details=(
                f"{clean_event}: '{effective_prev}' -> '{new_custodian.strip()}'. "
                f"Reason: {transfer_reason.strip()} ({record_id})."
            ),
            severity="INFO",
        )
        row = conn.execute(
            "SELECT * FROM custody_records WHERE record_id = ?", (record_id,)
        ).fetchone()
    return dict(row)


def list_custody_records(
    evidence_id: Optional[str] = None,
    case_id: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Return chronological chain-of-custody records (oldest to newest)."""
    clauses: list[str] = []
    params: list[Any] = []
    if evidence_id:
        clauses.append("cr.evidence_id = ?")
        params.append(evidence_id)
    if case_id:
        clauses.append("cr.case_id = ?")
        params.append(case_id)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT cr.*, e.original_filename
        FROM custody_records cr
        JOIN evidence e ON e.evidence_id = cr.evidence_id
        {where_sql}
        ORDER BY cr.event_timestamp ASC, cr.id ASC
    """
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]
