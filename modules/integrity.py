"""
ForensiTrack Evidence Integrity Verification Module
Recalculates SHA-256 (and optional MD5) digests for preserved evidence or working
copies, compares them against the baseline hash recorded at registration, and logs
every verification attempt immutably in verification_history.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from database.db import db_session, generate_next_id
from modules.audit import log_event
from modules.hashing import calculate_hashes_from_bytes, calculate_hashes_from_file, compare_hashes
from utils.helpers import utc_now_iso
from utils.validators import ValidationError, require_non_empty, validate_optional_text


def _record_verification(
    evidence_id: str,
    target_type: str,
    target_path: str,
    verified_by: str,
    computed_sha256: Optional[str],
    computed_md5: Optional[str],
    result: str,
    notes: str,
    update_evidence_status: bool,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Persist an immutable verification record and optionally update latest evidence status."""
    now_iso = utc_now_iso()
    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

        verification_id = generate_next_id(conn, "verification_history", "verification_id", "VER")
        conn.execute(
            """
            INSERT INTO verification_history (
                verification_id, evidence_id, case_id, target_type, target_path,
                expected_sha256, computed_sha256, expected_md5, computed_md5,
                result, verified_by, notes, verified_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                verification_id,
                evidence_id,
                ev["case_id"],
                target_type,
                target_path,
                ev["sha256_hash"],
                computed_sha256,
                ev["md5_hash"],
                computed_md5,
                result,
                verified_by,
                notes,
                now_iso,
            ),
        )

        if update_evidence_status and result in ("VERIFIED", "INTEGRITY MISMATCH", "FILE MISSING"):
            conn.execute(
                """
                UPDATE evidence
                SET last_verification_status = ?, last_verified_at = ?
                WHERE evidence_id = ?
                """,
                (result, now_iso, evidence_id),
            )

        severity = "INFO" if result == "VERIFIED" else "ALERT"
        log_event(
            conn,
            actor=verified_by,
            action=f"INTEGRITY_{result.replace(' ', '_')}",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            details=(
                f"{target_type} check on '{Path(target_path).name}' -> {result}. "
                f"Expected SHA-256: {ev['sha256_hash']}; "
                f"Computed SHA-256: {computed_sha256 or 'N/A'} ({verification_id})."
            ),
            severity=severity,
        )
        row = conn.execute(
            "SELECT * FROM verification_history WHERE verification_id = ?",
            (verification_id,),
        ).fetchone()
    return dict(row)


def verify_registered_evidence(
    evidence_id: str,
    verified_by: str,
    notes: str = "",
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Verify the preserved registered evidence file directly in read-only mode."""
    clean_verifier = require_non_empty(verified_by, "Verified by", max_length=150)
    clean_notes = validate_optional_text(notes, "Verification notes", max_length=2000)

    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

    stored_path = Path(ev["stored_path"])
    include_md5 = ev["md5_hash"] is not None

    if not stored_path.exists() or not stored_path.is_file():
        return _record_verification(
            evidence_id=evidence_id,
            target_type="REGISTERED_EVIDENCE",
            target_path=str(stored_path),
            verified_by=clean_verifier,
            computed_sha256=None,
            computed_md5=None,
            result="FILE MISSING",
            notes=clean_notes or "Preserved evidence file could not be located at stored path.",
            update_evidence_status=True,
            db_path=db_path,
        )

    try:
        hashes = calculate_hashes_from_file(stored_path, include_md5=include_md5)
    except OSError as exc:
        return _record_verification(
            evidence_id=evidence_id,
            target_type="REGISTERED_EVIDENCE",
            target_path=str(stored_path),
            verified_by=clean_verifier,
            computed_sha256=None,
            computed_md5=None,
            result="ERROR",
            notes=f"{clean_notes} | Read error: {exc}".strip(" |"),
            update_evidence_status=False,
            db_path=db_path,
        )

    matched_sha = compare_hashes(ev["sha256_hash"], hashes["sha256"] or "")
    result = "VERIFIED" if matched_sha else "INTEGRITY MISMATCH"
    return _record_verification(
        evidence_id=evidence_id,
        target_type="REGISTERED_EVIDENCE",
        target_path=str(stored_path),
        verified_by=clean_verifier,
        computed_sha256=hashes["sha256"],
        computed_md5=hashes["md5"],
        result=result,
        notes=clean_notes or (
            "SHA-256 matches baseline digest." if matched_sha
            else "ALERT: Computed SHA-256 differs from baseline digest!"
        ),
        update_evidence_status=True,
        db_path=db_path,
    )


def verify_working_copy_path(
    evidence_id: str,
    file_path: str | Path,
    verified_by: str,
    notes: str = "",
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Verify a separate working copy file against a registered evidence item's baseline hash.
    Does NOT overwrite the preserved evidence item's latest status (only logs the attempt).
    """
    clean_verifier = require_non_empty(verified_by, "Verified by", max_length=150)
    clean_notes = validate_optional_text(notes, "Verification notes", max_length=2000)

    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

    target_path = Path(file_path).expanduser().resolve()
    include_md5 = ev["md5_hash"] is not None

    if not target_path.exists() or not target_path.is_file():
        return _record_verification(
            evidence_id=evidence_id,
            target_type="WORKING_COPY",
            target_path=str(target_path),
            verified_by=clean_verifier,
            computed_sha256=None,
            computed_md5=None,
            result="FILE MISSING",
            notes=clean_notes or "Working copy file not found.",
            update_evidence_status=False,
            db_path=db_path,
        )

    hashes = calculate_hashes_from_file(target_path, include_md5=include_md5)
    matched_sha = compare_hashes(ev["sha256_hash"], hashes["sha256"] or "")
    result = "VERIFIED" if matched_sha else "INTEGRITY MISMATCH"
    return _record_verification(
        evidence_id=evidence_id,
        target_type="WORKING_COPY",
        target_path=str(target_path),
        verified_by=clean_verifier,
        computed_sha256=hashes["sha256"],
        computed_md5=hashes["md5"],
        result=result,
        notes=clean_notes or (
            "Working copy SHA-256 matches baseline digest." if matched_sha
            else "Working copy differs from original preserved evidence hash."
        ),
        update_evidence_status=False,
        db_path=db_path,
    )


def verify_working_copy_bytes(
    evidence_id: str,
    filename: str,
    data: bytes,
    verified_by: str,
    notes: str = "",
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Verify an uploaded working copy payload against a registered evidence baseline hash."""
    clean_verifier = require_non_empty(verified_by, "Verified by", max_length=150)
    clean_notes = validate_optional_text(notes, "Verification notes", max_length=2000)

    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

    include_md5 = ev["md5_hash"] is not None
    hashes = calculate_hashes_from_bytes(data, include_md5=include_md5)
    matched_sha = compare_hashes(ev["sha256_hash"], hashes["sha256"] or "")
    result = "VERIFIED" if matched_sha else "INTEGRITY MISMATCH"

    return _record_verification(
        evidence_id=evidence_id,
        target_type="WORKING_COPY",
        target_path=f"uploaded://{Path(filename).name}",
        verified_by=clean_verifier,
        computed_sha256=hashes["sha256"],
        computed_md5=hashes["md5"],
        result=result,
        notes=clean_notes or (
            "Uploaded working copy SHA-256 matches baseline." if matched_sha
            else "Uploaded working copy SHA-256 DOES NOT MATCH baseline!"
        ),
        update_evidence_status=False,
        db_path=db_path,
    )


def list_verification_history(
    evidence_id: Optional[str] = None,
    case_id: Optional[str] = None,
    result: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Retrieve verification attempts newest-first with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []
    if evidence_id and evidence_id != "All":
        clauses.append("vh.evidence_id = ?")
        params.append(evidence_id)
    if case_id and case_id != "All":
        clauses.append("vh.case_id = ?")
        params.append(case_id)
    if result and result != "All":
        clauses.append("vh.result = ?")
        params.append(result)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT vh.*, e.original_filename
        FROM verification_history vh
        JOIN evidence e ON e.evidence_id = vh.evidence_id
        {where_sql}
        ORDER BY vh.verified_at DESC, vh.id DESC
    """
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]
