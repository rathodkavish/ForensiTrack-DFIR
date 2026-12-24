"""
ForensiTrack Evidence Registration & Preservation Module
Safely ingests uploaded or local files, never overwrites existing evidence,
marks preserved copies read-only, computes SHA-256/MD5 hashes, and supports
creating isolated working copies for examination.
"""

from __future__ import annotations

import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from config import EVIDENCE_STORAGE_DIR, WORKING_COPIES_DIR
from database.db import db_session, generate_next_id
from modules.audit import log_event
from modules.custody import append_custody_record_in_tx
from modules.hashing import calculate_hashes_from_file, compare_hashes
from modules.metadata import extract_buffer_metadata, extract_file_metadata
from utils.helpers import sanitize_filename, utc_now_iso
from utils.validators import (
    ValidationError,
    require_non_empty,
    validate_existing_file_path,
    validate_optional_text,
    validate_uploaded_payload,
)


def _set_read_only(path: Path) -> bool:
    """Apply OS read-only attribute to reduce accidental modification risk."""
    try:
        current_mode = os.stat(path).st_mode
        os.chmod(path, current_mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
        return True
    except OSError:
        return False


def _write_exclusive_bytes(target_path: Path, data: bytes) -> None:
    """Write bytes using exclusive creation mode ('xb') so existing files are never overwritten."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with target_path.open("xb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())


def _copy_exclusive_file(source_path: Path, target_path: Path) -> None:
    """Copy a file to target_path using exclusive creation so nothing is ever overwritten."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with source_path.open("rb") as src, target_path.open("xb") as dst:
        shutil.copyfileobj(src, dst, length=1024 * 1024)
        dst.flush()
        os.fsync(dst.fileno())


def register_evidence_from_bytes(
    case_id: str,
    filename: str,
    data: bytes,
    description: str,
    source: str,
    investigator_name: str,
    acquired_at: Optional[str] = None,
    initial_location: str = "Digital Evidence Vault",
    include_md5: bool = True,
    notes: str = "",
    storage_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Register an uploaded file by writing a preserved, read-only copy into
    evidence_storage/, hashing it with SHA-256 (and optional MD5), and recording
    the initial COLLECTION event in the immutable chain of custody.
    """
    validate_uploaded_payload(filename, len(data))
    clean_desc = require_non_empty(description, "Evidence description", max_length=2000)
    clean_source = require_non_empty(source, "Evidence source", max_length=500)
    clean_inv = require_non_empty(investigator_name, "Investigator name", max_length=150)
    clean_location = validate_optional_text(initial_location, "Storage location", max_length=200)
    clean_notes = validate_optional_text(notes, "Notes", max_length=2000)
    meta = extract_buffer_metadata(filename, data)
    now_iso = utc_now_iso()
    effective_acquired = acquired_at or now_iso
    vault_root = Path(storage_dir) if storage_dir is not None else EVIDENCE_STORAGE_DIR

    preserved_path: Optional[Path] = None
    try:
        with db_session(db_path) as conn:
            if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
                raise ValidationError(f"Case not found: {case_id}")

            evidence_id = generate_next_id(conn, "evidence", "evidence_id", "EVD")
            safe_name = sanitize_filename(meta["original_filename"])
            stored_filename = f"{evidence_id}_{safe_name}"
            preserved_path = (vault_root / case_id / evidence_id / stored_filename).resolve()

            # Write exclusively so we can never overwrite existing evidence
            _write_exclusive_bytes(preserved_path, data)
            hashes = calculate_hashes_from_file(preserved_path, include_md5=include_md5)
            read_only_applied = _set_read_only(preserved_path)

            conn.execute(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, original_filename, stored_filename, stored_path,
                    file_extension, file_size_bytes, mime_type, description, source,
                    investigator_name, acquired_at, registered_at,
                    file_created_at, file_modified_at, file_accessed_at,
                    sha256_hash, md5_hash, current_custodian, storage_mode,
                    is_read_only, last_verification_status, last_verified_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    meta["original_filename"],
                    stored_filename,
                    str(preserved_path),
                    meta["file_extension"],
                    meta["file_size_bytes"],
                    meta["mime_type"],
                    clean_desc,
                    clean_source,
                    clean_inv,
                    effective_acquired,
                    now_iso,
                    meta["file_created_at"],
                    meta["file_modified_at"],
                    meta["file_accessed_at"],
                    hashes["sha256"],
                    hashes["md5"],
                    clean_inv,
                    "preserved_copy",
                    1 if read_only_applied else 0,
                    "NOT_VERIFIED",
                    None,
                    clean_notes,
                ),
            )
            append_custody_record_in_tx(
                conn=conn,
                evidence_id=evidence_id,
                case_id=case_id,
                event_type="COLLECTION",
                previous_custodian=f"Source: {clean_source}",
                new_custodian=clean_inv,
                location=clean_location,
                transfer_reason="Initial evidence collection and preservation registration",
                notes=clean_notes or "Baseline SHA-256 recorded at registration.",
                recorded_by=clean_inv,
                hash_at_event=hashes["sha256"],
                event_timestamp=effective_acquired,
            )
            log_event(
                conn,
                actor=clean_inv,
                action="EVIDENCE_REGISTERED",
                entity_type="EVIDENCE",
                entity_id=evidence_id,
                details=(
                    f"Registered '{meta['original_filename']}' ({meta['file_size_bytes']:,} B) "
                    f"under {case_id}. SHA-256: {hashes['sha256']}."
                ),
                severity="INFO",
            )
            row = conn.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        return dict(row)
    except Exception:
        # Clean up newly created file only if database registration failed/rolled back
        if preserved_path is not None and preserved_path.exists():
            try:
                os.chmod(preserved_path, stat.S_IWRITE | stat.S_IREAD)
                preserved_path.unlink()
            except OSError:
                pass
        raise


def register_evidence_from_path(
    case_id: str,
    file_path: str | Path,
    description: str,
    source: str,
    investigator_name: str,
    acquired_at: Optional[str] = None,
    initial_location: str = "Digital Evidence Vault",
    include_md5: bool = True,
    preserve_copy: bool = True,
    notes: str = "",
    storage_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Register an existing local file (read-only hashing; original file is NEVER modified).
    When preserve_copy=True (recommended default), creates a separate read-only copy
    in evidence_storage/ and confirms pre/post copy SHA-256 equality.
    """
    source_path = validate_existing_file_path(file_path)
    clean_desc = require_non_empty(description, "Evidence description", max_length=2000)
    clean_source = require_non_empty(source, "Evidence source", max_length=500)
    clean_inv = require_non_empty(investigator_name, "Investigator name", max_length=150)
    clean_location = validate_optional_text(initial_location, "Storage location", max_length=200)
    clean_notes = validate_optional_text(notes, "Notes", max_length=2000)

    # Extract metadata and hash source file in read-only mode BEFORE copying
    meta = extract_file_metadata(source_path)
    source_hashes = calculate_hashes_from_file(source_path, include_md5=include_md5)
    now_iso = utc_now_iso()
    effective_acquired = acquired_at or now_iso
    vault_root = Path(storage_dir) if storage_dir is not None else EVIDENCE_STORAGE_DIR

    preserved_path: Optional[Path] = None
    try:
        with db_session(db_path) as conn:
            if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone():
                raise ValidationError(f"Case not found: {case_id}")

            evidence_id = generate_next_id(conn, "evidence", "evidence_id", "EVD")
            safe_name = sanitize_filename(meta["original_filename"])
            stored_filename = f"{evidence_id}_{safe_name}"

            if preserve_copy:
                preserved_path = (vault_root / case_id / evidence_id / stored_filename).resolve()
                _copy_exclusive_file(source_path, preserved_path)
                copied_hashes = calculate_hashes_from_file(preserved_path, include_md5=include_md5)
                if not compare_hashes(source_hashes["sha256"] or "", copied_hashes["sha256"] or ""):
                    raise IOError(
                        "Post-copy SHA-256 mismatch detected! Preserved copy does not match source file."
                    )
                read_only_applied = _set_read_only(preserved_path)
                final_path = str(preserved_path)
                storage_mode = "preserved_copy"
                final_hashes = copied_hashes
            else:
                final_path = str(source_path)
                storage_mode = "external_reference"
                read_only_applied = False
                final_hashes = source_hashes

            conn.execute(
                """
                INSERT INTO evidence (
                    evidence_id, case_id, original_filename, stored_filename, stored_path,
                    file_extension, file_size_bytes, mime_type, description, source,
                    investigator_name, acquired_at, registered_at,
                    file_created_at, file_modified_at, file_accessed_at,
                    sha256_hash, md5_hash, current_custodian, storage_mode,
                    is_read_only, last_verification_status, last_verified_at, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    case_id,
                    meta["original_filename"],
                    stored_filename if preserve_copy else f"{evidence_id}_REF_{safe_name}",
                    final_path,
                    meta["file_extension"],
                    meta["file_size_bytes"],
                    meta["mime_type"],
                    clean_desc,
                    clean_source,
                    clean_inv,
                    effective_acquired,
                    now_iso,
                    meta["file_created_at"],
                    meta["file_modified_at"],
                    meta["file_accessed_at"],
                    final_hashes["sha256"],
                    final_hashes["md5"],
                    clean_inv,
                    storage_mode,
                    1 if read_only_applied else 0,
                    "NOT_VERIFIED",
                    None,
                    clean_notes,
                ),
            )
            append_custody_record_in_tx(
                conn=conn,
                evidence_id=evidence_id,
                case_id=case_id,
                event_type="COLLECTION",
                previous_custodian=f"Source: {clean_source}",
                new_custodian=clean_inv,
                location=clean_location,
                transfer_reason=(
                    "Initial evidence collection and verified preserved copy"
                    if preserve_copy
                    else "Initial evidence registration (external path reference)"
                ),
                notes=clean_notes or f"Registered from {source_path}. Original source not modified.",
                recorded_by=clean_inv,
                hash_at_event=final_hashes["sha256"],
                event_timestamp=effective_acquired,
            )
            log_event(
                conn,
                actor=clean_inv,
                action="EVIDENCE_REGISTERED",
                entity_type="EVIDENCE",
                entity_id=evidence_id,
                details=(
                    f"Registered '{meta['original_filename']}' ({storage_mode}, "
                    f"{meta['file_size_bytes']:,} B) under {case_id}. "
                    f"SHA-256: {final_hashes['sha256']}."
                ),
                severity="INFO",
            )
            row = conn.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)
            ).fetchone()
        return dict(row)
    except Exception:
        if preserved_path is not None and preserved_path.exists():
            try:
                os.chmod(preserved_path, stat.S_IWRITE | stat.S_IREAD)
                preserved_path.unlink()
            except OSError:
                pass
        raise


def create_working_copy(
    evidence_id: str,
    examiner_name: str,
    purpose: str = "Forensic examination and analysis",
    working_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> dict[str, Any]:
    """
    Create a separate writable working copy from preserved evidence so examiners
    never alter the original preserved evidence file. Computes SHA-256 before and
    after copying and logs an EXAMINATION_COPY custody record.
    """
    clean_examiner = require_non_empty(examiner_name, "Examiner name", max_length=150)
    clean_purpose = require_non_empty(purpose, "Examination purpose", max_length=500)
    target_root = Path(working_dir) if working_dir is not None else WORKING_COPIES_DIR

    with db_session(db_path) as conn:
        ev = conn.execute(
            "SELECT * FROM evidence WHERE evidence_id = ?",
            (evidence_id,),
        ).fetchone()
        if not ev:
            raise ValidationError(f"Evidence not found: {evidence_id}")

        src_path = Path(ev["stored_path"])
        if not src_path.exists():
            raise FileNotFoundError(f"Preserved evidence file is missing: {src_path}")

        pre_hash = calculate_hashes_from_file(src_path, include_md5=False)["sha256"]
        if not compare_hashes(ev["sha256_hash"], pre_hash or ""):
            raise ValidationError(
                "Pre-copy integrity check failed! Preserved evidence SHA-256 does not match baseline."
            )

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_name = sanitize_filename(ev["original_filename"])
        dest_path = (target_root / ev["case_id"] / f"{evidence_id}_work_{stamp}_{safe_name}").resolve()
        _copy_exclusive_file(src_path, dest_path)

        # Ensure working copy is writable for authorized examination/testing
        try:
            os.chmod(dest_path, os.stat(dest_path).st_mode | stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass

        post_hash = calculate_hashes_from_file(dest_path, include_md5=False)["sha256"]
        if not compare_hashes(pre_hash or "", post_hash or ""):
            raise IOError("Post-copy SHA-256 mismatch on working copy!")

        coc_id = append_custody_record_in_tx(
            conn=conn,
            evidence_id=evidence_id,
            case_id=ev["case_id"],
            event_type="EXAMINATION_COPY",
            previous_custodian=ev["current_custodian"],
            new_custodian=clean_examiner,
            location=str(dest_path.parent),
            transfer_reason=clean_purpose,
            notes=f"Created writable working copy: {dest_path.name}. Pre/post SHA-256 verified.",
            recorded_by=clean_examiner,
            hash_at_event=post_hash,
        )
        log_event(
            conn,
            actor=clean_examiner,
            action="WORKING_COPY_CREATED",
            entity_type="EVIDENCE",
            entity_id=evidence_id,
            details=f"Created working copy '{dest_path.name}' ({coc_id}). SHA-256 verified: {post_hash}.",
            severity="INFO",
        )

    return {
        "evidence_id": evidence_id,
        "case_id": ev["case_id"],
        "working_copy_path": str(dest_path),
        "working_copy_name": dest_path.name,
        "sha256": post_hash,
        "custody_record_id": coc_id,
        "created_at": utc_now_iso(),
    }


def get_evidence(evidence_id: str, db_path: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """Fetch a single evidence item joined with its parent case title."""
    with db_session(db_path) as conn:
        row = conn.execute(
            """
            SELECT e.*, c.title AS case_title, c.status AS case_status
            FROM evidence e
            JOIN cases c ON c.case_id = e.case_id
            WHERE e.evidence_id = ?
            """,
            (evidence_id,),
        ).fetchone()
    return dict(row) if row else None


def list_evidence(
    case_id: Optional[str] = None,
    verification_status: Optional[str] = None,
    search: Optional[str] = None,
    db_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """List registered evidence items with optional filters."""
    clauses: list[str] = []
    params: list[Any] = []

    if case_id and case_id != "All":
        clauses.append("e.case_id = ?")
        params.append(case_id)
    if verification_status and verification_status != "All":
        clauses.append("e.last_verification_status = ?")
        params.append(verification_status)
    if search and search.strip():
        like = f"%{search.strip()}%"
        clauses.append(
            "(e.evidence_id LIKE ? OR e.original_filename LIKE ? OR e.description LIKE ? "
            "OR e.source LIKE ? OR e.sha256_hash LIKE ? OR e.current_custodian LIKE ?)"
        )
        params.extend([like, like, like, like, like, like])

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT e.*, c.title AS case_title
        FROM evidence e
        JOIN cases c ON c.case_id = e.case_id
        {where_sql}
        ORDER BY e.registered_at DESC, e.id DESC
    """
    with db_session(db_path) as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]
