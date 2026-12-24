"""
ForensiTrack Input & File Validators
Validates user inputs, timestamps, statuses, and evidence files before persistence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from config import CASE_STATUSES, CUSTODY_EVENT_TYPES, MAX_UPLOAD_SIZE_BYTES, NOTE_CATEGORIES


class ValidationError(ValueError):
    """Raised when user-supplied forensic data fails validation."""


def require_non_empty(value: Optional[str], field_label: str, max_length: int = 500) -> str:
    """Trim and validate a required text field."""
    cleaned = (value or "").strip()
    if not cleaned:
        raise ValidationError(f"{field_label} is required and cannot be empty.")
    if len(cleaned) > max_length:
        raise ValidationError(f"{field_label} exceeds maximum length of {max_length} characters.")
    return cleaned


def validate_optional_text(value: Optional[str], field_label: str, max_length: int = 4000) -> str:
    """Trim and validate an optional text field."""
    cleaned = (value or "").strip()
    if len(cleaned) > max_length:
        raise ValidationError(f"{field_label} exceeds maximum length of {max_length} characters.")
    return cleaned


def validate_case_status(status: str) -> str:
    """Validate that a case status matches the allowed workflow enum."""
    cleaned = (status or "").strip()
    if cleaned not in CASE_STATUSES:
        raise ValidationError(
            f"Invalid case status '{cleaned}'. Allowed values: {', '.join(CASE_STATUSES)}."
        )
    return cleaned


def validate_custody_event_type(event_type: str) -> str:
    """Validate a chain-of-custody event type."""
    cleaned = (event_type or "").strip().upper()
    if cleaned not in CUSTODY_EVENT_TYPES:
        raise ValidationError(
            f"Invalid custody event type '{cleaned}'. Allowed values: {', '.join(CUSTODY_EVENT_TYPES)}."
        )
    return cleaned


def validate_note_category(category: str) -> str:
    """Validate an investigation note category."""
    cleaned = (category or "").strip()
    if cleaned not in NOTE_CATEGORIES:
        raise ValidationError(
            f"Invalid note category '{cleaned}'. Allowed values: {', '.join(NOTE_CATEGORIES)}."
        )
    return cleaned


def validate_uploaded_payload(filename: str, size_bytes: int) -> None:
    """Validate an uploaded evidence file's name and size constraints."""
    if not (filename or "").strip():
        raise ValidationError("Uploaded file must have a valid filename.")
    if size_bytes < 0:
        raise ValidationError("File size cannot be negative.")
    if size_bytes > MAX_UPLOAD_SIZE_BYTES:
        max_mb = MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)
        raise ValidationError(
            f"File '{filename}' ({size_bytes:,} bytes) exceeds the {max_mb} MB upload limit."
        )


def validate_existing_file_path(file_path: str | Path) -> Path:
    """Validate that a local filesystem path exists and points to a regular file."""
    path_str = str(file_path or "").strip()
    if not path_str:
        raise ValidationError("File path is required.")
    path = Path(path_str).expanduser().resolve()
    if not path.exists():
        raise ValidationError(f"File does not exist: {path}")
    if not path.is_file():
        raise ValidationError(f"Path is not a regular file: {path}")
    return path
