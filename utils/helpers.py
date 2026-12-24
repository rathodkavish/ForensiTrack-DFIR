"""
ForensiTrack Utility Helpers
Timezone-aware timestamps, formatting, safe filename sanitization, and ID generation.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with explicit offset."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def format_timestamp(iso_value: Optional[str], show_local: bool = False) -> str:
    """Format an ISO-8601 timestamp string cleanly for UI and PDF reports."""
    if not iso_value:
        return "N/A"
    try:
        dt = datetime.fromisoformat(iso_value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        if show_local:
            local_dt = dt.astimezone()
            return local_dt.strftime("%Y-%m-%d %H:%M:%S %Z")
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return iso_value


def combine_date_time_tz(date_obj, time_obj, tz_info=None) -> str:
    """Combine date and time objects into a timezone-aware ISO-8601 string (UTC stored)."""
    if tz_info is None:
        tz_info = datetime.now().astimezone().tzinfo or timezone.utc
    dt = datetime.combine(date_obj, time_obj).replace(tzinfo=tz_info)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def sanitize_filename(filename: str) -> str:
    """
    Sanitize a filename for safe filesystem storage without stripping meaning.
    Prevents path traversal and Windows-reserved characters.
    """
    base_name = Path(filename).name
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base_name).strip(" .")
    if not cleaned:
        cleaned = f"evidence_{secrets.token_hex(4)}"
    if len(cleaned) > 160:
        stem = Path(cleaned).stem[:120]
        suffix = Path(cleaned).suffix[:20]
        cleaned = f"{stem}{suffix}"
    return cleaned


def format_bytes(num_bytes: int) -> str:
    """Convert raw byte count into human-readable size with exact bytes."""
    if num_bytes < 1024:
        return f"{num_bytes:,} B"
    units = ["KB", "MB", "GB", "TB"]
    size = float(num_bytes)
    for unit in units:
        size /= 1024.0
        if size < 1024.0:
            return f"{size:.2f} {unit} ({num_bytes:,} B)"
    return f"{size:.2f} PB ({num_bytes:,} B)"


def short_hash(hash_value: Optional[str], head: int = 12, tail: int = 8) -> str:
    """Return a compact display representation of a hex hash."""
    if not hash_value:
        return "N/A"
    if len(hash_value) <= head + tail + 3:
        return hash_value
    return f"{hash_value[:head]}...{hash_value[-tail:]}"


def make_unique_code(prefix: str, sequence_number: int) -> str:
    """Build a structured forensic identifier such as FT-CASE-2026-0001."""
    year = datetime.now(timezone.utc).year
    return f"FT-{prefix}-{year}-{sequence_number:04d}"


def make_random_suffix(length: int = 6) -> str:
    """Return an uppercase alphanumeric random suffix for collision safety."""
    return secrets.token_hex((length + 1) // 2).upper()[:length]


def get_system_tz_label() -> str:
    """Return the host local timezone label for display."""
    tz = datetime.now().astimezone().tzinfo
    return str(tz) if tz else "UTC"
