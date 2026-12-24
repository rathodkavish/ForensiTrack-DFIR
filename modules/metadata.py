"""
ForensiTrack File Metadata Extraction Module
Extracts filename, extension, byte size, MIME type, and filesystem timestamps
with explicit timezone information (UTC).
"""

from __future__ import annotations

import mimetypes
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from utils.helpers import utc_now_iso


def _epoch_to_utc_iso(epoch_seconds: Optional[float]) -> Optional[str]:
    """Convert a POSIX timestamp to an ISO-8601 UTC string."""
    if epoch_seconds is None:
        return None
    try:
        return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat(timespec="seconds")
    except (OSError, OverflowError, ValueError):
        return None


def extract_file_metadata(file_path: str | Path, original_filename: Optional[str] = None) -> Dict[str, Any]:
    """
    Extract filesystem metadata without modifying the target file.
    Note: On Windows, st_ctime reflects file creation time; on POSIX systems it is
    metadata-change time. Both are recorded accurately as reported by the OS.
    """
    path = Path(file_path)
    stat_info = os.stat(path)
    display_name = original_filename or path.name
    extension = Path(display_name).suffix.lower() or "(none)"
    mime_type, _ = mimetypes.guess_type(display_name)

    return {
        "original_filename": display_name,
        "file_extension": extension,
        "file_size_bytes": int(stat_info.st_size),
        "mime_type": mime_type or "application/octet-stream",
        "file_created_at": _epoch_to_utc_iso(stat_info.st_ctime),
        "file_modified_at": _epoch_to_utc_iso(stat_info.st_mtime),
        "file_accessed_at": _epoch_to_utc_iso(stat_info.st_atime),
        "extracted_at": utc_now_iso(),
    }


def extract_buffer_metadata(filename: str, data: bytes) -> Dict[str, Any]:
    """
    Extract metadata from an uploaded in-memory file buffer.
    Browser uploads do not expose original filesystem MAC timestamps, so they are
    explicitly marked as None rather than fabricated.
    """
    display_name = Path(filename).name
    extension = Path(display_name).suffix.lower() or "(none)"
    mime_type, _ = mimetypes.guess_type(display_name)

    return {
        "original_filename": display_name,
        "file_extension": extension,
        "file_size_bytes": len(data),
        "mime_type": mime_type or "application/octet-stream",
        "file_created_at": None,
        "file_modified_at": None,
        "file_accessed_at": None,
        "extracted_at": utc_now_iso(),
    }
