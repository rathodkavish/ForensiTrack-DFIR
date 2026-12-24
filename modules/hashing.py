"""
ForensiTrack Cryptographic Hashing Module
Computes SHA-256 (primary) and optional MD5 (legacy compatibility) hashes
using streaming read-only file access so evidence files are never modified.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import Dict, Optional

from config import HASH_CHUNK_SIZE


def calculate_hashes_from_file(
    file_path: str | Path,
    include_md5: bool = True,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> Dict[str, Optional[str]]:
    """
    Compute SHA-256 (and optionally MD5) digests for a file using read-only binary mode.
    Streams in chunks to safely handle large forensic files.
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Evidence file not accessible: {path}")

    sha256_hasher = hashlib.sha256()
    md5_hasher = hashlib.md5() if include_md5 else None
    bytes_read = 0

    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            sha256_hasher.update(chunk)
            if md5_hasher is not None:
                md5_hasher.update(chunk)
            bytes_read += len(chunk)

    return {
        "sha256": sha256_hasher.hexdigest().lower(),
        "md5": md5_hasher.hexdigest().lower() if md5_hasher is not None else None,
        "bytes_read": str(bytes_read),
    }


def calculate_hashes_from_bytes(
    data: bytes,
    include_md5: bool = True,
) -> Dict[str, Optional[str]]:
    """Compute SHA-256 (and optionally MD5) digests for an in-memory byte payload."""
    sha256_hex = hashlib.sha256(data).hexdigest().lower()
    md5_hex = hashlib.md5(data).hexdigest().lower() if include_md5 else None
    return {
        "sha256": sha256_hex,
        "md5": md5_hex,
        "bytes_read": str(len(data)),
    }


def compare_hashes(expected: str, computed: str) -> bool:
    """Constant-time case-insensitive hex digest comparison."""
    return hmac.compare_digest(
        (expected or "").strip().lower(),
        (computed or "").strip().lower(),
    )
