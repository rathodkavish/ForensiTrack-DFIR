"""
ForensiTrack Configuration
Centralized paths, constants, and forensic policy defaults.
"""

from pathlib import Path

APP_NAME = "ForensiTrack"
APP_SUBTITLE = "Digital Evidence Integrity & Chain-of-Custody Management System"
APP_VERSION = "1.0.0"

EDUCATIONAL_DISCLAIMER = (
    "EDUCATIONAL NOTICE: ForensiTrack is an academic, educational, and portfolio "
    "demonstration tool for digital evidence management. It is NOT a court-validated "
    "forensic acquisition or write-blocking suite. Always use validated forensic "
    "hardware/software and follow applicable legal procedures for real investigations."
)

HASH_LIMITATION_NOTICE = (
    "FORENSIC LIMITATION: Cryptographic hashing (SHA-256 / MD5) confirms bit-for-bit "
    "consistency relative to the baseline hash recorded at registration. Hashing alone "
    "does NOT establish authenticity, provenance, authorship, legality of collection, "
    "or absence of alteration prior to acquisition. MD5 is provided solely for legacy "
    "compatibility demonstrations and is cryptographically broken against collisions."
)

# Project directory layout
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
DB_PATH = DATA_DIR / "forensitrack.db"
SCHEMA_PATH = BASE_DIR / "database" / "schema.sql"
EVIDENCE_STORAGE_DIR = BASE_DIR / "evidence_storage"
WORKING_COPIES_DIR = BASE_DIR / "working_copies"
REPORTS_DIR = BASE_DIR / "reports"
SAMPLE_EVIDENCE_DIR = BASE_DIR / "sample_evidence"

# Domain enumerations
CASE_STATUSES = ("Open", "Under Investigation", "Closed")

CUSTODY_EVENT_TYPES = (
    "COLLECTION",
    "TRANSFER",
    "EXAMINATION_COPY",
    "STORAGE",
    "RETURN",
    "ARCHIVE",
)

NOTE_CATEGORIES = (
    "Observation",
    "Finding",
    "Limitation",
    "Action",
    "Working Copy Exam",
)

# File handling / security limits
MAX_UPLOAD_SIZE_MB = 200
MAX_UPLOAD_SIZE_BYTES = MAX_UPLOAD_SIZE_MB * 1024 * 1024
HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB streaming buffer

# Restricted executable/dangerous filenames are still valid evidence in forensics,
# so we never execute them; we only sanitize filenames and isolate storage.


def ensure_directories() -> None:
    """Create required application runtime directories if missing."""
    for directory in (
        DATA_DIR,
        EVIDENCE_STORAGE_DIR,
        WORKING_COPIES_DIR,
        REPORTS_DIR,
        SAMPLE_EVIDENCE_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
