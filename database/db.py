"""
ForensiTrack Database Layer
Manages SQLite connections, schema initialization, transactions, and unique ID sequences.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, Optional

from config import DB_PATH, SCHEMA_PATH, ensure_directories
from utils.helpers import make_random_suffix, make_unique_code


def get_db_path(db_path: Optional[Path] = None) -> Path:
    """Resolve the active SQLite database path."""
    return Path(db_path) if db_path is not None else DB_PATH


def get_connection(db_path: Optional[Path] = None) -> sqlite3.Connection:
    """
    Open a configured SQLite connection with foreign keys enabled,
    Row factory, and busy timeout for safe concurrent reads/writes.
    """
    target_path = get_db_path(db_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


@contextmanager
def db_session(db_path: Optional[Path] = None) -> Iterator[sqlite3.Connection]:
    """Provide a transactional SQLite connection that commits on success or rolls back."""
    conn = get_connection(db_path)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(db_path: Optional[Path] = None) -> Path:
    """
    Initialize the SQLite database using database/schema.sql.
    Idempotent: safe to call on every application startup.
    """
    ensure_directories()
    target_path = get_db_path(db_path)
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")

    with db_session(target_path) as conn:
        conn.executescript(schema_sql)
        conn.execute("PRAGMA foreign_keys = ON;")

    return target_path


def generate_next_id(
    conn: sqlite3.Connection,
    table: str,
    id_column: str,
    prefix: str,
) -> str:
    """
    Generate the next sequential unique forensic identifier (e.g. FT-CASE-2026-0001).
    Falls back with a short random suffix if a rare collision ever occurs.
    """
    allowed_tables = {
        "cases": "case_id",
        "evidence": "evidence_id",
        "custody_records": "record_id",
        "verification_history": "verification_id",
        "investigation_notes": "note_id",
        "audit_logs": "log_id",
    }
    if table not in allowed_tables or allowed_tables[table] != id_column:
        raise ValueError(f"Unsupported table/column for ID generation: {table}.{id_column}")

    row = conn.execute(f"SELECT COALESCE(MAX(id), 0) + 1 AS next_seq FROM {table}").fetchone()
    next_seq = int(row["next_seq"])
    candidate = make_unique_code(prefix, next_seq)

    exists = conn.execute(
        f"SELECT 1 FROM {table} WHERE {id_column} = ?",
        (candidate,),
    ).fetchone()
    if exists:
        candidate = f"{candidate}-{make_random_suffix(4)}"
    return candidate


def check_database_health(db_path: Optional[Path] = None) -> dict:
    """Run a quick integrity check and return table row counts."""
    target_path = get_db_path(db_path)
    if not target_path.exists():
        return {"ok": False, "path": str(target_path), "integrity": "missing", "counts": {}}

    with db_session(target_path) as conn:
        integrity_row = conn.execute("PRAGMA integrity_check;").fetchone()
        fk_errors = conn.execute("PRAGMA foreign_key_check;").fetchall()
        counts = {}
        for table in (
            "cases",
            "evidence",
            "custody_records",
            "verification_history",
            "investigation_notes",
            "audit_logs",
        ):
            counts[table] = int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    return {
        "ok": (integrity_row[0] == "ok") and (len(fk_errors) == 0),
        "path": str(target_path),
        "integrity": integrity_row[0],
        "fk_violations": len(fk_errors),
        "counts": counts,
    }
