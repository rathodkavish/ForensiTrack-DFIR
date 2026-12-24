-- ForensiTrack SQLite Schema
-- Enforces foreign keys, domain constraints, and append-only immutability
-- on custody_records, verification_history, and audit_logs.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------------------
-- 1. Forensic Cases
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    lead_investigator TEXT NOT NULL CHECK(length(trim(lead_investigator)) > 0),
    agency_unit TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Open'
        CHECK(status IN ('Open', 'Under Investigation', 'Closed')),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_created_at ON cases(created_at DESC);

-- ---------------------------------------------------------------------------
-- 2. Registered Digital Evidence
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id TEXT NOT NULL UNIQUE,
    case_id TEXT NOT NULL,
    original_filename TEXT NOT NULL CHECK(length(trim(original_filename)) > 0),
    stored_filename TEXT NOT NULL UNIQUE,
    stored_path TEXT NOT NULL UNIQUE,
    file_extension TEXT NOT NULL DEFAULT '',
    file_size_bytes INTEGER NOT NULL CHECK(file_size_bytes >= 0),
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    description TEXT NOT NULL CHECK(length(trim(description)) > 0),
    source TEXT NOT NULL CHECK(length(trim(source)) > 0),
    investigator_name TEXT NOT NULL CHECK(length(trim(investigator_name)) > 0),
    acquired_at TEXT NOT NULL,
    registered_at TEXT NOT NULL,
    file_created_at TEXT,
    file_modified_at TEXT,
    file_accessed_at TEXT,
    sha256_hash TEXT NOT NULL CHECK(length(sha256_hash) = 64),
    md5_hash TEXT CHECK(md5_hash IS NULL OR length(md5_hash) = 32),
    current_custodian TEXT NOT NULL CHECK(length(trim(current_custodian)) > 0),
    storage_mode TEXT NOT NULL DEFAULT 'preserved_copy'
        CHECK(storage_mode IN ('preserved_copy', 'external_reference')),
    is_read_only INTEGER NOT NULL DEFAULT 1 CHECK(is_read_only IN (0, 1)),
    last_verification_status TEXT NOT NULL DEFAULT 'NOT_VERIFIED'
        CHECK(last_verification_status IN ('NOT_VERIFIED', 'VERIFIED', 'INTEGRITY MISMATCH', 'FILE MISSING')),
    last_verified_at TEXT,
    notes TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_evidence_case_id ON evidence(case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_status ON evidence(last_verification_status);
CREATE INDEX IF NOT EXISTS idx_evidence_sha256 ON evidence(sha256_hash);
CREATE INDEX IF NOT EXISTS idx_evidence_registered_at ON evidence(registered_at DESC);

-- ---------------------------------------------------------------------------
-- 3. Chain of Custody Records (Append-Only / Immutable)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS custody_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id TEXT NOT NULL UNIQUE,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    event_type TEXT NOT NULL
        CHECK(event_type IN ('COLLECTION', 'TRANSFER', 'EXAMINATION_COPY', 'STORAGE', 'RETURN', 'ARCHIVE')),
    previous_custodian TEXT NOT NULL CHECK(length(trim(previous_custodian)) > 0),
    new_custodian TEXT NOT NULL CHECK(length(trim(new_custodian)) > 0),
    location TEXT NOT NULL DEFAULT '',
    transfer_reason TEXT NOT NULL CHECK(length(trim(transfer_reason)) > 0),
    notes TEXT NOT NULL DEFAULT '',
    recorded_by TEXT NOT NULL CHECK(length(trim(recorded_by)) > 0),
    hash_at_event TEXT,
    event_timestamp TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_custody_evidence_id ON custody_records(evidence_id);
CREATE INDEX IF NOT EXISTS idx_custody_case_id ON custody_records(case_id);
CREATE INDEX IF NOT EXISTS idx_custody_event_ts ON custody_records(event_timestamp ASC, id ASC);

CREATE TRIGGER IF NOT EXISTS trg_custody_no_update
BEFORE UPDATE ON custody_records
BEGIN
    SELECT RAISE(ABORT, 'Chain-of-custody records are immutable and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_custody_no_delete
BEFORE DELETE ON custody_records
BEGIN
    SELECT RAISE(ABORT, 'Chain-of-custody records are immutable and cannot be deleted.');
END;

-- ---------------------------------------------------------------------------
-- 4. Verification History (Append-Only / Immutable)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS verification_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    verification_id TEXT NOT NULL UNIQUE,
    evidence_id TEXT NOT NULL,
    case_id TEXT NOT NULL,
    target_type TEXT NOT NULL
        CHECK(target_type IN ('REGISTERED_EVIDENCE', 'WORKING_COPY')),
    target_path TEXT NOT NULL,
    expected_sha256 TEXT NOT NULL,
    computed_sha256 TEXT,
    expected_md5 TEXT,
    computed_md5 TEXT,
    result TEXT NOT NULL
        CHECK(result IN ('VERIFIED', 'INTEGRITY MISMATCH', 'FILE MISSING', 'ERROR')),
    verified_by TEXT NOT NULL CHECK(length(trim(verified_by)) > 0),
    notes TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_verification_evidence_id ON verification_history(evidence_id);
CREATE INDEX IF NOT EXISTS idx_verification_case_id ON verification_history(case_id);
CREATE INDEX IF NOT EXISTS idx_verification_result ON verification_history(result);
CREATE INDEX IF NOT EXISTS idx_verification_ts ON verification_history(verified_at DESC, id DESC);

CREATE TRIGGER IF NOT EXISTS trg_verification_no_update
BEFORE UPDATE ON verification_history
BEGIN
    SELECT RAISE(ABORT, 'Verification history records are immutable and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_verification_no_delete
BEFORE DELETE ON verification_history
BEGIN
    SELECT RAISE(ABORT, 'Verification history records are immutable and cannot be deleted.');
END;

-- ---------------------------------------------------------------------------
-- 5. Investigation Notes (Observations, Findings, Limitations)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigation_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    note_id TEXT NOT NULL UNIQUE,
    case_id TEXT NOT NULL,
    evidence_id TEXT,
    author TEXT NOT NULL CHECK(length(trim(author)) > 0),
    category TEXT NOT NULL
        CHECK(category IN ('Observation', 'Finding', 'Limitation', 'Action', 'Working Copy Exam')),
    title TEXT NOT NULL CHECK(length(trim(title)) > 0),
    content TEXT NOT NULL CHECK(length(trim(content)) > 0),
    created_at TEXT NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_notes_case_id ON investigation_notes(case_id);
CREATE INDEX IF NOT EXISTS idx_notes_created_at ON investigation_notes(created_at DESC);

-- ---------------------------------------------------------------------------
-- 6. Audit Logs (Append-Only / Immutable)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id TEXT NOT NULL UNIQUE,
    event_timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    details TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'INFO'
        CHECK(severity IN ('INFO', 'WARNING', 'ALERT'))
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(event_timestamp DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_entity ON audit_logs(entity_type, entity_id);

CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable and cannot be modified.');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_logs
BEGIN
    SELECT RAISE(ABORT, 'Audit logs are immutable and cannot be deleted.');
END;
