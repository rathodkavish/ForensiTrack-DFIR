"""
ForensiTrack Automated End-to-End Test Suite
Uses Python standard-library unittest so no extra dependencies are required.

Covers all 8 required verification scenarios:
1. Create a forensic case.
2. Register a sample evidence file.
3. Calculate and store its SHA-256 (and optional MD5) hash.
4. Verify the evidence without modifying it.
5. Modify a separate working copy and demonstrate an integrity mismatch.
6. Record an evidence transfer (and verify immutability triggers).
7. Generate a PDF forensic report.
8. Confirm database records persist across fresh reconnections (simulated restart).
"""

from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
import stat
import tempfile
import unittest
from pathlib import Path

from database.db import check_database_health, db_session, init_db
from modules.audit import list_audit_logs
from modules.case_manager import (
    add_investigation_note,
    create_case,
    get_case,
    get_dashboard_metrics,
    list_cases,
    update_case_status,
)
from modules.custody import list_custody_records, record_custody_event
from modules.evidence_manager import (
    create_working_copy,
    get_evidence,
    list_evidence,
    register_evidence_from_bytes,
    register_evidence_from_path,
)
from modules.hashing import calculate_hashes_from_file
from modules.integrity import (
    list_verification_history,
    verify_registered_evidence,
    verify_working_copy_bytes,
    verify_working_copy_path,
)
from modules.reporting import generate_case_report
from utils.validators import ValidationError


class ForensiTrackEndToEndTests(unittest.TestCase):
    """Comprehensive end-to-end test suite using isolated temp storage and DB."""

    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp(prefix="forensitrack_test_"))
        self.db_path = self.tmpdir / "test_forensitrack.db"
        self.storage_dir = self.tmpdir / "evidence_storage"
        self.working_dir = self.tmpdir / "working_copies"
        self.reports_dir = self.tmpdir / "reports"
        self.sample_file = self.tmpdir / "sample_auth_log.txt"
        self.sample_content = (
            b"2026-12-19T06:12:04Z INFO auth-service user=j.doe event=LOGIN_SUCCESS\n"
            b"2026-12-19T06:15:33Z WARN auth-service user=admin event=LOGIN_FAILURE\n"
        )
        self.sample_file.write_bytes(self.sample_content)
        init_db(self.db_path)

    def tearDown(self) -> None:
        # Clear read-only attributes on temp files so Windows cleanup succeeds
        for root, _, files in os.walk(self.tmpdir):
            for name in files:
                fpath = Path(root) / name
                try:
                    os.chmod(fpath, stat.S_IWRITE | stat.S_IREAD)
                except OSError:
                    pass
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_full_forensic_workflow_scenarios_1_to_8(self) -> None:
        # --- Scenario 1: Create a forensic case ---
        case = create_case(
            title="Unauthorized Admin Login Investigation",
            description="Educational test case investigating simulated failed admin logins.",
            lead_investigator="Det. Alex Mercer",
            agency_unit="Academic Cyber Lab",
            status="Open",
            db_path=self.db_path,
        )
        self.assertTrue(case["case_id"].startswith("FT-CASE-"))
        self.assertEqual(case["status"], "Open")

        updated_case = update_case_status(
            case["case_id"],
            "Under Investigation",
            actor="Det. Alex Mercer",
            reason="Sample evidence queued for preservation",
            db_path=self.db_path,
        )
        self.assertEqual(updated_case["status"], "Under Investigation")

        # --- Scenario 2 & 3: Register sample evidence & calculate/store SHA-256 ---
        expected_sha256 = hashlib.sha256(self.sample_content).hexdigest()
        expected_md5 = hashlib.md5(self.sample_content).hexdigest()

        ev = register_evidence_from_path(
            case_id=case["case_id"],
            file_path=self.sample_file,
            description="Simulated authentication log exported from LAB-WS-04.",
            source="LAB-WS-04 /var/log/auth.log (simulated)",
            investigator_name="Det. Alex Mercer",
            include_md5=True,
            preserve_copy=True,
            storage_dir=self.storage_dir,
            db_path=self.db_path,
        )
        self.assertTrue(ev["evidence_id"].startswith("FT-EVD-"))
        self.assertEqual(ev["sha256_hash"], expected_sha256)
        self.assertEqual(ev["md5_hash"], expected_md5)
        self.assertEqual(ev["file_size_bytes"], len(self.sample_content))
        self.assertEqual(ev["is_read_only"], 1)
        self.assertTrue(Path(ev["stored_path"]).exists())

        # Original source file remains unmodified
        self.assertEqual(self.sample_file.read_bytes(), self.sample_content)

        # --- Scenario 4: Verify evidence without modifying it ---
        ver_ok = verify_registered_evidence(
            ev["evidence_id"],
            verified_by="Det. Alex Mercer",
            notes="Initial post-preservation verification.",
            db_path=self.db_path,
        )
        self.assertEqual(ver_ok["result"], "VERIFIED")
        self.assertEqual(ver_ok["computed_sha256"], expected_sha256)
        self.assertEqual(
            calculate_hashes_from_file(ev["stored_path"])["sha256"],
            expected_sha256,
        )

        # --- Scenario 5: Modify a separate working copy & demonstrate INTEGRITY MISMATCH ---
        wc = create_working_copy(
            ev["evidence_id"],
            examiner_name="Analyst Priya Nair",
            purpose="Simulated tamper detection exercise",
            working_dir=self.working_dir,
            db_path=self.db_path,
        )
        wc_path = Path(wc["working_copy_path"])
        self.assertTrue(wc_path.exists())
        self.assertEqual(wc["sha256"], expected_sha256)

        # Confirm unmodified working copy verifies cleanly
        wc_ok = verify_working_copy_path(
            ev["evidence_id"],
            wc_path,
            verified_by="Analyst Priya Nair",
            notes="Pre-modification working copy check.",
            db_path=self.db_path,
        )
        self.assertEqual(wc_ok["result"], "VERIFIED")

        # Tamper ONLY with the separate working copy (never the preserved original)
        with wc_path.open("ab") as fh:
            fh.write(b"\n# Simulated unauthorized alteration on working copy\n")

        wc_mismatch = verify_working_copy_path(
            ev["evidence_id"],
            wc_path,
            verified_by="Analyst Priya Nair",
            notes="Post-alteration working copy check.",
            db_path=self.db_path,
        )
        self.assertEqual(wc_mismatch["result"], "INTEGRITY MISMATCH")
        self.assertNotEqual(wc_mismatch["computed_sha256"], expected_sha256)

        # Verify preserved evidence is STILL untouched and VERIFIED
        ev_after = get_evidence(ev["evidence_id"], db_path=self.db_path)
        self.assertEqual(ev_after["last_verification_status"], "VERIFIED")
        ver_still_ok = verify_registered_evidence(
            ev["evidence_id"],
            verified_by="Det. Alex Mercer",
            notes="Confirm original preserved copy unaffected by working copy test.",
            db_path=self.db_path,
        )
        self.assertEqual(ver_still_ok["result"], "VERIFIED")

        # --- Scenario 6: Record an evidence transfer & verify chronological CoC ---
        coc_tx = record_custody_event(
            evidence_id=ev["evidence_id"],
            event_type="TRANSFER",
            new_custodian="Lab Specialist Jordan Lee",
            transfer_reason="Transferred for secondary log review",
            recorded_by="Det. Alex Mercer",
            location="Secure Lab Vault B-12",
            notes="Seal intact prior to handoff.",
            db_path=self.db_path,
        )
        self.assertEqual(coc_tx["previous_custodian"], "Det. Alex Mercer")
        self.assertEqual(coc_tx["new_custodian"], "Lab Specialist Jordan Lee")

        ev_cust = get_evidence(ev["evidence_id"], db_path=self.db_path)
        self.assertEqual(ev_cust["current_custodian"], "Lab Specialist Jordan Lee")

        coc_list = list_custody_records(evidence_id=ev["evidence_id"], db_path=self.db_path)
        # Expect: COLLECTION -> EXAMINATION_COPY -> TRANSFER
        self.assertEqual(
            [r["event_type"] for r in coc_list],
            ["COLLECTION", "EXAMINATION_COPY", "TRANSFER"],
        )

        # Add an investigation note
        note = add_investigation_note(
            case_id=case["case_id"],
            evidence_id=ev["evidence_id"],
            author="Analyst Priya Nair",
            category="Finding",
            title="Repeated failed admin authentication",
            content="Three consecutive failed login events detected in simulated log.",
            db_path=self.db_path,
        )
        self.assertTrue(note["note_id"].startswith("FT-NOTE-"))

        # --- Scenario 7: Generate a PDF forensic report ---
        pdf_path = generate_case_report(
            case_id=case["case_id"],
            generated_by="Det. Alex Mercer",
            observations="Original preserved evidence remained verified. Tampering isolated to working copy.",
            limitations="Browser upload timestamps were not applicable; sample data is simulated.",
            output_dir=self.reports_dir,
            db_path=self.db_path,
        )
        self.assertTrue(pdf_path.exists())
        self.assertGreater(pdf_path.stat().st_size, 2000)
        self.assertTrue(pdf_path.read_bytes().startswith(b"%PDF-"))

        # --- Scenario 8: Simulate application restart & confirm persistence ---
        init_db(self.db_path)  # Re-init is idempotent
        persisted_case = get_case(case["case_id"], db_path=self.db_path)
        self.assertIsNotNone(persisted_case)
        self.assertEqual(persisted_case["status"], "Under Investigation")
        self.assertEqual(len(list_cases(db_path=self.db_path)), 1)
        self.assertEqual(len(list_evidence(db_path=self.db_path)), 1)
        self.assertEqual(len(list_custody_records(db_path=self.db_path)), 3)
        self.assertEqual(len(list_verification_history(db_path=self.db_path)), 4)

        metrics = get_dashboard_metrics(db_path=self.db_path)
        self.assertEqual(metrics["total_cases"], 1)
        self.assertEqual(metrics["total_evidence"], 1)
        self.assertEqual(metrics["verified_evidence"], 1)
        self.assertEqual(metrics["mismatch_events"], 1)

        health = check_database_health(self.db_path)
        self.assertTrue(health["ok"])
        self.assertEqual(health["fk_violations"], 0)
        self.assertGreater(len(list_audit_logs(db_path=self.db_path)), 5)

    def test_upload_bytes_registration_and_mismatch_check(self) -> None:
        case = create_case(
            title="Uploaded Artifact Test",
            description="Testing in-memory upload registration and comparison.",
            lead_investigator="Investigator Sam",
            db_path=self.db_path,
        )
        payload = b"evidence-payload-alpha-12345"
        ev = register_evidence_from_bytes(
            case_id=case["case_id"],
            filename="../evil/../../artifact?.txt",
            data=payload,
            description="Sanitized filename upload test.",
            source="Simulated web upload",
            investigator_name="Investigator Sam",
            storage_dir=self.storage_dir,
            db_path=self.db_path,
        )
        # Ensure path traversal characters were sanitized away
        self.assertEqual(ev["original_filename"], "artifact?.txt")
        self.assertNotIn("..", ev["stored_filename"])
        self.assertTrue(Path(ev["stored_path"]).resolve().is_relative_to(self.storage_dir.resolve()))

        bad = verify_working_copy_bytes(
            ev["evidence_id"],
            filename="modified.txt",
            data=b"evidence-payload-TAMPERED-12345",
            verified_by="Investigator Sam",
            db_path=self.db_path,
        )
        self.assertEqual(bad["result"], "INTEGRITY MISMATCH")

    def test_immutability_triggers_block_tampering(self) -> None:
        case = create_case(
            title="Immutability Trigger Test",
            description="Verify SQLite triggers prevent silent modification or deletion.",
            lead_investigator="Investigator Ada",
            db_path=self.db_path,
        )
        ev = register_evidence_from_bytes(
            case_id=case["case_id"],
            filename="log.txt",
            data=b"immutable log entry",
            description="Sample log",
            source="Test Lab",
            investigator_name="Investigator Ada",
            storage_dir=self.storage_dir,
            db_path=self.db_path,
        )
        verify_registered_evidence(ev["evidence_id"], "Investigator Ada", db_path=self.db_path)

        with db_session(self.db_path) as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE custody_records SET transfer_reason = 'tampered'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM custody_records")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE verification_history SET result = 'VERIFIED'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM verification_history")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE audit_logs SET details = 'erased'")
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM audit_logs")

    def test_input_validation_and_foreign_keys(self) -> None:
        with self.assertRaises(ValidationError):
            create_case("", "desc", "inv", db_path=self.db_path)
        with self.assertRaises(ValidationError):
            create_case("Title", "desc", "inv", status="InvalidStatus", db_path=self.db_path)
        with self.assertRaises(ValidationError):
            register_evidence_from_bytes(
                case_id="FT-CASE-DOES-NOT-EXIST",
                filename="x.txt",
                data=b"abc",
                description="desc",
                source="src",
                investigator_name="inv",
                storage_dir=self.storage_dir,
                db_path=self.db_path,
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
