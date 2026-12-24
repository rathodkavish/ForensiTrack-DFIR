# ForensiTrack

**Digital Evidence Integrity & Chain-of-Custody Management System**

ForensiTrack is a modular Python digital forensics web application built with **Streamlit**, **SQLite**, **hashlib**, **Pandas**, and **ReportLab**. It is designed for **educational, academic, portfolio, and cybersecurity interview demonstrations**.

> **Educational Disclaimer:** ForensiTrack is **not** a court-validated forensic acquisition or hardware write-blocking suite. Do not rely on it as the sole tool in real-world legal investigations. Always follow applicable legal procedures and use validated forensic equipment for live evidence.
>
> **Cryptographic Hashing Limitation:** SHA-256 verification confirms bit-for-bit consistency relative to the baseline hash recorded at registration. Hashing **alone** does not establish authenticity, provenance, authorship, legality of collection, or absence of alteration prior to acquisition. Optional MD5 hashing is provided strictly for legacy compatibility demonstrations and is not collision-resistant.

---

## Core Capabilities

| Module | Description |
| :--- | :--- |
| **Dashboard** | Executive forensic KPIs (total cases, evidence items, verified items, integrity failures), case status chart, recent verification results, and chronological investigation activity feed. |
| **Case Management** | Create forensic cases with unique IDs (`FT-CASE-YYYY-NNNN`), track status (`Open`, `Under Investigation`, `Closed`), search/filter cases, and record linked observations, findings, and limitations. |
| **Evidence Registration** | Upload files or reference local files (read-only hashing), extract filename/extension/size/MIME/OS timestamps, preserve read-only copies with exclusive file creation (`'xb'`, never overwriting), and create verified writable **working copies** for safe examination. |
| **Evidence Hashing** | Streaming read-only **SHA-256** (primary) and optional **MD5** (legacy compatibility) calculation via Python `hashlib`. |
| **Integrity Verification** | Recalculate hashes for preserved evidence or working copies (uploaded or local path), display `VERIFIED` or `INTEGRITY MISMATCH`, and store every verification attempt immutably. |
| **Chain of Custody** | Append-only chronological custody ledger (`COLLECTION`, `TRANSFER`, `EXAMINATION_COPY`, `STORAGE`, `RETURN`, `ARCHIVE`) capturing previous/new custodian, UTC timestamp, location, reason, notes, and event hash. |
| **Investigation Reports** | Generate downloadable, print-ready **PDF forensic reports** via ReportLab containing case metadata, evidence details, SHA-256/MD5 hashes, verification history, chain-of-custody ledger, notes, signature blocks, and mandatory forensic disclaimers. |
| **Audit Trail & System** | Searchable append-only audit log (`INFO`, `WARNING`, `ALERT`) and live SQLite `PRAGMA integrity_check` / `foreign_key_check` panel. |

---

## Architecture Overview

```mermaid
flowchart LR
    UI["Streamlit Forensic Console (app.py)"]
    CM["case_manager.py"]
    EM["evidence_manager.py"]
    HI["hashing.py & metadata.py"]
    IV["integrity.py"]
    CC["custody.py"]
    RP["reporting.py (ReportLab)"]
    AU["audit.py"]
    DB[("SQLite (WAL + FK + Immutability Triggers)")]
    FS["evidence_storage/ (Read-Only Preserved)"]
    WC["working_copies/ (Isolated Analysis)"]
    PDF["reports/ (Generated PDFs)"]

    UI --> CM & EM & IV & CC & RP & AU
    EM --> HI & CC & AU & FS & WC
    IV --> HI & AU
    CM & EM & IV & CC & AU --> DB
    RP --> DB & PDF
```

---

## Project Structure

```text
Forensic/ (ForensiTrack root)
├── .streamlit/
│   └── config.toml                 # Dark forensic Streamlit theme & upload settings
├── .gitignore
├── app.py                          # Main Streamlit application (7 modules)
├── config.py                       # Paths, enums, limits, and forensic disclaimers
├── requirements.txt                # Minimal dependencies (streamlit, pandas, reportlab)
├── README.md
├── database/
│   ├── __init__.py
│   ├── db.py                       # SQLite connection manager, WAL, init, health checks
│   └── schema.sql                  # 6 tables + FK constraints + immutability triggers
├── modules/
│   ├── __init__.py
│   ├── audit.py                    # Append-only audit logging & queries
│   ├── case_manager.py             # Cases, notes, and dashboard analytics
│   ├── custody.py                  # Append-only chain-of-custody ledger
│   ├── evidence_manager.py         # Preservation copy ingestion & working copy creation
│   ├── hashing.py                  # Streaming SHA-256 & optional MD5 hashing
│   ├── integrity.py                # Verification engine & immutable history
│   ├── metadata.py                 # File metadata & timezone-aware MAC timestamps
│   └── reporting.py                # ReportLab PDF forensic report generator
├── utils/
│   ├── __init__.py
│   ├── helpers.py                  # UTC timestamps, sanitization, formatting, IDs
│   └── validators.py               # Input & upload validation
├── sample_evidence/                # Harmless educational test files
│   ├── sample_auth_log.txt
│   └── sample_network_summary.csv
├── evidence_storage/               # Read-only preserved evidence copies (runtime)
├── working_copies/                 # Isolated writable examination copies (runtime)
├── reports/                        # Generated PDF forensic reports (runtime)
├── data/                           # SQLite database file forensitrack.db (runtime)
└── tests/
    ├── __init__.py
    └── test_forensitrack.py        # Automated unittest suite (all 8 scenarios + security)
```

---

## Database Design (SQLite)

The schema (`database/schema.sql`) enforces `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, check constraints, unique IDs, and **database-level immutability** via `BEFORE UPDATE` and `BEFORE DELETE` triggers on:

- `custody_records`
- `verification_history`
- `audit_logs`

Full table list:
1. `cases` — Case metadata, lead investigator, agency/unit, workflow status, UTC timestamps.
2. `evidence` — Evidence metadata, preserved path, read-only flag, SHA-256/MD5 hashes, custodian, verification status.
3. `custody_records` — Immutable chronological custody events (`COLLECTION`, `TRANSFER`, `EXAMINATION_COPY`, etc.).
4. `verification_history` — Immutable log of every hash verification attempt and result.
5. `investigation_notes` — Case- and evidence-linked observations, findings, limitations, and actions.
6. `audit_logs` — Immutable system-wide audit trail.

---

## Security & Forensic Design Controls

1. **Never modifies original evidence:** Files are opened strictly in read-only binary mode (`"rb"`) for hashing and metadata extraction.
2. **Never overwrites existing evidence:** Preserved copies are written using exclusive creation mode (`"xb"`) under unique `<CASE_ID>/<EVIDENCE_ID>/` paths.
3. **Read-only preservation:** Preserved copies have OS write bits cleared (`S_IWRITE`) immediately after post-copy SHA-256 verification.
4. **Isolated working copies:** Examinations and tamper-detection demos run on separate writable copies in `working_copies/`, with pre- and post-copy SHA-256 checks recorded in the chain of custody.
5. **Timezone-aware timestamps:** All timestamps are stored as explicit UTC ISO-8601 strings (`+00:00`), with local timezone displayed in the sidebar notice.
6. **Input & path validation:** Upload filenames are sanitized against path traversal and Windows-reserved characters; upload size limits are enforced; all SQL queries use parameterized placeholders.
7. **Immutable custody & logs:** Attempting to `UPDATE` or `DELETE` rows in `custody_records`, `verification_history`, or `audit_logs` raises a SQLite `IntegrityError`.

---

## Prerequisites & Installation (Windows 11 PowerShell)

Tested environment:
- **OS:** Windows 11
- **Python:** 3.10.11
- **pip:** 23.0.1
- **Git:** 2.49.0.windows.1
- **SQLite:** 3.40.1 (bundled with Python)
- **Packages:** `streamlit 1.58.0`, `pandas 2.3.3`, `reportlab 5.1.0`

Install dependencies (if setting up in a fresh environment or virtual environment):

```powershell
Set-Location e:\Forensic
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If using the system Python environment where Streamlit, Pandas, and ReportLab are already installed:

```powershell
Set-Location e:\Forensic
python -m pip install -r requirements.txt
```

---

## Running ForensiTrack

Launch the Streamlit application from PowerShell:

```powershell
Set-Location e:\Forensic
python -m streamlit run app.py
```

Expected output:
```text
You can now view your Streamlit app in your browser.

Local URL: http://localhost:8501
```

Stop the server anytime with `Ctrl + C`. Re-running the command persists all cases, evidence records, hashes, verification history, custody events, notes, and audit logs in `data\forensitrack.db`.

---

## Running Automated Tests

Run the built-in `unittest` suite (no extra packages needed):

```powershell
Set-Location e:\Forensic
python -m unittest discover -s tests -p "test_*.py" -v
```

Expected output:
```text
test_full_forensic_workflow_scenarios_1_to_8 (test_forensitrack.ForensiTrackEndToEndTests) ... ok
test_immutability_triggers_block_tampering (test_forensitrack.ForensiTrackEndToEndTests) ... ok
test_input_validation_and_foreign_keys (test_forensitrack.ForensiTrackEndToEndTests) ... ok
test_upload_bytes_registration_and_mismatch_check (test_forensitrack.ForensiTrackEndToEndTests) ... ok

----------------------------------------------------------------------
Ran 4 tests in 0.75s

OK
```

---

## Sample Forensic Investigation Walkthrough

Use the harmless educational files included in `sample_evidence/`:

1. **Create a Case**
   - Navigate to **Case Management → Create New Case**.
   - Title: `Simulated Brute-Force Login Investigation`
   - Lead Investigator: `Det. Alex Mercer`
   - Status: `Open`
   - Click **Create Forensic Case** (assigns `FT-CASE-2026-0001`).

2. **Register & Hash Sample Evidence**
   - Navigate to **Evidence Registration → Register Evidence**.
   - Select **Select Local File Path (Read-Only Hashing)** and pick `sample_evidence\sample_auth_log.txt`.
   - Keep **Preserve a separate read-only copy in evidence_storage/** checked.
   - Enter source (`LAB-WS-04 (simulated)`), description, and investigator name.
   - Click **Register & Hash Evidence**. Record the baseline **SHA-256** and **MD5** digests.

3. **Verify Preserved Evidence (Clean Check)**
   - Navigate to **Integrity Verification → Run Verification**.
   - Select **Registered Preserved Evidence (Read-Only Check)** and click **Verify Integrity Now**.
   - Result displays **✔ VERIFIED** with matching baseline and computed SHA-256 digests.

4. **Demonstrate Tamper Detection on a Working Copy**
   - Go to **Evidence Registration → Create Working Copy** and create a writable copy (logged automatically as `EXAMINATION_COPY` in Chain of Custody).
   - Open the working copy path in Notepad or append a line via PowerShell:
     ```powershell
     Add-Content -Path "<working_copy_path>" -Value "# Simulated alteration"
     ```
   - Return to **Integrity Verification → Run Verification**, pick **Working Copy — Local File Path**, select the modified working copy, and verify.
   - Result displays **✖ INTEGRITY MISMATCH**, while the original preserved evidence remains untouched and `VERIFIED`.

5. **Record a Chain-of-Custody Transfer**
   - Navigate to **Chain of Custody → Record Custody Event / Transfer**.
   - Event Type: `TRANSFER`, New Custodian: `Specialist Jordan Lee`, Location: `Secure Vault B-12`, Reason: `Secondary forensic review`.
   - Click **Append Custody Record**. Inspect the chronological ledger showing `COLLECTION → EXAMINATION_COPY → TRANSFER`.

6. **Generate a PDF Forensic Report**
   - Navigate to **Investigation Reports**.
   - Select the case, enter examiner observations and limitations, and click **Generate PDF Forensic Report**.
   - Download the generated PDF directly or find it in `reports\`.

7. **Verify Persistence Across Restart**
   - Stop Streamlit (`Ctrl + C`) and relaunch `python -m streamlit run app.py`.
   - All cases, evidence hashes, verification attempts, custody events, notes, and audit logs persist intact in SQLite.

---

## Known Limitations

- **Not court-validated:** Does not perform physical disk imaging, live RAM capture, or hardware write-blocking.
- **Browser upload MAC timestamps:** Browsers do not expose original filesystem creation/modified/accessed timestamps on uploaded files, so those fields are explicitly stored as `N/A` rather than fabricated. Use the local file path mode to extract OS-reported MAC timestamps.
- **Hashing scope:** Hashing confirms consistency against a recorded baseline digest, not authenticity prior to acquisition.
- **Single-user local deployment:** Designed for local educational/portfolio use; does not include multi-user RBAC authentication, LDAP/SSO, or cryptographic digital signatures (e.g., PKI signing of PDF reports or hash-chained Merkle audit logs).

---

## Future Advanced Phase (Planned Modular Extensions)

- Windows Event Log (`.evtx`) Analysis
- Browser Artefact Analysis (Chrome/Edge/Firefox SQLite histories & downloads)
- File Signature / Magic-Byte Mismatch Analysis
- Forensic Timeline Reconstruction
- Integrated Read-Only Hex Viewer
- File Carving
- Evidence Relationship Mapping
- Advanced Investigation Analytics
