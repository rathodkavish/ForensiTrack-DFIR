"""
ForensiTrack PDF Forensic Report Generator
Generates structured, publication-grade PDF investigation reports using ReportLab.
Includes case metadata, evidence inventory, SHA-256/MD5 hashes, verification history,
chain-of-custody records, investigation notes, observations, and mandatory limitations.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable,
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from config import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    EDUCATIONAL_DISCLAIMER,
    HASH_LIMITATION_NOTICE,
    REPORTS_DIR,
)
from modules.audit import record_audit_event
from modules.case_manager import get_case, list_investigation_notes
from modules.custody import list_custody_records
from modules.evidence_manager import list_evidence
from modules.integrity import list_verification_history
from utils.helpers import format_bytes, format_timestamp, utc_now_iso

# Report color palette (crisp, printable forensic slate & navy)
NAVY = colors.HexColor("#0F172A")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748B")
ACCENT = colors.HexColor("#0284C7")
BORDER = colors.HexColor("#CBD5E1")
BG_LIGHT = colors.HexColor("#F8FAFC")
BG_HEADER = colors.HexColor("#1E293B")
GREEN_TEXT = colors.HexColor("#166534")
GREEN_BG = colors.HexColor("#DCFCE7")
RED_TEXT = colors.HexColor("#991B1B")
RED_BG = colors.HexColor("#FEE2E2")
AMBER_TEXT = colors.HexColor("#92400E")
AMBER_BG = colors.HexColor("#FEF3C7")


def _safe(text: Any) -> str:
    """Escape text for ReportLab XML Paragraph parsing."""
    if text is None or str(text).strip() == "":
        return "N/A"
    return escape(str(text)).replace("\n", "<br/>")


def _chunk_hash(hash_val: Optional[str], width: int = 32) -> str:
    """Break long hex hashes cleanly so they wrap inside narrow PDF table cells."""
    if not hash_val:
        return "N/A"
    s = str(hash_val)
    return "<br/>".join(s[i : i + width] for i in range(0, len(s), width))


def _status_color_pair(status: str):
    """Return (text_color, bg_color) for integrity statuses."""
    s = (status or "").upper()
    if s == "VERIFIED":
        return GREEN_TEXT, GREEN_BG
    if s in ("INTEGRITY MISMATCH", "FILE MISSING", "ERROR"):
        return RED_TEXT, RED_BG
    return AMBER_TEXT, AMBER_BG


def _build_styles():
    base = getSampleStyleSheet()
    return {
        "brand": ParagraphStyle(
            "Brand",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=20,
            leading=24,
            textColor=colors.white,
            spaceAfter=2,
        ),
        "brand_sub": ParagraphStyle(
            "BrandSub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=12,
            textColor=colors.HexColor("#BAE6FD"),
        ),
        "h2": ParagraphStyle(
            "SectionH2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=15,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=5,
        ),
        "h3": ParagraphStyle(
            "SectionH3",
            parent=base["Heading3"],
            fontName="Helvetica-Bold",
            fontSize=9.5,
            leading=12,
            textColor=SLATE,
            spaceBefore=6,
            spaceAfter=3,
        ),
        "body": ParagraphStyle(
            "Body",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=SLATE,
        ),
        "small": ParagraphStyle(
            "Small",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=7.2,
            leading=9.5,
            textColor=SLATE,
        ),
        "mono": ParagraphStyle(
            "Mono",
            parent=base["Normal"],
            fontName="Courier",
            fontSize=6.8,
            leading=9,
            textColor=NAVY,
        ),
        "th": ParagraphStyle(
            "TH",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=7.3,
            leading=9,
            textColor=colors.white,
        ),
        "kpi_label": ParagraphStyle(
            "KPILabel",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=7,
            leading=9,
            textColor=MUTED,
            alignment=1,
        ),
        "kpi_val": ParagraphStyle(
            "KPIVal",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=15,
            leading=18,
            textColor=NAVY,
            alignment=1,
        ),
        "disclaimer": ParagraphStyle(
            "Disclaimer",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=7.5,
            leading=10.5,
            textColor=AMBER_TEXT,
        ),
    }


def _draw_page_chrome(canvas, doc, case_id: str, generated_at: str):
    """Draw consistent running header (pages > 1) and footer on every page."""
    canvas.saveState()
    page_w, page_h = A4

    if doc.page > 1:
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(15 * mm, page_h - 12 * mm, page_w - 15 * mm, page_h - 12 * mm)
        canvas.setFont("Helvetica-Bold", 7.5)
        canvas.setFillColor(NAVY)
        canvas.drawString(15 * mm, page_h - 10 * mm, f"{APP_NAME}  |  Forensic Examination Report")
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawRightString(page_w - 15 * mm, page_h - 10 * mm, f"Case ID: {case_id}")

    # Footer
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(15 * mm, 13 * mm, page_w - 15 * mm, 13 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(
        15 * mm,
        8.5 * mm,
        f"Educational Forensic Tool (Not Court-Validated)  •  Generated: {generated_at}",
    )
    canvas.drawRightString(page_w - 15 * mm, 8.5 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_case_report(
    case_id: str,
    generated_by: str,
    observations: str = "",
    limitations: str = "",
    output_dir: Optional[Path] = None,
    db_path: Optional[Path] = None,
) -> Path:
    """
    Generate a comprehensive PDF forensic report for a given case and write it to reports/.
    Returns the absolute Path of the created PDF file.
    """
    case = get_case(case_id, db_path=db_path)
    if not case:
        raise ValueError(f"Case not found: {case_id}")

    evidence_items = list_evidence(case_id=case_id, db_path=db_path)
    verifications = list_verification_history(case_id=case_id, db_path=db_path)
    custody_records = list_custody_records(case_id=case_id, db_path=db_path)
    notes = list_investigation_notes(case_id=case_id, db_path=db_path)

    reports_root = Path(output_dir) if output_dir is not None else REPORTS_DIR
    reports_root.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
    pdf_path = (reports_root / f"ForensiTrack_Report_{case_id}_{stamp}.pdf").resolve()

    generated_at_iso = utc_now_iso()
    generated_at_display = format_timestamp(generated_at_iso)
    styles = _build_styles()

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=16 * mm,
        bottomMargin=17 * mm,
        title=f"ForensiTrack Forensic Report - {case_id}",
        author=generated_by,
        subject=f"Digital Evidence Integrity & Chain-of-Custody Report ({case_id})",
    )

    content_w = A4[0] - 30 * mm
    story = []

    # --- Header Banner ---
    banner_table = Table(
        [
            [
                Paragraph(f"{APP_NAME}  <font size='10' color='#7DD3FC'>v{APP_VERSION}</font>", styles["brand"]),
                Paragraph(
                    f"<b>CASE ID</b><br/><font size='11' color='#FFFFFF'>{_safe(case_id)}</font><br/>"
                    f"<font size='7.5' color='#94A3B8'>STATUS: {_safe(case['status']).upper()}</font>",
                    ParagraphStyle(
                        "BannerRight",
                        parent=styles["brand_sub"],
                        alignment=2,
                        leading=13,
                    ),
                ),
            ],
            [
                Paragraph(f"{APP_SUBTITLE}  •  Digital Forensics Examination Report", styles["brand_sub"]),
                Paragraph(f"Generated: {generated_at_display}", ParagraphStyle("BR2", parent=styles["brand_sub"], alignment=2, fontSize=7.5)),
            ],
        ],
        colWidths=[content_w * 0.67, content_w * 0.33],
    )
    banner_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LINEBELOW", (0, -1), (-1, -1), 3, ACCENT),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, 0), 12),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                ("TOPPADDING", (0, 1), (-1, 1), 2),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 10),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(banner_table)
    story.append(Spacer(1, 6))

    # --- Educational Disclaimer Callout ---
    disclaimer_tbl = Table(
        [[Paragraph(f"<b>IMPORTANT NOTICE:</b> {_safe(EDUCATIONAL_DISCLAIMER)}", styles["disclaimer"])]],
        colWidths=[content_w],
    )
    disclaimer_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), AMBER_BG),
                ("BOX", (0, 0), (-1, -1), 0.75, colors.HexColor("#F59E0B")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(disclaimer_tbl)
    story.append(Spacer(1, 6))

    # --- Summary KPIs ---
    verified_cnt = sum(1 for e in evidence_items if e["last_verification_status"] == "VERIFIED")
    fail_cnt = sum(
        1
        for e in evidence_items
        if e["last_verification_status"] in ("INTEGRITY MISMATCH", "FILE MISSING")
    )
    mismatch_attempts = sum(
        1 for v in verifications if v["result"] in ("INTEGRITY MISMATCH", "FILE MISSING")
    )

    kpi_table = Table(
        [
            [
                Paragraph("EVIDENCE ITEMS", styles["kpi_label"]),
                Paragraph("VERIFIED ITEMS", styles["kpi_label"]),
                Paragraph("INTEGRITY FAILURES", styles["kpi_label"]),
                Paragraph("CUSTODY EVENTS", styles["kpi_label"]),
                Paragraph("VERIFICATION RUNS", styles["kpi_label"]),
            ],
            [
                Paragraph(str(len(evidence_items)), styles["kpi_val"]),
                Paragraph(
                    f"<font color='#166534'>{verified_cnt}</font>",
                    styles["kpi_val"],
                ),
                Paragraph(
                    f"<font color='#991B1B'>{fail_cnt} ({mismatch_attempts} alerts)</font>"
                    if mismatch_attempts
                    else f"{fail_cnt}",
                    styles["kpi_val"],
                ),
                Paragraph(str(len(custody_records)), styles["kpi_val"]),
                Paragraph(str(len(verifications)), styles["kpi_val"]),
            ],
        ],
        colWidths=[content_w / 5.0] * 5,
    )
    kpi_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), BG_LIGHT),
                ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("TOPPADDING", (0, 0), (-1, 0), 6),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 2),
                ("TOPPADDING", (0, 1), (-1, 1), 2),
                ("BOTTOMPADDING", (0, 1), (-1, 1), 7),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]
        )
    )
    story.append(kpi_table)

    # --- Section 1: Case & Investigator Information ---
    story.append(Paragraph("1. Case & Investigator Information", styles["h2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=5))

    case_rows = [
        [Paragraph("<b>Case ID</b>", styles["small"]), Paragraph(_safe(case["case_id"]), styles["small"]),
         Paragraph("<b>Status</b>", styles["small"]), Paragraph(_safe(case["status"]), styles["small"])],
        [Paragraph("<b>Case Title</b>", styles["small"]), Paragraph(_safe(case["title"]), styles["small"]),
         Paragraph("<b>Created (UTC)</b>", styles["small"]), Paragraph(_safe(format_timestamp(case["created_at"])), styles["small"])],
        [Paragraph("<b>Lead Investigator</b>", styles["small"]), Paragraph(_safe(case["lead_investigator"]), styles["small"]),
         Paragraph("<b>Agency / Unit</b>", styles["small"]), Paragraph(_safe(case["agency_unit"] or "N/A"), styles["small"])],
        [Paragraph("<b>Report Prepared By</b>", styles["small"]), Paragraph(_safe(generated_by), styles["small"]),
         Paragraph("<b>Last Updated</b>", styles["small"]), Paragraph(_safe(format_timestamp(case["updated_at"])), styles["small"])],
        [Paragraph("<b>Case Description</b>", styles["small"]), Paragraph(_safe(case["description"]), styles["small"]), "", ""],
    ]
    case_tbl = Table(
        case_rows,
        colWidths=[content_w * 0.19, content_w * 0.31, content_w * 0.19, content_w * 0.31],
    )
    case_tbl.setStyle(
        TableStyle(
            [
                ("SPAN", (1, 4), (3, 4)),
                ("BACKGROUND", (0, 0), (0, -1), BG_LIGHT),
                ("BACKGROUND", (2, 0), (2, 3), BG_LIGHT),
                ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    story.append(case_tbl)

    # --- Section 2: Registered Evidence Inventory & Cryptographic Hashes ---
    story.append(Paragraph("2. Registered Evidence Inventory & Hashes", styles["h2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=5))

    if not evidence_items:
        story.append(Paragraph("No evidence items are currently registered under this case.", styles["body"]))
    else:
        for ev in evidence_items:
            t_col, b_col = _status_color_pair(ev["last_verification_status"])
            ev_block = Table(
                [
                    [
                        Paragraph(f"<b>{_safe(ev['evidence_id'])}</b>  —  {_safe(ev['original_filename'])}", styles["th"]),
                        Paragraph(
                            f"<b>{_safe(ev['last_verification_status'])}</b>",
                            ParagraphStyle("StBadge", parent=styles["th"], textColor=t_col, alignment=2),
                        ),
                    ],
                    [
                        Paragraph(
                            f"<b>Description:</b> {_safe(ev['description'])}<br/>"
                            f"<b>Source:</b> {_safe(ev['source'])}  |  "
                            f"<b>Investigator:</b> {_safe(ev['investigator_name'])}  |  "
                            f"<b>Current Custodian:</b> {_safe(ev['current_custodian'])}<br/>"
                            f"<b>Size:</b> {_safe(format_bytes(ev['file_size_bytes']))}  |  "
                            f"<b>Extension:</b> {_safe(ev['file_extension'])}  |  "
                            f"<b>Storage Mode:</b> {_safe(ev['storage_mode'])}  |  "
                            f"<b>Read-Only:</b> {'Yes' if ev['is_read_only'] else 'No'}<br/>"
                            f"<b>Acquired:</b> {_safe(format_timestamp(ev['acquired_at']))}  |  "
                            f"<b>Registered:</b> {_safe(format_timestamp(ev['registered_at']))}",
                            styles["small"],
                        ),
                        "",
                    ],
                    [
                        Paragraph(
                            f"<b>Baseline SHA-256:</b><br/>"
                            f"<font face='Courier' size='6.8'>{_safe(ev['sha256_hash'])}</font><br/>"
                            f"<b>Baseline MD5 (Legacy Compatibility):</b> "
                            f"<font face='Courier' size='6.8'>{_safe(ev['md5_hash'] or 'Not computed')}</font>",
                            styles["small"],
                        ),
                        "",
                    ],
                ],
                colWidths=[content_w * 0.72, content_w * 0.28],
            )
            ev_block.setStyle(
                TableStyle(
                    [
                        ("SPAN", (0, 1), (1, 1)),
                        ("SPAN", (0, 2), (1, 2)),
                        ("BACKGROUND", (0, 0), (0, 0), BG_HEADER),
                        ("BACKGROUND", (1, 0), (1, 0), b_col),
                        ("BACKGROUND", (0, 1), (-1, 1), colors.white),
                        ("BACKGROUND", (0, 2), (-1, 2), BG_LIGHT),
                        ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
                        ("LINEBELOW", (0, 0), (-1, 0), 0.5, BORDER),
                        ("LINEBELOW", (0, 1), (-1, 1), 0.5, BORDER),
                        ("LEFTPADDING", (0, 0), (-1, -1), 7),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                        ("TOPPADDING", (0, 0), (-1, -1), 4),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ]
                )
            )
            story.append(KeepTogether([ev_block, Spacer(1, 6)]))

    # --- Section 3: Integrity Verification History ---
    story.append(Paragraph("3. Integrity Verification History", styles["h2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=5))

    if not verifications:
        story.append(Paragraph("No integrity verification attempts have been recorded yet.", styles["body"]))
    else:
        ver_data = [
            [
                Paragraph("Verification ID", styles["th"]),
                Paragraph("Evidence / Target", styles["th"]),
                Paragraph("Timestamp (UTC)", styles["th"]),
                Paragraph("Computed SHA-256", styles["th"]),
                Paragraph("Result", styles["th"]),
                Paragraph("Verifier", styles["th"]),
            ]
        ]
        row_styles = [
            ("BACKGROUND", (0, 0), (-1, 0), BG_HEADER),
            ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ]
        for idx, v in enumerate(verifications, start=1):
            t_col, b_col = _status_color_pair(v["result"])
            ver_data.append(
                [
                    Paragraph(_safe(v["verification_id"]), styles["small"]),
                    Paragraph(
                        f"<b>{_safe(v['evidence_id'])}</b><br/>{_safe(v['target_type'])}<br/>"
                        f"<font color='#64748B'>{_safe(Path(v['target_path']).name)}</font>",
                        styles["small"],
                    ),
                    Paragraph(_safe(format_timestamp(v["verified_at"])), styles["small"]),
                    Paragraph(_chunk_hash(v["computed_sha256"], width=32), styles["mono"]),
                    Paragraph(f"<b>{_safe(v['result'])}</b>", ParagraphStyle("VR", parent=styles["small"], textColor=t_col)),
                    Paragraph(_safe(v["verified_by"]), styles["small"]),
                ]
            )
            if idx % 2 == 0:
                row_styles.append(("BACKGROUND", (0, idx), (3, idx), BG_LIGHT))
                row_styles.append(("BACKGROUND", (5, idx), (5, idx), BG_LIGHT))
            row_styles.append(("BACKGROUND", (4, idx), (4, idx), b_col))

        ver_tbl = Table(
            ver_data,
            colWidths=[
                content_w * 0.14,
                content_w * 0.19,
                content_w * 0.15,
                content_w * 0.27,
                content_w * 0.13,
                content_w * 0.12,
            ],
            repeatRows=1,
        )
        ver_tbl.setStyle(TableStyle(row_styles))
        story.append(ver_tbl)

    # --- Section 4: Chronological Chain of Custody ---
    story.append(Paragraph("4. Chronological Chain-of-Custody Ledger", styles["h2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=5))

    if not custody_records:
        story.append(Paragraph("No chain-of-custody records exist for this case.", styles["body"]))
    else:
        coc_data = [
            [
                Paragraph("Record ID / Event", styles["th"]),
                Paragraph("Evidence", styles["th"]),
                Paragraph("Date / Time (UTC)", styles["th"]),
                Paragraph("From -> To Custodian", styles["th"]),
                Paragraph("Reason / Location / Notes", styles["th"]),
                Paragraph("Recorded By", styles["th"]),
            ]
        ]
        coc_styles = [
            ("BACKGROUND", (0, 0), (-1, 0), BG_HEADER),
            ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3.5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
        ]
        for idx, rec in enumerate(custody_records, start=1):
            coc_data.append(
                [
                    Paragraph(f"<b>{_safe(rec['record_id'])}</b><br/>{_safe(rec['event_type'])}", styles["small"]),
                    Paragraph(f"{_safe(rec['evidence_id'])}<br/><font color='#64748B'>{_safe(rec['original_filename'])}</font>", styles["small"]),
                    Paragraph(_safe(format_timestamp(rec["event_timestamp"])), styles["small"]),
                    Paragraph(
                        f"<b>From:</b> {_safe(rec['previous_custodian'])}<br/>"
                        f"<b>To:</b> {_safe(rec['new_custodian'])}",
                        styles["small"],
                    ),
                    Paragraph(
                        f"<b>Reason:</b> {_safe(rec['transfer_reason'])}"
                        + (f"<br/><b>Location:</b> {_safe(rec['location'])}" if rec.get("location") else "")
                        + (f"<br/><b>Notes:</b> {_safe(rec['notes'])}" if rec.get("notes") else ""),
                        styles["small"],
                    ),
                    Paragraph(_safe(rec["recorded_by"]), styles["small"]),
                ]
            )
            if idx % 2 == 0:
                coc_styles.append(("BACKGROUND", (0, idx), (-1, idx), BG_LIGHT))

        coc_tbl = Table(
            coc_data,
            colWidths=[
                content_w * 0.14,
                content_w * 0.14,
                content_w * 0.14,
                content_w * 0.20,
                content_w * 0.26,
                content_w * 0.12,
            ],
            repeatRows=1,
        )
        coc_tbl.setStyle(TableStyle(coc_styles))
        story.append(coc_tbl)

    # --- Section 5: Investigation Notes, Observations & Limitations ---
    story.append(Paragraph("5. Observations, Notes & Forensic Limitations", styles["h2"]))
    story.append(HRFlowable(width="100%", thickness=1, color=ACCENT, spaceAfter=5))

    if observations.strip():
        story.append(Paragraph("Examiner Summary Observations", styles["h3"]))
        story.append(Paragraph(_safe(observations.strip()), styles["body"]))
        story.append(Spacer(1, 4))

    if notes:
        story.append(Paragraph("Recorded Case Notes", styles["h3"]))
        note_rows = [
            [
                Paragraph("Note ID / Category", styles["th"]),
                Paragraph("Title & Content", styles["th"]),
                Paragraph("Author / Timestamp", styles["th"]),
            ]
        ]
        for n in notes:
            ev_ref = f" [{_safe(n['evidence_id'])}]" if n.get("evidence_id") else ""
            note_rows.append(
                [
                    Paragraph(f"<b>{_safe(n['note_id'])}</b><br/>{_safe(n['category'])}{ev_ref}", styles["small"]),
                    Paragraph(f"<b>{_safe(n['title'])}</b><br/>{_safe(n['content'])}", styles["small"]),
                    Paragraph(f"{_safe(n['author'])}<br/>{_safe(format_timestamp(n['created_at']))}", styles["small"]),
                ]
            )
        note_tbl = Table(
            note_rows,
            colWidths=[content_w * 0.19, content_w * 0.60, content_w * 0.21],
            repeatRows=1,
        )
        note_tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), BG_HEADER),
                    ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
                    ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 5),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 5),
                    ("TOPPADDING", (0, 0), (-1, -1), 3.5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3.5),
                ]
            )
        )
        story.append(note_tbl)
        story.append(Spacer(1, 4))

    story.append(Paragraph("Methodological & Cryptographic Limitations", styles["h3"]))
    limitation_text = f"• {HASH_LIMITATION_NOTICE}<br/>• {EDUCATIONAL_DISCLAIMER}"
    if limitations.strip():
        limitation_text += f"<br/>• <b>Case-Specific Limitations:</b> {_safe(limitations.strip())}"
    story.append(Paragraph(limitation_text, styles["body"]))

    story.append(Spacer(1, 14))
    sig_table = Table(
        [
            [
                Paragraph("<b>Investigator / Examiner Signature</b><br/><br/>_______________________________", styles["small"]),
                Paragraph("<b>Reviewer / Supervisor Signature</b><br/><br/>_______________________________", styles["small"]),
                Paragraph(f"<b>Date Issued (UTC)</b><br/><br/>{_safe(generated_at_display)}", styles["small"]),
            ]
        ],
        colWidths=[content_w / 3.0] * 3,
    )
    sig_table.setStyle(
        TableStyle(
            [
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("BOX", (0, 0), (-1, -1), 0.5, BORDER),
                ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("BACKGROUND", (0, 0), (-1, -1), BG_LIGHT),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(KeepTogether([sig_table]))

    doc.build(
        story,
        onFirstPage=lambda c, d: _draw_page_chrome(c, d, case_id, generated_at_display),
        onLaterPages=lambda c, d: _draw_page_chrome(c, d, case_id, generated_at_display),
    )

    record_audit_event(
        actor=generated_by,
        action="REPORT_GENERATED",
        entity_type="CASE",
        entity_id=case_id,
        details=f"Generated PDF forensic report '{pdf_path.name}'.",
        severity="INFO",
        db_path=db_path,
    )
    return pdf_path


def list_generated_reports(output_dir: Optional[Path] = None) -> list[dict[str, Any]]:
    """List previously generated PDF reports newest-first."""
    reports_root = Path(output_dir) if output_dir is not None else REPORTS_DIR
    if not reports_root.exists():
        return []
    items = []
    for pdf in sorted(reports_root.glob("*.pdf"), key=lambda p: p.stat().st_mtime, reverse=True):
        stat_info = pdf.stat()
        items.append(
            {
                "filename": pdf.name,
                "path": str(pdf),
                "size_bytes": stat_info.st_size,
                "modified_at": datetime.fromtimestamp(stat_info.st_mtime, tz=timezone.utc).isoformat(timespec="seconds"),
            }
        )
    return items
