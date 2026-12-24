"""
ForensiTrack — Digital Evidence Integrity & Chain-of-Custody Management System
Educational, academic, and portfolio demonstration application.
"""

from __future__ import annotations

import html
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

from config import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    CASE_STATUSES,
    CUSTODY_EVENT_TYPES,
    EDUCATIONAL_DISCLAIMER,
    HASH_LIMITATION_NOTICE,
    NOTE_CATEGORIES,
    SAMPLE_EVIDENCE_DIR,
    WORKING_COPIES_DIR,
    ensure_directories,
)
from database.db import check_database_health, init_db
from modules.audit import list_audit_logs
from modules.case_manager import (
    add_investigation_note,
    create_case,
    get_case,
    get_dashboard_metrics,
    list_cases,
    list_investigation_notes,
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
from modules.integrity import (
    list_verification_history,
    verify_registered_evidence,
    verify_working_copy_bytes,
    verify_working_copy_path,
)
from modules.reporting import generate_case_report, list_generated_reports
from utils.helpers import (
    combine_date_time_tz,
    format_bytes,
    format_timestamp,
    get_system_tz_label,
    short_hash,
)
from utils.validators import ValidationError

# ---------------------------------------------------------------------------
# Bootstrap
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title=f"{APP_NAME} — Digital Forensics Console",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

ensure_directories()
init_db()

# ---------------------------------------------------------------------------
# Dark Forensic UI Theme & CSS
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

    :root {
        --ft-bg: #0B1120;
        --ft-surface: #111A2E;
        --ft-surface-alt: #16223B;
        --ft-border: #1F3050;
        --ft-text: #E2E8F0;
        --ft-muted: #94A3B8;
        --ft-accent: #38BDF8;
        --ft-verified: #10B981;
        --ft-danger: #EF4444;
        --ft-warn: #F59E0B;
    }

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    }

    .stApp {
        background: radial-gradient(circle at top right, #10203A 0%, #0B1120 45%, #070C17 100%);
        color: var(--ft-text);
    }

    .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2.5rem;
        max-width: 1380px;
    }

    /* Sidebar styling */
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0D1526 0%, #080E1A 100%);
        border-right: 1px solid var(--ft-border);
    }

    /* Header brand bar */
    .ft-hero {
        background: linear-gradient(135deg, #111C33 0%, #0E172A 100%);
        border: 1px solid var(--ft-border);
        border-left: 4px solid var(--ft-accent);
        border-radius: 12px;
        padding: 1.15rem 1.4rem;
        margin-bottom: 1.15rem;
        box-shadow: 0 8px 28px rgba(0, 0, 0, 0.25);
    }
    .ft-hero-title {
        font-size: 1.5rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: #F8FAFC;
        margin: 0;
    }
    .ft-hero-sub {
        font-size: 0.88rem;
        color: var(--ft-muted);
        margin-top: 0.22rem;
    }

    /* Sidebar brand */
    .ft-brand {
        display: flex;
        align-items: center;
        gap: 0.65rem;
        padding: 0.4rem 0.2rem 0.9rem 0.2rem;
        border-bottom: 1px solid var(--ft-border);
        margin-bottom: 0.9rem;
    }
    .ft-brand-icon {
        width: 36px;
        height: 36px;
        border-radius: 9px;
        background: linear-gradient(135deg, #0284C7, #38BDF8);
        color: #041221;
        font-weight: 800;
        font-size: 1rem;
        display: flex;
        align-items: center;
        justify-content: center;
        box-shadow: 0 0 18px rgba(56, 189, 248, 0.3);
    }
    .ft-brand-name {
        font-weight: 700;
        font-size: 1.08rem;
        color: #F8FAFC;
        line-height: 1.1;
    }
    .ft-brand-tag {
        font-size: 0.7rem;
        color: #7DD3FC;
        letter-spacing: 0.04em;
        text-transform: uppercase;
    }

    /* KPI cards */
    .ft-kpi-grid {
        display: grid;
        grid-template-columns: repeat(4, minmax(0, 1fr));
        gap: 0.95rem;
        margin-bottom: 1.2rem;
    }
    @media (max-width: 980px) {
        .ft-kpi-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }
    .ft-kpi {
        background: var(--ft-surface);
        border: 1px solid var(--ft-border);
        border-radius: 12px;
        padding: 1.05rem 1.15rem;
        position: relative;
        overflow: hidden;
    }
    .ft-kpi::before {
        content: "";
        position: absolute;
        top: 0; left: 0; right: 0;
        height: 3px;
        background: var(--kpi-accent, var(--ft-accent));
    }
    .ft-kpi-label {
        font-size: 0.72rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: var(--ft-muted);
    }
    .ft-kpi-value {
        font-size: 1.9rem;
        font-weight: 700;
        color: #F8FAFC;
        margin: 0.25rem 0 0.15rem 0;
        line-height: 1.1;
        font-family: 'JetBrains Mono', monospace;
    }
    .ft-kpi-foot {
        font-size: 0.75rem;
        color: var(--ft-muted);
    }

    /* Surface cards */
    .ft-card {
        background: var(--ft-surface);
        border: 1px solid var(--ft-border);
        border-radius: 12px;
        padding: 1rem 1.2rem;
        margin-bottom: 0.9rem;
    }
    .ft-card-title {
        font-size: 0.95rem;
        font-weight: 600;
        color: #F1F5F9;
        margin-bottom: 0.65rem;
    }

    /* Monospace hash box */
    .ft-hash {
        font-family: 'JetBrains Mono', Consolas, monospace;
        font-size: 0.78rem;
        background: #070C17;
        border: 1px solid #24385D;
        border-radius: 8px;
        padding: 0.55rem 0.75rem;
        color: #7DD3FC;
        word-break: break-all;
        margin: 0.25rem 0 0.55rem 0;
    }

    /* Status badges */
    .ft-badge {
        display: inline-block;
        padding: 0.2rem 0.58rem;
        border-radius: 999px;
        font-size: 0.7rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        white-space: nowrap;
    }
    .ft-badge-ok { background: rgba(16,185,129,0.16); color: #34D399; border: 1px solid rgba(16,185,129,0.4); }
    .ft-badge-bad { background: rgba(239,68,68,0.16); color: #F87171; border: 1px solid rgba(239,68,68,0.42); }
    .ft-badge-warn { background: rgba(245,158,11,0.16); color: #FBBF24; border: 1px solid rgba(245,158,11,0.4); }
    .ft-badge-info { background: rgba(56,189,248,0.14); color: #7DD3FC; border: 1px solid rgba(56,189,248,0.38); }
    .ft-badge-muted { background: rgba(148,163,184,0.14); color: #CBD5E1; border: 1px solid rgba(148,163,184,0.32); }

    /* Verification banners */
    .ft-ver-banner {
        border-radius: 12px;
        padding: 1.05rem 1.25rem;
        margin: 0.85rem 0;
    }
    .ft-ver-ok {
        background: rgba(16, 185, 129, 0.12);
        border: 1px solid #10B981;
        border-left: 6px solid #10B981;
    }
    .ft-ver-bad {
        background: rgba(239, 68, 68, 0.13);
        border: 1px solid #EF4444;
        border-left: 6px solid #EF4444;
    }
    .ft-ver-title {
        font-size: 1.15rem;
        font-weight: 700;
        letter-spacing: 0.02em;
    }

    /* Timeline items */
    .ft-tl-item {
        border-left: 2px solid var(--ft-accent);
        padding: 0.45rem 0 0.75rem 1rem;
        margin-left: 0.55rem;
        position: relative;
    }
    .ft-tl-item::before {
        content: "";
        position: absolute;
        left: -6px;
        top: 0.65rem;
        width: 10px;
        height: 10px;
        border-radius: 50%;
        background: var(--ft-accent);
        box-shadow: 0 0 0 3px #0B1120;
    }
    .ft-tl-meta {
        font-size: 0.74rem;
        color: var(--ft-muted);
        font-family: 'JetBrains Mono', monospace;
    }
    .ft-tl-body {
        font-size: 0.85rem;
        color: #E2E8F0;
        margin-top: 0.18rem;
    }

    /* Notice strip */
    .ft-notice {
        font-size: 0.76rem;
        color: #FDE68A;
        background: rgba(245, 158, 11, 0.08);
        border: 1px solid rgba(245, 158, 11, 0.3);
        border-radius: 8px;
        padding: 0.55rem 0.8rem;
        line-height: 1.4;
    }
    .ft-db-pill {
        font-size: 0.72rem;
        padding: 0.35rem 0.65rem;
        border-radius: 8px;
        background: rgba(16, 185, 129, 0.1);
        border: 1px solid rgba(16, 185, 129, 0.32);
        color: #6EE7B7;
        margin-top: 0.6rem;
    }
    .ft-db-pill-err {
        background: rgba(239, 68, 68, 0.12);
        border: 1px solid rgba(239, 68, 68, 0.4);
        color: #FCA5A5;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------------
# UI Helper Functions
# ---------------------------------------------------------------------------
def esc(val: object) -> str:
    return html.escape(str(val if val is not None else ""))


def render_hero(title: str, subtitle: str, badge_text: str | None = None) -> None:
    badge_html = (
        f"<span class='ft-badge ft-badge-info' style='float:right'>{esc(badge_text)}</span>"
        if badge_text
        else ""
    )
    st.markdown(
        f"""
        <div class="ft-hero">
            {badge_html}
            <div class="ft-hero-title">{esc(title)}</div>
            <div class="ft-hero-sub">{esc(subtitle)}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def status_badge(status: str) -> str:
    s = (status or "").upper()
    if s in ("VERIFIED", "OPEN", "INFO"):
        cls = "ft-badge-ok" if s == "VERIFIED" else "ft-badge-info"
    elif s in ("INTEGRITY MISMATCH", "FILE MISSING", "ERROR", "ALERT"):
        cls = "ft-badge-bad"
    elif s in ("UNDER INVESTIGATION", "NOT_VERIFIED", "WARNING"):
        cls = "ft-badge-warn"
    else:
        cls = "ft-badge-muted"
    return f"<span class='ft-badge {cls}'>{esc(status)}</span>"


def severity_badge(sev: str) -> str:
    s = (sev or "INFO").upper()
    cls = {"INFO": "ft-badge-info", "WARNING": "ft-badge-warn", "ALERT": "ft-badge-bad"}.get(
        s, "ft-badge-muted"
    )
    return f"<span class='ft-badge {cls}'>{esc(s)}</span>"


# ---------------------------------------------------------------------------
# Sidebar Navigation
# ---------------------------------------------------------------------------
NAV_ITEMS = [
    "Dashboard",
    "Case Management",
    "Evidence Registration",
    "Integrity Verification",
    "Chain of Custody",
    "Investigation Reports",
    "Audit Trail & System",
]

with st.sidebar:
    st.markdown(
        f"""
        <div class="ft-brand">
            <div class="ft-brand-icon">FT</div>
            <div>
                <div class="ft-brand-name">{APP_NAME}</div>
                <div class="ft-brand-tag">Forensic Console v{APP_VERSION}</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    page = st.radio(
        "Navigation",
        NAV_ITEMS,
        label_visibility="collapsed",
        key="nav_page",
    )

    db_health = check_database_health()
    if db_health["ok"]:
        total_rec = sum(db_health["counts"].values())
        st.markdown(
            f"<div class='ft-db-pill'>● SQLite Healthy &nbsp;|&nbsp; {total_rec} records</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"<div class='ft-db-pill ft-db-pill-err'>● DB Issue: {esc(db_health['integrity'])}</div>",
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:0.65rem'></div>", unsafe_allow_html=True)
    st.markdown(
        f"<div class='ft-notice'><b>Educational Tool Only.</b> Not a court-validated acquisition suite. "
        f"Timestamps stored in UTC (local: {esc(get_system_tz_label())}).</div>",
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Page 1: Dashboard
# ---------------------------------------------------------------------------
def page_dashboard() -> None:
    render_hero(
        "Forensic Operations Dashboard",
        APP_SUBTITLE,
        badge_text="IMMUTABLE LEDGER ACTIVE",
    )
    metrics = get_dashboard_metrics()

    st.markdown(
        f"""
        <div class="ft-kpi-grid">
            <div class="ft-kpi" style="--kpi-accent:#38BDF8">
                <div class="ft-kpi-label">Total Cases</div>
                <div class="ft-kpi-value">{metrics['total_cases']}</div>
                <div class="ft-kpi-foot">{metrics['case_status_counts']['Open']} Open • {metrics['case_status_counts']['Under Investigation']} Active • {metrics['case_status_counts']['Closed']} Closed</div>
            </div>
            <div class="ft-kpi" style="--kpi-accent:#818CF8">
                <div class="ft-kpi-label">Evidence Items</div>
                <div class="ft-kpi-value">{metrics['total_evidence']}</div>
                <div class="ft-kpi-foot">{metrics['total_custody_events']} custody ledger events</div>
            </div>
            <div class="ft-kpi" style="--kpi-accent:#10B981">
                <div class="ft-kpi-label">Verified Evidence</div>
                <div class="ft-kpi-value">{metrics['verified_evidence']}</div>
                <div class="ft-kpi-foot">{metrics['unverified_evidence']} awaiting first verification</div>
            </div>
            <div class="ft-kpi" style="--kpi-accent:#EF4444">
                <div class="ft-kpi-label">Integrity Failures</div>
                <div class="ft-kpi-value">{metrics['integrity_failures']}</div>
                <div class="ft-kpi-foot">{metrics['mismatch_events']} total mismatch/missing alerts logged</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col_left, col_right = st.columns([1.25, 1])

    with col_left:
        st.markdown("<div class='ft-card-title'>Case Status Overview</div>", unsafe_allow_html=True)
        status_df = pd.DataFrame(
            [
                {"Status": k, "Cases": v}
                for k, v in metrics["case_status_counts"].items()
            ]
        )
        st.bar_chart(status_df.set_index("Status"), color="#38BDF8", height=220)

        st.markdown("<div class='ft-card-title'>Recent Verification Checks</div>", unsafe_allow_html=True)
        if metrics["recent_verifications"]:
            ver_df = pd.DataFrame(
                [
                    {
                        "Verification ID": r["verification_id"],
                        "Evidence ID": r["evidence_id"],
                        "File": r["original_filename"],
                        "Target": r["target_type"],
                        "Result": r["result"],
                        "Verifier": r["verified_by"],
                        "Timestamp (UTC)": format_timestamp(r["verified_at"]),
                    }
                    for r in metrics["recent_verifications"]
                ]
            )
            st.dataframe(ver_df, width="stretch", hide_index=True)
        else:
            st.info("No integrity verification attempts recorded yet. Register evidence and run a hash verification.")

    with col_right:
        st.markdown("<div class='ft-card-title'>Recent Investigation Activity</div>", unsafe_allow_html=True)
        if metrics["recent_activity"]:
            timeline_html = []
            for act in metrics["recent_activity"]:
                timeline_html.append(
                    f"""
                    <div class="ft-tl-item">
                        <div class="ft-tl-meta">
                            {esc(format_timestamp(act['event_timestamp']))} &nbsp; {severity_badge(act['severity'])}
                        </div>
                        <div class="ft-tl-body">
                            <b>{esc(act['action'])}</b> &nbsp;<span style="color:#7DD3FC">{esc(act['entity_id'])}</span><br/>
                            <span style="color:#CBD5E1">{esc(act['details'])}</span><br/>
                            <span style="color:#64748B;font-size:0.74rem">Actor: {esc(act['actor'])}</span>
                        </div>
                    </div>
                    """
                )
            st.markdown("".join(timeline_html), unsafe_allow_html=True)
        else:
            st.info("No investigation activity logged yet. Start by creating a case in Case Management.")

    st.markdown(
        f"<div class='ft-notice' style='margin-top:0.8rem'><b>Forensic Principle:</b> {esc(HASH_LIMITATION_NOTICE)}</div>",
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Page 2: Case Management
# ---------------------------------------------------------------------------
def page_cases() -> None:
    render_hero(
        "Case Management",
        "Create forensic cases, track investigation status, and record observations or limitations.",
        badge_text="CASE REGISTRY",
    )

    tab_list, tab_create, tab_detail = st.tabs(
        ["Cases Registry", "Create New Case", "Case Details & Notes"]
    )

    with tab_list:
        c1, c2 = st.columns([2.2, 1])
        search_q = c1.text_input("Search cases", placeholder="Search by Case ID, title, investigator, or description...")
        status_filter = c2.selectbox("Filter by status", ["All", *CASE_STATUSES])
        cases = list_cases(search=search_q, status=status_filter)

        if cases:
            df = pd.DataFrame(
                [
                    {
                        "Case ID": c["case_id"],
                        "Title": c["title"],
                        "Status": c["status"],
                        "Lead Investigator": c["lead_investigator"],
                        "Unit": c["agency_unit"] or "-",
                        "Evidence": int(c["evidence_count"] or 0),
                        "Verified": int(c["verified_count"] or 0),
                        "Failures": int(c["failure_count"] or 0),
                        "Created (UTC)": format_timestamp(c["created_at"]),
                    }
                    for c in cases
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)
            st.caption(f"Showing {len(cases)} case(s).")
        else:
            st.info("No forensic cases match your criteria. Use the 'Create New Case' tab to add one.")

    with tab_create:
        with st.form("create_case_form", clear_on_submit=True):
            st.markdown("##### Register New Forensic Case")
            c_title = st.text_input("Case Title *", placeholder="e.g., Suspicious Phishing Attachment Analysis")
            c_inv = st.text_input("Lead Investigator *", placeholder="e.g., Det. Alex Mercer")
            c_unit = st.text_input("Agency / Unit / Lab", placeholder="e.g., Digital Forensics Lab — Academic Demo")
            c_status = st.selectbox("Initial Status", list(CASE_STATUSES))
            c_desc = st.text_area(
                "Case Description & Scope *",
                placeholder="Describe incident context, scope of examination, and authorized objectives...",
                height=120,
            )
            submitted = st.form_submit_button("Create Forensic Case", type="primary")
            if submitted:
                try:
                    created = create_case(
                        title=c_title,
                        description=c_desc,
                        lead_investigator=c_inv,
                        agency_unit=c_unit,
                        status=c_status,
                    )
                    st.success(f"Case created successfully: **{created['case_id']}** — {created['title']}")
                except ValidationError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Unexpected error creating case: {exc}")

    with tab_detail:
        all_cases = list_cases()
        if not all_cases:
            st.info("Create a case first to view details or add notes.")
            return

        options = {f"{c['case_id']} — {c['title']}": c["case_id"] for c in all_cases}
        selected_label = st.selectbox("Select Case", list(options.keys()), key="detail_case_sel")
        selected_id = options[selected_label]
        case = get_case(selected_id)

        if case:
            st.markdown(
                f"""
                <div class="ft-card">
                    <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem">
                        <div class="ft-card-title" style="margin:0">{esc(case['case_id'])} — {esc(case['title'])}</div>
                        <div>{status_badge(case['status'])}</div>
                    </div>
                    <p style="color:#CBD5E1;font-size:0.88rem;margin:0.55rem 0">{esc(case['description'])}</p>
                    <div style="font-size:0.78rem;color:#94A3B8">
                        <b>Lead Investigator:</b> {esc(case['lead_investigator'])} &nbsp;|&nbsp;
                        <b>Unit:</b> {esc(case['agency_unit'] or 'N/A')} &nbsp;|&nbsp;
                        <b>Created:</b> {esc(format_timestamp(case['created_at']))} &nbsp;|&nbsp;
                        <b>Updated:</b> {esc(format_timestamp(case['updated_at']))}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            col_st, col_note = st.columns([1, 1.35])
            with col_st:
                with st.form("update_case_status_form"):
                    st.markdown("##### Update Case Status")
                    new_st = st.selectbox(
                        "New Status",
                        list(CASE_STATUSES),
                        index=CASE_STATUSES.index(case["status"]),
                    )
                    st_actor = st.text_input("Updated By *", value=case["lead_investigator"])
                    st_reason = st.text_input("Reason / Justification", placeholder="e.g., Lab examination completed")
                    if st.form_submit_button("Update Status"):
                        try:
                            update_case_status(selected_id, new_st, st_actor, st_reason)
                            st.success(f"Case status updated to **{new_st}**.")
                            st.rerun()
                        except ValidationError as exc:
                            st.error(str(exc))

            with col_note:
                case_ev = list_evidence(case_id=selected_id)
                ev_opts = {"(Case-level note)": None}
                for e in case_ev:
                    ev_opts[f"{e['evidence_id']} — {e['original_filename']}"] = e["evidence_id"]

                with st.form("add_note_form", clear_on_submit=True):
                    st.markdown("##### Add Investigation Note")
                    n_cat = st.selectbox("Category", list(NOTE_CATEGORIES))
                    n_ev_label = st.selectbox("Linked Evidence (optional)", list(ev_opts.keys()))
                    n_author = st.text_input("Author *", value=case["lead_investigator"])
                    n_title = st.text_input("Title *", placeholder="e.g., Initial triage observation")
                    n_content = st.text_area("Details *", height=90)
                    if st.form_submit_button("Save Note", type="primary"):
                        try:
                            note = add_investigation_note(
                                case_id=selected_id,
                                author=n_author,
                                category=n_cat,
                                title=n_title,
                                content=n_content,
                                evidence_id=ev_opts[n_ev_label],
                            )
                            st.success(f"Recorded note **{note['note_id']}**.")
                            st.rerun()
                        except ValidationError as exc:
                            st.error(str(exc))

            notes = list_investigation_notes(case_id=selected_id)
            st.markdown("##### Recorded Investigation Notes")
            if notes:
                for n in notes:
                    ev_tag = f" • Evidence: {n['evidence_id']}" if n.get("evidence_id") else ""
                    st.markdown(
                        f"""
                        <div class="ft-card" style="padding:0.75rem 1rem">
                            <div style="display:flex;justify-content:space-between;align-items:center">
                                <b>{esc(n['title'])}</b>
                                <span class="ft-badge ft-badge-info">{esc(n['category'])}</span>
                            </div>
                            <div style="font-size:0.84rem;color:#CBD5E1;margin:0.35rem 0">{esc(n['content'])}</div>
                            <div style="font-size:0.73rem;color:#94A3B8">
                                {esc(n['note_id'])} • Author: {esc(n['author'])}{esc(ev_tag)} • {esc(format_timestamp(n['created_at']))}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.caption("No investigation notes recorded for this case yet.")


# ---------------------------------------------------------------------------
# Page 3: Evidence Registration & Hashing
# ---------------------------------------------------------------------------
def page_evidence() -> None:
    render_hero(
        "Evidence Registration & Hashing",
        "Preserve original evidence read-only, extract metadata, compute SHA-256/MD5 hashes, and generate working copies.",
        badge_text="NEVER OVERWRITE POLICY",
    )

    all_cases = list_cases()
    tab_reg, tab_vault, tab_work = st.tabs(
        ["Register Evidence", "Evidence Vault & Hashes", "Create Working Copy"]
    )

    with tab_reg:
        if not all_cases:
            st.warning("No forensic cases found. Create a case in **Case Management** before registering evidence.")
        else:
            case_opts = {f"{c['case_id']} — {c['title']}": c["case_id"] for c in all_cases}
            mode = st.radio(
                "Evidence Input Method",
                ["Upload File (Recommended)", "Select Local File Path (Read-Only Hashing)"],
                horizontal=True,
            )

            uploaded_file = None
            local_path_input = ""
            preserve_copy = True

            if mode == "Upload File (Recommended)":
                uploaded_file = st.file_uploader(
                    "Select Evidence File to Preserve",
                    help="The uploaded file is stored as a separate read-only copy using exclusive file creation (never overwrites existing evidence).",
                )
            else:
                sample_files = (
                    sorted(str(p) for p in SAMPLE_EVIDENCE_DIR.glob("*") if p.is_file())
                    if SAMPLE_EVIDENCE_DIR.exists()
                    else []
                )
                if sample_files:
                    pick_sample = st.selectbox(
                        "Quick-pick sample evidence file (or type custom path below)",
                        ["(Custom path)"] + sample_files,
                    )
                else:
                    pick_sample = "(Custom path)"

                local_path_input = st.text_input(
                    "Local Evidence File Path",
                    value="" if pick_sample == "(Custom path)" else pick_sample,
                    placeholder=r"e.g., E:\Forensic\sample_evidence\sample_auth_log.txt",
                )
                preserve_copy = st.checkbox(
                    "Preserve a separate read-only copy in evidence_storage/ (recommended)",
                    value=True,
                    help="When checked, hashes source before copy, copies exclusively, verifies post-copy SHA-256, and sets read-only permissions.",
                )

            with st.form("register_evidence_form"):
                c1, c2 = st.columns(2)
                sel_case_lbl = c1.selectbox("Associate with Case *", list(case_opts.keys()))
                inv_name = c2.text_input("Investigator / Collector Name *", placeholder="e.g., Det. Alex Mercer")

                c3, c4 = st.columns(2)
                ev_source = c3.text_input("Evidence Source / Origin *", placeholder="e.g., Endpoint WS-04 Desktop / Sample Lab File")
                ev_location = c4.text_input("Initial Storage Location", value="Digital Evidence Vault")

                c5, c6, c7 = st.columns([1, 1, 1.2])
                now_local = datetime.now().astimezone()
                acq_date = c5.date_input("Acquisition Date", value=now_local.date())
                acq_time = c6.time_input("Acquisition Time", value=now_local.time().replace(microsecond=0))
                include_md5 = c7.checkbox(
                    "Also calculate MD5 (legacy compatibility)",
                    value=True,
                    help="MD5 is NOT collision-resistant; provided for educational/legacy compatibility only.",
                )

                ev_desc = st.text_area(
                    "Evidence Description *",
                    placeholder="Describe the item, context, and relevance to the investigation...",
                    height=85,
                )
                ev_notes = st.text_input("Additional Acquisition Notes (optional)")
                submit_ev = st.form_submit_button("Register & Hash Evidence", type="primary")

                if submit_ev:
                    try:
                        acquired_iso = combine_date_time_tz(acq_date, acq_time)
                        target_case_id = case_opts[sel_case_lbl]
                        if mode == "Upload File (Recommended)":
                            if uploaded_file is None:
                                raise ValidationError("Please upload an evidence file before submitting.")
                            payload = uploaded_file.getvalue()
                            ev_record = register_evidence_from_bytes(
                                case_id=target_case_id,
                                filename=uploaded_file.name,
                                data=payload,
                                description=ev_desc,
                                source=ev_source,
                                investigator_name=inv_name,
                                acquired_at=acquired_iso,
                                initial_location=ev_location,
                                include_md5=include_md5,
                                notes=ev_notes,
                            )
                        else:
                            ev_record = register_evidence_from_path(
                                case_id=target_case_id,
                                file_path=local_path_input,
                                description=ev_desc,
                                source=ev_source,
                                investigator_name=inv_name,
                                acquired_at=acquired_iso,
                                initial_location=ev_location,
                                include_md5=include_md5,
                                preserve_copy=preserve_copy,
                                notes=ev_notes,
                            )

                        st.success(f"Evidence registered and preserved: **{ev_record['evidence_id']}**")
                        st.markdown(
                            f"""
                            <div class="ft-card">
                                <div class="ft-card-title">Baseline Cryptographic Hashes Recorded</div>
                                <div style="font-size:0.78rem;color:#94A3B8">File: {esc(ev_record['original_filename'])} ({esc(format_bytes(ev_record['file_size_bytes']))}) • Read-Only: {'Yes' if ev_record['is_read_only'] else 'No'}</div>
                                <div style="font-size:0.76rem;color:#CBD5E1;margin-top:0.45rem"><b>SHA-256 (Primary)</b></div>
                                <div class="ft-hash">{esc(ev_record['sha256_hash'])}</div>
                                <div style="font-size:0.76rem;color:#CBD5E1"><b>MD5 (Legacy Compatibility Only)</b></div>
                                <div class="ft-hash">{esc(ev_record['md5_hash'] or 'Not requested')}</div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                    except (ValidationError, FileNotFoundError, IOError) as exc:
                        st.error(str(exc))
                    except Exception as exc:
                        st.error(f"Evidence registration failed: {exc}")

    with tab_vault:
        c1, c2, c3 = st.columns([2, 1.2, 1.1])
        ev_search = c1.text_input("Search evidence", placeholder="ID, filename, SHA-256, custodian, source...")
        ev_case_opts = ["All"] + [c["case_id"] for c in all_cases]
        ev_case_f = c2.selectbox("Case filter", ev_case_opts, key="vault_case_f")
        ev_status_f = c3.selectbox(
            "Integrity status",
            ["All", "NOT_VERIFIED", "VERIFIED", "INTEGRITY MISMATCH", "FILE MISSING"],
        )

        items = list_evidence(case_id=ev_case_f, verification_status=ev_status_f, search=ev_search)
        if items:
            df = pd.DataFrame(
                [
                    {
                        "Evidence ID": e["evidence_id"],
                        "Case ID": e["case_id"],
                        "Filename": e["original_filename"],
                        "Ext": e["file_extension"],
                        "Size": format_bytes(e["file_size_bytes"]),
                        "SHA-256": short_hash(e["sha256_hash"], 10, 8),
                        "Status": e["last_verification_status"],
                        "Custodian": e["current_custodian"],
                        "Read-Only": "Yes" if e["is_read_only"] else "No",
                        "Registered (UTC)": format_timestamp(e["registered_at"]),
                    }
                    for e in items
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)

            st.markdown("##### Inspect Full Evidence Record & Hashes")
            inspect_opts = {f"{e['evidence_id']} — {e['original_filename']}": e["evidence_id"] for e in items}
            chosen = st.selectbox("Select evidence item", list(inspect_opts.keys()))
            ev = get_evidence(inspect_opts[chosen])
            if ev:
                st.markdown(
                    f"""
                    <div class="ft-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem">
                            <div class="ft-card-title" style="margin:0">{esc(ev['evidence_id'])} — {esc(ev['original_filename'])}</div>
                            <div>{status_badge(ev['last_verification_status'])}</div>
                        </div>
                        <div style="font-size:0.84rem;color:#CBD5E1;margin:0.5rem 0">{esc(ev['description'])}</div>
                        <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0.4rem 1.2rem;font-size:0.79rem;color:#94A3B8">
                            <div><b>Case:</b> {esc(ev['case_id'])} ({esc(ev['case_title'])})</div>
                            <div><b>Source:</b> {esc(ev['source'])}</div>
                            <div><b>Investigator:</b> {esc(ev['investigator_name'])}</div>
                            <div><b>Current Custodian:</b> {esc(ev['current_custodian'])}</div>
                            <div><b>Size / Type:</b> {esc(format_bytes(ev['file_size_bytes']))} • {esc(ev['mime_type'])}</div>
                            <div><b>Storage Mode:</b> {esc(ev['storage_mode'])} • Read-Only: {'Yes' if ev['is_read_only'] else 'No'}</div>
                            <div><b>Acquired (UTC):</b> {esc(format_timestamp(ev['acquired_at']))}</div>
                            <div><b>Registered (UTC):</b> {esc(format_timestamp(ev['registered_at']))}</div>
                            <div><b>File Created:</b> {esc(format_timestamp(ev['file_created_at']))}</div>
                            <div><b>File Modified:</b> {esc(format_timestamp(ev['file_modified_at']))}</div>
                            <div><b>File Accessed:</b> {esc(format_timestamp(ev['file_accessed_at']))}</div>
                            <div><b>Last Verified:</b> {esc(format_timestamp(ev['last_verified_at']))}</div>
                        </div>
                        <div style="font-size:0.76rem;color:#CBD5E1;margin-top:0.6rem"><b>Stored Path</b></div>
                        <div class="ft-hash" style="color:#CBD5E1">{esc(ev['stored_path'])}</div>
                        <div style="font-size:0.76rem;color:#CBD5E1"><b>Baseline SHA-256</b></div>
                        <div class="ft-hash">{esc(ev['sha256_hash'])}</div>
                        <div style="font-size:0.76rem;color:#CBD5E1"><b>Baseline MD5 (Legacy Compatibility)</b></div>
                        <div class="ft-hash">{esc(ev['md5_hash'] or 'Not computed')}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("No evidence items registered yet.")

    with tab_work:
        st.markdown(
            "Create an isolated, writable **working copy** from preserved evidence for examination or "
            "tamper-detection demonstrations. Pre- and post-copy SHA-256 digests are verified automatically."
        )
        all_ev = list_evidence()
        if not all_ev:
            st.info("Register an evidence item first.")
        else:
            ev_opts = {f"{e['evidence_id']} — {e['original_filename']} ({e['case_id']})": e["evidence_id"] for e in all_ev}
            with st.form("working_copy_form"):
                sel_ev = st.selectbox("Preserved Evidence Item *", list(ev_opts.keys()))
                examiner = st.text_input("Examiner Name *", placeholder="e.g., Analyst Priya Nair")
                purpose = st.text_input("Examination Purpose *", value="Routine forensic examination (working copy)")
                if st.form_submit_button("Create Verified Working Copy", type="primary"):
                    try:
                        res = create_working_copy(
                            evidence_id=ev_opts[sel_ev],
                            examiner_name=examiner,
                            purpose=purpose,
                        )
                        st.success(
                            f"Working copy created and logged as **{res['custody_record_id']}**."
                        )
                        st.markdown(
                            f"""
                            <div class="ft-card">
                                <div style="font-size:0.78rem;color:#CBD5E1"><b>Working Copy Path (Safe to Examine/Test)</b></div>
                                <div class="ft-hash" style="color:#E2E8F0">{esc(res['working_copy_path'])}</div>
                                <div style="font-size:0.78rem;color:#CBD5E1"><b>Verified Pre/Post SHA-256</b></div>
                                <div class="ft-hash">{esc(res['sha256'])}</div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                    except (ValidationError, FileNotFoundError, IOError) as exc:
                        st.error(str(exc))


# ---------------------------------------------------------------------------
# Page 4: Evidence Integrity Verification
# ---------------------------------------------------------------------------
def page_integrity() -> None:
    render_hero(
        "Evidence Integrity Verification",
        "Recalculate SHA-256 digests, compare against baseline hashes, and preserve every verification attempt.",
        badge_text="CRYPTOGRAPHIC CHECK",
    )

    all_ev = list_evidence()
    if not all_ev:
        st.info("No evidence items available yet. Register evidence first to perform integrity verification.")
        return

    ev_opts = {
        f"{e['evidence_id']} — {e['original_filename']} ({e['case_id']})": e["evidence_id"]
        for e in all_ev
    }

    tab_run, tab_hist = st.tabs(["Run Verification", "Verification History"])

    with tab_run:
        verify_mode = st.radio(
            "Verification Target",
            [
                "Registered Preserved Evidence (Read-Only Check)",
                "Working Copy — Upload File",
                "Working Copy — Local File Path",
            ],
            horizontal=True,
        )

        selected_ev_lbl = st.selectbox("Reference Evidence Item *", list(ev_opts.keys()))
        selected_ev_id = ev_opts[selected_ev_lbl]
        ref_ev = get_evidence(selected_ev_id)

        if ref_ev:
            st.markdown(
                f"""
                <div class="ft-card" style="padding:0.75rem 1rem">
                    <div style="font-size:0.78rem;color:#94A3B8">
                        <b>Baseline SHA-256 for {esc(ref_ev['evidence_id'])}</b> ({esc(ref_ev['original_filename'])})
                    </div>
                    <div class="ft-hash" style="margin-bottom:0">{esc(ref_ev['sha256_hash'])}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        wc_upload = None
        wc_path = ""
        if verify_mode == "Working Copy — Upload File":
            wc_upload = st.file_uploader("Upload Working Copy to Compare Against Baseline")
        elif verify_mode == "Working Copy — Local File Path":
            wc_files = (
                sorted(str(p) for p in WORKING_COPIES_DIR.rglob("*") if p.is_file())
                if WORKING_COPIES_DIR.exists()
                else []
            )
            if wc_files:
                pick_wc = st.selectbox("Pick an existing working copy (or type path)", ["(Custom path)"] + wc_files)
            else:
                pick_wc = "(Custom path)"
            wc_path = st.text_input(
                "Working Copy File Path",
                value="" if pick_wc == "(Custom path)" else pick_wc,
            )

        with st.form("verify_form"):
            v_col1, v_col2 = st.columns(2)
            verifier = v_col1.text_input("Verified By *", value=ref_ev["current_custodian"] if ref_ev else "")
            v_notes = v_col2.text_input("Verification Notes", placeholder="e.g., Post-transfer integrity check")
            run_check = st.form_submit_button("Verify Integrity Now", type="primary")

            if run_check:
                try:
                    if verify_mode == "Registered Preserved Evidence (Read-Only Check)":
                        res = verify_registered_evidence(selected_ev_id, verifier, v_notes)
                    elif verify_mode == "Working Copy — Upload File":
                        if wc_upload is None:
                            raise ValidationError("Please upload a working copy file to verify.")
                        res = verify_working_copy_bytes(
                            selected_ev_id, wc_upload.name, wc_upload.getvalue(), verifier, v_notes
                        )
                    else:
                        if not wc_path.strip():
                            raise ValidationError("Please enter a working copy file path.")
                        res = verify_working_copy_path(selected_ev_id, wc_path, verifier, v_notes)

                    is_ok = res["result"] == "VERIFIED"
                    b_cls = "ft-ver-ok" if is_ok else "ft-ver-bad"
                    t_color = "#34D399" if is_ok else "#F87171"
                    icon = "✔" if is_ok else "✖"

                    st.markdown(
                        f"""
                        <div class="ft-ver-banner {b_cls}">
                            <div class="ft-ver-title" style="color:{t_color}">{icon} {esc(res['result'])}</div>
                            <div style="font-size:0.82rem;color:#E2E8F0;margin-top:0.25rem">
                                Verification ID: <b>{esc(res['verification_id'])}</b> • Target: {esc(res['target_type'])} •
                                Recorded: {esc(format_timestamp(res['verified_at']))}
                            </div>
                            <div style="font-size:0.75rem;color:#CBD5E1;margin-top:0.55rem"><b>Expected SHA-256 (Baseline)</b></div>
                            <div class="ft-hash">{esc(res['expected_sha256'])}</div>
                            <div style="font-size:0.75rem;color:#CBD5E1"><b>Computed SHA-256 (Current)</b></div>
                            <div class="ft-hash" style="color:{t_color}">{esc(res['computed_sha256'] or 'UNAVAILABLE')}</div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
                except ValidationError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Verification failed: {exc}")

        st.markdown(
            f"<div class='ft-notice'>{esc(HASH_LIMITATION_NOTICE)}</div>",
            unsafe_allow_html=True,
        )

    with tab_hist:
        f1, f2 = st.columns([1.6, 1])
        h_ev = f1.selectbox("Filter by Evidence", ["All"] + [e["evidence_id"] for e in all_ev], key="vh_ev")
        h_res = f2.selectbox(
            "Filter by Result",
            ["All", "VERIFIED", "INTEGRITY MISMATCH", "FILE MISSING", "ERROR"],
            key="vh_res",
        )
        history = list_verification_history(evidence_id=h_ev, result=h_res)
        if history:
            df = pd.DataFrame(
                [
                    {
                        "Verification ID": h["verification_id"],
                        "Evidence ID": h["evidence_id"],
                        "Case ID": h["case_id"],
                        "Target Type": h["target_type"],
                        "Target File": Path(h["target_path"]).name,
                        "Result": h["result"],
                        "Computed SHA-256": short_hash(h["computed_sha256"], 10, 8),
                        "Verified By": h["verified_by"],
                        "Timestamp (UTC)": format_timestamp(h["verified_at"]),
                    }
                    for h in history
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)
            st.caption(f"{len(history)} immutable verification record(s).")
        else:
            st.info("No verification history matches your filters.")


# ---------------------------------------------------------------------------
# Page 5: Chain of Custody
# ---------------------------------------------------------------------------
def page_custody() -> None:
    render_hero(
        "Chain of Custody Ledger",
        "Record transfers and custodial transitions. Historical records are append-only and protected by SQLite immutability triggers.",
        badge_text="APPEND-ONLY LEDGER",
    )

    all_ev = list_evidence()
    if not all_ev:
        st.info("No evidence items registered yet. Register evidence first to manage chain of custody.")
        return

    ev_opts = {
        f"{e['evidence_id']} — {e['original_filename']} (Current: {e['current_custodian']})": e["evidence_id"]
        for e in all_ev
    }

    tab_view, tab_record = st.tabs(["Chronological Custody History", "Record Custody Event / Transfer"])

    with tab_view:
        f1, f2 = st.columns([1.6, 1])
        sel_filter = f1.selectbox("View Evidence Item", ["All"] + [e["evidence_id"] for e in all_ev])
        records = list_custody_records(evidence_id=None if sel_filter == "All" else sel_filter)

        if records:
            df = pd.DataFrame(
                [
                    {
                        "Record ID": r["record_id"],
                        "Evidence ID": r["evidence_id"],
                        "Event": r["event_type"],
                        "Previous Custodian": r["previous_custodian"],
                        "New Custodian": r["new_custodian"],
                        "Location": r["location"] or "-",
                        "Reason": r["transfer_reason"],
                        "Recorded By": r["recorded_by"],
                        "Event Time (UTC)": format_timestamp(r["event_timestamp"]),
                    }
                    for r in records
                ]
            )
            st.dataframe(df, width="stretch", hide_index=True)

            st.markdown("##### Custody Timeline")
            for r in records:
                st.markdown(
                    f"""
                    <div class="ft-tl-item">
                        <div class="ft-tl-meta">
                            {esc(r['record_id'])} • {esc(format_timestamp(r['event_timestamp']))} &nbsp;
                            <span class="ft-badge ft-badge-info">{esc(r['event_type'])}</span>
                        </div>
                        <div class="ft-tl-body">
                            <b>{esc(r['evidence_id'])}</b> ({esc(r['original_filename'])}) —
                            <span style="color:#FBBF24">{esc(r['previous_custodian'])}</span>
                            &nbsp;→&nbsp;
                            <span style="color:#34D399">{esc(r['new_custodian'])}</span><br/>
                            <span style="color:#CBD5E1"><b>Reason:</b> {esc(r['transfer_reason'])}</span>
                            {f"<br/><span style='color:#94A3B8'><b>Location:</b> {esc(r['location'])}</span>" if r.get('location') else ""}
                            {f"<br/><span style='color:#94A3B8'><b>Notes:</b> {esc(r['notes'])}</span>" if r.get('notes') else ""}
                            <br/><span style="color:#64748B;font-size:0.74rem">Recorded by: {esc(r['recorded_by'])} • Hash at event: {esc(short_hash(r.get('hash_at_event'), 10, 8))}</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.info("No custody records found.")

    with tab_record:
        sel_ev_lbl = st.selectbox("Evidence Item *", list(ev_opts.keys()))
        sel_ev_id = ev_opts[sel_ev_lbl]
        ev = get_evidence(sel_ev_id)

        with st.form("custody_event_form", clear_on_submit=True):
            c1, c2 = st.columns(2)
            event_type = c1.selectbox(
                "Event Type *",
                [t for t in CUSTODY_EVENT_TYPES if t != "COLLECTION"],
            )
            recorded_by = c2.text_input("Recorded By *", value=ev["current_custodian"] if ev else "")

            c3, c4 = st.columns(2)
            prev_cust = c3.text_input(
                "Previous Custodian *",
                value=ev["current_custodian"] if ev else "",
                help="Defaults to the evidence item's current recorded custodian.",
            )
            new_cust = c4.text_input("New Custodian / Recipient *", placeholder="e.g., Lab Specialist Jordan Lee")

            c5, c6, c7 = st.columns([1.4, 1, 1])
            location = c5.text_input("Storage / Lab Location", placeholder="e.g., Secure Locker B-12")
            now_local = datetime.now().astimezone()
            ev_date = c6.date_input("Event Date", value=now_local.date())
            ev_time = c7.time_input("Event Time", value=now_local.time().replace(microsecond=0))

            reason = st.text_input("Transfer / Event Reason *", placeholder="e.g., Transferred for secondary forensic review")
            notes = st.text_area("Custody Notes (optional)", height=80)

            if st.form_submit_button("Append Custody Record", type="primary"):
                try:
                    event_iso = combine_date_time_tz(ev_date, ev_time)
                    rec = record_custody_event(
                        evidence_id=sel_ev_id,
                        event_type=event_type,
                        previous_custodian=prev_cust,
                        new_custodian=new_cust,
                        transfer_reason=reason,
                        recorded_by=recorded_by,
                        location=location,
                        notes=notes,
                        event_timestamp=event_iso,
                    )
                    st.success(f"Immutable custody record appended: **{rec['record_id']}** ({rec['event_type']}).")
                    st.rerun()
                except ValidationError as exc:
                    st.error(str(exc))
                except Exception as exc:
                    st.error(f"Could not record custody event: {exc}")

        st.info("Previous custody records cannot be edited or deleted. If a correction is needed, append a new clarifying record.")


# ---------------------------------------------------------------------------
# Page 6: Investigation Reports (PDF)
# ---------------------------------------------------------------------------
def page_reports() -> None:
    render_hero(
        "Investigation Reports (PDF)",
        "Generate structured ReportLab PDF reports with case data, SHA-256 hashes, verification logs, custody history, and disclaimers.",
        badge_text="REPORTLAB PDF ENGINE",
    )

    all_cases = list_cases()
    if not all_cases:
        st.info("Create a case first before generating a forensic PDF report.")
        return

    case_opts = {f"{c['case_id']} — {c['title']}": c["case_id"] for c in all_cases}

    with st.form("generate_report_form"):
        c1, c2 = st.columns(2)
        sel_case_lbl = c1.selectbox("Select Case *", list(case_opts.keys()))
        sel_case = get_case(case_opts[sel_case_lbl])
        prepared_by = c2.text_input("Report Prepared By *", value=sel_case["lead_investigator"] if sel_case else "")

        observations = st.text_area(
            "Examiner Summary Observations",
            placeholder="Summarize key findings, verification outcomes, and examination steps performed...",
            height=105,
        )
        limitations = st.text_area(
            "Case-Specific Limitations (optional)",
            placeholder="Note any constraints such as missing filesystem timestamps on browser uploads, scope limits, etc.",
            height=80,
        )
        gen_btn = st.form_submit_button("Generate PDF Forensic Report", type="primary")

    if gen_btn:
        try:
            if not prepared_by.strip():
                raise ValidationError("Report Prepared By is required.")
            pdf_path = generate_case_report(
                case_id=case_opts[sel_case_lbl],
                generated_by=prepared_by.strip(),
                observations=observations,
                limitations=limitations,
            )
            st.success(f"PDF report generated: **{pdf_path.name}**")
            st.download_button(
                label=f"Download {pdf_path.name}",
                data=pdf_path.read_bytes(),
                file_name=pdf_path.name,
                mime="application/pdf",
                type="primary",
            )
        except Exception as exc:
            st.error(f"Report generation failed: {exc}")

    st.markdown("##### Previously Generated Reports")
    reports = list_generated_reports()
    if reports:
        for rep in reports:
            c1, c2, c3 = st.columns([3, 1.5, 1])
            c1.markdown(f"**{rep['filename']}**")
            c2.caption(f"{format_bytes(rep['size_bytes'])} • {format_timestamp(rep['modified_at'])}")
            pdf_file = Path(rep["path"])
            if pdf_file.exists():
                c3.download_button(
                    "Download",
                    data=pdf_file.read_bytes(),
                    file_name=rep["filename"],
                    mime="application/pdf",
                    key=f"dl_{rep['filename']}",
                )
    else:
        st.caption("No reports generated yet.")


# ---------------------------------------------------------------------------
# Page 7: Audit Trail & System Info
# ---------------------------------------------------------------------------
def page_audit() -> None:
    render_hero(
        "Audit Trail & System Integrity",
        "Inspect append-only system logs, SQLite database health, forensic notices, and modular expansion roadmap.",
        badge_text="SYSTEM GOVERNANCE",
    )

    health = check_database_health()
    col1, col2 = st.columns([1, 1.3])
    with col1:
        st.markdown("<div class='ft-card-title'>Database Health Check</div>", unsafe_allow_html=True)
        st.markdown(
            f"""
            <div class="ft-card">
                <div style="font-size:0.84rem;color:#CBD5E1">
                    <b>Status:</b> {'<span style="color:#34D399">OK</span>' if health['ok'] else '<span style="color:#F87171">ISSUE</span>'}<br/>
                    <b>Integrity Check:</b> {esc(health['integrity'])}<br/>
                    <b>Foreign Key Violations:</b> {health.get('fk_violations', 0)}<br/>
                    <b>Database Path:</b> <code style="font-size:0.75rem">{esc(health['path'])}</code>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        counts_df = pd.DataFrame(
            [{"Table": k, "Rows": v} for k, v in health["counts"].items()]
        )
        st.dataframe(counts_df, width="stretch", hide_index=True)

    with col2:
        st.markdown("<div class='ft-card-title'>Security & Forensic Notices</div>", unsafe_allow_html=True)
        st.markdown(
            f"""
            <div class="ft-card" style="font-size:0.82rem;color:#CBD5E1;line-height:1.5">
                <p><b>Educational Scope:</b> {esc(EDUCATIONAL_DISCLAIMER)}</p>
                <p><b>Hashing Limitations:</b> {esc(HASH_LIMITATION_NOTICE)}</p>
                <p style="margin-bottom:0"><b>Immutability Controls:</b> SQLite <code>BEFORE UPDATE</code> and
                <code>BEFORE DELETE</code> triggers block tampering on <code>custody_records</code>,
                <code>verification_history</code>, and <code>audit_logs</code>.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown("##### Immutable Audit Logs")
    f1, f2, f3 = st.columns([2, 1, 1])
    aud_search = f1.text_input("Search audit logs", placeholder="Action, actor, entity ID, details...")
    aud_sev = f2.selectbox("Severity", ["All", "INFO", "WARNING", "ALERT"])
    aud_limit = f3.selectbox("Max rows", [50, 100, 250, 500], index=1)

    logs = list_audit_logs(
        limit=int(aud_limit),
        severity=None if aud_sev == "All" else aud_sev,
        search=aud_search,
    )
    if logs:
        aud_df = pd.DataFrame(
            [
                {
                    "Log ID": l["log_id"],
                    "Timestamp (UTC)": format_timestamp(l["event_timestamp"]),
                    "Severity": l["severity"],
                    "Actor": l["actor"],
                    "Action": l["action"],
                    "Entity": f"{l['entity_type']}:{l['entity_id']}",
                    "Details": l["details"],
                }
                for l in logs
            ]
        )
        st.dataframe(aud_df, width="stretch", hide_index=True)
    else:
        st.info("No audit events match your filters.")

    st.markdown("##### Planned Future Advanced Phase (Not Yet Implemented)")
    st.caption(
        "The modular `modules/` architecture is designed to support future plugins without refactoring core custody logic: "
        "Windows Event Log Analysis • Browser Artefact Analysis • File Signature Analysis • Forensic Timeline Reconstruction • "
        "Hex Viewer • File Carving • Evidence Relationship Mapping • Advanced Investigation Analytics."
    )


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
ROUTES = {
    "Dashboard": page_dashboard,
    "Case Management": page_cases,
    "Evidence Registration": page_evidence,
    "Integrity Verification": page_integrity,
    "Chain of Custody": page_custody,
    "Investigation Reports": page_reports,
    "Audit Trail & System": page_audit,
}

ROUTES[page]()
