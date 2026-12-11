"""CAMPUS GUARD – Cloud Security Log Analyzer.

Main Streamlit application integrating log import, normalization, exploration,
rule-based threat detection, SQLite alert triage, timeline reconstruction,
Plotly analytics, and CSV/PDF reporting.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from database.db import get_alerts, init_db
from modules.analytics import render_analytics
from modules.dashboard import render_dashboard
from modules.event_timeline import render_event_timeline
from modules.log_explorer import render_log_explorer
from modules.log_import import render_log_import
from modules.report_generator import render_reports
from modules.security_alerts import render_security_alerts
from modules.threat_detector import RULE_DEFINITIONS, render_threat_detection

BASE_DIR = Path(__file__).resolve().parent
STYLE_PATH = BASE_DIR / "assets" / "style.css"

NAV_PAGES = [
    "Dashboard",
    "Log Import",
    "Log Explorer",
    "Threat Detection",
    "Security Alerts",
    "Event Timeline",
    "Analytics",
    "Reports",
    "About Project",
]


def load_custom_css() -> None:
    """Inject dark cybersecurity CSS styling if available."""
    if STYLE_PATH.exists():
        css = STYLE_PATH.read_text(encoding="utf-8")
        st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def render_about_project() -> None:
    """Render the About Project page covering academic requirements and limitations."""
    st.markdown("## ℹ️ About CAMPUS GUARD")
    st.caption("Academic Project Documentation – Cloud Security Log Analyzer")

    st.markdown(
        """
        <div class="cg-hero-banner">
            <div class="cg-hero-title">🛡️ CAMPUS GUARD – Cloud Security Log Analyzer</div>
            <div class="cg-hero-subtitle">
                An investigation-ready, beginner-friendly security log analyzer built with Python,
                Pandas, Streamlit, SQLite, Plotly, and ReportLab.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col1, col2 = st.columns(2, gap="large")
    with col1:
        st.markdown("### Problem Statement")
        st.write(
            "Cloud event logs (such as AWS CloudTrail records) are deeply nested, verbose, "
            "and difficult for beginners to interpret quickly during security investigations."
        )

        st.markdown("### Project Objective")
        st.write(
            "Develop an interactive log explorer that summarizes cloud events, normalizes "
            "fields, filters suspicious actions, builds chronological timelines, and exports "
            "investigation reports."
        )

        st.markdown("### Implementation Overview")
        st.write(
            "Users import sanitized CloudTrail-style JSON or CSV event logs, inspect normalized "
            "records, filter by principal, IP address, service source, status, and time range, "
            "run seven deterministic threat detection rules, triage alerts in SQLite, and view "
            "a chronological timeline of selected activities."
        )

        st.markdown("### Expected Outcome")
        st.write(
            "An investigation-ready log analysis tool with demonstrable, explainable alerts "
            "for unusual API activity, authentication anomalies, and sensitive resource access."
        )

    with col2:
        st.markdown("### Proposed Modules")
        st.markdown(
            "1. **JSON/CSV Import** (`modules/log_import.py`) — Upload, validate, and load sample datasets.\n"
            "2. **Log Normalization** (`modules/log_normalizer.py`) — Map CloudTrail fields into unified columns.\n"
            "3. **Search & Explorer** (`modules/log_explorer.py`) — Multi-criteria filtering and raw JSON inspection.\n"
            "4. **Suspicious-Event Rules** (`modules/threat_detector.py`) — 7 deterministic detection rules.\n"
            "5. **Security Alerts** (`modules/security_alerts.py` + `database/db.py`) — SQLite persistence & triage.\n"
            "6. **Event Timeline** (`modules/event_timeline.py`) — Chronological reconstruction & context.\n"
            "7. **Charts & Analytics** (`modules/analytics.py`) — Interactive Plotly visualizations.\n"
            "8. **Report Generation** (`modules/report_generator.py`) — CSV & ReportLab PDF exports."
        )

        st.markdown("### Technologies Used")
        st.markdown(
            "- **Python 3** — Core application logic\n"
            "- **Streamlit** — Interactive web dashboard & navigation\n"
            "- **Pandas** — Log parsing, normalization, filtering, and aggregation\n"
            "- **SQLite** — Local alert persistence, deduplication, and status tracking\n"
            "- **Plotly** — Interactive cybersecurity visualizations\n"
            "- **ReportLab** — Structured PDF investigation report generation"
        )

    st.divider()
    st.markdown("### 7 Deterministic Threat Detection Rules")
    st.dataframe(
        pd.DataFrame(RULE_DEFINITIONS).rename(
            columns={
                "rule": "Detection Rule",
                "severity_range": "Severity",
                "description": "Explanation",
            }
        ),
        width="stretch",
        hide_index=True,
    )

    st.divider()
    st.markdown("### Limitations & Scope Notice")
    st.warning(
        "**Simulated Data Only (No Live AWS Integration):** CAMPUS GUARD analyzes "
        "sanitized, simulated CloudTrail-style JSON and CSV datasets for academic demonstration "
        "and offline investigation training. It does not connect to or monitor live AWS accounts."
    )


def render_sidebar() -> str:
    """Render sidebar navigation and live dataset/alert status indicators."""
    with st.sidebar:
        st.markdown("## 🛡️ CAMPUS GUARD")
        st.caption("Cloud Security Log Analyzer")
        st.divider()

        selected_page = st.radio(
            "Navigation",
            options=NAV_PAGES,
            index=0,
        )

        st.divider()
        df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
        meta = st.session_state.get("dataset_meta", {})
        stored_alerts = get_alerts()

        if df_loaded is not None and not df_loaded.empty:
            st.success(f"Logs Loaded: {len(df_loaded)}")
            st.caption(f"Source: {meta.get('source_name', 'Uploaded')}")
        else:
            st.info("No dataset loaded yet")

        st.caption(f"Stored SQLite Alerts: **{len(stored_alerts)}**")
        st.caption("Mode: Offline / Simulated CloudTrail Logs")

    return selected_page


def main() -> None:
    """Initialize database, configure page, and dispatch active navigation view."""
    st.set_page_config(
        page_title="CAMPUS GUARD – Cloud Security Log Analyzer",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    init_db()
    load_custom_css()

    page = render_sidebar()

    if page == "Dashboard":
        render_dashboard()
    elif page == "Log Import":
        render_log_import()
    elif page == "Log Explorer":
        render_log_explorer()
    elif page == "Threat Detection":
        render_threat_detection()
    elif page == "Security Alerts":
        render_security_alerts()
    elif page == "Event Timeline":
        render_event_timeline()
    elif page == "Analytics":
        render_analytics()
    elif page == "Reports":
        render_reports()
    elif page == "About Project":
        render_about_project()


if __name__ == "__main__":
    main()
