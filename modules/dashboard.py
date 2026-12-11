"""Executive cybersecurity dashboard computed dynamically from loaded logs and alerts."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

from database.db import get_alerts
from modules.log_import import load_sample_dataset
from modules.threat_detector import detect_threats, get_suspicious_record_map

SEVERITY_COLORS = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#eab308",
    "Low": "#06b6d4",
}


def _apply_dark_chart_layout(fig: Any, title: str, height: int = 340) -> Any:
    fig.update_layout(
        title=title,
        template="plotly_dark",
        paper_bgcolor="rgba(15, 23, 42, 0.65)",
        plot_bgcolor="rgba(15, 23, 42, 0.35)",
        font=dict(color="#e2e8f0", family="Inter, Segoe UI, sans-serif"),
        height=height,
        margin=dict(l=20, r=20, t=48, b=20),
    )
    return fig


def render_dashboard() -> None:
    """Render the CAMPUS GUARD Dashboard page."""
    st.markdown("## 📊 Security Operations Dashboard")
    st.caption(
        "Real-time summary computed strictly from your currently loaded CloudTrail-style logs "
        "and detected threat alerts."
    )

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    meta: dict[str, Any] = st.session_state.get("dataset_meta", {})

    if df_loaded is None or df_loaded.empty:
        st.info(
            "No log dataset is loaded yet. Upload a JSON/CSV log file in **Log Import** "
            "or click below to load the simulated CloudTrail sample dataset."
        )
        col_a, col_b = st.columns(2)
        with col_a:
            if st.button("🚀 Load Simulated Sample JSON (`sample_logs.json`)", type="primary", width="stretch"):
                load_sample_dataset("json", auto_detect=True)
                st.rerun()
        with col_b:
            if st.button("📄 Load Simulated Sample CSV (`sample_logs.csv`)", width="stretch"):
                load_sample_dataset("csv", auto_detect=True)
                st.rerun()
        return

    # Compute alerts for the active dataset + fetch persisted status from SQLite
    current_alerts = st.session_state.get("detected_alerts")
    if current_alerts is None:
        current_alerts = detect_threats(df_loaded)
        st.session_state["detected_alerts"] = current_alerts

    suspicious_map = get_suspicious_record_map(df_loaded, current_alerts)
    alerts_df = pd.DataFrame(current_alerts) if current_alerts else pd.DataFrame()
    persisted_alerts_df = get_alerts()

    total_logs = int(len(df_loaded))
    total_suspicious_events = int(
        df_loaded["Record ID"].astype(str).isin(suspicious_map.keys()).sum()
    )

    if not alerts_df.empty:
        crit_count = int((alerts_df["severity"] == "Critical").sum())
        high_count = int((alerts_df["severity"] == "High").sum())
        med_count = int((alerts_df["severity"] == "Medium").sum())
        low_count = int((alerts_df["severity"] == "Low").sum())
    else:
        crit_count = high_count = med_count = low_count = 0

    if meta.get("is_simulated"):
        st.caption(
            f"Active Dataset: **{meta.get('source_name', 'Sample Logs')}** "
            f"(Simulated, sanitized CloudTrail-style telemetry) • Persisted SQLite alerts: **{len(persisted_alerts_df)}**"
        )
    else:
        st.caption(
            f"Active Dataset: **{meta.get('source_name', 'Uploaded Logs')}** • "
            f"Persisted SQLite alerts: **{len(persisted_alerts_df)}**"
        )

    # Top KPI cards
    k1, k2, k3, k4, k5, k6 = st.columns(6)
    k1.metric("Total Logs Processed", total_logs)
    k2.metric("Suspicious Events", total_suspicious_events)
    k3.metric("Critical Alerts", crit_count)
    k4.metric("High Alerts", high_count)
    k5.metric("Medium Alerts", med_count)
    k6.metric("Low Alerts", low_count)

    st.divider()

    # Row 1 Charts: Event Distribution & Severity Distribution
    c_left, c_right = st.columns(2, gap="large")

    with c_left:
        event_counts = (
            df_loaded["Event Name"]
            .value_counts()
            .head(10)
            .reset_index()
        )
        event_counts.columns = ["Event Name", "Count"]
        fig_events = px.bar(
            event_counts,
            x="Count",
            y="Event Name",
            orientation="h",
            color="Count",
            color_continuous_scale=["#0284c7", "#06b6d4", "#38bdf8"],
        )
        fig_events.update_yaxes(categoryorder="total ascending")
        fig_events.update_coloraxes(showscale=False)
        _apply_dark_chart_layout(fig_events, "Event Distribution (Top API Actions)")
        st.plotly_chart(fig_events, width="stretch")

    with c_right:
        sev_order = ["Critical", "High", "Medium", "Low"]
        sev_data = pd.DataFrame(
            {
                "Severity": sev_order,
                "Alerts": [crit_count, high_count, med_count, low_count],
            }
        )
        fig_sev = px.pie(
            sev_data,
            names="Severity",
            values="Alerts",
            hole=0.5,
            color="Severity",
            color_discrete_map=SEVERITY_COLORS,
        )
        _apply_dark_chart_layout(fig_sev, "Alert Severity Distribution")
        st.plotly_chart(fig_sev, width="stretch")

    # Row 2: Most Active Principals & Recent Suspicious Activities
    c_prin, c_susp = st.columns([2, 3], gap="large")

    with c_prin:
        principal_counts = (
            df_loaded.groupby(["Principal", "Event Status"])
            .size()
            .reset_index(name="Events")
        )
        top_principals = (
            df_loaded["Principal"].value_counts().head(8).index.tolist()
        )
        principal_counts = principal_counts[
            principal_counts["Principal"].isin(top_principals)
        ]
        fig_prin = px.bar(
            principal_counts,
            x="Principal",
            y="Events",
            color="Event Status",
            barmode="stack",
            color_discrete_map={"Success": "#06b6d4", "Failed": "#ef4444"},
        )
        _apply_dark_chart_layout(fig_prin, "Most Active Principals")
        st.plotly_chart(fig_prin, width="stretch")

    with c_susp:
        st.markdown("### 🚨 Recent Suspicious Activities")
        if alerts_df.empty:
            st.success("No suspicious activities detected in the active dataset.")
        else:
            susp_view = (
                alerts_df.sort_values(by="timestamp", ascending=False)
                .head(8)[
                    [
                        "timestamp",
                        "severity",
                        "detection_rule",
                        "principal",
                        "source_ip",
                        "event_name",
                    ]
                ]
                .rename(
                    columns={
                        "timestamp": "Timestamp",
                        "severity": "Severity",
                        "detection_rule": "Detection Rule",
                        "principal": "Principal",
                        "source_ip": "Source IP",
                        "event_name": "Event Name",
                    }
                )
            )
            st.dataframe(susp_view, width="stretch", hide_index=True)

    st.divider()
    st.markdown("### 🕒 Recent Activities")
    recent_df = (
        df_loaded.sort_values(by="Timestamp", ascending=False, na_position="last")
        .head(10)[
            [
                "Record ID",
                "Timestamp",
                "Event Name",
                "Event Source",
                "Principal",
                "Source IP",
                "AWS Region",
                "Event Status",
            ]
        ]
    )
    st.dataframe(recent_df, width="stretch", hide_index=True)
