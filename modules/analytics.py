"""Interactive Plotly security analytics built strictly from loaded log data."""

from __future__ import annotations

from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.threat_detector import detect_threats

SEVERITY_COLORS = {
    "Critical": "#ef4444",
    "High": "#f97316",
    "Medium": "#eab308",
    "Low": "#06b6d4",
}


def _style_figure(fig: Any, title: str, height: int = 360) -> Any:
    fig.update_layout(
        title=title,
        template="plotly_dark",
        paper_bgcolor="rgba(15, 23, 42, 0.65)",
        plot_bgcolor="rgba(15, 23, 42, 0.35)",
        font=dict(color="#e2e8f0", family="Inter, Segoe UI, sans-serif"),
        height=height,
        margin=dict(l=20, r=20, t=50, b=24),
    )
    return fig


def build_analytics_figures(
    df: pd.DataFrame, alerts: list[dict[str, Any]]
) -> dict[str, Any]:
    """Build all 7 Plotly charts from actual normalized logs and detected alerts."""
    figures: dict[str, Any] = {}

    # 1. Events Over Time
    ts_df = df.dropna(subset=["Timestamp"]).copy()
    if not ts_df.empty:
        span_hours = (ts_df["Timestamp"].max() - ts_df["Timestamp"].min()).total_seconds() / 3600.0
        freq = "15min" if span_hours <= 48 else "1h"
        ts_df["Time Bucket"] = ts_df["Timestamp"].dt.floor(freq)
        over_time = (
            ts_df.groupby(["Time Bucket", "Event Status"])
            .size()
            .reset_index(name="Event Count")
        )
        fig_time = px.area(
            over_time,
            x="Time Bucket",
            y="Event Count",
            color="Event Status",
            markers=True,
            color_discrete_map={"Success": "#06b6d4", "Failed": "#ef4444"},
        )
    else:
        fig_time = px.scatter(title="No valid timestamps available")
    figures["events_over_time"] = _style_figure(fig_time, "1. Events Over Time")

    # 2. Event Source Distribution
    src_counts = df["Event Source"].value_counts().reset_index()
    src_counts.columns = ["Event Source", "Count"]
    fig_source = px.bar(
        src_counts,
        x="Count",
        y="Event Source",
        orientation="h",
        color="Count",
        color_continuous_scale=["#1d4ed8", "#06b6d4"],
    )
    fig_source.update_yaxes(categoryorder="total ascending")
    fig_source.update_coloraxes(showscale=False)
    figures["event_source_dist"] = _style_figure(
        fig_source, "2. Event Source Distribution"
    )

    # 3. Severity Distribution
    sev_order = ["Critical", "High", "Medium", "Low"]
    alerts_df = pd.DataFrame(alerts) if alerts else pd.DataFrame()
    sev_counts = {sev: 0 for sev in sev_order}
    if not alerts_df.empty:
        for sev, cnt in alerts_df["severity"].value_counts().items():
            if sev in sev_counts:
                sev_counts[sev] = int(cnt)
    sev_df = pd.DataFrame(
        {"Severity": sev_order, "Alert Count": [sev_counts[s] for s in sev_order]}
    )
    fig_sev = px.bar(
        sev_df,
        x="Severity",
        y="Alert Count",
        color="Severity",
        color_discrete_map=SEVERITY_COLORS,
    )
    figures["severity_dist"] = _style_figure(fig_sev, "3. Severity Distribution")

    # 4. Principal Activity
    prin_counts = (
        df.groupby(["Principal", "Event Status"])
        .size()
        .reset_index(name="Events")
    )
    fig_prin = px.bar(
        prin_counts,
        x="Principal",
        y="Events",
        color="Event Status",
        barmode="stack",
        color_discrete_map={"Success": "#3b82f6", "Failed": "#f97316"},
    )
    figures["principal_activity"] = _style_figure(fig_prin, "4. Principal Activity")

    # 5. API Activity
    api_counts = df["Event Name"].value_counts().head(12).reset_index()
    api_counts.columns = ["API / Event Name", "Calls"]
    fig_api = px.bar(
        api_counts,
        x="API / Event Name",
        y="Calls",
        color="Calls",
        color_continuous_scale=["#0ea5e9", "#22d3ee"],
    )
    fig_api.update_coloraxes(showscale=False)
    figures["api_activity"] = _style_figure(fig_api, "5. API Activity (Top Calls)")

    # 6. Suspicious Event Distribution (by Detection Rule)
    if not alerts_df.empty:
        rule_counts = alerts_df["detection_rule"].value_counts().reset_index()
        rule_counts.columns = ["Detection Rule", "Alerts"]
        fig_susp = px.bar(
            rule_counts,
            x="Alerts",
            y="Detection Rule",
            orientation="h",
            color="Alerts",
            color_continuous_scale=["#f59e0b", "#ef4444"],
        )
        fig_susp.update_yaxes(categoryorder="total ascending")
        fig_susp.update_coloraxes(showscale=False)
    else:
        fig_susp = px.bar(
            pd.DataFrame({"Detection Rule": ["None"], "Alerts": [0]}),
            x="Alerts",
            y="Detection Rule",
            orientation="h",
        )
    figures["suspicious_dist"] = _style_figure(
        fig_susp, "6. Suspicious Event Distribution (By Rule)"
    )

    # 7. Event Status Distribution
    status_counts = df["Event Status"].value_counts().reset_index()
    status_counts.columns = ["Event Status", "Count"]
    fig_status = px.pie(
        status_counts,
        names="Event Status",
        values="Count",
        hole=0.5,
        color="Event Status",
        color_discrete_map={"Success": "#10b981", "Failed": "#ef4444"},
    )
    figures["event_status_dist"] = _style_figure(
        fig_status, "7. Event Status Distribution"
    )

    return figures


def render_analytics() -> None:
    """Render the interactive Analytics page."""
    st.markdown("## 📈 Security Analytics")
    st.caption(
        "Interactive visual breakdown of event volume, service sources, principal behavior, "
        "API calls, and detected threats based on actual loaded logs."
    )

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    if df_loaded is None or df_loaded.empty:
        st.warning(
            "No logs loaded yet. Please import logs or load sample data in **Log Import** first."
        )
        return

    current_alerts = st.session_state.get("detected_alerts")
    if current_alerts is None:
        current_alerts = detect_threats(df_loaded)
        st.session_state["detected_alerts"] = current_alerts

    figs = build_analytics_figures(df_loaded, current_alerts)

    st.plotly_chart(figs["events_over_time"], width="stretch")

    c1, c2 = st.columns(2, gap="large")
    with c1:
        st.plotly_chart(figs["event_source_dist"], width="stretch")
    with c2:
        st.plotly_chart(figs["severity_dist"], width="stretch")

    c3, c4 = st.columns(2, gap="large")
    with c3:
        st.plotly_chart(figs["principal_activity"], width="stretch")
    with c4:
        st.plotly_chart(figs["api_activity"], width="stretch")

    c5, c6 = st.columns(2, gap="large")
    with c5:
        st.plotly_chart(figs["suspicious_dist"], width="stretch")
    with c6:
        st.plotly_chart(figs["event_status_dist"], width="stretch")
