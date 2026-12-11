"""Chronological Event Timeline for forensic activity reconstruction."""

from __future__ import annotations

from datetime import time
import json

import pandas as pd
import streamlit as st

from modules.log_explorer import filter_logs_dataframe
from modules.threat_detector import detect_threats, get_suspicious_record_map


def build_timeline_dataframe(
    df: pd.DataFrame,
    suspicious_map: dict[str, list[dict[str, str]]],
    ascending: bool = True,
) -> pd.DataFrame:
    """Sort events chronologically and annotate suspicious activity flags."""
    if df is None or df.empty:
        return pd.DataFrame()

    timeline = df.sort_values(
        by="Timestamp", ascending=ascending, na_position="last"
    ).reset_index(drop=True)

    flags: list[str] = []
    severities: list[str] = []
    rules: list[str] = []

    severity_rank = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

    for _, row in timeline.iterrows():
        rid = str(row["Record ID"])
        matches = suspicious_map.get(rid, [])
        if matches:
            flags.append("⚠️ Suspicious")
            top_match = max(
                matches, key=lambda m: severity_rank.get(m["severity"], 0)
            )
            severities.append(top_match["severity"])
            rules.append(", ".join(sorted({m["rule"] for m in matches})))
        else:
            flags.append("✅ Normal")
            severities.append("None")
            rules.append("-")

    timeline["Risk Flag"] = flags
    timeline["Highest Severity"] = severities
    timeline["Matched Rules"] = rules
    return timeline


def render_event_timeline() -> None:
    """Render the chronological Event Timeline page."""
    st.markdown("## ⏱️ Chronological Event Timeline")
    st.caption(
        "Reconstruct the exact sequence of cloud actions, highlight suspicious activity, "
        "and inspect surrounding events before and after any selected action."
    )

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    if df_loaded is None or df_loaded.empty:
        st.warning(
            "No logs loaded yet. Please go to **Log Import** to load logs first."
        )
        return

    current_alerts = st.session_state.get("detected_alerts")
    if current_alerts is None:
        current_alerts = detect_threats(df_loaded)
        st.session_state["detected_alerts"] = current_alerts

    suspicious_map = get_suspicious_record_map(df_loaded, current_alerts)

    # Timeline Filters
    f1, f2, f3, f4 = st.columns(4)
    with f1:
        principal_opts = sorted(df_loaded["Principal"].unique().tolist())
        sel_principals = st.multiselect(
            "Principal", options=principal_opts, placeholder="All principals"
        )
    with f2:
        ip_opts = sorted(df_loaded["Source IP"].unique().tolist())
        sel_ips = st.multiselect(
            "Source IP", options=ip_opts, placeholder="All source IPs"
        )
    with f3:
        event_query = st.text_input(
            "Event Name Filter", placeholder="e.g., ConsoleLogin, Policy"
        )
    with f4:
        only_suspicious = st.checkbox("Highlight / Show Suspicious Only", value=False)
        sort_asc = st.checkbox("Chronological Order (Oldest First)", value=True)

    valid_ts = df_loaded["Timestamp"].dropna()
    start_ts = None
    end_ts = None
    if not valid_ts.empty:
        min_dt = valid_ts.min().tz_convert("UTC")
        max_dt = valid_ts.max().tz_convert("UTC")
        t1, t2 = st.columns(2)
        with t1:
            s_date = st.date_input(
                "From Date (UTC)",
                value=min_dt.date(),
                min_value=min_dt.date(),
                max_value=max_dt.date(),
                key="tl_start_date",
            )
            s_time = st.time_input(
                "From Time (UTC)", value=time(0, 0, 0), step=60, key="tl_start_time"
            )
        with t2:
            e_date = st.date_input(
                "To Date (UTC)",
                value=max_dt.date(),
                min_value=min_dt.date(),
                max_value=max_dt.date(),
                key="tl_end_date",
            )
            e_time = st.time_input(
                "To Time (UTC)", value=time(23, 59, 59), step=60, key="tl_end_time"
            )
        start_ts = pd.Timestamp.combine(s_date, s_time).tz_localize("UTC")
        end_ts = pd.Timestamp.combine(e_date, e_time).tz_localize("UTC")

    filtered = filter_logs_dataframe(
        df_loaded,
        event_query=event_query,
        principals=sel_principals,
        source_ips=sel_ips,
        start_ts=start_ts,
        end_ts=end_ts,
    )

    timeline_df = build_timeline_dataframe(
        filtered, suspicious_map=suspicious_map, ascending=sort_asc
    )
    if only_suspicious and not timeline_df.empty:
        timeline_df = timeline_df[
            timeline_df["Risk Flag"] == "⚠️ Suspicious"
        ].reset_index(drop=True)

    st.markdown(f"### Timeline Events ({len(timeline_df)})")
    if timeline_df.empty:
        st.info("No events match the selected timeline filters.")
        return

    tl_cols = [
        "Risk Flag",
        "Highest Severity",
        "Timestamp",
        "Record ID",
        "Event Name",
        "Principal",
        "Source IP",
        "Event Status",
        "Matched Rules",
    ]
    st.dataframe(timeline_df[tl_cols], width="stretch", hide_index=True)

    st.divider()
    st.markdown("### 🔬 Event Inspector & Surrounding Activities")

    event_labels = [
        f"[{row['Risk Flag']}] {row['Timestamp']} — {row['Event Name']} ({row['Principal']} @ {row['Source IP']}) [{row['Record ID']}]"
        for _, row in timeline_df.iterrows()
    ]
    sel_pos = st.selectbox(
        "Select an event from the timeline to inspect",
        options=range(len(event_labels)),
        format_func=lambda i: event_labels[i],
    )
    selected_event = timeline_df.iloc[sel_pos]
    selected_rid = str(selected_event["Record ID"])

    if selected_event["Risk Flag"] == "⚠️ Suspicious":
        st.error(
            f"**Suspicious Event ({selected_event['Highest Severity']}):** "
            f"{selected_event['Matched Rules']}"
        )
    else:
        st.success("This event did not trigger a threat detection rule.")

    col_orig, col_ctx = st.columns([2, 3], gap="large")
    with col_orig:
        st.markdown("#### Original Event Record")
        try:
            st.json(json.loads(selected_event["Original JSON"]))
        except Exception:
            st.code(str(selected_event["Original JSON"]), language="json")

    with col_ctx:
        st.markdown("#### Surrounding Activities (Investigation Context)")
        window_size = st.slider(
            "Events before and after selected record", min_value=2, max_value=10, value=4
        )
        full_chrono = build_timeline_dataframe(
            df_loaded, suspicious_map=suspicious_map, ascending=True
        )
        match_indices = full_chrono.index[
            full_chrono["Record ID"].astype(str) == selected_rid
        ].tolist()
        if match_indices:
            center_idx = match_indices[0]
            low_idx = max(0, center_idx - window_size)
            high_idx = min(len(full_chrono), center_idx + window_size + 1)
            surrounding = full_chrono.iloc[low_idx:high_idx].copy()
            surrounding["Selected"] = surrounding["Record ID"].astype(str).apply(
                lambda r: "👉 TARGET" if r == selected_rid else ""
            )
            ctx_cols = [
                "Selected",
                "Risk Flag",
                "Timestamp",
                "Record ID",
                "Event Name",
                "Principal",
                "Source IP",
                "Event Status",
            ]
            st.dataframe(surrounding[ctx_cols], width="stretch", hide_index=True)
        else:
            st.info("Could not locate surrounding events.")
