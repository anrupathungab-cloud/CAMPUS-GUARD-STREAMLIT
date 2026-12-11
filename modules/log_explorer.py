"""Interactive Log Explorer: search, multi-filter, and inspect raw JSON log records."""

from __future__ import annotations

from datetime import time
import json

import pandas as pd
import streamlit as st


def filter_logs_dataframe(
    df: pd.DataFrame,
    event_query: str = "",
    principals: list[str] | None = None,
    source_ips: list[str] | None = None,
    event_sources: list[str] | None = None,
    event_status: str = "All",
    start_ts: pd.Timestamp | None = None,
    end_ts: pd.Timestamp | None = None,
) -> pd.DataFrame:
    """Apply all Log Explorer filters cleanly to a normalized DataFrame."""
    if df is None or df.empty:
        return pd.DataFrame(columns=df.columns if df is not None else [])

    mask = pd.Series(True, index=df.index)

    if event_query.strip():
        mask &= df["Event Name"].str.contains(
            event_query.strip(), case=False, na=False
        )
    if principals:
        mask &= df["Principal"].isin(principals)
    if source_ips:
        mask &= df["Source IP"].isin(source_ips)
    if event_sources:
        mask &= df["Event Source"].isin(event_sources)
    if event_status != "All":
        mask &= df["Event Status"] == event_status

    if start_ts is not None:
        mask &= df["Timestamp"].isna() | (df["Timestamp"] >= start_ts)
    if end_ts is not None:
        mask &= df["Timestamp"].isna() | (df["Timestamp"] <= end_ts)

    return df[mask].copy()


def render_log_explorer() -> None:
    """Render the interactive Log Explorer page."""
    st.markdown("## 🔎 Log Explorer")
    st.caption(
        "Search and filter normalized cloud security events by event name, principal, IP, "
        "service source, status, and date/time window, then inspect raw CloudTrail JSON."
    )

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    if df_loaded is None or df_loaded.empty:
        st.warning(
            "No logs loaded yet. Please go to **Log Import** to upload a JSON/CSV file or load sample data."
        )
        return

    with st.container():
        r1c1, r1c2, r1c3 = st.columns(3)
        with r1c1:
            event_query = st.text_input(
                "Search by Event Name",
                placeholder="e.g., ConsoleLogin, PutBucketPolicy, List",
            )
        with r1c2:
            principal_opts = sorted(df_loaded["Principal"].unique().tolist())
            selected_principals = st.multiselect(
                "Filter by Principal",
                options=principal_opts,
                placeholder="All principals",
            )
        with r1c3:
            ip_opts = sorted(df_loaded["Source IP"].unique().tolist())
            selected_ips = st.multiselect(
                "Filter by Source IP",
                options=ip_opts,
                placeholder="All source IPs",
            )

        r2c1, r2c2, r2c3, r2c4 = st.columns([2, 1, 2, 2])
        with r2c1:
            source_opts = sorted(df_loaded["Event Source"].unique().tolist())
            selected_sources = st.multiselect(
                "Filter by Event Source",
                options=source_opts,
                placeholder="All event sources",
            )
        with r2c2:
            status_choice = st.selectbox(
                "Event Status",
                options=["All", "Success", "Failed"],
                index=0,
            )

        valid_ts = df_loaded["Timestamp"].dropna()
        start_ts = None
        end_ts = None
        if not valid_ts.empty:
            min_dt = valid_ts.min().tz_convert("UTC")
            max_dt = valid_ts.max().tz_convert("UTC")

            with r2c3:
                start_date = st.date_input(
                    "Start Date (UTC)",
                    value=min_dt.date(),
                    min_value=min_dt.date(),
                    max_value=max_dt.date(),
                )
                start_time = st.time_input(
                    "Start Time (UTC)",
                    value=time(0, 0, 0),
                    step=60,
                )
            with r2c4:
                end_date = st.date_input(
                    "End Date (UTC)",
                    value=max_dt.date(),
                    min_value=min_dt.date(),
                    max_value=max_dt.date(),
                )
                end_time = st.time_input(
                    "End Time (UTC)",
                    value=time(23, 59, 59),
                    step=60,
                )

            start_ts = pd.Timestamp.combine(start_date, start_time).tz_localize("UTC")
            end_ts = pd.Timestamp.combine(end_date, end_time).tz_localize("UTC")

    filtered_df = filter_logs_dataframe(
        df_loaded,
        event_query=event_query,
        principals=selected_principals,
        source_ips=selected_ips,
        event_sources=selected_sources,
        event_status=status_choice,
        start_ts=start_ts,
        end_ts=end_ts,
    )
    st.session_state["filtered_logs"] = filtered_df

    st.markdown(f"### Matching Records: `{len(filtered_df)}` of `{len(df_loaded)}`")
    display_cols = [
        "Record ID",
        "Timestamp",
        "Event Name",
        "Event Source",
        "Principal",
        "Source IP",
        "AWS Region",
        "User Agent",
        "Error Code",
        "Event Status",
    ]
    st.dataframe(filtered_df[display_cols], width="stretch", hide_index=True)

    if filtered_df.empty:
        st.info("No log records match the current filter combination.")
        return

    st.divider()
    st.markdown("### 🔍 Inspect Individual Log Record")
    record_labels = [
        f"{row['Record ID']} | {row['Timestamp']} | {row['Event Name']} | {row['Principal']}"
        for _, row in filtered_df.iterrows()
    ]
    selected_idx = st.selectbox(
        "Select a log record to inspect",
        options=range(len(record_labels)),
        format_func=lambda i: record_labels[i],
    )
    rec = filtered_df.iloc[selected_idx]

    col_norm, col_json = st.columns(2, gap="large")
    with col_norm:
        st.markdown("#### Normalized Fields")
        detail_pairs = [
            ("Record ID", rec["Record ID"]),
            ("Timestamp", str(rec["Timestamp"])),
            ("Event Name", rec["Event Name"]),
            ("Event Source", rec["Event Source"]),
            ("Principal", f"{rec['Principal']} ({rec['Identity Type']})"),
            ("Source IP", rec["Source IP"]),
            ("AWS Region", rec["AWS Region"]),
            ("User Agent", rec["User Agent"]),
            ("Event Status", rec["Event Status"]),
            ("Error Code", rec["Error Code"] or "None"),
            ("Error Message", rec["Error Message"] or "None"),
            ("Request Parameters", rec["Request Parameters"]),
        ]
        st.dataframe(
            pd.DataFrame(detail_pairs, columns=["Field", "Value"]),
            width="stretch",
            hide_index=True,
        )

    with col_json:
        st.markdown("#### Original JSON Details")
        try:
            st.json(json.loads(rec["Original JSON"]))
        except Exception:
            st.code(str(rec["Original JSON"]), language="json")
