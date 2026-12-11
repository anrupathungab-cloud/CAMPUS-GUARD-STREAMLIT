"""Security Alerts management page backed by SQLite persistence."""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from database.db import (
    VALID_SEVERITIES,
    VALID_STATUSES,
    bulk_update_alert_status,
    clear_alerts,
    get_alerts,
    update_alert_status,
)


def render_security_alerts() -> None:
    """Render the SQLite-backed Security Alerts triage and management page."""
    st.markdown("## 🚨 Security Alerts Management")
    st.caption(
        "Triage detected threats, inspect linked CloudTrail JSON records, and persist "
        "investigation status updates (`New`, `Under Review`, `Resolved`) in SQLite."
    )

    all_alerts = get_alerts()

    if all_alerts.empty:
        st.info(
            "No alerts are currently stored in the SQLite database. "
            "Load logs in **Log Import** and run **Threat Detection** to generate alerts."
        )
        return

    # Summary KPIs
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Stored Alerts", len(all_alerts))
    c2.metric("New", int((all_alerts["Investigation Status"] == "New").sum()))
    c3.metric(
        "Under Review",
        int((all_alerts["Investigation Status"] == "Under Review").sum()),
    )
    c4.metric(
        "Resolved", int((all_alerts["Investigation Status"] == "Resolved").sum())
    )

    # Filters
    st.markdown("### Filter Alerts")
    f1, f2, f3, f4 = st.columns(4)
    with f1:
        sev_filter = st.selectbox(
            "Severity", options=["All", *VALID_SEVERITIES], index=0
        )
    with f2:
        status_filter = st.selectbox(
            "Investigation Status", options=["All", *VALID_STATUSES], index=0
        )
    with f3:
        rule_options = ["All"] + sorted(all_alerts["Detection Rule"].unique().tolist())
        rule_filter = st.selectbox("Detection Rule", options=rule_options, index=0)
    with f4:
        search_text = st.text_input(
            "Search Principal / IP / Event",
            placeholder="e.g., student_dev or 203.0.113.88",
        ).strip()

    filtered = get_alerts(
        status=status_filter, severity=sev_filter, rule=rule_filter
    )
    if search_text and not filtered.empty:
        mask = (
            filtered["Principal"].str.contains(search_text, case=False, na=False)
            | filtered["Source IP"].str.contains(search_text, case=False, na=False)
            | filtered["Event Name"].str.contains(search_text, case=False, na=False)
            | filtered["Detection Reason"].str.contains(search_text, case=False, na=False)
        )
        filtered = filtered[mask]

    st.markdown(f"### Alert Queue ({len(filtered)} matching alerts)")
    table_cols = [
        "Alert ID",
        "Timestamp",
        "Principal",
        "Source IP",
        "Event Name",
        "Detection Rule",
        "Severity",
        "Detection Reason",
        "Investigation Status",
    ]
    st.dataframe(filtered[table_cols], width="stretch", hide_index=True)

    if filtered.empty:
        return

    st.divider()
    col_triage, col_bulk = st.columns([3, 2], gap="large")

    with col_triage:
        st.markdown("### Inspect Alert & Update Investigation Status")
        alert_ids = filtered["Alert ID"].tolist()
        selected_id = st.selectbox("Select Alert ID", options=alert_ids, index=0)
        selected_row = filtered[filtered["Alert ID"] == selected_id].iloc[0]

        st.markdown(
            f"**Rule:** {selected_row['Detection Rule']}  |  "
            f"**Severity:** `{selected_row['Severity']}`  |  "
            f"**Current Status:** `{selected_row['Investigation Status']}`"
        )
        st.markdown(f"**Reason:** {selected_row['Detection Reason']}")
        st.markdown(
            f"**Principal:** `{selected_row['Principal']}`  |  "
            f"**Source IP:** `{selected_row['Source IP']}`  |  "
            f"**Log Record Ref:** `{selected_row['Log Record Ref']}`"
        )

        new_status = st.selectbox(
            "Update Investigation Status",
            options=list(VALID_STATUSES),
            index=list(VALID_STATUSES).index(selected_row["Investigation Status"]),
            key="single_alert_status_select",
        )
        if st.button("Save Status Update", type="primary"):
            updated = update_alert_status(selected_id, new_status)
            if updated:
                st.success(f"Alert `{selected_id}` updated to **{new_status}** in SQLite.")
                st.rerun()
            else:
                st.error(f"Failed to update alert `{selected_id}`.")

        with st.expander("📄 Linked Original CloudTrail JSON Record", expanded=True):
            try:
                parsed_json = json.loads(selected_row["Original JSON"])
                st.json(parsed_json)
            except Exception:
                st.code(str(selected_row["Original JSON"]), language="json")

    with col_bulk:
        st.markdown("### Bulk Triage & Maintenance")
        selected_bulk = st.multiselect(
            "Select multiple alerts to update",
            options=alert_ids,
        )
        bulk_status = st.selectbox(
            "Target Status",
            options=list(VALID_STATUSES),
            key="bulk_alert_status_select",
        )
        if st.button("Apply Bulk Status Update", width="stretch"):
            count = bulk_update_alert_status(selected_bulk, bulk_status)
            if count > 0:
                st.success(f"Updated **{count}** alert(s) to **{bulk_status}**.")
                st.rerun()
            else:
                st.warning("Select at least one Alert ID to update.")

        st.divider()
        st.caption("Reset SQLite alert store (useful for starting a fresh demo):")
        if st.button("Clear All Stored Alerts", width="stretch"):
            deleted = clear_alerts()
            st.warning(f"Cleared {deleted} alert(s) from SQLite.")
            st.rerun()
