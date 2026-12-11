"""Report Generation module: CSV log export and ReportLab PDF investigation reports."""

from __future__ import annotations

from datetime import datetime, timezone
import io
from typing import Any

import pandas as pd
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
import streamlit as st

from database.db import get_alerts
from modules.threat_detector import detect_threats

EXPORT_COLUMNS = [
    "Record ID",
    "Timestamp",
    "Event Name",
    "Event Source",
    "Principal",
    "Identity Type",
    "Source IP",
    "AWS Region",
    "User Agent",
    "Error Code",
    "Error Message",
    "Request Parameters",
    "Event Status",
]


def generate_logs_csv_bytes(df: pd.DataFrame) -> bytes:
    """Convert normalized/filtered logs DataFrame into UTF-8 CSV bytes."""
    if df is None or df.empty:
        return b""
    cols = [c for c in EXPORT_COLUMNS if c in df.columns]
    export_df = df[cols].copy()
    return export_df.to_csv(index=False).encode("utf-8")


def generate_alerts_csv_bytes(alerts_df: pd.DataFrame) -> bytes:
    """Convert detected/persisted alerts DataFrame into UTF-8 CSV bytes."""
    if alerts_df is None or alerts_df.empty:
        return b""
    cols = [c for c in alerts_df.columns if c != "Original JSON"]
    return alerts_df[cols].to_csv(index=False).encode("utf-8")


def generate_pdf_report(
    logs_df: pd.DataFrame,
    alerts_df: pd.DataFrame,
    dataset_name: str = "CloudTrail-style Log Dataset",
    is_simulated: bool = True,
    analyst_note: str = "",
) -> bytes:
    """Generate a structured cybersecurity investigation PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title="CAMPUS GUARD – Cloud Security Log Analysis Report",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CGTitle",
        parent=styles["Title"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    heading_style = ParagraphStyle(
        "CGHeading",
        parent=styles["Heading2"],
        fontSize=12,
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "CGBody",
        parent=styles["BodyText"],
        fontSize=9.5,
        leading=13,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "CGCell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10,
        textColor=colors.HexColor("#0f172a"),
    )
    cell_header_style = ParagraphStyle(
        "CGCellHeader",
        parent=styles["BodyText"],
        fontSize=8.5,
        leading=10,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )

    generated_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_logs = int(len(logs_df)) if logs_df is not None else 0
    failed_logs = (
        int((logs_df["Event Status"] == "Failed").sum())
        if logs_df is not None and not logs_df.empty
        else 0
    )
    success_logs = total_logs - failed_logs
    unique_principals = (
        int(logs_df["Principal"].nunique())
        if logs_df is not None and not logs_df.empty
        else 0
    )
    unique_ips = (
        int(logs_df["Source IP"].nunique())
        if logs_df is not None and not logs_df.empty
        else 0
    )

    total_alerts = int(len(alerts_df)) if alerts_df is not None else 0
    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    if alerts_df is not None and not alerts_df.empty:
        sev_col = "Severity" if "Severity" in alerts_df.columns else "severity"
        for sev in sev_counts:
            sev_counts[sev] = int((alerts_df[sev_col] == sev).sum())

    story: list[Any] = []
    story.append(Paragraph("CAMPUS GUARD – Cloud Security Log Analysis Report", title_style))
    story.append(
        Paragraph(
            f"<b>Generated At:</b> {generated_utc} &nbsp;|&nbsp; "
            f"<b>Dataset:</b> {dataset_name}",
            body_style,
        )
    )
    if is_simulated:
        story.append(
            Paragraph(
                "<i>Academic Simulation Notice: This report analyzes sanitized, simulated "
                "CloudTrail-style telemetry and does not reflect live AWS monitoring.</i>",
                body_style,
            )
        )
    story.append(Spacer(1, 10))

    # 1. Investigation Summary
    story.append(Paragraph("1. Investigation Summary", heading_style))
    summary_text = (
        f"CAMPUS GUARD processed <b>{total_logs}</b> log record(s) across "
        f"<b>{unique_principals}</b> unique principal(s) and <b>{unique_ips}</b> source IP address(es). "
        f"The deterministic rule engine identified <b>{total_alerts}</b> security alert(s) "
        f"(Critical: {sev_counts['Critical']}, High: {sev_counts['High']}, "
        f"Medium: {sev_counts['Medium']}, Low: {sev_counts['Low']})."
    )
    story.append(Paragraph(summary_text, body_style))
    if analyst_note.strip():
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"<b>Analyst Notes:</b> {analyst_note.strip()}", body_style))

    # 2. Event Statistics
    story.append(Paragraph("2. Event Statistics", heading_style))
    top_apis = "N/A"
    top_sources = "N/A"
    if logs_df is not None and not logs_df.empty:
        top_apis = ", ".join(
            f"{k} ({v})" for k, v in logs_df["Event Name"].value_counts().head(5).items()
        )
        top_sources = ", ".join(
            f"{k} ({v})" for k, v in logs_df["Event Source"].value_counts().head(4).items()
        )

    stats_data = [
        [Paragraph("Metric", cell_header_style), Paragraph("Value", cell_header_style)],
        [Paragraph("Total Logs Included", cell_style), Paragraph(str(total_logs), cell_style)],
        [Paragraph("Successful Events", cell_style), Paragraph(str(success_logs), cell_style)],
        [Paragraph("Failed Events", cell_style), Paragraph(str(failed_logs), cell_style)],
        [Paragraph("Unique Principals", cell_style), Paragraph(str(unique_principals), cell_style)],
        [Paragraph("Unique Source IPs", cell_style), Paragraph(str(unique_ips), cell_style)],
        [Paragraph("Top Event Sources", cell_style), Paragraph(top_sources, cell_style)],
        [Paragraph("Top API Actions", cell_style), Paragraph(top_apis, cell_style)],
    ]
    stats_table = Table(stats_data, colWidths=[2.1 * inch, 5.2 * inch])
    stats_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(stats_table)

    # 3. Severity Distribution
    story.append(Paragraph("3. Severity Distribution", heading_style))
    sev_rows = [
        [
            Paragraph("Severity Level", cell_header_style),
            Paragraph("Alert Count", cell_header_style),
            Paragraph("Share (%)", cell_header_style),
        ]
    ]
    for sev in ("Critical", "High", "Medium", "Low"):
        cnt = sev_counts[sev]
        pct = f"{(cnt / total_alerts * 100):.1f}%" if total_alerts > 0 else "0.0%"
        sev_rows.append(
            [
                Paragraph(sev, cell_style),
                Paragraph(str(cnt), cell_style),
                Paragraph(pct, cell_style),
            ]
        )
    sev_table = Table(sev_rows, colWidths=[2.4 * inch, 2.4 * inch, 2.5 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sev_table)

    # 4. Detected Alerts
    story.append(Paragraph("4. Detected Security Alerts", heading_style))
    if alerts_df is None or alerts_df.empty:
        story.append(Paragraph("No security alerts were detected.", body_style))
    else:
        alert_rows = [
            [
                Paragraph("ID / Time", cell_header_style),
                Paragraph("Severity", cell_header_style),
                Paragraph("Rule & Event", cell_header_style),
                Paragraph("Principal / IP", cell_header_style),
                Paragraph("Status", cell_header_style),
                Paragraph("Detection Reason", cell_header_style),
            ]
        ]
        for idx, row in alerts_df.iterrows():
            aid = row.get("Alert ID", f"DET-{idx + 1:03d}")
            ts = row.get("Timestamp", row.get("timestamp", ""))
            sev = row.get("Severity", row.get("severity", ""))
            rule = row.get("Detection Rule", row.get("detection_rule", ""))
            ev = row.get("Event Name", row.get("event_name", ""))
            prin = row.get("Principal", row.get("principal", ""))
            ip = row.get("Source IP", row.get("source_ip", ""))
            status = row.get("Investigation Status", row.get("status", "New"))
            reason = row.get("Detection Reason", row.get("detection_reason", ""))

            alert_rows.append(
                [
                    Paragraph(f"<b>{aid}</b><br/>{ts}", cell_style),
                    Paragraph(str(sev), cell_style),
                    Paragraph(f"<b>{rule}</b><br/>{ev}", cell_style),
                    Paragraph(f"{prin}<br/>{ip}", cell_style),
                    Paragraph(str(status), cell_style),
                    Paragraph(str(reason), cell_style),
                ]
            )

        alerts_table = Table(
            alert_rows,
            colWidths=[1.15 * inch, 0.65 * inch, 1.45 * inch, 1.15 * inch, 0.7 * inch, 2.2 * inch],
            repeatRows=1,
        )
        alerts_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(alerts_table)

    doc.build(story)
    return buffer.getvalue()


def render_reports() -> None:
    """Render the Report Generation and Export page."""
    st.markdown("## 📄 Reports & Export")
    st.caption(
        "Export filtered investigation logs as CSV or generate a formal ReportLab PDF "
        "incident report containing statistics, severity breakdown, and detected alerts."
    )

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    if df_loaded is None or df_loaded.empty:
        st.warning(
            "No logs loaded yet. Please go to **Log Import** to load a dataset first."
        )
        return

    meta: dict[str, Any] = st.session_state.get("dataset_meta", {})
    filtered_df: pd.DataFrame | None = st.session_state.get("filtered_logs")

    use_filtered = False
    if filtered_df is not None and not filtered_df.empty and len(filtered_df) != len(df_loaded):
        use_filtered = st.checkbox(
            f"Export only Log Explorer filtered subset ({len(filtered_df)} of {len(df_loaded)} records)",
            value=True,
        )

    target_logs = filtered_df if (use_filtered and filtered_df is not None) else df_loaded

    db_alerts = get_alerts()
    if db_alerts.empty:
        detected = st.session_state.get("detected_alerts") or detect_threats(df_loaded)
        alerts_for_report = pd.DataFrame(detected)
    else:
        alerts_for_report = db_alerts

    analyst_note = st.text_area(
        "Optional Investigation Notes (included in PDF report)",
        placeholder="e.g., Initial brute-force attempts against student_dev followed by off-hours API enumeration and S3 policy tampering.",
    )

    col_csv, col_pdf = st.columns(2, gap="large")

    with col_csv:
        st.markdown("### 📊 CSV Exports")
        st.write(f"Selected log scope: **{len(target_logs)}** normalized record(s).")
        csv_bytes = generate_logs_csv_bytes(target_logs)
        st.download_button(
            label="⬇️ Download Logs as CSV",
            data=csv_bytes,
            file_name="campus_guard_filtered_logs.csv",
            mime="text/csv",
            type="primary",
            width="stretch",
        )

        if not alerts_for_report.empty:
            alerts_csv = generate_alerts_csv_bytes(alerts_for_report)
            st.download_button(
                label="⬇️ Download Alerts as CSV",
                data=alerts_csv,
                file_name="campus_guard_security_alerts.csv",
                mime="text/csv",
                width="stretch",
            )

    with col_pdf:
        st.markdown("### 📑 PDF Investigation Report")
        st.write(
            f"Includes summary, statistics for **{len(target_logs)}** log(s), "
            f"**{len(alerts_for_report)}** alert(s), severity distribution, and timestamp."
        )
        pdf_bytes = generate_pdf_report(
            logs_df=target_logs,
            alerts_df=alerts_for_report,
            dataset_name=meta.get("source_name", "Loaded CloudTrail Logs"),
            is_simulated=bool(meta.get("is_simulated", False)),
            analyst_note=analyst_note,
        )
        st.download_button(
            label="⬇️ Download PDF Security Report",
            data=pdf_bytes,
            file_name="campus_guard_security_report.pdf",
            mime="application/pdf",
            type="primary",
            width="stretch",
        )

    st.divider()
    st.markdown("### Report Content Preview")
    p1, p2, p3 = st.columns(3)
    p1.metric("Logs in Export", len(target_logs))
    p2.metric("Alerts in Report", len(alerts_for_report))
    p3.metric("Generated Timestamp", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
