"""Log Import module: JSON/CSV upload, validation, normalization, and sample dataset loading."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from modules.log_normalizer import (
    LogValidationError,
    normalize_logs,
    parse_csv_bytes,
    parse_json_bytes,
)
from modules.threat_detector import run_and_persist_detection

BASE_DIR = Path(__file__).resolve().parent.parent
SAMPLE_JSON_PATH = BASE_DIR / "sample_data" / "sample_logs.json"
SAMPLE_CSV_PATH = BASE_DIR / "sample_data" / "sample_logs.csv"


def load_logs_from_bytes(
    raw_bytes: bytes,
    file_format: str,
    source_name: str,
    auto_detect: bool = True,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Parse, validate, normalize, and store logs in Streamlit session state."""
    fmt = file_format.lower().strip()
    if fmt == "json":
        raw_records = parse_json_bytes(raw_bytes)
    elif fmt == "csv":
        raw_records = parse_csv_bytes(raw_bytes)
    else:
        raise LogValidationError(
            f"Unsupported file format '{file_format}'. Please upload a .json or .csv file."
        )

    normalized_df = normalize_logs(raw_records)
    if normalized_df.empty:
        raise LogValidationError("No usable log rows remained after normalization.")

    is_simulated = bool(normalized_df["Simulated"].any()) or "sample" in source_name.lower()
    loaded_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    metadata: dict[str, Any] = {
        "source_name": source_name,
        "file_format": fmt.upper(),
        "record_count": int(len(normalized_df)),
        "loaded_at": loaded_at,
        "is_simulated": is_simulated,
        "valid_timestamps": int(normalized_df["Timestamp"].notna().sum()),
        "failed_events": int((normalized_df["Event Status"] == "Failed").sum()),
    }

    st.session_state["raw_records"] = raw_records
    st.session_state["normalized_logs"] = normalized_df
    st.session_state["dataset_meta"] = metadata

    if auto_detect:
        detected_alerts, inserted, skipped = run_and_persist_detection(
            normalized_df, dataset_source=source_name
        )
        metadata["last_detection"] = {
            "matched": len(detected_alerts),
            "inserted": inserted,
            "skipped": skipped,
        }
        st.session_state["detected_alerts"] = detected_alerts

    return normalized_df, metadata


def load_sample_dataset(
    kind: str = "json", auto_detect: bool = True
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Load the bundled simulated CloudTrail-style JSON or CSV dataset."""
    if kind.lower() == "csv":
        path = SAMPLE_CSV_PATH
        fmt = "csv"
    else:
        path = SAMPLE_JSON_PATH
        fmt = "json"

    if not path.exists():
        raise FileNotFoundError(f"Sample dataset not found at {path}")

    raw_bytes = path.read_bytes()
    return load_logs_from_bytes(
        raw_bytes=raw_bytes,
        file_format=fmt,
        source_name=f"Simulated Sample ({path.name})",
        auto_detect=auto_detect,
    )


def render_log_import() -> None:
    """Render the Log Import page in Streamlit."""
    st.markdown("## 📥 Log Import & Normalization")
    st.caption(
        "Upload CloudTrail-style JSON or CSV logs, or load our sanitized simulated datasets "
        "to normalize fields and start investigating."
    )

    with st.expander("ℹ️ Beginner Guide: How Log Import & Normalization Works", expanded=False):
        st.markdown(
            "- **JSON Upload:** Supports standard AWS CloudTrail exports (`{\"Records\": [...]}`), "
            "JSON arrays, single JSON event objects, or line-delimited JSON.\n"
            "- **CSV Upload:** Supports CloudTrail-style CSV exports with columns such as "
            "`eventTime`, `eventName`, `eventSource`, `sourceIPAddress`, and `userIdentity`.\n"
            "- **Normalization:** Automatically converts messy/nested fields (like `userIdentity`) "
            "into 11 consistent investigation columns while preserving the exact **Original JSON**."
        )

    auto_detect = st.checkbox(
        "Automatically run Threat Detection rules after import (duplicates are prevented in SQLite)",
        value=True,
    )

    col_upload, col_sample = st.columns([3, 2], gap="large")

    with col_upload:
        st.markdown("### Upload Log File")
        uploaded_file = st.file_uploader(
            "Choose a CloudTrail-style JSON or CSV file",
            type=["json", "csv"],
            help="Maximum file size depends on Streamlit server settings. Missing fields are handled safely.",
        )

        if uploaded_file is not None:
            file_ext = Path(uploaded_file.name).suffix.lstrip(".").lower()
            if st.button(
                f"Import & Normalize `{uploaded_file.name}`",
                type="primary",
                width="stretch",
            ):
                try:
                    raw_bytes = uploaded_file.getvalue()
                    df, meta = load_logs_from_bytes(
                        raw_bytes=raw_bytes,
                        file_format=file_ext,
                        source_name=uploaded_file.name,
                        auto_detect=auto_detect,
                    )
                    st.success(
                        f"Imported **{meta['record_count']}** records from `{uploaded_file.name}` "
                        f"({meta['failed_events']} failed events)."
                    )
                    if "last_detection" in meta:
                        det = meta["last_detection"]
                        st.info(
                            f"Threat Detection executed: **{det['matched']}** rule matches "
                            f"(**{det['inserted']}** new alerts saved, **{det['skipped']}** duplicates skipped)."
                        )
                except LogValidationError as exc:
                    st.error(f"Validation Error: {exc}")
                except Exception as exc:
                    st.error(f"Unexpected error while importing `{uploaded_file.name}`: {exc}")

    with col_sample:
        st.markdown("### Load Simulated Sample Data")
        st.info(
            "Simulated datasets contain sanitized CloudTrail-style normal and attack events "
            "demonstrating all 7 threat detection rules. No live AWS account is accessed."
        )
        btn_json = st.button(
            "Load Sample JSON (`sample_logs.json`)",
            width="stretch",
        )
        btn_csv = st.button(
            "Load Sample CSV (`sample_logs.csv`)",
            width="stretch",
        )

        if btn_json:
            try:
                _, meta = load_sample_dataset("json", auto_detect=auto_detect)
                st.success(
                    f"Loaded **{meta['record_count']}** simulated JSON records."
                )
                if "last_detection" in meta:
                    det = meta["last_detection"]
                    st.info(
                        f"Threat Detection: **{det['matched']}** matches "
                        f"(**{det['inserted']}** saved, **{det['skipped']}** duplicates skipped)."
                    )
            except Exception as exc:
                st.error(f"Failed to load sample JSON: {exc}")

        if btn_csv:
            try:
                _, meta = load_sample_dataset("csv", auto_detect=auto_detect)
                st.success(
                    f"Loaded **{meta['record_count']}** simulated CSV records."
                )
                if "last_detection" in meta:
                    det = meta["last_detection"]
                    st.info(
                        f"Threat Detection: **{det['matched']}** matches "
                        f"(**{det['inserted']}** saved, **{det['skipped']}** duplicates skipped)."
                    )
            except Exception as exc:
                st.error(f"Failed to load sample CSV: {exc}")

    st.divider()

    df_loaded: pd.DataFrame | None = st.session_state.get("normalized_logs")
    meta_loaded: dict[str, Any] = st.session_state.get("dataset_meta", {})

    if df_loaded is None or df_loaded.empty:
        st.warning(
            "No log dataset is currently loaded. Upload a JSON/CSV file or load a sample dataset above."
        )
        return

    st.markdown("### Normalized Dataset Preview")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Active Dataset", meta_loaded.get("source_name", "Loaded Logs"))
    m2.metric("Total Records", len(df_loaded))
    m3.metric("Unique Principals", int(df_loaded["Principal"].nunique()))
    m4.metric("Failed Events", int((df_loaded["Event Status"] == "Failed").sum()))

    if meta_loaded.get("is_simulated"):
        st.caption(
            "Simulated Dataset Notice: Current records are sanitized, simulated CloudTrail-style logs for academic analysis."
        )

    preview_cols = [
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
    st.dataframe(
        df_loaded[preview_cols],
        width="stretch",
        hide_index=True,
    )
