"""Log parsing, validation, and normalization for CloudTrail-style security logs."""

from __future__ import annotations

import ast
import io
import json
from typing import Any

import pandas as pd

NORMALIZED_COLUMNS = [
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
    "Simulated",
    "Original JSON",
]

RECOGNIZED_LOG_KEYS = {
    "eventTime",
    "eventName",
    "eventSource",
    "awsRegion",
    "sourceIPAddress",
    "userIdentity",
    "userAgent",
    "errorCode",
    "errorMessage",
    "requestParameters",
    "timestamp",
    "Timestamp",
    "event_name",
    "Event Name",
    "event_source",
    "Event Source",
    "principal",
    "Principal",
    "source_ip",
    "Source IP",
    "aws_region",
    "AWS Region",
}


class LogValidationError(ValueError):
    """Raised when an uploaded log file fails structural or format validation."""


def _is_missing(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, float) and pd.isna(value):
        return True
    if isinstance(value, str) and value.strip().lower() in {"", "nan", "none", "null"}:
        return True
    return False


def _clean_str(value: Any, default: str = "") -> str:
    if _is_missing(value):
        return default
    return str(value).strip()


def _parse_maybe_dict(value: Any) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    if _is_missing(value):
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            try:
                parsed = ast.literal_eval(text)
                if isinstance(parsed, dict):
                    return parsed
            except (ValueError, SyntaxError):
                return None
    return None


def _get_first(record: dict[str, Any], keys: tuple[str, ...], default: Any = None) -> Any:
    for key in keys:
        if key in record and not _is_missing(record[key]):
            return record[key]
    return default


def _extract_principal_and_type(record: dict[str, Any]) -> tuple[str, str]:
    raw_identity = _get_first(record, ("userIdentity", "user_identity", "User Identity"))
    identity_dict = _parse_maybe_dict(raw_identity)

    identity_type = "Unknown"
    if identity_dict:
        identity_type = _clean_str(identity_dict.get("type"), "Unknown")
        session_ctx = _parse_maybe_dict(identity_dict.get("sessionContext")) or {}
        session_issuer = _parse_maybe_dict(session_ctx.get("sessionIssuer")) or {}

        for candidate in (
            identity_dict.get("userName"),
            session_issuer.get("userName"),
            identity_dict.get("arn"),
            identity_dict.get("principalId"),
            identity_dict.get("type"),
        ):
            text = _clean_str(candidate)
            if text:
                if ":user/" in text:
                    text = text.split(":user/")[-1]
                elif ":assumed-role/" in text:
                    text = text.split(":assumed-role/")[-1]
                return text, identity_type

    direct_principal = _get_first(
        record,
        ("Principal", "principal", "userName", "user_name", "user", "actor"),
    )
    if not _is_missing(direct_principal):
        text = _clean_str(direct_principal)
        if ":user/" in text:
            text = text.split(":user/")[-1]
        if "root" in text.lower():
            identity_type = "Root"
        return text, identity_type

    if not _is_missing(raw_identity) and isinstance(raw_identity, str):
        return _clean_str(raw_identity, "Unknown"), identity_type

    return "Unknown", identity_type


def _format_request_parameters(value: Any) -> str:
    if _is_missing(value):
        return "{}"
    if isinstance(value, (dict, list)):
        try:
            return json.dumps(value, ensure_ascii=False)
        except TypeError:
            return str(value)
    text = str(value).strip()
    parsed = _parse_maybe_dict(text)
    if parsed is not None:
        return json.dumps(parsed, ensure_ascii=False)
    return text


def _derive_event_status(
    record: dict[str, Any], error_code: str, error_message: str
) -> str:
    if error_code or error_message:
        return "Failed"

    resp_elements = _parse_maybe_dict(
        _get_first(record, ("responseElements", "response_elements"))
    )
    if resp_elements:
        console_login = _clean_str(resp_elements.get("ConsoleLogin")).lower()
        if console_login in {"failure", "failed"}:
            return "Failed"

    explicit_status = _clean_str(
        _get_first(record, ("Event Status", "eventStatus", "event_status", "status"))
    ).lower()
    if explicit_status in {"failed", "failure", "error", "denied"}:
        return "Failed"

    return "Success"


def _sanitize_record_for_json(record: dict[str, Any]) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for k, v in record.items():
        if isinstance(v, float) and pd.isna(v):
            sanitized[str(k)] = None
        else:
            sanitized[str(k)] = v
    return sanitized


def parse_json_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse and validate JSON log bytes (CloudTrail wrapper, list, object, or NDJSON)."""
    if not raw_bytes or not raw_bytes.strip():
        raise LogValidationError("Uploaded JSON file is empty.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogValidationError(
            "Unable to decode JSON file as UTF-8 text."
        ) from exc

    records: list[dict[str, Any]] = []
    try:
        payload = json.loads(text)
        if isinstance(payload, dict):
            if "Records" in payload:
                if not isinstance(payload["Records"], list):
                    raise LogValidationError(
                        "Invalid CloudTrail JSON: 'Records' must be a list of log objects."
                    )
                records = [r for r in payload["Records"] if isinstance(r, dict)]
            elif "records" in payload and isinstance(payload["records"], list):
                records = [r for r in payload["records"] if isinstance(r, dict)]
            else:
                records = [payload]
        elif isinstance(payload, list):
            records = [r for r in payload if isinstance(r, dict)]
        else:
            raise LogValidationError(
                "JSON root must be a CloudTrail {'Records': [...]} object, a JSON array, or a log object."
            )
    except json.JSONDecodeError as json_err:
        # Attempt NDJSON (one JSON object per line)
        ndjson_records: list[dict[str, Any]] = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as line_err:
                raise LogValidationError(
                    f"Malformed JSON content: {json_err.msg} (line {json_err.lineno})."
                ) from line_err
            if isinstance(item, dict):
                ndjson_records.append(item)
        records = ndjson_records

    if not records:
        raise LogValidationError("No valid log record objects found in JSON file.")

    _validate_recognized_fields(records)
    return records


def parse_csv_bytes(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parse and validate CSV log bytes into a list of raw record dictionaries."""
    if not raw_bytes or not raw_bytes.strip():
        raise LogValidationError("Uploaded CSV file is empty.")

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise LogValidationError(
            "Unable to decode CSV file as UTF-8 text."
        ) from exc

    try:
        df = pd.read_csv(io.StringIO(text), dtype=object, keep_default_na=True)
    except Exception as exc:
        raise LogValidationError(f"Malformed CSV file: {exc}") from exc

    if df.empty or len(df.columns) == 0:
        raise LogValidationError("Uploaded CSV file contains no log rows.")

    records = df.to_dict(orient="records")
    _validate_recognized_fields(records)
    return records


def _validate_recognized_fields(records: list[dict[str, Any]]) -> None:
    sample_keys: set[str] = set()
    for rec in records[:10]:
        sample_keys.update(str(k) for k in rec.keys())

    if not (sample_keys & RECOGNIZED_LOG_KEYS):
        raise LogValidationError(
            "Unrecognized log schema. Expected CloudTrail-style fields such as "
            "'eventTime', 'eventName', 'eventSource', 'sourceIPAddress', or 'userIdentity'."
        )


def normalize_logs(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Normalize CloudTrail-style or flat log records into a unified DataFrame."""
    if not records:
        return pd.DataFrame(columns=NORMALIZED_COLUMNS)

    normalized_rows: list[dict[str, Any]] = []
    for idx, raw_record in enumerate(records, start=1):
        if not isinstance(raw_record, dict):
            continue

        clean_raw = _sanitize_record_for_json(raw_record)
        event_id = _clean_str(
            _get_first(clean_raw, ("eventID", "event_id", "Record ID", "record_id"))
        )
        record_id = event_id if event_id else f"LOG-{idx:04d}"

        raw_ts = _get_first(
            clean_raw,
            ("eventTime", "event_time", "Timestamp", "timestamp", "time"),
        )
        parsed_ts = pd.to_datetime(raw_ts, utc=True, errors="coerce")

        event_name = _clean_str(
            _get_first(clean_raw, ("eventName", "event_name", "Event Name")),
            "UnknownEvent",
        )
        event_source = _clean_str(
            _get_first(clean_raw, ("eventSource", "event_source", "Event Source")),
            "unknown.amazonaws.com",
        )
        principal, identity_type = _extract_principal_and_type(clean_raw)
        source_ip = _clean_str(
            _get_first(
                clean_raw,
                ("sourceIPAddress", "source_ip", "Source IP", "ipAddress", "ip"),
            ),
            "Unknown",
        )
        aws_region = _clean_str(
            _get_first(clean_raw, ("awsRegion", "aws_region", "AWS Region", "region")),
            "unknown",
        )
        user_agent = _clean_str(
            _get_first(clean_raw, ("userAgent", "user_agent", "User Agent")),
            "Unknown",
        )
        error_code = _clean_str(
            _get_first(clean_raw, ("errorCode", "error_code", "Error Code")),
            "",
        )
        error_message = _clean_str(
            _get_first(clean_raw, ("errorMessage", "error_message", "Error Message")),
            "",
        )
        req_params = _format_request_parameters(
            _get_first(
                clean_raw,
                ("requestParameters", "request_parameters", "Request Parameters"),
            )
        )
        event_status = _derive_event_status(clean_raw, error_code, error_message)

        sim_val = clean_raw.get("simulated", clean_raw.get("Simulated", False))
        is_simulated = (
            str(sim_val).strip().lower() in {"true", "1", "yes"}
            if not _is_missing(sim_val)
            else False
        )

        normalized_rows.append(
            {
                "Record ID": record_id,
                "Timestamp": parsed_ts,
                "Event Name": event_name,
                "Event Source": event_source,
                "Principal": principal,
                "Identity Type": identity_type,
                "Source IP": source_ip,
                "AWS Region": aws_region,
                "User Agent": user_agent,
                "Error Code": error_code,
                "Error Message": error_message,
                "Request Parameters": req_params,
                "Event Status": event_status,
                "Simulated": is_simulated,
                "Original JSON": json.dumps(clean_raw, indent=2, ensure_ascii=False, default=str),
            }
        )

    df = pd.DataFrame(normalized_rows, columns=NORMALIZED_COLUMNS)
    if not df.empty:
        df = df.sort_values(by="Timestamp", ascending=True, na_position="last").reset_index(
            drop=True
        )
    return df
