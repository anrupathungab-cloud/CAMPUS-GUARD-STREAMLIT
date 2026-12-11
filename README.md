# CAMPUS GUARD – Cloud Security Log Analyzer

**CAMPUS GUARD** is an investigation-ready, beginner-friendly cloud security log analyzer built with **Python**, **Streamlit**, **Pandas**, **SQLite**, **Plotly**, and **ReportLab**.

> **Academic Simulation Notice:** CAMPUS GUARD operates on sanitized, simulated CloudTrail-style JSON and CSV datasets for offline analysis and academic demonstration. It does **not** connect to or monitor live AWS accounts.

---

## Project Structure

```text
CAMPUS_GUARD/
├── app.py                      # Main Streamlit entry point & 9-page navigation
├── requirements.txt            # Python package dependencies
├── README.md                   # Documentation and setup instructions
├── .streamlit/
│   └── config.toml             # Dark cybersecurity theme configuration
├── modules/
│   ├── __init__.py
│   ├── dashboard.py            # Dynamic KPI cards, distributions, recent activity
│   ├── log_import.py           # JSON/CSV upload, validation, sample data loader
│   ├── log_normalizer.py       # CloudTrail field extraction & normalization
│   ├── log_explorer.py         # Multi-filter search & raw JSON record inspector
│   ├── threat_detector.py      # 7 deterministic explainable detection rules
│   ├── security_alerts.py      # SQLite-backed alert triage & status updates
│   ├── event_timeline.py       # Chronological timeline & surrounding context view
│   ├── analytics.py            # 7 interactive Plotly security charts
│   └── report_generator.py     # Filtered CSV exports & ReportLab PDF reports
├── database/
│   ├── __init__.py
│   └── db.py                   # Automatic SQLite initialization & alert persistence
├── sample_data/
│   ├── sample_logs.json        # Simulated CloudTrail JSON dataset (30 events)
│   └── sample_logs.csv         # Simulated CloudTrail CSV dataset (20 events)
└── assets/
    └── style.css               # Custom dark navy/cyan cybersecurity styling
```

---

## Implemented Features

1. **Dashboard**: Live metrics (total logs, suspicious events, Critical/High/Medium/Low alerts), event distribution, severity distribution, active principals, and recent suspicious activities.
2. **Log Import**: Upload `.json` (CloudTrail `Records`, JSON array, object, or NDJSON) and `.csv` files with schema validation, error handling, preview, and one-click simulated sample loading.
3. **Log Normalization**: Maps CloudTrail fields (`eventTime`, `eventName`, `eventSource`, `awsRegion`, `sourceIPAddress`, `userIdentity`, `userAgent`, `errorCode`, `errorMessage`, `requestParameters`) into unified columns while preserving original JSON.
4. **Log Explorer**: Search by event name and filter by principal, source IP, event source, event status, and UTC date/time range with individual JSON inspection.
5. **Threat Detection (7 Deterministic Rules)**:
   - Repeated Failed Login Attempts
   - Unusual Login Activity
   - Unauthorized Access Attempts
   - Suspicious Privileged Account Activity
   - Unusual API Activity
   - Repeated Access Denied Events
   - Suspicious Cloud Resource Access
6. **Security Alerts**: Persists alerts in SQLite with SHA-256 fingerprint deduplication and supports status triage (`New`, `Under Review`, `Resolved`).
7. **Event Timeline**: Chronological log sequence highlighting suspicious events and displaying surrounding events around any selected record.
8. **Analytics**: Seven interactive Plotly charts built directly from loaded data.
9. **Reports**: Download filtered logs as CSV and generate structured PDF investigation reports using ReportLab.

---

## Setup & Run Instructions

1. **Navigate to the project folder:**
   ```bash
   cd CAMPUS_GUARD
   ```

2. **Create and activate a virtual environment (recommended):**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Launch the application:**
   ```bash
   streamlit run app.py
   ```
   Open `http://localhost:8501` in your browser.
