# Cybersecurity Threat Log Analyzer

A beginner-friendly, modular Python 3.12 CLI portfolio project for **defensive cybersecurity data analytics**. It generates fictional security event logs, validates and cleans CSV datasets, applies clearly documented illustrative risk-scoring rules, computes summary statistics with `pandas` and `NumPy`, and exports a professionally formatted multi-sheet Excel report via `openpyxl`.

> **Disclaimer:** All logs in this project are fictional synthetic data using RFC 5737 reserved documentation IP addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Rule-based risk classifications and alerts are **illustrative defensive indicators only** — they are **not** proof of an actual cyberattack or security breach.

---

## Project Objectives

- Demonstrate practical Python fundamentals: modular design, type hints, docstrings, exception handling, and `pathlib`.
- Practice end-to-end data analytics using `pandas` and `NumPy` (loading, validation, cleaning, normalization, deduplication, filtering, and aggregation).
- Build automated multi-sheet Excel reporting with `openpyxl` (formatting, filters, conditional formatting, formulas, and charts).
- Write automated unit tests using Python's built-in `unittest` module.

---

## Features

- **Reproducible synthetic log generation** with RFC 5737 documentation IPs, fictional usernames, repeated failed login bursts, missing values, duplicates, and casing/whitespace quirks.
- **CSV loading & schema validation** with clear diagnostics for missing columns, empty files, invalid timestamps, duplicate rows, and missing values (while preserving literal `"N/A"` values in `Login Status`).
- **Automated data cleaning pipeline** covering whitespace stripping, casing standardization, `datetime64` timestamp parsing, deduplication (exact rows and duplicate `Log ID`s), documented missing-value imputation, and chronological sorting.
- **Illustrative defensive rule engine** categorizing events into `High`, `Medium`, and `Low` risk groups with explicit `Risk Reasons` explanations.
- **Repeated failed login summary** grouped by `Source IP` and `Username` (excluding `"Unknown"` placeholders from actor grouping).
- **Interactive filtering** by severity, event type, login status, and date range (`YYYY-MM-DD`).
- **Statistical analysis** using `pandas` and `NumPy`: event frequencies, percentages, severity/login distributions, daily averages, medians, standard deviation, and min/max events per day.
- **CSV & Excel export** generating cleaned data CSV, optional analysis CSVs, and a 6-sheet formatted Excel workbook with embedded charts.
- **Graceful interactive CLI** handling invalid inputs, missing files, and out-of-order menu selections without crashing.

---

## Technology Stack

- Python 3.12
- `pandas`
- `NumPy`
- `openpyxl`
- `unittest` (standard library)
- `pathlib` & CSV/Excel files

---

## Project Structure

```text
Cybersecurity-Threat-Log-Analyzer/
├── .gitignore
├── README.md
├── requirements.txt
├── config.py                  # Paths, required schema, defaults, and rule thresholds
├── log_generator.py           # Reproducible synthetic security log generator
├── data_loader.py             # Safe CSV loading and schema/quality validation
├── data_cleaner.py            # Normalization, missing values, deduplication, sorting
├── threat_analyzer.py         # Illustrative rules, filtering, pandas & NumPy statistics
├── report_generator.py        # Formatted 6-sheet Excel report builder (openpyxl)
├── main.py                    # Interactive 9-option CLI menu
├── data/                      # Synthetic logs, cleaned CSV, and exported analysis CSVs
│   ├── security_logs.csv
│   ├── cleaned_security_logs.csv
│   ├── filtered_logs.csv
│   ├── flagged_events.csv
│   ├── severity_analysis.csv
│   ├── event_frequency.csv
│   ├── daily_activity.csv
│   └── repeated_failed_logins_by_ip.csv
├── reports/
│   └── security_analysis_report.xlsx
└── tests/
    ├── __init__.py
    ├── test_data_loader.py
    ├── test_data_cleaner.py
    ├── test_threat_analyzer.py
    └── test_report_generator.py
```

---

## Windows Installation & Virtual Environment Setup

Open PowerShell inside the `Cybersecurity-Threat-Log-Analyzer` directory and run:

```powershell
# 1. Create a local virtual environment with Python 3.12
py -3.12 -m venv .venv

# 2. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 3. Install project dependencies inside .venv
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

*(If PowerShell blocks script execution, you can run commands directly using `.\.venv\Scripts\python` without changing any system execution policies.)*

---

## Usage Instructions

Launch the interactive CLI menu:

```powershell
.\.venv\Scripts\python main.py
```

Recommended workflow:

1. **Generate synthetic logs** — creates `data/security_logs.csv` (default: 300 base + 15 duplicate rows, seed `42`).
2. **Load and validate logs** — loads CSV and prints schema, missing value, duplicate, and timestamp checks.
3. **Clean data** — normalizes values, removes duplicates, imputes missing values, exports `data/cleaned_security_logs.csv`, and runs analysis.
4. **View security summary** — displays key KPIs, risk breakdown, and top 5 event categories.
5. **View flagged events** — lists Medium and High risk events plus repeated failed login summaries.
6. **Filter security logs** — filter by severity, event type, login status, and/or date range, with optional CSV export.
7. **View statistical analysis** — displays NumPy daily metrics, severity/login/event distributions, and daily summary, with optional CSV export.
8. **Generate Excel report** — saves a formatted workbook inside `reports/` (default: `security_analysis_report.xlsx`).
9. **Exit** — closes the application cleanly.

You can also generate the default synthetic dataset directly:

```powershell
.\.venv\Scripts\python log_generator.py
```

---

## Sample CLI Output

```text
------------------------------------------------------------------------
  Security Summary (Illustrative Rule-Based Analysis)
------------------------------------------------------------------------
  Date range                     : 2026-12-01 to 2026-12-14 (14 days)
  Total cleaned records          : 300
  Unique known Source IPs        : 21
  Unique known Usernames         : 14
  Flagged events (Medium + High) : 174 (58.0%)
    - High risk                  : 74
    - Medium risk                : 100
    - Low risk                   : 126
  Failed login events            : 51 (34.46% of login attempts)
  IPs >= 5 failed logins         : 3
  Users >= 5 failed logins       : 3

Top 5 Recorded Event Categories:
    Event Type  Count  Percentage (%)
    User Login     77           25.67
  Failed Login     53           17.67
   File Access     47           15.67
   User Logout     34           11.33
Firewall Block     30           10.00
```

---

## Dataset Explanation

The default generated dataset (`data/security_logs.csv`) contains **315 raw records** (300 base records + 15 intentional duplicates) spanning **2026-12-01 to 2026-12-14**:

| Column | Description |
| :--- | :--- |
| `Log ID` | Unique synthetic event identifier (`LOG-0001` … `LOG-0300`) |
| `Timestamp` | Event date and time (`YYYY-MM-DD HH:MM:SS`) |
| `Source IP` | Fictional IPv4 address from RFC 5737 documentation ranges only |
| `Username` | Fictional employee or service account name |
| `Event Type` | Category such as `User Login`, `Failed Login`, `Account Lockout`, `Firewall Block`, etc. |
| `Login Status` | `Success`, `Failed`, `Locked`, or `N/A` (`Unknown` when missing) |
| `Severity` | Raw log severity: `Critical`, `High`, `Medium`, or `Low` (`Unknown` when missing) |
| `Protocol` | Network protocol (`HTTPS`, `SSH`, `RDP`, `FTP`, `DNS`, `SMTP`, `SMB`) |
| `Event Description` | Human-readable summary of the recorded synthetic event |

Intentional data quality issues injected for cleaning practice:
- **15 exact duplicate rows** (removed during cleaning, leaving 300 unique records).
- **48 raw missing cells** across `Username`, `Login Status`, `Severity`, `Protocol`, and `Event Description` (**45** missing cells imputed in the deduplicated 300-row dataset).
- **Minor whitespace and casing quirks** (standardized during cleaning).

### Illustrative Risk Categorization Rules

- **High Risk:** Raw severity is `Critical` or `High`, OR event type is `Account Lockout` / `Malware Detection Alert` / `Privilege Escalation Alert`, OR the event is a failed login belonging to a known `Source IP` or `Username` with `>= 5` failed logins.
- **Medium Risk:** Not High, AND (raw severity is `Medium`, OR event type is `Failed Login` / `Firewall Block` / `Policy Violation` / `Port Scan Alert` / `Unusual Data Transfer`, OR timestamp falls during off-hours `00:00–05:59`).
- **Low Risk:** All other recorded events.

---

## Excel Report Explanation

`reports/security_analysis_report.xlsx` contains 6 formatted worksheets with styled headers, tuned column widths, auto-filters, frozen panes, conditional formatting, Excel formulas, and charts:

1. **Executive Summary** — Title banner, illustrative-rules disclaimer, key metrics table (including cleaning counts when run in the same session), risk breakdown table, risk distribution bar chart, and top event categories.
2. **Cleaned Logs** — Complete 300-row cleaned dataset enriched with `Risk Level` and `Risk Reasons`, auto-filter, frozen header, and conditional formatting on `Severity` and `Risk Level`.
3. **Flagged Events** — All `Medium` and `High` risk events (174 records in the default dataset) ordered by risk priority and timestamp.
4. **Severity Analysis** — Event counts, percentages, and average events/day per severity with Excel `SUM` totals, a companion event-frequency table, and a severity bar chart.
5. **Login Analysis** — Login status distribution with `SUM` totals and bar chart, plus repeated failed login tables grouped by `Source IP` and `Username` highlighting counts `>= 5`.
6. **Daily Activity** — Daily totals for events, failed logins, flagged events, high-risk events, and unique source IPs, with `SUM`/`AVERAGE` summary rows and a multi-series line chart.

---

## Testing Instructions

Run the automated `unittest` suite from the project root:

```powershell
.\.venv\Scripts\python -m unittest discover -s tests -v
```

The test suite covers:
- **`tests/test_data_loader.py`** — valid CSV loading, missing file handling, empty/headers-only CSVs, missing columns, invalid timestamps, and preserving literal `"N/A"` values.
- **`tests/test_data_cleaner.py`** — whitespace/casing standardization, timestamp conversion, invalid timestamp dropping, exact duplicate removal, missing value imputation, and `N/A` preservation.
- **`tests/test_threat_analyzer.py`** — Low/Medium/High rule classification, repeated failed login detection, flagged event filtering, multi-field/date filtering, and statistical consistency.
- **`tests/test_report_generator.py`** — Excel workbook generation, required worksheet verification, embedded charts, and cross-checked totals against the dataset.

---

## Limitations

- All data is **synthetic and fictional**; results do not represent real systems or incidents.
- Rules use simple static thresholds (e.g., `>= 5` failed logins overall across the dataset rather than a sliding time window).
- Only UTF-8 CSV input files matching the documented schema are supported.
- This is an educational offline analysis tool — it does not connect to SIEMs, networks, or live log streams.

---

## Future Improvements

- Add sliding time-window detection (e.g., `>= 5` failed logins within 10 minutes).
- Support JSON/JSONL and syslog text log ingestion in addition to CSV.
- Add interactive HTML dashboard export or optional CLI arguments (`argparse`) for automated batch runs.
- Include configurable rule thresholds via an external YAML/JSON configuration file.
