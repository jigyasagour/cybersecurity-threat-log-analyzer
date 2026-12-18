"""Configuration constants and paths for the Cybersecurity Threat Log Analyzer.

All file paths are constructed relative to this project directory using pathlib
so the application works cleanly across Windows, macOS, and Linux.
"""

from pathlib import Path

# Base workspace directories
BASE_DIR: Path = Path(__file__).resolve().parent
DATA_DIR: Path = BASE_DIR / "data"
REPORTS_DIR: Path = BASE_DIR / "reports"

# Default input and output files
RAW_LOGS_PATH: Path = DATA_DIR / "security_logs.csv"
CLEANED_LOGS_PATH: Path = DATA_DIR / "cleaned_security_logs.csv"
DEFAULT_REPORT_PATH: Path = REPORTS_DIR / "security_analysis_report.xlsx"

# Required columns expected in every security log CSV
REQUIRED_COLUMNS: list[str] = [
    "Log ID",
    "Timestamp",
    "Source IP",
    "Username",
    "Event Type",
    "Login Status",
    "Severity",
    "Protocol",
    "Event Description",
]

# Synthetic dataset generation defaults
DEFAULT_BASE_RECORDS: int = 300
DEFAULT_DUPLICATE_RECORDS: int = 15
DEFAULT_RANDOM_SEED: int = 42
DEFAULT_NUM_DAYS: int = 14
DEFAULT_START_DATE: str = "2026-12-01"

# RFC 5737 reserved IPv4 documentation prefixes (never real external hosts)
DOCUMENTATION_IP_PREFIXES: tuple[str, ...] = (
    "192.0.2.",
    "198.51.100.",
    "203.0.113.",
)

# Standardized domain values
SEVERITY_ORDER: list[str] = ["Critical", "High", "Medium", "Low", "Unknown"]
RISK_ORDER: list[str] = ["High", "Medium", "Low"]
LOGIN_STATUS_ORDER: list[str] = ["Success", "Failed", "Locked", "N/A", "Unknown"]

# Default placeholders for missing values during cleaning
MISSING_DEFAULTS: dict[str, str] = {
    "Source IP": "Unknown",
    "Username": "Unknown",
    "Event Type": "Unknown Event",
    "Login Status": "Unknown",
    "Severity": "Unknown",
    "Protocol": "Unknown",
    "Event Description": "No description provided",
}

# Illustrative defensive rule thresholds
REPEATED_FAILED_LOGIN_THRESHOLD: int = 5
OFF_HOURS_START: int = 0   # 00:00 inclusive
OFF_HOURS_END: int = 5     # 05:59 inclusive

# Event types categorized for illustrative rule-based risk scoring
HIGH_RISK_EVENT_TYPES: set[str] = {
    "Account Lockout",
    "Malware Detection Alert",
    "Privilege Escalation Alert",
}

MEDIUM_RISK_EVENT_TYPES: set[str] = {
    "Failed Login",
    "Firewall Block",
    "Policy Violation",
    "Port Scan Alert",
    "Unusual Data Transfer",
}

# Important analytical disclaimer displayed in CLI and reports
DISCLAIMER_TEXT: str = (
    "Disclaimer: All logs in this project are fictional synthetic data using "
    "RFC 5737 reserved documentation IP addresses. Rule-based risk classifications "
    "and alerts are illustrative defensive indicators only — they are NOT proof "
    "of an actual cyberattack or security breach."
)
