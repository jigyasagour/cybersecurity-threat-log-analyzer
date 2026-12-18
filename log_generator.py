"""Reproducible synthetic security log generator.

Generates fictional security event records using only RFC 5737 reserved
documentation IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
and fictional usernames. Intentionally includes repeated failed login bursts,
missing values, duplicate rows, and minor formatting quirks so the cleaning
and analysis stages can be demonstrated meaningfully.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
import random

import numpy as np
import pandas as pd

from config import (
    DATA_DIR,
    DEFAULT_BASE_RECORDS,
    DEFAULT_DUPLICATE_RECORDS,
    DEFAULT_NUM_DAYS,
    DEFAULT_RANDOM_SEED,
    DEFAULT_START_DATE,
    DOCUMENTATION_IP_PREFIXES,
    RAW_LOGS_PATH,
    REQUIRED_COLUMNS,
)

# Fictional user accounts
FICTIONAL_USERS: list[str] = [
    "alice.morgan",
    "ben.carter",
    "clara.diaz",
    "david.kim",
    "elena.petrova",
    "farhan.ali",
    "grace.chen",
    "henry.okafor",
    "iris.patel",
    "jack.turner",
    "svc_backup",
    "svc_reports",
    "admin_demo",
    "helpdesk_01",
]

# Event templates: (event_type, login_status, severity_choices, protocol_choices, descriptions)
EVENT_TEMPLATES: dict[str, dict[str, object]] = {
    "User Login": {
        "login_status": "Success",
        "severities": ["Low"],
        "protocols": ["HTTPS", "SSH", "RDP"],
        "descriptions": [
            "Routine user authentication completed.",
            "Interactive session started from corporate workstation.",
            "Single sign-on login succeeded.",
        ],
    },
    "User Logout": {
        "login_status": "N/A",
        "severities": ["Low"],
        "protocols": ["HTTPS", "SSH", "RDP"],
        "descriptions": [
            "User ended session normally.",
            "Session closed after idle timeout.",
        ],
    },
    "File Access": {
        "login_status": "N/A",
        "severities": ["Low", "Medium"],
        "protocols": ["SMB", "HTTPS", "FTP"],
        "descriptions": [
            "Accessed shared department report folder.",
            "Downloaded quarterly template document.",
            "Opened configuration backup archive.",
        ],
    },
    "Password Change": {
        "login_status": "Success",
        "severities": ["Low", "Medium"],
        "protocols": ["HTTPS"],
        "descriptions": [
            "User updated account password via self-service portal.",
            "Scheduled credential rotation completed.",
        ],
    },
    "Failed Login": {
        "login_status": "Failed",
        "severities": ["Medium", "High"],
        "protocols": ["SSH", "RDP", "HTTPS", "FTP"],
        "descriptions": [
            "Authentication failed: invalid password provided.",
            "Login rejected due to expired or incorrect credentials.",
            "Repeated authentication error recorded for account.",
        ],
    },
    "Account Lockout": {
        "login_status": "Locked",
        "severities": ["High"],
        "protocols": ["SSH", "RDP", "HTTPS"],
        "descriptions": [
            "Account temporarily locked after exceeding failed login limit.",
            "Identity provider locked account for safety review.",
        ],
    },
    "Firewall Block": {
        "login_status": "N/A",
        "severities": ["Medium", "High"],
        "protocols": ["SSH", "RDP", "SMB", "DNS", "SMTP"],
        "descriptions": [
            "Inbound connection denied by perimeter firewall rule.",
            "Blocked access attempt to restricted administrative port.",
        ],
    },
    "Policy Violation": {
        "login_status": "N/A",
        "severities": ["Medium"],
        "protocols": ["HTTPS", "FTP", "SMTP"],
        "descriptions": [
            "Unapproved file transfer protocol usage flagged by policy.",
            "Attempted access outside approved department schedule.",
        ],
    },
    "Port Scan Alert": {
        "login_status": "N/A",
        "severities": ["Medium", "High"],
        "protocols": ["SSH", "RDP", "SMB", "DNS"],
        "descriptions": [
            "Multiple sequential connection probes detected on test host.",
            "Synthetic IDS alert: rapid port enumeration pattern.",
        ],
    },
    "Unusual Data Transfer": {
        "login_status": "N/A",
        "severities": ["Medium", "High"],
        "protocols": ["HTTPS", "FTP", "SMB"],
        "descriptions": [
            "Outbound transfer volume exceeded illustrative daily baseline.",
            "Large archive copy recorded outside normal hours.",
        ],
    },
    "Privilege Escalation Alert": {
        "login_status": "N/A",
        "severities": ["High", "Critical"],
        "protocols": ["SSH", "RDP"],
        "descriptions": [
            "Unexpected request for elevated administrative privileges.",
            "Synthetic audit alert: role change attempt requires review.",
        ],
    },
    "Malware Detection Alert": {
        "login_status": "N/A",
        "severities": ["Critical", "High"],
        "protocols": ["HTTPS", "SMTP", "SMB"],
        "descriptions": [
            "Endpoint simulator quarantined a test signature file.",
            "Suspicious attachment flagged by synthetic email scanner.",
        ],
    },
}

# Event sampling weights for general background traffic
EVENT_WEIGHTS: list[tuple[str, float]] = [
    ("User Login", 0.25),
    ("User Logout", 0.14),
    ("File Access", 0.17),
    ("Password Change", 0.05),
    ("Failed Login", 0.12),
    ("Account Lockout", 0.03),
    ("Firewall Block", 0.08),
    ("Policy Violation", 0.05),
    ("Port Scan Alert", 0.04),
    ("Unusual Data Transfer", 0.03),
    ("Privilege Escalation Alert", 0.02),
    ("Malware Detection Alert", 0.02),
]


def _random_documentation_ip(rng: random.Random) -> str:
    """Return a fictional IPv4 address from RFC 5737 documentation ranges."""
    prefix = rng.choice(DOCUMENTATION_IP_PREFIXES)
    last_octet = rng.randint(10, 240)
    return f"{prefix}{last_octet}"


def _build_normal_timestamp(
    base_date: datetime,
    num_days: int,
    rng: random.Random,
    prefer_off_hours: bool = False,
) -> datetime:
    """Generate a synthetic timestamp across the configured date window."""
    day_offset = rng.randint(0, num_days - 1)
    if prefer_off_hours:
        hour = rng.randint(0, 5)
    else:
        # Weight mostly toward daytime hours with some off-hours events
        if rng.random() < 0.80:
            hour = rng.randint(8, 19)
        else:
            hour = rng.choice(list(range(0, 8)) + list(range(20, 24)))
    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return base_date + timedelta(days=day_offset, hours=hour, minutes=minute, seconds=second)


def _make_record(
    log_num: int,
    timestamp: datetime,
    source_ip: str,
    username: str,
    event_type: str,
    rng: random.Random,
    description_override: str | None = None,
    severity_override: str | None = None,
) -> dict[str, object]:
    """Create a single fictional security event dictionary."""
    template = EVENT_TEMPLATES[event_type]
    severities: list[str] = template["severities"]  # type: ignore[assignment]
    protocols: list[str] = template["protocols"]    # type: ignore[assignment]
    descriptions: list[str] = template["descriptions"]  # type: ignore[assignment]

    return {
        "Log ID": f"LOG-{log_num:04d}",
        "Timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "Source IP": source_ip,
        "Username": username,
        "Event Type": event_type,
        "Login Status": str(template["login_status"]),
        "Severity": severity_override if severity_override else rng.choice(severities),
        "Protocol": rng.choice(protocols),
        "Event Description": description_override if description_override else rng.choice(descriptions),
    }


def generate_synthetic_logs(
    num_records: int = DEFAULT_BASE_RECORDS,
    num_duplicates: int = DEFAULT_DUPLICATE_RECORDS,
    seed: int = DEFAULT_RANDOM_SEED,
    start_date: str = DEFAULT_START_DATE,
    num_days: int = DEFAULT_NUM_DAYS,
) -> pd.DataFrame:
    """Generate a reproducible DataFrame of fictional security event logs.

    Parameters
    ----------
    num_records:
        Number of unique base records to create (minimum recommended: 250).
    num_duplicates:
        Number of exact duplicate rows appended to demonstrate deduplication.
    seed:
        Seed for reproducible random generation.
    start_date:
        First date of the synthetic log window in ``YYYY-MM-DD`` format.
    num_days:
        Number of consecutive days covered by the synthetic logs.

    Returns
    -------
    pd.DataFrame
        Raw synthetic dataset including intentional missing values, minor
        casing/whitespace inconsistencies, and duplicate rows.
    """
    if num_records < 10:
        raise ValueError("num_records must be at least 10.")
    if num_duplicates < 0:
        raise ValueError("num_duplicates cannot be negative.")
    if num_days < 1:
        raise ValueError("num_days must be at least 1.")

    py_rng = random.Random(seed)
    np_rng = np.random.default_rng(seed)

    base_date = datetime.strptime(start_date, "%Y-%m-%d")
    ip_pool = [_random_documentation_ip(py_rng) for _ in range(18)]

    records: list[dict[str, object]] = []
    log_counter = 1

    # 1. Inject illustrative repeated failed login bursts from 3 reserved IPs
    burst_scenarios = [
        ("198.51.100.42", "admin_demo", 8, 2, 1),
        ("203.0.113.77", "svc_backup", 7, 6, 2),
        ("192.0.2.155", "ben.carter", 6, 10, 22),
    ]

    for burst_ip, burst_user, fail_count, day_offset, start_hour in burst_scenarios:
        if len(records) + fail_count + 1 > num_records:
            break
        burst_start = base_date + timedelta(days=day_offset % num_days, hours=start_hour, minutes=12)
        for i in range(fail_count):
            ts = burst_start + timedelta(minutes=i * py_rng.randint(1, 3), seconds=py_rng.randint(0, 45))
            records.append(
                _make_record(
                    log_num=log_counter,
                    timestamp=ts,
                    source_ip=burst_ip,
                    username=burst_user,
                    event_type="Failed Login",
                    rng=py_rng,
                    description_override=f"Repeated failed login attempt #{i + 1} recorded (synthetic).",
                    severity_override="High" if i >= 4 else "Medium",
                )
            )
            log_counter += 1

        # Follow each burst with an illustrative account lockout event
        lockout_ts = burst_start + timedelta(minutes=fail_count * 3 + 2)
        records.append(
            _make_record(
                log_num=log_counter,
                timestamp=lockout_ts,
                source_ip=burst_ip,
                username=burst_user,
                event_type="Account Lockout",
                rng=py_rng,
                description_override="Account locked after repeated synthetic failed login attempts.",
                severity_override="High",
            )
        )
        log_counter += 1

    # 2. Fill remaining records with weighted general activity
    event_names = [name for name, _ in EVENT_WEIGHTS]
    event_probs = np.array([weight for _, weight in EVENT_WEIGHTS], dtype=float)
    event_probs /= event_probs.sum()

    remaining = max(0, num_records - len(records))
    chosen_events = np_rng.choice(event_names, size=remaining, p=event_probs)

    for event_type in chosen_events:
        prefer_off_hours = event_type in {"Port Scan Alert", "Unusual Data Transfer"} and py_rng.random() < 0.55
        ts = _build_normal_timestamp(base_date, num_days, py_rng, prefer_off_hours=prefer_off_hours)
        records.append(
            _make_record(
                log_num=log_counter,
                timestamp=ts,
                source_ip=py_rng.choice(ip_pool),
                username=py_rng.choice(FICTIONAL_USERS),
                event_type=str(event_type),
                rng=py_rng,
            )
        )
        log_counter += 1

    df = pd.DataFrame(records, columns=REQUIRED_COLUMNS)

    # 3. Introduce controlled missing values (~4% across selected columns)
    nullable_columns = ["Username", "Protocol", "Login Status", "Severity", "Event Description"]
    for col in nullable_columns:
        num_missing = max(1, int(round(len(df) * 0.03)))
        # Avoid blanking the first 21 burst records so repeated login demo stays crisp
        candidate_indices = [idx for idx in range(len(df)) if idx >= min(25, len(df) - 1)]
        if len(candidate_indices) >= num_missing:
            chosen_idx = np_rng.choice(candidate_indices, size=num_missing, replace=False)
            df.loc[chosen_idx, col] = np.nan

    # 4. Introduce minor whitespace/casing inconsistencies for cleaning demonstration
    quirk_count = min(12, len(df))
    quirk_indices = np_rng.choice(df.index.to_numpy(), size=quirk_count, replace=False)
    for i, idx in enumerate(quirk_indices):
        if i % 3 == 0 and pd.notna(df.loc[idx, "Severity"]):
            df.loc[idx, "Severity"] = f"  {str(df.loc[idx, 'Severity']).lower()} "
        elif i % 3 == 1 and pd.notna(df.loc[idx, "Protocol"]):
            df.loc[idx, "Protocol"] = str(df.loc[idx, "Protocol"]).lower() + " "
        elif pd.notna(df.loc[idx, "Username"]):
            df.loc[idx, "Username"] = f" {str(df.loc[idx, 'Username']).upper()} "

    # 5. Append intentional exact duplicate rows
    if num_duplicates > 0:
        dup_count = min(num_duplicates, len(df))
        dup_indices = np_rng.choice(df.index.to_numpy(), size=dup_count, replace=False)
        duplicates = df.loc[dup_indices].copy()
        df = pd.concat([df, duplicates], ignore_index=True)

    # 6. Shuffle rows deterministically so sorting during cleaning is meaningful
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def save_synthetic_logs(
    output_path: Path = RAW_LOGS_PATH,
    num_records: int = DEFAULT_BASE_RECORDS,
    num_duplicates: int = DEFAULT_DUPLICATE_RECORDS,
    seed: int = DEFAULT_RANDOM_SEED,
) -> tuple[pd.DataFrame, Path]:
    """Generate and save synthetic security logs to a CSV file."""
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df = generate_synthetic_logs(
        num_records=num_records,
        num_duplicates=num_duplicates,
        seed=seed,
    )
    df.to_csv(output_path, index=False, encoding="utf-8")
    return df, output_path


if __name__ == "__main__":
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    generated_df, saved_path = save_synthetic_logs()
    print(f"Generated {len(generated_df)} synthetic raw log records at: {saved_path}")
