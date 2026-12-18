"""Unit tests for threat_analyzer.py."""

from __future__ import annotations

import unittest

import pandas as pd

from config import REQUIRED_COLUMNS
from threat_analyzer import (
    classify_events,
    compute_daily_activity,
    compute_statistics,
    filter_logs,
    get_flagged_events,
    summarize_repeated_failed_logins,
)


def _sample_cleaned_df() -> pd.DataFrame:
    """Build a small deterministic cleaned DataFrame for rule & stat tests."""
    rows = [
        # 5 repeated failed logins from 198.51.100.42 / admin_demo -> High risk
        ("LOG-0001", "2026-12-01 10:00:00", "198.51.100.42", "admin_demo", "Failed Login", "Failed", "Medium", "SSH", "Fail 1"),
        ("LOG-0002", "2026-12-01 10:01:00", "198.51.100.42", "admin_demo", "Failed Login", "Failed", "Medium", "SSH", "Fail 2"),
        ("LOG-0003", "2026-12-01 10:02:00", "198.51.100.42", "admin_demo", "Failed Login", "Failed", "Medium", "SSH", "Fail 3"),
        ("LOG-0004", "2026-12-01 10:03:00", "198.51.100.42", "admin_demo", "Failed Login", "Failed", "Medium", "SSH", "Fail 4"),
        ("LOG-0005", "2026-12-01 10:04:00", "198.51.100.42", "admin_demo", "Failed Login", "Failed", "Medium", "SSH", "Fail 5"),
        # Normal daytime event -> Low risk
        ("LOG-0006", "2026-12-01 11:00:00", "192.0.2.10", "alice.morgan", "User Login", "Success", "Low", "HTTPS", "OK"),
        # Off-hours normal event -> Medium risk
        ("LOG-0007", "2026-12-02 02:30:00", "192.0.2.11", "ben.carter", "File Access", "N/A", "Low", "SMB", "Night read"),
        # High risk event type despite Medium severity -> High risk
        ("LOG-0008", "2026-12-02 14:00:00", "203.0.113.25", "clara.diaz", "Account Lockout", "Locked", "Medium", "RDP", "Locked"),
    ]
    df = pd.DataFrame(rows, columns=REQUIRED_COLUMNS)
    df["Timestamp"] = pd.to_datetime(df["Timestamp"])
    return df


class TestThreatAnalyzer(unittest.TestCase):
    """Verify defensive classification, repeated failed logins, filters, and stats."""

    def test_classify_events_rules(self) -> None:
        df = _sample_cleaned_df()
        analyzed = classify_events(df, failed_login_threshold=5)

        risk_by_id = dict(zip(analyzed["Log ID"], analyzed["Risk Level"]))
        self.assertEqual(risk_by_id["LOG-0001"], "High")     # Repeated failed login burst
        self.assertEqual(risk_by_id["LOG-0006"], "Low")      # Routine daytime login
        self.assertEqual(risk_by_id["LOG-0007"], "Medium")   # Off-hours activity
        self.assertEqual(risk_by_id["LOG-0008"], "High")     # Account Lockout

        reason_0001 = analyzed.loc[analyzed["Log ID"] == "LOG-0001", "Risk Reasons"].iloc[0]
        self.assertIn("Repeated failed logins", reason_0001)

    def test_repeated_failed_logins_summary(self) -> None:
        df = _sample_cleaned_df()
        repeated = summarize_repeated_failed_logins(df, threshold=5)

        self.assertEqual(len(repeated["by_ip"]), 1)
        self.assertEqual(repeated["by_ip"].iloc[0]["Source IP"], "198.51.100.42")
        self.assertEqual(repeated["by_ip"].iloc[0]["Failed Login Count"], 5)
        self.assertEqual(repeated["by_ip"].iloc[0]["Exceeds Threshold"], "Yes")

    def test_get_flagged_events_excludes_low_risk(self) -> None:
        analyzed = classify_events(_sample_cleaned_df(), failed_login_threshold=5)
        flagged = get_flagged_events(analyzed)

        self.assertEqual(len(flagged), 7)
        self.assertNotIn("Low", set(flagged["Risk Level"]))
        self.assertEqual(flagged.iloc[0]["Risk Level"], "High")

    def test_filter_logs_combined_and_invalid_date(self) -> None:
        df = _sample_cleaned_df()
        filtered = filter_logs(
            df,
            severity="low",
            start_date="2026-12-02",
            end_date="2026-12-02",
        )
        self.assertEqual(list(filtered["Log ID"]), ["LOG-0007"])

        with self.assertRaises(ValueError):
            filter_logs(df, start_date="02-12-2026")

    def test_compute_statistics_consistency(self) -> None:
        analyzed = classify_events(_sample_cleaned_df(), failed_login_threshold=5)
        stats = compute_statistics(analyzed, failed_login_threshold=5)
        kpis = stats["kpis"]

        self.assertEqual(kpis["total_events"], 8)
        self.assertEqual(kpis["failed_login_count"], 5)
        self.assertEqual(kpis["high_risk_count"] + kpis["medium_risk_count"] + kpis["low_risk_count"], 8)
        self.assertAlmostEqual(stats["severity_distribution"]["Percentage (%)"].sum(), 100.0, places=1)
        self.assertAlmostEqual(stats["risk_distribution"]["Percentage (%)"].sum(), 100.0, places=1)
        self.assertEqual(kpis["active_days"], 2)
        self.assertEqual(kpis["avg_events_per_day"], 4.0)

        daily = compute_daily_activity(analyzed)
        self.assertEqual(int(daily["Total Events"].sum()), 8)
        self.assertEqual(int(daily["Failed Logins"].sum()), 5)


if __name__ == "__main__":
    unittest.main()
