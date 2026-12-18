"""Unit tests for data_cleaner.py."""

from __future__ import annotations

import unittest

import pandas as pd

from config import REQUIRED_COLUMNS
from data_cleaner import clean_security_logs


class TestDataCleaner(unittest.TestCase):
    """Verify normalization, timestamp parsing, imputation, and deduplication."""

    def test_cleans_duplicates_missing_values_and_casing(self) -> None:
        raw_df = pd.DataFrame(
            [
                {
                    "Log ID": "LOG-0002",
                    "Timestamp": "2026-12-02 09:30:00",
                    "Source IP": " 192.0.2.20 ",
                    "Username": " Alice.Morgan ",
                    "Event Type": " user login ",
                    "Login Status": " success ",
                    "Severity": "  low ",
                    "Protocol": " https ",
                    "Event Description": " Routine login ",
                },
                {
                    "Log ID": "LOG-0002",
                    "Timestamp": "2026-12-02 09:30:00",
                    "Source IP": "192.0.2.20",
                    "Username": "alice.morgan",
                    "Event Type": "User Login",
                    "Login Status": "Success",
                    "Severity": "Low",
                    "Protocol": "HTTPS",
                    "Event Description": "Routine login",
                },
                {
                    "Log ID": "LOG-0001",
                    "Timestamp": "2026-12-01 08:00:00",
                    "Source IP": "198.51.100.15",
                    "Username": None,
                    "Event Type": "Failed Login",
                    "Login Status": "failed",
                    "Severity": "",
                    "Protocol": None,
                    "Event Description": "  ",
                },
                {
                    "Log ID": "LOG-0003",
                    "Timestamp": "invalid-date",
                    "Source IP": "203.0.113.5",
                    "Username": "bob.lee",
                    "Event Type": "File Access",
                    "Login Status": "n/a",
                    "Severity": "Medium",
                    "Protocol": "smb",
                    "Event Description": "Bad timestamp row",
                },
            ],
            columns=REQUIRED_COLUMNS,
        )

        cleaned_df, summary = clean_security_logs(raw_df)

        self.assertEqual(summary["initial_rows"], 4)
        self.assertEqual(summary["invalid_timestamps_dropped"], 1)
        self.assertEqual(summary["exact_duplicates_removed"], 1)
        self.assertEqual(summary["final_rows"], 2)
        self.assertTrue(pd.api.types.is_datetime64_any_dtype(cleaned_df["Timestamp"]))

        # Sorted chronologically: LOG-0001 comes before LOG-0002
        self.assertEqual(list(cleaned_df["Log ID"]), ["LOG-0001", "LOG-0002"])

        first_row = cleaned_df.iloc[0]
        self.assertEqual(first_row["Username"], "Unknown")
        self.assertEqual(first_row["Severity"], "Unknown")
        self.assertEqual(first_row["Protocol"], "Unknown")
        self.assertEqual(first_row["Event Description"], "No description provided")
        self.assertEqual(first_row["Login Status"], "Failed")

        second_row = cleaned_df.iloc[1]
        self.assertEqual(second_row["Username"], "alice.morgan")
        self.assertEqual(second_row["Severity"], "Low")
        self.assertEqual(second_row["Protocol"], "HTTPS")

    def test_standardizes_na_login_status(self) -> None:
        raw_df = pd.DataFrame(
            [
                {
                    "Log ID": "LOG-0010",
                    "Timestamp": "2026-12-03 14:15:00",
                    "Source IP": "192.0.2.5",
                    "Username": "clara.diaz",
                    "Event Type": "User Logout",
                    "Login Status": " n/a ",
                    "Severity": "low",
                    "Protocol": "ssh",
                    "Event Description": "Logged out.",
                }
            ],
            columns=REQUIRED_COLUMNS,
        )
        cleaned_df, _ = clean_security_logs(raw_df)
        self.assertEqual(cleaned_df.iloc[0]["Login Status"], "N/A")
        self.assertEqual(cleaned_df.iloc[0]["Protocol"], "SSH")

    def test_missing_columns_raises_value_error(self) -> None:
        bad_df = pd.DataFrame({"Log ID": ["LOG-0001"]})
        with self.assertRaises(ValueError):
            clean_security_logs(bad_df)


if __name__ == "__main__":
    unittest.main()
