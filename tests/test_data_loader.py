"""Unit tests for data_loader.py."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from config import REQUIRED_COLUMNS
from data_loader import LogValidationError, load_and_validate_logs, validate_logs
from log_generator import save_synthetic_logs


class TestDataLoader(unittest.TestCase):
    """Verify CSV loading, validation reporting, and error handling."""

    def test_load_valid_synthetic_csv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = Path(tmp_dir) / "sample_logs.csv"
            save_synthetic_logs(csv_path, num_records=50, num_duplicates=5, seed=7)

            df, report = load_and_validate_logs(csv_path)

            self.assertTrue(report["is_valid"])
            self.assertEqual(report["row_count"], 55)
            self.assertEqual(report["missing_columns"], [])
            self.assertEqual(report["exact_duplicate_rows"], 5)
            self.assertEqual(list(df.columns), REQUIRED_COLUMNS)

    def test_missing_file_raises_file_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            missing_path = Path(tmp_dir) / "does_not_exist.csv"
            with self.assertRaises(FileNotFoundError):
                load_and_validate_logs(missing_path)

    def test_empty_csv_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            empty_path = Path(tmp_dir) / "empty.csv"
            empty_path.write_text("", encoding="utf-8")
            with self.assertRaises(LogValidationError):
                load_and_validate_logs(empty_path)

    def test_missing_required_columns_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            bad_path = Path(tmp_dir) / "bad_schema.csv"
            bad_path.write_text("Log ID,Timestamp\nLOG-0001,2026-12-01 10:00:00\n", encoding="utf-8")
            with self.assertRaises(LogValidationError) as ctx:
                load_and_validate_logs(bad_path)
            self.assertIn("Source IP", str(ctx.exception))

    def test_headers_only_csv_raises_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            headers_path = Path(tmp_dir) / "headers_only.csv"
            headers_path.write_text(",".join(REQUIRED_COLUMNS) + "\n", encoding="utf-8")
            with self.assertRaises(LogValidationError):
                load_and_validate_logs(headers_path)

    def test_validate_logs_detects_invalid_timestamps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = Path(tmp_dir) / "bad_ts.csv"
            content = (
                ",".join(REQUIRED_COLUMNS)
                + "\n"
                + "LOG-0001,not-a-timestamp,192.0.2.10,alice.morgan,User Login,Success,Low,HTTPS,OK\n"
            )
            csv_path.write_text(content, encoding="utf-8")
            df, report = load_and_validate_logs(csv_path)
            self.assertEqual(len(df), 1)
            self.assertEqual(report["invalid_timestamps"], 1)
            check = validate_logs(df)
            self.assertEqual(check["invalid_timestamps"], 1)

    def test_preserves_literal_na_login_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            csv_path = Path(tmp_dir) / "literal_na.csv"
            content = (
                ",".join(REQUIRED_COLUMNS)
                + "\n"
                + "LOG-0001,2026-12-01 10:00:00,192.0.2.10,alice.morgan,User Logout,N/A,Low,HTTPS,Logout\n"
                + "LOG-0002,2026-12-01 10:05:00,192.0.2.10,alice.morgan,File Access,,Low,SMB,Missing status\n"
            )
            csv_path.write_text(content, encoding="utf-8")
            df, report = load_and_validate_logs(csv_path)
            self.assertEqual(df.loc[0, "Login Status"], "N/A")
            self.assertEqual(report["missing_values_by_column"]["Login Status"], 1)


if __name__ == "__main__":
    unittest.main()
