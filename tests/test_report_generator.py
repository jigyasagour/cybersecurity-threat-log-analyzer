"""Unit tests for report_generator.py."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from openpyxl import load_workbook

from data_cleaner import clean_security_logs
from log_generator import generate_synthetic_logs
from report_generator import generate_excel_report
from threat_analyzer import classify_events, compute_statistics


class TestReportGenerator(unittest.TestCase):
    """Verify multi-sheet Excel report structure, charts, and data totals."""

    def test_generates_readable_workbook_with_expected_sheets_and_totals(self) -> None:
        raw_df = generate_synthetic_logs(num_records=80, num_duplicates=5, seed=123)
        cleaned_df, cleaning_summary = clean_security_logs(raw_df)
        analyzed_df = classify_events(cleaned_df)
        stats = compute_statistics(analyzed_df)

        with tempfile.TemporaryDirectory() as tmp_dir:
            report_path = Path(tmp_dir) / "test_report.xlsx"
            saved = generate_excel_report(
                analyzed_df=analyzed_df,
                output_path=report_path,
                stats=stats,
                cleaning_summary=cleaning_summary,
            )

            self.assertTrue(saved.exists())
            wb = load_workbook(saved)

            expected_sheets = [
                "Executive Summary",
                "Cleaned Logs",
                "Flagged Events",
                "Severity Analysis",
                "Login Analysis",
                "Daily Activity",
            ]
            self.assertEqual(wb.sheetnames, expected_sheets)

            # Verify charts exist on dashboard/analysis sheets
            self.assertGreaterEqual(len(wb["Executive Summary"]._charts), 1)
            self.assertGreaterEqual(len(wb["Severity Analysis"]._charts), 1)
            self.assertGreaterEqual(len(wb["Login Analysis"]._charts), 1)
            self.assertGreaterEqual(len(wb["Daily Activity"]._charts), 1)

            # Verify Cleaned Logs row count matches analyzed_df (+1 header row)
            cleaned_ws = wb["Cleaned Logs"]
            self.assertEqual(cleaned_ws.max_row, len(analyzed_df) + 1)

            # Verify Executive Summary total matches dataset
            exec_ws = wb["Executive Summary"]
            self.assertEqual(exec_ws["B8"].value, len(analyzed_df))

            # Verify Flagged Events row count matches dataset (+2 title/header rows)
            flagged_ws = wb["Flagged Events"]
            expected_flagged = stats["kpis"]["flagged_count"]
            self.assertEqual(flagged_ws.max_row, expected_flagged + 2)

            wb.close()


if __name__ == "__main__":
    unittest.main()
