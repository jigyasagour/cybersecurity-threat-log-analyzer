"""CSV loading and schema validation utilities for security log data."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from config import RAW_LOGS_PATH, REQUIRED_COLUMNS


class LogValidationError(ValueError):
    """Raised when a loaded CSV fails required schema or content validation."""


def load_logs_from_csv(file_path: Path | str = RAW_LOGS_PATH) -> pd.DataFrame:
    """Load security log records from a CSV file with graceful error handling.

    Parameters
    ----------
    file_path:
        Path to the CSV file to read.

    Returns
    -------
    pd.DataFrame
        Raw DataFrame as loaded from CSV.

    Raises
    ------
    FileNotFoundError
        If the CSV file does not exist.
    LogValidationError
        If the file is empty or cannot be parsed as a valid CSV.
    """
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Log file not found: {path}")
    if path.is_dir():
        raise LogValidationError(f"Expected a CSV file, but got a directory: {path}")

    try:
        # Preserve literal "N/A" values (used for non-login events) instead of parsing them as NaN.
        df = pd.read_csv(
            path,
            dtype=str,
            keep_default_na=False,
            na_values=["", "nan", "NaN", "NULL", "null", "None"],
            encoding="utf-8",
        )
    except pd.errors.EmptyDataError as exc:
        raise LogValidationError(f"The CSV file is empty: {path}") from exc
    except pd.errors.ParserError as exc:
        raise LogValidationError(f"Could not parse CSV file '{path}': {exc}") from exc
    except UnicodeDecodeError as exc:
        raise LogValidationError(
            f"Unable to decode '{path}' as UTF-8. Please save the CSV using UTF-8 encoding."
        ) from exc

    if df.empty and list(df.columns) == []:
        raise LogValidationError(f"The CSV file contains no headers or rows: {path}")

    # Trim accidental whitespace around header names only
    df.columns = [str(col).strip() for col in df.columns]
    return df


def validate_logs(
    df: pd.DataFrame,
    required_columns: list[str] | None = None,
) -> dict[str, Any]:
    """Validate required columns and inspect basic data quality metrics.

    Returns a dictionary report detailing schema validity, missing columns,
    null counts per column, duplicate row counts, and unparseable timestamps.
    """
    expected = required_columns if required_columns is not None else REQUIRED_COLUMNS
    present_columns = list(df.columns)
    missing_columns = [col for col in expected if col not in present_columns]
    extra_columns = [col for col in present_columns if col not in expected]

    # Treat whitespace-only strings as missing for accurate pre-cleaning diagnostics
    normalized_null_counts: dict[str, int] = {}
    for col in expected:
        if col in df.columns:
            series = df[col]
            blank_mask = series.isna() | (series.astype(str).str.strip() == "")
            normalized_null_counts[col] = int(blank_mask.sum())

    total_rows = int(len(df))
    exact_duplicates = int(df.duplicated().sum()) if total_rows > 0 else 0
    duplicate_ids = (
        int(df.duplicated(subset=["Log ID"]).sum())
        if ("Log ID" in df.columns and total_rows > 0)
        else 0
    )

    invalid_timestamps = 0
    if "Timestamp" in df.columns and total_rows > 0:
        parsed = pd.to_datetime(df["Timestamp"], errors="coerce")
        invalid_timestamps = int(parsed.isna().sum())

    is_valid = len(missing_columns) == 0 and total_rows > 0

    return {
        "is_valid": is_valid,
        "row_count": total_rows,
        "column_count": len(present_columns),
        "missing_columns": missing_columns,
        "extra_columns": extra_columns,
        "missing_values_by_column": normalized_null_counts,
        "total_missing_values": int(sum(normalized_null_counts.values())),
        "exact_duplicate_rows": exact_duplicates,
        "duplicate_log_ids": duplicate_ids,
        "invalid_timestamps": invalid_timestamps,
    }


def load_and_validate_logs(
    file_path: Path | str = RAW_LOGS_PATH,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Convenience helper to load a CSV file and return `(DataFrame, report)`.

    Raises `LogValidationError` if required columns are missing or the dataset
    has zero data rows.
    """
    df = load_logs_from_csv(file_path)
    report = validate_logs(df)

    if report["missing_columns"]:
        missing_str = ", ".join(report["missing_columns"])
        raise LogValidationError(f"Missing required column(s): {missing_str}")
    if report["row_count"] == 0:
        raise LogValidationError("The CSV file has headers but contains no log records.")

    return df, report
