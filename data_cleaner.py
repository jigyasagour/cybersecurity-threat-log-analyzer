"""Data cleaning and normalization pipeline for security event logs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pandas as pd

from config import CLEANED_LOGS_PATH, MISSING_DEFAULTS, REQUIRED_COLUMNS


def _clean_string_series(series: pd.Series) -> pd.Series:
    """Trim whitespace and convert empty strings to pandas NA."""
    cleaned = series.astype("string").str.strip()
    return cleaned.replace({"": pd.NA, "nan": pd.NA, "NaN": pd.NA, "None": pd.NA})


def _standardize_login_status(value: object) -> object:
    """Standardize login status casing while preserving 'N/A' uppercase."""
    if pd.isna(value):
        return pd.NA
    text = str(value).strip()
    lower = text.lower()
    if lower in {"n/a", "na", "not applicable"}:
        return "N/A"
    return text.title()


def clean_security_logs(df: pd.DataFrame) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Clean, normalize, deduplicate, and sort raw security event logs.

    Steps performed:
    1. Trim whitespace and treat blank strings as missing values.
    2. Standardize casing for categorical columns.
    3. Convert ``Timestamp`` to ``datetime64`` and drop unparseable rows.
    4. Remove exact duplicate rows and duplicate ``Log ID`` values (keeping first).
    5. Fill remaining missing values with documented defaults (e.g., ``Unknown``).
    6. Sort records chronologically by ``Timestamp`` and ``Log ID``.

    Returns
    -------
    tuple[pd.DataFrame, dict[str, Any]]
        Cleaned DataFrame and a summary dictionary describing changes made.
    """
    missing_cols = [col for col in REQUIRED_COLUMNS if col not in df.columns]
    if missing_cols:
        raise ValueError(f"Cannot clean logs; missing required column(s): {', '.join(missing_cols)}")

    cleaned = df.copy()
    initial_rows = int(len(cleaned))

    # 1. Strip whitespace and normalize empty values across text columns
    for col in REQUIRED_COLUMNS:
        cleaned[col] = _clean_string_series(cleaned[col])

    # 2. Standardize casing before deduplication so ' high ' and 'High' match
    cleaned["Severity"] = cleaned["Severity"].str.title()
    cleaned["Protocol"] = cleaned["Protocol"].str.upper()
    cleaned["Event Type"] = cleaned["Event Type"].str.title()
    cleaned["Username"] = cleaned["Username"].str.lower()
    cleaned["Login Status"] = cleaned["Login Status"].map(_standardize_login_status)

    # 3. Parse timestamps into proper datetime dtype
    cleaned["Timestamp"] = pd.to_datetime(cleaned["Timestamp"], errors="coerce")
    invalid_timestamp_mask = cleaned["Timestamp"].isna()
    invalid_timestamps_dropped = int(invalid_timestamp_mask.sum())
    cleaned = cleaned.loc[~invalid_timestamp_mask].copy()

    # 4. Deduplicate exact rows first, then duplicate Log IDs (keeping first)
    before_exact_dedup = len(cleaned)
    cleaned = cleaned.drop_duplicates(keep="first").copy()
    exact_duplicates_removed = int(before_exact_dedup - len(cleaned))

    before_id_dedup = len(cleaned)
    # Only deduplicate non-missing Log IDs so multiple missing IDs aren't collapsed
    non_null_id = cleaned["Log ID"].notna()
    dup_id_mask = non_null_id & cleaned.duplicated(subset=["Log ID"], keep="first")
    cleaned = cleaned.loc[~dup_id_mask].copy()
    duplicate_ids_removed = int(before_id_dedup - len(cleaned))

    # 5. Fill missing values with explicit, documented placeholders
    missing_filled_by_column: dict[str, int] = {}
    for col, default_value in MISSING_DEFAULTS.items():
        null_count = int(cleaned[col].isna().sum())
        if null_count > 0:
            cleaned[col] = cleaned[col].fillna(default_value)
        missing_filled_by_column[col] = null_count

    # Assign placeholder IDs if any Log ID was missing
    missing_id_mask = cleaned["Log ID"].isna()
    missing_id_count = int(missing_id_mask.sum())
    if missing_id_count > 0:
        replacement_ids = [f"LOG-MISS-{i:03d}" for i in range(1, missing_id_count + 1)]
        cleaned.loc[missing_id_mask, "Log ID"] = replacement_ids
    missing_filled_by_column["Log ID"] = missing_id_count

    # Ensure clean Python string/object dtype for downstream pandas/openpyxl work
    for col in REQUIRED_COLUMNS:
        if col != "Timestamp":
            cleaned[col] = cleaned[col].astype(str)

    # 6. Sort chronologically and reset index
    cleaned = (
        cleaned[REQUIRED_COLUMNS]
        .sort_values(by=["Timestamp", "Log ID"], ascending=[True, True])
        .reset_index(drop=True)
    )

    summary: dict[str, Any] = {
        "initial_rows": initial_rows,
        "invalid_timestamps_dropped": invalid_timestamps_dropped,
        "exact_duplicates_removed": exact_duplicates_removed,
        "duplicate_ids_removed": duplicate_ids_removed,
        "total_duplicates_removed": exact_duplicates_removed + duplicate_ids_removed,
        "missing_values_filled_by_column": missing_filled_by_column,
        "total_missing_values_filled": int(sum(missing_filled_by_column.values())),
        "final_rows": int(len(cleaned)),
    }
    return cleaned, summary


def export_cleaned_logs(
    cleaned_df: pd.DataFrame,
    output_path: Path | str = CLEANED_LOGS_PATH,
) -> Path:
    """Save the cleaned DataFrame to CSV with consistent ISO timestamp format."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    to_save = cleaned_df.copy()
    if pd.api.types.is_datetime64_any_dtype(to_save["Timestamp"]):
        to_save["Timestamp"] = to_save["Timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    to_save.to_csv(path, index=False, encoding="utf-8")
    return path
