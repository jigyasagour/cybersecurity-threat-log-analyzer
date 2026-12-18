"""Interactive CLI for the Cybersecurity Threat Log Analyzer."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

from config import (
    CLEANED_LOGS_PATH,
    DATA_DIR,
    DEFAULT_BASE_RECORDS,
    DEFAULT_DUPLICATE_RECORDS,
    DEFAULT_RANDOM_SEED,
    DEFAULT_REPORT_PATH,
    DISCLAIMER_TEXT,
    RAW_LOGS_PATH,
    REPORTS_DIR,
)
from data_cleaner import clean_security_logs, export_cleaned_logs
from data_loader import LogValidationError, load_and_validate_logs
from log_generator import save_synthetic_logs
from report_generator import generate_excel_report
from threat_analyzer import (
    classify_events,
    compute_statistics,
    export_analysis_csvs,
    filter_logs,
    get_flagged_events,
)

SEPARATOR = "=" * 72
SUB_SEPARATOR = "-" * 72


@dataclass
class AppState:
    """In-memory session state for the CLI application."""

    raw_df: pd.DataFrame | None = None
    validation_report: dict[str, Any] | None = None
    cleaned_df: pd.DataFrame | None = None
    analyzed_df: pd.DataFrame | None = None
    stats: dict[str, Any] | None = None
    cleaning_summary: dict[str, Any] | None = None
    source_path: Path | None = None
    extra_notes: list[str] = field(default_factory=list)


def _prompt_int(prompt: str, default: int, minimum: int = 0) -> int:
    """Prompt the user for an integer with a safe default and validation."""
    while True:
        raw = input(f"{prompt} [default {default}]: ").strip()
        if not raw:
            return default
        try:
            value = int(raw)
        except ValueError:
            print("  Please enter a valid whole number.")
            continue
        if value < minimum:
            print(f"  Value must be at least {minimum}.")
            continue
        return value


def _print_banner() -> None:
    """Display the application title and educational disclaimer."""
    print(f"\n{SEPARATOR}")
    print("  CYBERSECURITY THREAT LOG ANALYZER (Defensive Data Analytics CLI)")
    print(SEPARATOR)
    print(f"  {DISCLAIMER_TEXT}")
    print(SEPARATOR)


def _print_menu() -> None:
    """Display the interactive 9-option menu."""
    print("\nMain Menu:")
    print("  1. Generate synthetic logs")
    print("  2. Load and validate logs")
    print("  3. Clean data")
    print("  4. View security summary")
    print("  5. View flagged events")
    print("  6. Filter security logs")
    print("  7. View statistical analysis")
    print("  8. Generate Excel report")
    print("  9. Exit")


def _print_df(df: pd.DataFrame, max_rows: int = 20) -> None:
    """Pretty-print a DataFrame nicely for terminal viewing."""
    if df.empty:
        print("  (No matching records found.)")
        return

    display_df = df.head(max_rows).copy()
    if "Timestamp" in display_df.columns and pd.api.types.is_datetime64_any_dtype(
        display_df["Timestamp"]
    ):
        display_df["Timestamp"] = display_df["Timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    for col in ("First Seen", "Last Seen"):
        if col in display_df.columns and pd.api.types.is_datetime64_any_dtype(display_df[col]):
            display_df[col] = display_df[col].dt.strftime("%Y-%m-%d %H:%M:%S")

    print(display_df.to_string(index=False))
    if len(df) > max_rows:
        print(f"  ... showing first {max_rows} of {len(df)} records.")


def _ensure_analyzed(state: AppState) -> bool:
    """Check that cleaned and analyzed data is ready before viewing reports."""
    if state.analyzed_df is not None and state.stats is not None:
        return True
    if state.cleaned_df is not None:
        state.analyzed_df = classify_events(state.cleaned_df)
        state.stats = compute_statistics(state.analyzed_df)
        return True
    print("\n[!] No cleaned dataset is loaded yet.")
    print("    Run option 2 (Load and validate logs) and option 3 (Clean data) first.")
    return False


def handle_generate_logs(state: AppState) -> None:
    """Menu option 1: Generate reproducible synthetic security logs."""
    print(f"\n{SUB_SEPARATOR}\n  Generate Synthetic Security Logs\n{SUB_SEPARATOR}")
    num_records = _prompt_int("Number of base records", DEFAULT_BASE_RECORDS, minimum=10)
    num_duplicates = _prompt_int("Number of intentional duplicate rows", DEFAULT_DUPLICATE_RECORDS, minimum=0)
    seed = _prompt_int("Random seed (for reproducibility)", DEFAULT_RANDOM_SEED, minimum=0)

    try:
        df, saved_path = save_synthetic_logs(
            output_path=RAW_LOGS_PATH,
            num_records=num_records,
            num_duplicates=num_duplicates,
            seed=seed,
        )
    except (ValueError, OSError) as exc:
        print(f"[ERROR] Failed to generate synthetic logs: {exc}")
        return

    print(f"\n[OK] Generated {len(df)} raw synthetic log records ({num_records} base + {num_duplicates} duplicates).")
    print(f"     Saved to: {saved_path}")
    print("     Note: Only RFC 5737 reserved documentation IP addresses were used.")
    print("     Tip: Select option 2 to load and validate this file.")


def handle_load_and_validate(state: AppState) -> None:
    """Menu option 2: Load a CSV log file and validate its schema."""
    print(f"\n{SUB_SEPARATOR}\n  Load and Validate Security Logs\n{SUB_SEPARATOR}")
    raw_input_path = input(f"CSV file path [default {RAW_LOGS_PATH}]: ").strip()
    target_path = Path(raw_input_path) if raw_input_path else RAW_LOGS_PATH

    try:
        df, report = load_and_validate_logs(target_path)
    except FileNotFoundError as exc:
        print(f"[ERROR] {exc}")
        print("        Generate synthetic logs first with option 1 or provide a valid CSV path.")
        return
    except LogValidationError as exc:
        print(f"[ERROR] Validation failed: {exc}")
        return
    except OSError as exc:
        print(f"[ERROR] Could not read file: {exc}")
        return

    state.raw_df = df
    state.validation_report = report
    state.source_path = target_path
    # Reset downstream artifacts when loading a new file
    state.cleaned_df = None
    state.analyzed_df = None
    state.stats = None
    state.cleaning_summary = None

    print(f"\n[OK] Successfully loaded and validated: {target_path}")
    print(f"     Total raw rows          : {report['row_count']}")
    print(f"     Columns present         : {report['column_count']}")
    print(f"     Exact duplicate rows    : {report['exact_duplicate_rows']}")
    print(f"     Duplicate Log IDs       : {report['duplicate_log_ids']}")
    print(f"     Invalid timestamps      : {report['invalid_timestamps']}")
    print(f"     Total missing cell(s)   : {report['total_missing_values']}")
    for col, count in report["missing_values_by_column"].items():
        if count > 0:
            print(f"       - {col}: {count} missing")
    print("     Tip: Select option 3 to clean and prepare the data for analysis.")


def handle_clean_data(state: AppState) -> None:
    """Menu option 3: Clean raw logs, export cleaned CSV, and run analysis."""
    print(f"\n{SUB_SEPARATOR}\n  Clean Security Log Data\n{SUB_SEPARATOR}")
    if state.raw_df is None:
        print("[!] No raw logs are loaded. Select option 2 first.")
        return

    try:
        cleaned_df, summary = clean_security_logs(state.raw_df)
        saved_path = export_cleaned_logs(cleaned_df, CLEANED_LOGS_PATH)
        analyzed_df = classify_events(cleaned_df)
        stats = compute_statistics(analyzed_df)
    except (ValueError, OSError) as exc:
        print(f"[ERROR] Data cleaning failed: {exc}")
        return

    state.cleaned_df = cleaned_df
    state.cleaning_summary = summary
    state.analyzed_df = analyzed_df
    state.stats = stats

    print("\n[OK] Data cleaning completed:")
    print(f"     Initial rows                 : {summary['initial_rows']}")
    print(f"     Invalid timestamps dropped   : {summary['invalid_timestamps_dropped']}")
    print(f"     Exact duplicates removed     : {summary['exact_duplicates_removed']}")
    print(f"     Duplicate Log IDs removed    : {summary['duplicate_ids_removed']}")
    print(f"     Missing values imputed       : {summary['total_missing_values_filled']}")
    print(f"     Final cleaned rows           : {summary['final_rows']}")
    print(f"     Exported cleaned CSV         : {saved_path}")


def handle_view_summary(state: AppState) -> None:
    """Menu option 4: Display high-level executive security summary."""
    if not _ensure_analyzed(state):
        return
    assert state.stats is not None
    kpis = state.stats["kpis"]

    print(f"\n{SUB_SEPARATOR}\n  Security Summary (Illustrative Rule-Based Analysis)\n{SUB_SEPARATOR}")
    print(f"  Date range                     : {kpis['date_start']} to {kpis['date_end']} ({kpis['active_days']} days)")
    print(f"  Total cleaned records          : {kpis['total_events']}")
    print(f"  Unique known Source IPs        : {kpis['unique_source_ips']}")
    print(f"  Unique known Usernames         : {kpis['unique_usernames']}")
    print(f"  Flagged events (Medium + High) : {kpis['flagged_count']} ({kpis['flagged_pct']}%)")
    print(f"    - High risk                  : {kpis['high_risk_count']}")
    print(f"    - Medium risk                : {kpis['medium_risk_count']}")
    print(f"    - Low risk                   : {kpis['low_risk_count']}")
    print(f"  Failed login events            : {kpis['failed_login_count']} ({kpis['failed_login_rate_logins_pct']}% of login attempts)")
    print(f"  IPs >= {kpis['repeated_failed_login_threshold']} failed logins        : {kpis['repeated_failed_login_ips']}")
    print(f"  Users >= {kpis['repeated_failed_login_threshold']} failed logins      : {kpis['repeated_failed_login_users']}")

    print("\nTop 5 Recorded Event Categories:")
    _print_df(state.stats["event_frequency"].head(5), max_rows=5)
    print(f"\n  * {DISCLAIMER_TEXT}")


def handle_view_flagged_events(state: AppState) -> None:
    """Menu option 5: Display flagged events and repeated failed logins."""
    if not _ensure_analyzed(state):
        return
    assert state.analyzed_df is not None and state.stats is not None

    flagged = get_flagged_events(state.analyzed_df)
    print(f"\n{SUB_SEPARATOR}\n  Flagged Events (Medium & High Illustrative Risk)\n{SUB_SEPARATOR}")
    print(f"  Total flagged events: {len(flagged)}")

    display_cols = ["Log ID", "Timestamp", "Source IP", "Username", "Event Type", "Severity", "Risk Level", "Risk Reasons"]
    _print_df(flagged[display_cols], max_rows=20)

    print("\nRepeated Failed Logins by Source IP:")
    _print_df(state.stats["repeated_failed_logins"]["by_ip"], max_rows=10)

    print("\nRepeated Failed Logins by Username:")
    _print_df(state.stats["repeated_failed_logins"]["by_username"], max_rows=10)


def handle_filter_logs(state: AppState) -> None:
    """Menu option 6: Filter security logs interactively."""
    if not _ensure_analyzed(state):
        return
    assert state.analyzed_df is not None

    print(f"\n{SUB_SEPARATOR}\n  Filter Security Logs (press Enter to skip any filter)\n{SUB_SEPARATOR}")
    severity = input("Severity (Critical/High/Medium/Low/Unknown): ").strip() or None
    event_type = input("Event Type (e.g., Failed Login, Firewall Block): ").strip() or None
    login_status = input("Login Status (Success/Failed/Locked/N/A/Unknown): ").strip() or None
    start_date = input("Start Date (YYYY-MM-DD): ").strip() or None
    end_date = input("End Date (YYYY-MM-DD): ").strip() or None

    try:
        filtered = filter_logs(
            state.analyzed_df,
            severity=severity,
            event_type=event_type,
            login_status=login_status,
            start_date=start_date,
            end_date=end_date,
        )
    except ValueError as exc:
        print(f"[ERROR] {exc}")
        return

    print(f"\n[OK] Matching records: {len(filtered)}")
    cols = ["Log ID", "Timestamp", "Source IP", "Username", "Event Type", "Login Status", "Severity", "Risk Level"]
    _print_df(filtered[cols], max_rows=25)

    if not filtered.empty:
        export_choice = input("\nExport filtered results to data/filtered_logs.csv? (y/N): ").strip().lower()
        if export_choice == "y":
            out_path = DATA_DIR / "filtered_logs.csv"
            export_cleaned_logs(filtered, out_path)
            print(f"[OK] Saved filtered results to: {out_path}")


def handle_statistical_analysis(state: AppState) -> None:
    """Menu option 7: Display pandas & NumPy statistics and optionally export CSVs."""
    if not _ensure_analyzed(state):
        return
    assert state.stats is not None and state.analyzed_df is not None
    stats = state.stats
    kpis = stats["kpis"]

    print(f"\n{SUB_SEPARATOR}\n  Statistical Analysis (pandas & NumPy)\n{SUB_SEPARATOR}")
    print(f"  Avg events/day    : {kpis['avg_events_per_day']}")
    print(f"  Median events/day : {kpis['median_events_per_day']}")
    print(f"  Std dev/day       : {kpis['std_events_per_day']}")
    print(f"  Min / Max per day : {kpis['min_events_per_day']} / {kpis['max_events_per_day']}")

    print("\nSeverity Distribution:")
    _print_df(stats["severity_distribution"], max_rows=10)

    print("\nEvent Frequencies:")
    _print_df(stats["event_frequency"], max_rows=20)

    print("\nLogin Status Distribution:")
    _print_df(stats["login_status_distribution"], max_rows=10)

    print("\nDaily Security Activity Summary:")
    _print_df(stats["daily_activity"], max_rows=20)

    export_choice = input("\nExport analysis CSV tables to data/? (y/N): ").strip().lower()
    if export_choice == "y":
        flagged = get_flagged_events(state.analyzed_df)
        saved_paths = export_analysis_csvs(stats, flagged, DATA_DIR)
        print("[OK] Exported analysis CSV files:")
        for path in saved_paths:
            print(f"     - {path}")


def handle_generate_excel(state: AppState) -> None:
    """Menu option 8: Build the formatted multi-sheet Excel report."""
    if not _ensure_analyzed(state):
        return
    assert state.analyzed_df is not None and state.stats is not None

    print(f"\n{SUB_SEPARATOR}\n  Generate Excel Report\n{SUB_SEPARATOR}")
    custom_name = input(f"Report filename inside reports/ [default {DEFAULT_REPORT_PATH.name}]: ").strip()
    safe_name = Path(custom_name).name if custom_name else DEFAULT_REPORT_PATH.name
    output_path = REPORTS_DIR / safe_name
    if output_path.suffix.lower() != ".xlsx":
        output_path = output_path.with_suffix(".xlsx")

    try:
        saved_path = generate_excel_report(
            analyzed_df=state.analyzed_df,
            output_path=output_path,
            stats=state.stats,
            cleaning_summary=state.cleaning_summary,
        )
    except OSError as exc:
        print(f"[ERROR] Could not save Excel report (is it open in Excel?): {exc}")
        return

    print(f"\n[OK] Excel report generated successfully: {saved_path}")
    print("     Worksheets: Executive Summary, Cleaned Logs, Flagged Events,")
    print("                 Severity Analysis, Login Analysis, Daily Activity")


def main() -> None:
    """Run the interactive CLI menu loop."""
    _print_banner()
    state = AppState()

    handlers = {
        "1": handle_generate_logs,
        "2": handle_load_and_validate,
        "3": handle_clean_data,
        "4": handle_view_summary,
        "5": handle_view_flagged_events,
        "6": handle_filter_logs,
        "7": handle_statistical_analysis,
        "8": handle_generate_excel,
    }

    try:
        while True:
            _print_menu()
            choice = input("\nSelect an option (1-9): ").strip()
            if choice == "9":
                print("\nExiting Cybersecurity Threat Log Analyzer. Stay defensive!")
                break
            handler = handlers.get(choice)
            if handler is None:
                print("[!] Invalid choice. Please enter a number between 1 and 9.")
                continue
            handler(state)
    except (KeyboardInterrupt, EOFError):
        print("\n\nSession ended cleanly. Goodbye!")


if __name__ == "__main__":
    main()
