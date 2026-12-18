"""Professional multi-sheet Excel report generator using openpyxl."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.chart import BarChart, LineChart, Reference
from openpyxl.formatting.rule import CellIsRule
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet
import pandas as pd

from config import DEFAULT_REPORT_PATH, DISCLAIMER_TEXT, REPORTS_DIR
from threat_analyzer import classify_events, compute_statistics, get_flagged_events

# Reusable color palette (clean defensive-analytics navy & slate theme)
NAVY_HEADER = "1B365D"
SUBHEADER_BLUE = "2C5282"
LIGHT_SLATE = "F0F4F8"
WHITE = "FFFFFF"
BORDER_GRAY = "CBD5E1"
DISCLAIMER_BG = "FFF8E1"
DISCLAIMER_BORDER = "E0B422"

HIGH_FILL = "FDE2E1"
HIGH_TEXT = "9B1C1C"
MED_FILL = "FEF3C7"
MED_TEXT = "92400E"
LOW_FILL = "DCFCE7"
LOW_TEXT = "166534"
UNKNOWN_FILL = "E2E8F0"
UNKNOWN_TEXT = "334155"

THIN_SIDE = Side(style="thin", color=BORDER_GRAY)
CELL_BORDER = Border(left=THIN_SIDE, right=THIN_SIDE, top=THIN_SIDE, bottom=THIN_SIDE)
HEADER_FONT = Font(name="Calibri", size=11, bold=True, color=WHITE)
HEADER_FILL = PatternFill(start_color=NAVY_HEADER, end_color=NAVY_HEADER, fill_type="solid")
SECTION_FILL = PatternFill(start_color=SUBHEADER_BLUE, end_color=SUBHEADER_BLUE, fill_type="solid")
SECTION_FONT = Font(name="Calibri", size=11, bold=True, color=WHITE)
ALT_ROW_FILL = PatternFill(start_color=LIGHT_SLATE, end_color=LIGHT_SLATE, fill_type="solid")
TOTAL_FILL = PatternFill(start_color="E2E8F0", end_color="E2E8F0", fill_type="solid")
TITLE_FONT = Font(name="Calibri", size=18, bold=True, color=WHITE)
SUBTITLE_FONT = Font(name="Calibri", size=11, italic=True, color="E2E8F0")
BODY_FONT = Font(name="Calibri", size=10, color="1E293B")
BOLD_FONT = Font(name="Calibri", size=10, bold=True, color="1E293B")


def _format_cell_value(value: Any) -> Any:
    """Convert pandas/NumPy scalar values to clean Excel-compatible values."""
    if pd.isna(value):
        return ""
    if isinstance(value, pd.Timestamp):
        return value.to_pydatetime()
    if hasattr(value, "item"):
        try:
            return value.item()
        except ValueError:
            return str(value)
    return value


def _write_dataframe_table(
    ws: Worksheet,
    df: pd.DataFrame,
    start_row: int = 1,
    start_col: int = 1,
    enable_filter: bool = False,
    freeze_header: bool = False,
    number_formats: dict[str, str] | None = None,
) -> tuple[int, int]:
    """Write a styled DataFrame table and return `(header_row, last_row)`."""
    header_row = start_row
    for col_offset, col_name in enumerate(df.columns):
        cell = ws.cell(row=header_row, column=start_col + col_offset, value=str(col_name))
        cell.font = HEADER_FONT
        cell.fill = HEADER_FILL
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = CELL_BORDER
    ws.row_dimensions[header_row].height = 24

    current_row = header_row + 1
    for idx, record in enumerate(df.to_dict(orient="records")):
        is_alt = idx % 2 == 1
        for col_offset, col_name in enumerate(df.columns):
            val = _format_cell_value(record[col_name])
            cell = ws.cell(row=current_row, column=start_col + col_offset, value=val)
            cell.font = BODY_FONT
            cell.border = CELL_BORDER
            if is_alt:
                cell.fill = ALT_ROW_FILL
            if col_name == "Timestamp" or col_name in {"First Seen", "Last Seen"}:
                cell.number_format = "yyyy-mm-dd hh:mm:ss"
                cell.alignment = Alignment(horizontal="center", vertical="center")
            elif number_formats and col_name in number_formats:
                cell.number_format = number_formats[col_name]
                cell.alignment = Alignment(horizontal="right", vertical="center")
            elif isinstance(val, (int, float)):
                cell.alignment = Alignment(horizontal="right", vertical="center")
            elif col_name in {"Log ID", "Severity", "Risk Level", "Login Status", "Protocol", "Date", "Exceeds Threshold"}:
                cell.alignment = Alignment(horizontal="center", vertical="center")
            else:
                cell.alignment = Alignment(horizontal="left", vertical="center", wrap_text=False)
        current_row += 1

    last_row = max(header_row, current_row - 1)
    if enable_filter and len(df.columns) > 0:
        first_col_letter = get_column_letter(start_col)
        last_col_letter = get_column_letter(start_col + len(df.columns) - 1)
        ws.auto_filter.ref = f"{first_col_letter}{header_row}:{last_col_letter}{last_row}"

    if freeze_header:
        ws.freeze_panes = ws.cell(row=header_row + 1, column=start_col)

    return header_row, last_row


def _apply_risk_conditional_formatting(
    ws: Worksheet,
    col_letter: str,
    first_data_row: int,
    last_data_row: int,
    include_critical: bool = False,
) -> None:
    """Apply color-coded conditional formatting to Severity, Risk Level, or Yes/No columns."""
    if last_data_row < first_data_row:
        return
    cell_range = f"{col_letter}{first_data_row}:{col_letter}{last_data_row}"

    rules = [
        ('"High"', HIGH_FILL, HIGH_TEXT),
        ('"Yes"', HIGH_FILL, HIGH_TEXT),
        ('"Medium"', MED_FILL, MED_TEXT),
        ('"Low"', LOW_FILL, LOW_TEXT),
        ('"No"', LOW_FILL, LOW_TEXT),
        ('"Unknown"', UNKNOWN_FILL, UNKNOWN_TEXT),
    ]
    if include_critical:
        rules.insert(0, ('"Critical"', "FECACA", "7F1D1D"))

    for formula_val, bg, fg in rules:
        ws.conditional_formatting.add(
            cell_range,
            CellIsRule(
                operator="equal",
                formula=[formula_val],
                fill=PatternFill(start_color=bg, end_color=bg, fill_type="solid"),
                font=Font(name="Calibri", size=10, bold=True, color=fg),
            ),
        )


def _auto_fit_columns(
    ws: Worksheet,
    min_width: int = 12,
    max_width: int = 48,
) -> None:
    """Auto-adjust column widths based on cell content length with safe bounds."""
    for col_cells in ws.columns:
        col_letter = get_column_letter(col_cells[0].column)
        max_len = 0
        for cell in col_cells:
            val = cell.value
            if val is None or (isinstance(val, str) and val.startswith("=")):
                continue
            # Ignore long merged banner cells when sizing narrow columns
            if cell.coordinate in ws.merged_cells:
                continue
            text = str(val)
            # Take longest line if wrapped
            line_len = max((len(line) for line in text.splitlines()), default=0)
            if line_len > max_len:
                max_len = line_len
        adjusted = max(min_width, min(max_width, max_len + 4))
        ws.column_dimensions[col_letter].width = adjusted


def _style_section_banner(ws: Worksheet, row: int, start_col: int, end_col: int, title: str) -> None:
    """Write a merged blue section heading bar."""
    ws.merge_cells(start_row=row, start_column=start_col, end_row=row, end_column=end_col)
    cell = ws.cell(row=row, column=start_col, value=title)
    cell.font = SECTION_FONT
    cell.fill = SECTION_FILL
    cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[row].height = 22


def _build_executive_summary(
    wb: Workbook,
    stats: dict[str, Any],
    cleaning_summary: dict[str, Any] | None,
) -> None:
    """Populate the Executive Summary worksheet."""
    ws = wb.active
    ws.title = "Executive Summary"
    ws.views.sheetView[0].showGridLines = True

    kpis = stats["kpis"]

    # Title Banner
    ws.merge_cells("A1:G1")
    title_cell = ws["A1"]
    title_cell.value = "Cybersecurity Threat Log Analyzer — Executive Summary"
    title_cell.font = TITLE_FONT
    title_cell.fill = HEADER_FILL
    title_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 36

    ws.merge_cells("A2:G2")
    subtitle_cell = ws["A2"]
    subtitle_cell.value = (
        f"Log Period: {kpis['date_start']} to {kpis['date_end']}  |  "
        f"Analyzed Events: {kpis['total_events']}  |  "
        f"Repeated Failed Login Threshold: >= {kpis['repeated_failed_login_threshold']}"
    )
    subtitle_cell.font = SUBTITLE_FONT
    subtitle_cell.fill = HEADER_FILL
    subtitle_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[2].height = 22

    # Disclaimer Callout
    ws.merge_cells("A4:G4")
    disc = ws["A4"]
    disc.value = DISCLAIMER_TEXT
    disc.font = Font(name="Calibri", size=9.5, italic=True, color="7C5800")
    disc.fill = PatternFill(start_color=DISCLAIMER_BG, end_color=DISCLAIMER_BG, fill_type="solid")
    disc.alignment = Alignment(horizontal="left", vertical="center", wrap_text=True, indent=1)
    disc_side = Side(style="medium", color=DISCLAIMER_BORDER)
    for col_idx in range(1, 8):
        ws.cell(row=4, column=col_idx).border = Border(
            left=disc_side if col_idx == 1 else None,
            right=disc_side if col_idx == 7 else None,
            top=disc_side,
            bottom=disc_side,
        )
    ws.row_dimensions[4].height = 32

    # KPI Summary Table (Columns A-B)
    _style_section_banner(ws, row=6, start_col=1, end_col=2, title="Key Security Log Metrics")
    kpi_rows = [
        ("Total Cleaned Events", kpis["total_events"], "#,##0"),
        ("Unique Source IPs (Known)", kpis["unique_source_ips"], "#,##0"),
        ("Unique Usernames (Known)", kpis["unique_usernames"], "#,##0"),
        ("Active Days Covered", kpis["active_days"], "#,##0"),
        ("Average Events / Day", kpis["avg_events_per_day"], "#,##0.00"),
        ("Median Events / Day", kpis["median_events_per_day"], "#,##0.00"),
        ("Std Dev Events / Day", kpis["std_events_per_day"], "#,##0.00"),
        ("Total Flagged Events (Med + High)", kpis["flagged_count"], "#,##0"),
        ("Flagged Events (%)", kpis["flagged_pct"], '0.00"%"'),
        ("High Risk Events", kpis["high_risk_count"], "#,##0"),
        ("Medium Risk Events", kpis["medium_risk_count"], "#,##0"),
        ("Low Risk Events", kpis["low_risk_count"], "#,##0"),
        ("Failed Login Events", kpis["failed_login_count"], "#,##0"),
        ("Failed Login Rate (% of Logins)", kpis["failed_login_rate_logins_pct"], '0.00"%"'),
        ("IPs Exceeding Failed Login Threshold", kpis["repeated_failed_login_ips"], "#,##0"),
        ("Users Exceeding Failed Login Threshold", kpis["repeated_failed_login_users"], "#,##0"),
    ]
    if cleaning_summary:
        kpi_rows.extend(
            [
                ("Raw Rows Before Cleaning", cleaning_summary["initial_rows"], "#,##0"),
                ("Duplicate Rows Removed", cleaning_summary["total_duplicates_removed"], "#,##0"),
                ("Missing Values Imputed", cleaning_summary["total_missing_values_filled"], "#,##0"),
                ("Invalid Timestamps Dropped", cleaning_summary["invalid_timestamps_dropped"], "#,##0"),
            ]
        )

    ws.cell(row=7, column=1, value="Metric").font = HEADER_FONT
    ws.cell(row=7, column=1).fill = HEADER_FILL
    ws.cell(row=7, column=1).alignment = Alignment(horizontal="left", vertical="center")
    ws.cell(row=7, column=1).border = CELL_BORDER
    ws.cell(row=7, column=2, value="Value").font = HEADER_FONT
    ws.cell(row=7, column=2).fill = HEADER_FILL
    ws.cell(row=7, column=2).alignment = Alignment(horizontal="right", vertical="center")
    ws.cell(row=7, column=2).border = CELL_BORDER

    row_ptr = 8
    for idx, (label, val, num_fmt) in enumerate(kpi_rows):
        c1 = ws.cell(row=row_ptr, column=1, value=label)
        c2 = ws.cell(row=row_ptr, column=2, value=val)
        c1.font = BODY_FONT
        c2.font = BOLD_FONT
        c1.border = CELL_BORDER
        c2.border = CELL_BORDER
        c1.alignment = Alignment(horizontal="left", vertical="center")
        c2.alignment = Alignment(horizontal="right", vertical="center")
        c2.number_format = num_fmt
        if idx % 2 == 1:
            c1.fill = ALT_ROW_FILL
            c2.fill = ALT_ROW_FILL
        row_ptr += 1

    # Risk Distribution Table (Columns D-F)
    _style_section_banner(ws, row=6, start_col=4, end_col=6, title="Risk Level Breakdown (Illustrative)")
    risk_df = stats["risk_distribution"]
    r_hdr, r_last = _write_dataframe_table(
        ws,
        risk_df,
        start_row=7,
        start_col=4,
        number_formats={"Count": "#,##0", "Percentage (%)": '0.00"%"'},
    )
    _apply_risk_conditional_formatting(ws, "D", r_hdr + 1, r_last)

    # Bar chart for Risk Distribution
    risk_chart = BarChart()
    risk_chart.type = "col"
    risk_chart.title = "Events by Illustrative Risk Level"
    risk_chart.y_axis.title = "Event Count"
    risk_chart.x_axis.title = "Risk Level"
    risk_chart.legend = None
    risk_chart.width = 14
    risk_chart.height = 8.5
    data_ref = Reference(ws, min_col=5, min_row=r_hdr, max_row=r_last)
    cats_ref = Reference(ws, min_col=4, min_row=r_hdr + 1, max_row=r_last)
    risk_chart.add_data(data_ref, titles_from_data=True)
    risk_chart.set_categories(cats_ref)
    risk_chart.series[0].graphicalProperties.solidFill = NAVY_HEADER
    ws.add_chart(risk_chart, "D12")

    # Top Event Categories table below KPIs
    top_start = max(row_ptr + 2, 29)
    _style_section_banner(ws, row=top_start, start_col=1, end_col=3, title="Top Recorded Event Categories")
    top_events = stats["event_frequency"].head(10)
    _write_dataframe_table(
        ws,
        top_events,
        start_row=top_start + 1,
        start_col=1,
        number_formats={"Count": "#,##0", "Percentage (%)": '0.00"%"'},
    )

    # Set clean explicit widths for Executive Summary
    widths = {"A": 38, "B": 16, "C": 16, "D": 18, "E": 14, "F": 16, "G": 16}
    for col_letter, width in widths.items():
        ws.column_dimensions[col_letter].width = width


def _build_cleaned_logs_sheet(wb: Workbook, analyzed_df: pd.DataFrame) -> None:
    """Populate the Cleaned Logs worksheet."""
    ws = wb.create_sheet(title="Cleaned Logs")
    hdr_row, last_row = _write_dataframe_table(
        ws,
        analyzed_df,
        start_row=1,
        start_col=1,
        enable_filter=True,
        freeze_header=True,
    )

    col_index_map = {col: idx + 1 for idx, col in enumerate(analyzed_df.columns)}
    if "Severity" in col_index_map:
        sev_letter = get_column_letter(col_index_map["Severity"])
        _apply_risk_conditional_formatting(ws, sev_letter, hdr_row + 1, last_row, include_critical=True)
    if "Risk Level" in col_index_map:
        risk_letter = get_column_letter(col_index_map["Risk Level"])
        _apply_risk_conditional_formatting(ws, risk_letter, hdr_row + 1, last_row)

    _auto_fit_columns(ws, min_width=12, max_width=50)


def _build_flagged_events_sheet(wb: Workbook, flagged_df: pd.DataFrame) -> None:
    """Populate the Flagged Events worksheet."""
    ws = wb.create_sheet(title="Flagged Events")
    ws.merge_cells("A1:K1")
    note = ws["A1"]
    note.value = (
        f"Flagged Events (Medium & High Illustrative Risk) — {len(flagged_df)} event(s). "
        "Note: Rule-based indicators require human analyst review."
    )
    note.font = SECTION_FONT
    note.fill = SECTION_FILL
    note.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws.row_dimensions[1].height = 24

    hdr_row, last_row = _write_dataframe_table(
        ws,
        flagged_df,
        start_row=2,
        start_col=1,
        enable_filter=True,
        freeze_header=True,
    )

    col_index_map = {col: idx + 1 for idx, col in enumerate(flagged_df.columns)}
    if "Severity" in col_index_map:
        _apply_risk_conditional_formatting(
            ws, get_column_letter(col_index_map["Severity"]), hdr_row + 1, last_row, include_critical=True
        )
    if "Risk Level" in col_index_map:
        _apply_risk_conditional_formatting(
            ws, get_column_letter(col_index_map["Risk Level"]), hdr_row + 1, last_row
        )

    _auto_fit_columns(ws, min_width=12, max_width=52)


def _build_severity_analysis_sheet(wb: Workbook, stats: dict[str, Any]) -> None:
    """Populate the Severity Analysis worksheet with dynamic totals and bar chart."""
    ws = wb.create_sheet(title="Severity Analysis")
    _style_section_banner(ws, row=1, start_col=1, end_col=4, title="Event Distribution by Severity")

    sev_df = stats["severity_distribution"]
    hdr_row, last_row = _write_dataframe_table(
        ws,
        sev_df,
        start_row=2,
        start_col=1,
        enable_filter=True,
        freeze_header=True,
        number_formats={
            "Count": "#,##0",
            "Percentage (%)": '0.00"%"',
            "Avg Per Day": "#,##0.00",
        },
    )
    _apply_risk_conditional_formatting(ws, "A", hdr_row + 1, last_row, include_critical=True)

    # Dynamic Excel SUM totals row
    total_row = last_row + 1
    ws.cell(row=total_row, column=1, value="Total").font = BOLD_FONT
    ws.cell(row=total_row, column=2, value=f"=SUM(B{hdr_row + 1}:B{last_row})").font = BOLD_FONT
    ws.cell(row=total_row, column=2).number_format = "#,##0"
    ws.cell(row=total_row, column=3, value=f"=SUM(C{hdr_row + 1}:C{last_row})").font = BOLD_FONT
    ws.cell(row=total_row, column=3).number_format = '0.00"%"'
    if "Avg Per Day" in sev_df.columns:
        ws.cell(row=total_row, column=4, value=f"=SUM(D{hdr_row + 1}:D{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=4).number_format = "#,##0.00"
    for col_idx in range(1, len(sev_df.columns) + 1):
        cell = ws.cell(row=total_row, column=col_idx)
        cell.fill = TOTAL_FILL
        cell.border = CELL_BORDER
        cell.alignment = Alignment(horizontal="left" if col_idx == 1 else "right", vertical="center")

    chart = BarChart()
    chart.type = "col"
    chart.title = "Security Events by Severity"
    chart.y_axis.title = "Count"
    chart.x_axis.title = "Severity"
    chart.legend = None
    chart.width = 16
    chart.height = 10
    data_ref = Reference(ws, min_col=2, min_row=hdr_row, max_row=last_row)
    cats_ref = Reference(ws, min_col=1, min_row=hdr_row + 1, max_row=last_row)
    chart.add_data(data_ref, titles_from_data=True)
    chart.set_categories(cats_ref)
    chart.series[0].graphicalProperties.solidFill = SUBHEADER_BLUE
    ws.add_chart(chart, f"A{total_row + 2}")

    # Event Type Frequency companion table to the right
    _style_section_banner(ws, row=1, start_col=6, end_col=8, title="Event Category Frequencies")
    _write_dataframe_table(
        ws,
        stats["event_frequency"],
        start_row=2,
        start_col=6,
        number_formats={"Count": "#,##0", "Percentage (%)": '0.00"%"'},
    )

    _auto_fit_columns(ws, min_width=14, max_width=36)


def _build_login_analysis_sheet(wb: Workbook, stats: dict[str, Any]) -> None:
    """Populate the Login Analysis worksheet."""
    ws = wb.create_sheet(title="Login Analysis")

    # 1. Login Status Distribution
    _style_section_banner(ws, row=1, start_col=1, end_col=3, title="Login Status Distribution")
    login_df = stats["login_status_distribution"]
    hdr_row, last_row = _write_dataframe_table(
        ws,
        login_df,
        start_row=2,
        start_col=1,
        number_formats={"Count": "#,##0", "Percentage (%)": '0.00"%"'},
    )

    total_row = last_row + 1
    ws.cell(row=total_row, column=1, value="Total").font = BOLD_FONT
    ws.cell(row=total_row, column=2, value=f"=SUM(B{hdr_row + 1}:B{last_row})").font = BOLD_FONT
    ws.cell(row=total_row, column=2).number_format = "#,##0"
    ws.cell(row=total_row, column=3, value=f"=SUM(C{hdr_row + 1}:C{last_row})").font = BOLD_FONT
    ws.cell(row=total_row, column=3).number_format = '0.00"%"'
    for col_idx in range(1, 4):
        cell = ws.cell(row=total_row, column=col_idx)
        cell.fill = TOTAL_FILL
        cell.border = CELL_BORDER
        cell.alignment = Alignment(horizontal="left" if col_idx == 1 else "right", vertical="center")

    # Chart next to login status table
    chart = BarChart()
    chart.type = "col"
    chart.title = "Events by Login Status"
    chart.y_axis.title = "Count"
    chart.x_axis.title = "Login Status"
    chart.legend = None
    chart.width = 15
    chart.height = 8.5
    data_ref = Reference(ws, min_col=2, min_row=hdr_row, max_row=last_row)
    cats_ref = Reference(ws, min_col=1, min_row=hdr_row + 1, max_row=last_row)
    chart.add_data(data_ref, titles_from_data=True)
    chart.set_categories(cats_ref)
    chart.series[0].graphicalProperties.solidFill = NAVY_HEADER
    ws.add_chart(chart, "E1")

    # 2. Repeated Failed Logins by Source IP
    by_ip = stats["repeated_failed_logins"]["by_ip"]
    ip_section_row = max(total_row + 3, 18)
    _style_section_banner(
        ws,
        row=ip_section_row,
        start_col=1,
        end_col=6,
        title=(
            f"Repeated Failed Logins by Source IP "
            f"(Threshold >= {stats['kpis']['repeated_failed_login_threshold']})"
        ),
    )
    ip_hdr, ip_last = _write_dataframe_table(
        ws,
        by_ip,
        start_row=ip_section_row + 1,
        start_col=1,
        number_formats={"Failed Login Count": "#,##0", "Unique Usernames": "#,##0"},
    )
    if not by_ip.empty:
        _apply_risk_conditional_formatting(ws, "F", ip_hdr + 1, ip_last)

    # 3. Repeated Failed Logins by Username
    by_user = stats["repeated_failed_logins"]["by_username"]
    user_section_row = ip_last + 3
    _style_section_banner(
        ws,
        row=user_section_row,
        start_col=1,
        end_col=6,
        title=(
            f"Repeated Failed Logins by Username "
            f"(Threshold >= {stats['kpis']['repeated_failed_login_threshold']})"
        ),
    )
    u_hdr, u_last = _write_dataframe_table(
        ws,
        by_user,
        start_row=user_section_row + 1,
        start_col=1,
        number_formats={"Failed Login Count": "#,##0", "Unique Source IPs": "#,##0"},
    )
    if not by_user.empty:
        _apply_risk_conditional_formatting(ws, "F", u_hdr + 1, u_last)

    _auto_fit_columns(ws, min_width=14, max_width=28)


def _build_daily_activity_sheet(wb: Workbook, stats: dict[str, Any]) -> None:
    """Populate the Daily Activity worksheet with dynamic totals and line chart."""
    ws = wb.create_sheet(title="Daily Activity")
    _style_section_banner(ws, row=1, start_col=1, end_col=6, title="Daily Security Event Summary")

    daily_df = stats["daily_activity"]
    hdr_row, last_row = _write_dataframe_table(
        ws,
        daily_df,
        start_row=2,
        start_col=1,
        enable_filter=True,
        freeze_header=True,
        number_formats={
            "Total Events": "#,##0",
            "Failed Logins": "#,##0",
            "Flagged Events": "#,##0",
            "High Risk Events": "#,##0",
            "Unique Source IPs": "#,##0",
        },
    )

    if not daily_df.empty:
        total_row = last_row + 1
        ws.cell(row=total_row, column=1, value="Total").font = BOLD_FONT
        ws.cell(row=total_row, column=2, value=f"=SUM(B{hdr_row + 1}:B{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=3, value=f"=SUM(C{hdr_row + 1}:C{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=4, value=f"=SUM(D{hdr_row + 1}:D{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=5, value=f"=SUM(E{hdr_row + 1}:E{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=6, value=f"=AVERAGE(F{hdr_row + 1}:F{last_row})").font = BOLD_FONT
        ws.cell(row=total_row, column=6).number_format = "#,##0.0"

        for col_idx in range(1, 7):
            cell = ws.cell(row=total_row, column=col_idx)
            cell.fill = TOTAL_FILL
            cell.border = CELL_BORDER
            if 2 <= col_idx <= 5:
                cell.number_format = "#,##0"
            cell.alignment = Alignment(horizontal="center" if col_idx == 1 else "right", vertical="center")

        avg_row = total_row + 1
        ws.cell(row=avg_row, column=1, value="Daily Average").font = BOLD_FONT
        for col_idx in range(2, 7):
            col_letter = get_column_letter(col_idx)
            cell = ws.cell(
                row=avg_row,
                column=col_idx,
                value=f"=AVERAGE({col_letter}{hdr_row + 1}:{col_letter}{last_row})",
            )
            cell.font = BOLD_FONT
            cell.number_format = "#,##0.00"
            cell.fill = ALT_ROW_FILL
            cell.border = CELL_BORDER
            cell.alignment = Alignment(horizontal="right", vertical="center")
        ws.cell(row=avg_row, column=1).fill = ALT_ROW_FILL
        ws.cell(row=avg_row, column=1).border = CELL_BORDER
        ws.cell(row=avg_row, column=1).alignment = Alignment(horizontal="center", vertical="center")

        # Line chart showing daily Total Events vs. Flagged Events vs. Failed Logins
        line_chart = LineChart()
        line_chart.title = "Daily Security Activity Trend"
        line_chart.y_axis.title = "Events"
        line_chart.x_axis.title = "Date"
        line_chart.width = 22
        line_chart.height = 11

        data_ref = Reference(ws, min_col=2, max_col=4, min_row=hdr_row, max_row=last_row)
        cats_ref = Reference(ws, min_col=1, min_row=hdr_row + 1, max_row=last_row)
        line_chart.add_data(data_ref, titles_from_data=True)
        line_chart.set_categories(cats_ref)

        series_colors = [NAVY_HEADER, "D97706", "DC2626"]
        for series, color in zip(line_chart.series, series_colors):
            series.graphicalProperties.line.solidFill = color
            series.graphicalProperties.line.width = 22000

        ws.add_chart(line_chart, f"A{avg_row + 2}")

    _auto_fit_columns(ws, min_width=14, max_width=24)


def generate_excel_report(
    analyzed_df: pd.DataFrame,
    output_path: Path | str = DEFAULT_REPORT_PATH,
    stats: dict[str, Any] | None = None,
    cleaning_summary: dict[str, Any] | None = None,
) -> Path:
    """Create a formatted multi-sheet Excel workbook from analyzed security logs.

    Worksheets generated:
    - Executive Summary
    - Cleaned Logs
    - Flagged Events
    - Severity Analysis
    - Login Analysis
    - Daily Activity
    """
    if "Risk Level" not in analyzed_df.columns or "Risk Reasons" not in analyzed_df.columns:
        analyzed_df = classify_events(analyzed_df)

    if stats is None:
        stats = compute_statistics(analyzed_df)

    flagged_df = get_flagged_events(analyzed_df)

    out_path = Path(output_path)
    if not out_path.is_absolute():
        REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        out_path = REPORTS_DIR / out_path.name if out_path.parent == Path(".") else out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)

    wb = Workbook()
    _build_executive_summary(wb, stats, cleaning_summary)
    _build_cleaned_logs_sheet(wb, analyzed_df)
    _build_flagged_events_sheet(wb, flagged_df)
    _build_severity_analysis_sheet(wb, stats)
    _build_login_analysis_sheet(wb, stats)
    _build_daily_activity_sheet(wb, stats)

    wb.save(out_path)
    return out_path
