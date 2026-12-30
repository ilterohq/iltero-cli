"""The formats a report is written in, and the file each one is written to."""

from __future__ import annotations

from enum import StrEnum

from iltero_schemas.models.common.car import CAR

from iltero.assurance.car.report.activities.registry import activity_report
from iltero.assurance.car.report.html import render_html
from iltero.assurance.car.report.location import UnitLocation
from iltero.assurance.car.report.markdown import render_markdown
from iltero.assurance.car.report.model import Report
from iltero.assurance.car.report.sarif import render_sarif
from iltero.core.exceptions import UsageError


class ReportFormat(StrEnum):
    """Markdown or HTML for a person to read, or SARIF for a code-scanning service."""

    MARKDOWN = "markdown"
    HTML = "html"
    SARIF = "sarif"


# The file a report is written to under --out, for each format.
REPORT_FILES = {
    ReportFormat.MARKDOWN: "record-report.md",
    ReportFormat.HTML: "record-report.html",
    ReportFormat.SARIF: "record-report.sarif",
}
# The file a summary is written to under --out. A summary is Markdown only.
SUMMARY_FILE = "record-summary.md"


def check_summary_format(output_format: ReportFormat) -> None:
    """Refuse a summary in any format but Markdown, which is what a job summary and a pull request comment show."""
    if output_format is not ReportFormat.MARKDOWN:
        raise UsageError(f"--summary writes Markdown only, so it cannot be used with --format {output_format.value}.")


def needs_location(output_format: ReportFormat) -> bool:
    """Whether the format points at the unit's code, which only the project's configuration can say where it is."""
    return output_format is ReportFormat.SARIF


def render_report(report: Report, car: CAR, output_format: ReportFormat, location: UnitLocation | None) -> str:
    """The report in the format asked for. SARIF needs the unit's location, and the other formats ignore it."""
    if output_format is ReportFormat.MARKDOWN:
        return render_markdown(report)
    if output_format is ReportFormat.HTML:
        return render_html(report)
    if location is None:
        raise ValueError("a SARIF report needs the unit's location")
    # A record that failed verification gets no SARIF, and its code is not searched.
    lines = (
        activity_report(car).code_lines(car, location, (finding.subject for _, finding in report.findings()))
        if report.verified
        else {}
    )
    return render_sarif(report, car, location, lines)
