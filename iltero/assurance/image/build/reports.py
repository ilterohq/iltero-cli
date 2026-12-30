"""The test reports a build was given, read into the entries an evaluation input carries.

A pipeline runs its own tests. The CLI reads the reports they wrote and never runs them. A test report names no image:
only the pipeline ties it to the build, by giving it with the image. The record keeps each report as the pipeline gave
it.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from iltero_schemas.models.image.build_reports import TestReport

from iltero.assurance.given import GivenFile, given_file
from iltero.assurance.image.build.adapters.junit.report import JUnit
from iltero.assurance.image.build.registry import by_name
from iltero.assurance.image.build.report_of_tests import TestReportFormat
from iltero.core.fs import read_capped

# Larger than any test report, which lists each test case with its output.
MAX_REPORT_BYTES: Final = 64 * 1024 * 1024

# Every test report format the CLI can read, by name.
TEST_REPORT_FORMATS: Final[dict[str, TestReportFormat]] = by_name((JUnit(),), "test report formats")
# The format of a test report. JUnit XML is the only one today. A later option will choose the format, and this
# stays its default. Only the commands read it.
DEFAULT_TEST_REPORT_FORMAT: Final = JUnit.name


@dataclass(frozen=True, repr=False)
class GivenTestReport:
    """A test report the build was given, the entry an evaluation input carries for it, and its text."""

    file: GivenFile
    entry: TestReport
    # The report's text as a tree, read only to check that the redaction policy would hide nothing in it.
    content: Any


def read_test_report(path: Path, report_format: TestReportFormat, image_digest: str) -> GivenTestReport:
    """Read ``path`` as a test report of ``report_format``, given with the image ``image_digest``."""
    data = read_capped(path, MAX_REPORT_BYTES)
    reading = report_format.read_report(data, path)
    file = given_file(path, data, report_format.media_type)
    entry = TestReport(
        format=report_format.name, file_digest=file.digest, image_digest=image_digest, counts=reading.counts
    )
    return GivenTestReport(file, entry, reading.content)
