"""What a test report says, in terms that name no test report format.

Each format the CLI reads is one adapter module that implements
``TestReportFormat``. The registry in ``assurance.image.build.reports`` lists them.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol

from iltero_schemas.models.image.build_reports import TestCounts

# The name the contract gives each test report format it knows.
TestReportFormatName = Literal["junit"]


@dataclass(frozen=True, repr=False)
class TestReading:
    """One test report as an adapter read it: its counts, and its text as a tree the redaction check can read."""

    # Not a test class, though its name starts with "Test".
    __test__ = False

    counts: TestCounts
    # Every name, attribute and piece of text the report holds, as nested objects and lists. Nothing is kept from
    # it: the CLI keeps the report itself, and reads this only to check that the redaction policy would hide nothing.
    content: Any


class TestReportFormat(Protocol):
    """One test report format. It says how many test cases a report lists, and how they ended."""

    name: TestReportFormatName
    display_name: str
    # What a report of this format is kept as.
    media_type: str

    def read_report(self, data: bytes, path: Path) -> TestReading:
        """What the report ``data``, read from ``path``, says. A file of another format raises
        ``InvalidInputError``."""
        ...
