"""A scanner report as this CLI loads it, before the shared contract reads its results.

A scanner report is a file the pipeline already produced. The CLI never runs
the scanner. It loads the report, keeps only the fields the shared contract
reads, and keeps that copy, redacted, as evidence. The contract then reads
the results from the kept copy, so what a verdict rests on is exactly what
the record keeps.

Each tool has one adapter that satisfies ``ScannerReader``. The adapter loads
the tool's file. The contract's functions for the tool decide what is kept
and read the results.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from iltero_schemas.models.iac.scanner_check_mapping import InputKind
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import Source

# A scanner report over a large configuration runs to a few megabytes. This bounds how much of a report is read.
MAX_REPORT_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class LoadedReport:
    """A report as loaded from its file, cut to the fields the shared contract keeps."""

    tool: str
    # The report as the stage keeps it: only the fields the shared contract reads.
    document: object
    # The digest of the file as the pipeline gave it, before redaction.
    source_digest: str

    def __repr__(self) -> str:
        return f"LoadedReport(tool={self.tool!r}, source_digest={self.source_digest!r})"


class ScannerReader(Protocol):
    """One scanner's adapter: it loads the tool's report, and reads results from the kept copy."""

    @property
    def tool(self) -> str:
        """The tool's name, as the contract and the ``--scanner`` option name it."""
        ...

    @property
    def input_kind(self) -> InputKind:
        """What the tool checked: the plan, or the resources as deployed.

        A stage takes only the readers whose input kind it reads.
        """
        ...

    def load(self, path: Path, known: list[str], *, named: str | None = None) -> LoadedReport:
        """Load the report at ``path``. Every problem names the file and the key, never a value it holds.

        ``known`` is what the report is read against, as in ``read``. A reader of the plan ignores it. ``named`` is
        what a problem calls the file in place of its path. A reader of the plan is never given one.
        """
        ...

    def read(self, kept: object, known: list[str], source: Source) -> ScannerObservations:
        """The observations of the kept, redacted report.

        ``known`` is what the results are read against: the plan's resource addresses for a reader of the plan, and
        the checks named in the scanner check mapping for a reader of the resources as deployed.
        """
        ...
