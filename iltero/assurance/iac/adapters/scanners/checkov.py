"""Load a Checkov JSON report.

Checkov writes one object per framework it ran, or a list of them when it ran
several. Without ``--compact`` it also quotes the lines it checked, and it
names files by their full path. The adapter keeps only the fields the shared
contract reads (``kept_report``), so none of that reaches the record. The
contract then reads the results from that kept copy.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.iac.scanner_check_mapping import InputKind
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.checkov import TOOL, read_checkov
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.readers import kept_report

from iltero.assurance.adapters._io import load_report as load_report_json
from iltero.assurance.iac.adapters.scanners.report import MAX_REPORT_BYTES, LoadedReport


class Checkov:
    """The Checkov adapter."""

    @property
    def tool(self) -> str:
        return TOOL

    @property
    def input_kind(self) -> InputKind:
        return "plan"

    def load(self, path: Path, known: list[str], *, named: str | None = None) -> LoadedReport:
        loaded = load_report_json(path, max_bytes=MAX_REPORT_BYTES)
        # The contract's list of known checks is read only for Prowler; this tool ignores it.
        kept = kept_report(TOOL, loaded.document, [])
        return LoadedReport(TOOL, kept, source_digest=loaded.digest)

    def read(self, kept: object, known: list[str], source: Source) -> ScannerObservations:
        return read_checkov(kept, known, source)
