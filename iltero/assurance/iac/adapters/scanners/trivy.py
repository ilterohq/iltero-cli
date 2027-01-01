"""Load a Trivy JSON report.

``trivy config`` writes one document. Its results hold the misconfigurations
it decided in each file it read. A misconfiguration may quote the
configuration lines it is about, and a report may also hold secrets it found
and the paths of the files it read. The adapter keeps only the fields the
shared contract reads (``kept_report``), so none of that reaches the record.
The contract then reads the results from that kept copy.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.models.iac.scanner_check_mapping import InputKind
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.readers import kept_report
from iltero_schemas.models.iac.scanner_reports.trivy import TOOL, read_trivy

from iltero.assurance.adapters._io import load_json
from iltero.assurance.iac.adapters.scanners.report import MAX_REPORT_BYTES, LoadedReport


class Trivy:
    """The Trivy adapter."""

    @property
    def tool(self) -> str:
        return TOOL

    @property
    def input_kind(self) -> InputKind:
        return "plan"

    def load(self, path: Path, known: list[str], *, named: str | None = None) -> LoadedReport:
        loaded = load_json(path, max_bytes=MAX_REPORT_BYTES)
        # The contract's list of known checks is read only for Prowler; this tool ignores it.
        kept = kept_report(TOOL, loaded.document, [])
        return LoadedReport(TOOL, kept, source_digest=loaded.digest)

    def read(self, kept: object, known: list[str], source: Source) -> ScannerObservations:
        return read_trivy(kept, known, source)
