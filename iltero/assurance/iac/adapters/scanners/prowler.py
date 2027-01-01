"""Load a Prowler report.

Prowler checks the cloud resources as they are deployed. It writes one JSON
document, a list of findings. The shared contract decides what a report may
hold, what is kept and how it is read, and this adapter only calls it. The
adapter reads the file within the contract's size limit, so a file past the
limit is refused before anything is parsed.
"""

from __future__ import annotations

from pathlib import Path

from iltero_schemas.canonical import digest
from iltero_schemas.models.iac.scanner_check_mapping import InputKind
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import ReportError, Source
from iltero_schemas.models.iac.scanner_reports.prowler import TOOL, findings_of, read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_given import MAX_GIVEN_BYTES, read_given_prowler_report
from iltero_schemas.models.iac.scanner_reports.readers import kept_report

from iltero.assurance.adapters._io import check_shape
from iltero.assurance.iac.adapters.scanners.report import LoadedReport
from iltero.core.exceptions import InvalidInputError
from iltero.core.fs import read_capped


class Prowler:
    """The Prowler adapter."""

    @property
    def tool(self) -> str:
        return TOOL

    @property
    def input_kind(self) -> InputKind:
        return "deployed_resources"

    def load(self, path: Path, known: list[str], *, named: str | None = None) -> LoadedReport:
        """The report at ``path``, cut to what a stage keeps.

        ``known`` is the checks named in the scanner check mapping.
        """
        what = named or str(path)
        data = read_capped(path, MAX_GIVEN_BYTES, named=named)
        try:
            given = read_given_prowler_report(data)
            # A report the pipeline gave may not carry the keys the redaction writes to say a value was hidden.
            check_shape(given, what, markers_allowed=False)
            # The kept form drops what some refusals are about, so the whole report is checked before it is kept.
            findings_of(given, known)
            kept = kept_report(TOOL, given, known)
        except ReportError as exc:
            raise InvalidInputError(f"{what}: {exc}") from exc
        return LoadedReport(TOOL, kept, source_digest=digest(data))

    def read(self, kept: object, known: list[str], source: Source) -> ScannerObservations:
        return read_prowler(kept, known, source)
