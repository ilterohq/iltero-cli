"""What a report says about an external image scan: the image the run scanned, and that it builds and deploys nothing.

The lines are the ones ``record verify`` prints for a scan, so the two never disagree.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Block, Paragraph, Section
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.image.platform_index import kept_scan_lines
from iltero.assurance.image.scan.record_checks import scan_line, scanned_image_line
from iltero.assurance.image.vulnerability_notes import vulnerability_notes_of

# A scan has no post-verify stage, so a report never needs to say what one read back. The report protocol still asks
# for these two sentences, so both say that a scan has no such stage.
_NO_READING: Final = "A scan has no post-verify stage: nothing is deployed for it to read back."


class ExternalImageScanReport:
    """The report's part for an external image scan."""

    nothing_read_back: Final = _NO_READING
    cannot_read_back: Final = _NO_READING

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        image, scan = scanned_image_line(record.car), scan_line(record.car)
        return () if image is None or scan is None else (("Image", image), ("Scan", scan))

    def change_blocks(self, record: Record) -> list[Block]:
        return []

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        return ()

    def deployment_blocks(self, car: CAR) -> list[Block]:
        return [Paragraph("A scan builds and deploys nothing.")]

    def deployed(self, car: CAR) -> bool:
        return False

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        # A scan's subject is its image, which no line of code declares, so a finding points at the unit's folder.
        return {}

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        # A scan carries nothing out: there is nothing to compare with what was checked.
        return None

    def uncertain(self, car: CAR) -> list[str]:
        return []

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        """One line for each scan whose report the plan stage kept: the scanner, its version and the platform image."""
        scan = car.change
        return kept_scan_lines(scan.vulnerability_scans) if isinstance(scan, ExternalImageScan) else ()

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        return {}

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        # The plan stage of an external image scan keeps its scans the same way a build does, so the notes are the
        # same as a build's. They say how old the oldest database was and what the age limit was. Where it applies, a
        # note also says that a database came from a mirror, or that a scan is of another image.
        return vulnerability_notes_of(record, files, settings)

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        # A scan is not a deployment, so no check of its record fails on a finding an exception may cover.
        return {}
