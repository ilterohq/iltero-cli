"""What a report says about an image build: the image, how it was built and checked, and that it deploys nothing.

The lines are the ones ``record verify`` prints for a build, so the two never disagree.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Final

from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Block, Paragraph, Section
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.image.build.record_checks import build_line, image_line
from iltero.assurance.image.platform_index import kept_scan_lines
from iltero.assurance.image.vulnerability_notes import vulnerability_notes_of

# A build has no post-verify stage, so a report never says either of these. They name what the stage would be.
_NO_READING: Final = "A build has no post-verify stage: nothing is deployed for it to read back."


class ImageBuildReport:
    """The report's part for an image build."""

    nothing_read_back: Final = _NO_READING
    cannot_read_back: Final = _NO_READING

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        return (("Image", image_line(record.car)), ("Build", build_line(record)))

    def change_blocks(self, record: Record) -> list[Block]:
        return []

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        return ()

    def deployment_blocks(self, car: CAR) -> list[Block]:
        return [Paragraph("A build deploys nothing. A deployment of its image has a record of its own.")]

    def deployed(self, car: CAR) -> bool:
        return False

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        # A build's subject is its image, which no line of code declares, so a finding points at the unit's folder.
        return {}

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        # A build carries nothing out: there is nothing to compare with what was checked.
        return None

    def uncertain(self, car: CAR) -> list[str]:
        return []

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        """One line for each scan whose report the plan stage kept: the scanner, its version and the platform image."""
        scans = car.change.vulnerability_scans if isinstance(car.change, ImageBuild) else None
        return kept_scan_lines(scans)

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        return {}

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        return vulnerability_notes_of(record, files, settings)

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        return {}
