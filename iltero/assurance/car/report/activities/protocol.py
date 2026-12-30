"""The interface each activity gives a report.

An activity is one kind of work a record describes, such as an
infrastructure-as-code (IaC) change or an image build. Most of a report reads
what every record holds. The change the record describes and its deployment
differ by activity, so each activity describes its own.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Protocol

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Block, Section
from iltero.assurance.car.resolutions import Resolutions


class ActivityReport(Protocol):
    """What a report says about the change of one activity's record."""

    @property
    def nothing_read_back(self) -> str:
        """The sentence for a post-verify stage the record does not have: what that stage would have read."""
        ...

    @property
    def cannot_read_back(self) -> str:
        """The sentence for a post-verify stage left out because no reader reads what was deployed."""
        ...

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        """The facts about the change itself, such as its plan or its image, as labelled values."""
        ...

    def change_blocks(self, record: Record) -> list[Block]:
        """What follows the facts: what the change does, read from the files the record keeps."""
        ...

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        """The sections this activity adds after the checks, none for most. ``resolutions`` are what a runtime check's
        resolution files gave, read once by the verification; the other activities ignore them. ``list_names`` says
        whether a section may list names of resources, accounts or regions, or only count them."""
        ...

    def deployment_blocks(self, car: CAR) -> list[Block]:
        """What the record says was deployed."""
        ...

    def deployed(self, car: CAR) -> bool:
        """Whether the record describes a deployment."""
        ...

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        """The line of the unit's code that declares each subject, for those the activity can place there."""
        ...

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        """The evidence row that says whether what the pipeline carried out is what was checked, with its label;
        ``None`` for an activity that carries nothing out."""
        ...

    def uncertain(self, car: CAR) -> list[str]:
        """What the record of this activity cannot show, for the report's last question."""
        ...

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        """One line for each vulnerability scan the record names, which scanner ran it and on which platform image;
        empty for an activity that names no scan."""
        ...

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        """The notes shown beside the record's vulnerability checks, read from the files the record kept and, for a
        run the server opened, the settings of a run statement verified against the record. Empty for an activity
        that holds no vulnerability scan."""
        ...

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        """The note shown after the sentence of a check's reason, by the reason's code; empty for an activity that adds
        none."""
        ...

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        """The lines shown after a failed check's reasons, by the check's assertion id: the vulnerability findings it
        fails on, read from the files the record kept. Empty for an activity that lists none."""
        ...
