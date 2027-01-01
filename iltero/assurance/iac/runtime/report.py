"""What a report says about a runtime check: the environment it read, when, which cloud accounts and regions the
reading covered, how many resources resolved to the record's unit and how many to none, and the applied identities
documents it was resolved against.

A runtime check reads what is deployed and changes nothing, so it has no plan and no deployment. A list the record may
hold in full is cut at ``MAX_LISTED`` entries here, and the line says how many it left out.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Final

from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.cloud_accounts import AccountsRead
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings

from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.record_evaluations import partial_list_sentence
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.car.report.location import CodeLine, UnitLocation
from iltero.assurance.car.report.model import Block, Paragraph, Section
from iltero.assurance.car.report.text import plain
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.iac.car.drift import drift_readings
from iltero.assurance.iac.runtime.drift import (
    NOT_SEEN,
    NOT_SUPPLIED_ROW,
    NOT_TIED_TO_A_CHANGE,
    drift_against_the_document,
    drifted_addresses,
)
from iltero.assurance.iac.runtime.kept_files import reading_files
from iltero.assurance.iac.runtime.reading import (
    CANNOT_TELL_FILTERED_SENTENCE,
    EMPTY_READING_SENTENCE,
    reading_is_empty,
)
from iltero.assurance.iac.runtime.reading_facts import reading_rows
from iltero.assurance.iac.runtime.unmatched import unmatched_section
from iltero.assurance.run.explain import plural

# The most accounts, regions or documents one line of the report names. The record holds them all.
MAX_LISTED: Final = 10
# A runtime check changes nothing, so it has no post-verify stage to read back.
_NO_READING: Final = "A runtime check deploys nothing, so it has no post-verify stage to read back."
_NOT_READ_AT: Final = (
    "Not given. The pipeline said the scanner wrote no report. "
    "Nothing shows that the scanner ran, when it ran, or which accounts it read."
)
_DRIFT_ROW: Final = "Drift check (as the pipeline states it)"
_UNRESOLVED_NOT_READABLE: Final = "Not readable. The record keeps no readable document with the digest it names."
_NONE_TIED: Final = "None. No resource could be tied to the unit."
# What the report lists as uncertain for a run of the CLI's own, which resolves no resource to a unit.
NONE_TIED_SENTENCE: Final = "At the runtime stage, no resource could be tied to the unit, so none was checked."
_HIDDEN_SENTENCE: Final = (
    "{hidden} had a value that redaction hid or that could not be read. The resources, accounts and regions of such "
    "findings may not be named here. A list here may be shorter than the reading. A count of none does not mean the "
    "reading named none."
)


def _listed(names: Sequence[str]) -> str:
    """The names, as many as ``MAX_LISTED``, and how many more there are."""
    shown = ", ".join(plain(name) for name in names[:MAX_LISTED])
    left = len(names) - MAX_LISTED
    return shown if left <= 0 else f"{shown}, and {left} more"


def _covered(entry: AccountsRead) -> str:
    accounts = f"{plural(len(entry.accounts), 'account', 'accounts')} ({_listed(entry.accounts)})"
    regions = f"{plural(len(entry.regions), 'region', 'regions')} ({_listed(entry.regions)})"
    return f"{plain(entry.provider)}: {accounts}, {regions}"


def _hidden_findings(car: CAR) -> int:
    """How many findings of the kept report had a value that redaction hid or that could not be read. Such a finding
    names no resource, account or region, so a count of none could be read as more than it says."""
    scanners = car.stages[Stage.RUNTIME].scanners
    if scanners is None:
        return 0
    return sum(report.redacted_results + report.malformed_results for report in scanners.reports)


def _with_hidden(text: str, car: CAR) -> str:
    """``text``, followed by what redaction hid, when it hid something."""
    hidden = _hidden_findings(car)
    if hidden == 0:
        return text
    return f"{text.rstrip('.')}. {_HIDDEN_SENTENCE.format(hidden=plural(hidden, 'finding', 'findings'))}"


def _unresolved_text(count: int, car: CAR) -> str:
    """How many resources the run's document lists. A count of none never stands alone when redaction hid names."""
    if count == 0 and _hidden_findings(car) > 0:
        return _with_hidden("None named", car)
    return _with_hidden(plural(count, "resource", "resources"), car)


def _in_this_unit(car: CAR) -> str:
    """The resources the stage counted in scope."""
    coverage = car.stages[Stage.RUNTIME].coverage
    if coverage.subjects_in_scope.value == 0 and car.run.opened_by == "local":
        return _NONE_TIED
    return plural(coverage.subjects_in_scope.value, "resource", "resources")


def _applied(change: IacRuntimeCheck) -> str:
    if not change.applied_identities:
        return "None. The run was served no applied identities document, so no resource resolved to a unit."
    count = plural(len(change.applied_identities), "document", "documents")
    return f"{count}, of the units {_listed([entry.unit for entry in change.applied_identities])}"


def _drift_rows(change: IacRuntimeCheck) -> tuple[tuple[str, str], ...]:
    """The report rows about the drift check, as the pipeline states it, with the addresses it names."""
    check = change.drift_check
    if check is None:
        return ((_DRIFT_ROW, NOT_SUPPLIED_ROW),)
    against = drift_against_the_document(check)
    return (
        (_DRIFT_ROW, drift_readings(check)),
        *(() if against is None else (("Drift check against the applied identities document", against),)),
        *((label, _listed(addresses)) for label, addresses in drifted_addresses(check)),
    )


def _local_sentences(car: CAR, empty: bool) -> str:
    """What a run of the CLI's own says of what it could not do: it resolves no resource to a unit."""
    if car.stages[Stage.RUNTIME].coverage.assertions_required.value == 0:
        return " No check was required at the runtime stage, so nothing was checked."
    if empty:
        return (
            " This run resolves no resource to a unit, and its reading names none. Each evaluation names no "
            "resource and is listed as not evaluated, and the record is incomplete."
        )
    return (
        " This run resolves no resource to a unit. Each resource in the reading whose type an assertion selects is "
        "listed as not evaluated, and the record is incomplete. An assertion that selects none of those resources is "
        "listed once as not evaluated, without a resource."
    )


def _runtime_check(car: CAR) -> IacRuntimeCheck:
    if not isinstance(car.change, IacRuntimeCheck):
        raise TypeError("only a runtime check's record has a runtime check's report")
    return car.change


class IacRuntimeCheckReport:
    """The report's part for a runtime check."""

    nothing_read_back: Final = _NO_READING
    cannot_read_back: Final = _NO_READING

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        change = _runtime_check(record.car)
        files = reading_files(record, change)
        unresolved = None if files.unresolved is None else len(files.unresolved.resources)
        covered = _with_hidden(
            "; ".join(map(_covered, change.reading_covers))
            or "No account or region is named by the findings of mapped checks.",
            record.car,
        )
        return (
            ("Environment", plain(record.car.subject.environment_name)),
            (
                "Read at (as the scanner's report states)",
                _NOT_READ_AT if change.read_at is None else plain(change.read_at),
            ),
            ("Accounts and regions the findings name", covered),
            ("Resources of this unit", _in_this_unit(record.car)),
            (
                "Resources not resolved to any unit",
                _UNRESOLVED_NOT_READABLE if unresolved is None else _unresolved_text(unresolved, record.car),
            ),
            *reading_rows(record, change, files),
            ("Applied identities", _applied(change)),
            *_drift_rows(change),
        )

    def change_blocks(self, record: Record) -> list[Block]:
        car = record.car
        empty = reading_is_empty(car)
        local = car.run.opened_by == "local"
        if empty:
            text = "The pipeline said the scanner wrote no report. The check changed nothing."
        elif local:
            text = (
                "The check read a report that the pipeline supplied, for the environment the user named, and changed "
                f"nothing. {CANNOT_TELL_FILTERED_SENTENCE}"
            )
        else:
            text = (
                "The pipeline supplied the scanner's report of the resources deployed in the environment. The check "
                f"read that report and changed nothing. {CANNOT_TELL_FILTERED_SENTENCE}"
            )
        text += (
            " The unresolved resources document lists the resources of the run that resolve to no unit. Each unit's "
            "record keeps a copy."
        )
        if _runtime_check(car).drift_check is not None:
            text += f" {NOT_TIED_TO_A_CHANGE} {NOT_SEEN}"
        if local:
            text += _local_sentences(car, empty)
        return [Paragraph(text)]

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        return (unmatched_section(record, _runtime_check(record.car), resolutions, list_names=list_names),)

    def deployment_blocks(self, car: CAR) -> list[Block]:
        return [Paragraph("A runtime check applies nothing, so no deployment is recorded.")]

    def deployed(self, car: CAR) -> bool:
        return False

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        # The reading names deployed resources, and no line of the unit's code declares them.
        return {}

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        # A runtime check carries nothing out, so nothing is compared with what was checked.
        return None

    def uncertain(self, car: CAR) -> list[str]:
        found = [EMPTY_READING_SENTENCE] if reading_is_empty(car) else []
        not_listed = partial_list_sentence(car)
        if not_listed is not None:
            found.append(not_listed)
        if car.run.opened_by == "local":
            found.append(NONE_TIED_SENTENCE)
        return found

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        return ()

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        return {}

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        return ()

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        # No check of a runtime check's record fails on a finding an exception may cover.
        return {}
