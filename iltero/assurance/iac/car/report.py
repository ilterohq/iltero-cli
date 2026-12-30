"""What a report says about an infrastructure-as-code (IaC) change: its plan, the cloud identities its deployment
used, and what the apply log says the deployment did."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from typing import Final

from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.run_settings import RunSettings
from iltero_schemas.models.common.unknown_markers import NotReported
from iltero_schemas.models.iac.deployment import AppliedChange
from iltero_schemas.models.iac.markers import StateNotRead

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.loaded_record import Record
from iltero.assurance.car.report.display import NoteLine
from iltero.assurance.car.report.location import CodeLine, UnitLocation, resource_lines
from iltero.assurance.car.report.model import Block, Paragraph, Section, Table
from iltero.assurance.car.report.text import MAX_CHANGES, more, plain
from iltero.assurance.car.report.words import PLANNED_ACTIONS, TOOL_VERSION_NOT_REPORTED, words
from iltero.assurance.car.resolutions import Resolutions
from iltero.assurance.iac.car.binding import (
    BindingStatus,
    binding_status,
    compared_kept_values_only,
    deposed_deletes,
    not_shown_to_finish,
)
from iltero.assurance.iac.car.drift import UNSEEN, differing_addresses, drift_readings
from iltero.assurance.iac.car.planned import PlannedChanges, planned_changes
from iltero.assurance.iac.run.retained import record_tool
from iltero.assurance.run.explain import plural, sentence
from iltero.assurance.run.record import RunOpenedBy

PLAN_UNREADABLE = (
    "The plan this record checked could not be read, or has a structure this version of the CLI cannot list. "
    "Its changes are not listed."
)
# The four answers of `record verify`'s plan binding line, as sentences. An undecided check's reason is listed with
# the checks that did not pass.
PLAN_BINDING: dict[BindingStatus, str] = {
    "not_checked": "Not checked, because the record has no post-deploy stage.",
    "same": "Yes, according to the files the pipeline supplied. Nothing observed the apply independently.",
    "other": "No. The applied plan is not the plan that was checked.",
    "undecided": "Not decided. The check that compares the two plans gave no answer.",
}
# The "same" answer of a local run that kept no saved plan file: only the values the record keeps were
# compared.
PLAN_BINDING_KEPT_VALUES = (
    "Yes, in every value the record keeps, according to the files the pipeline supplied. Hidden values, which include "
    "secrets, provider settings and the values given to variables, were not compared. Give --saved-plan at the plan "
    "and post-deploy stages to compare them too."
)
# How the report names the plan digest, by who opened the run: keyed with the run's key, or of the redacted plan.
_PLAN_DIGEST_LABELS: Final[dict[RunOpenedBy, str]] = {
    "server": "Plan digest, keyed for this run",
    "local": "Plan digest, of the redacted plan",
}
NO_POST_VERIFY = "The IaC tool cannot read its deployed resources back, so nothing checked them after the deployment."
NO_DRIFT_CHECK = "Nothing read the deployed resources back after the deployment."
NO_IDENTITIES_WITHOUT_STATE = "Not recorded. The state after the apply was not read, and only the state gives them."
STATE_NOT_READ_PARAGRAPH = (
    "The pipeline gave no state after the apply. So no outcome was checked against "
    "the state, the record names no cloud identities, and the deployed resources cannot be read back. "
    "The text of every message kept from the apply log is hidden."
)


def _identities(car: CAR) -> str:
    change = iac_change(car)
    if change.deployment is not None and not change.deployment.apply.state_read:
        return NO_IDENTITIES_WITHOUT_STATE
    if change.identity is None:
        return "Not recorded. Only a deployment records them."
    bound, unresolved = len(change.identity.resolved), len(change.identity.unresolved)
    return f"{plural(bound, 'resource', 'resources')} tied to a cloud identity, {unresolved} not resolved"


def _tool_version(car: CAR) -> str:
    version = iac_change(car).plan.tool_version
    return TOOL_VERSION_NOT_REPORTED if isinstance(version, NotReported) else version


def planned_blocks(planned: PlannedChanges | None) -> list[Block]:
    """What the checked plan changes: where the record keeps it, a count by action, then each resource."""
    if planned is None:
        return [Paragraph(PLAN_UNREADABLE)]
    kept = Paragraph(
        f"The record keeps the plan the assertions read, with sensitive values hidden, as {plain(planned.path)}."
    )
    left = plural(planned.unchanged, "resource", "resources")
    unchanged = f" It leaves {left} as they are." if planned.unchanged else ""
    if not planned.changed:
        return [kept, Paragraph(f"The plan changes no resource.{unchanged}")]
    actions = Counter(entry.action for entry in planned.changed)
    summary = ", ".join(f"{count} to {words(PLANNED_ACTIONS, action)}" for action, count in sorted(actions.items()))
    changes = plural(len(planned.changed), "resource", "resources")
    rows = tuple((plain(entry.id), words(PLANNED_ACTIONS, entry.action)) for entry in planned.changed[:MAX_CHANGES])
    return [
        kept,
        Paragraph(f"The plan changes {changes}: {summary}.{unchanged}"),
        Table(("Resource", "Planned action"), rows, (True, False)),
        *more(len(planned.changed)),
    ]


def _outcome(change: AppliedChange) -> str:
    if isinstance(change.outcome, str):
        return change.outcome.replace("_", " ")
    if isinstance(change.outcome, StateNotRead):
        return "not known: the state after the apply was not read"
    return "not known: the apply log lost it"


class IacReport:
    """The report's part for an IaC change."""

    nothing_read_back: Final = NO_DRIFT_CHECK
    cannot_read_back: Final = NO_POST_VERIFY

    def change_rows(self, record: Record) -> tuple[tuple[str, str], ...]:
        change = iac_change(record.car)
        return (
            ("Infrastructure tool", f"{change.plan.tool} {_tool_version(record.car)}"),
            (_PLAN_DIGEST_LABELS[record.car.run.opened_by], change.plan.digest),
            ("Cloud identities", _identities(record.car)),
        )

    def change_blocks(self, record: Record) -> list[Block]:
        return planned_blocks(planned_changes(record))

    def extra_sections(
        self, record: Record, resolutions: Resolutions | None, *, list_names: bool
    ) -> tuple[Section, ...]:
        return ()

    def deployment_blocks(self, car: CAR) -> list[Block]:
        deployment = iac_change(car).deployment
        if deployment is None:
            return [Paragraph("No deployment is recorded.")]
        apply = deployment.apply
        outcomes = Counter(_outcome(change) for change in apply.changes)
        summary = ", ".join(f"{count} {outcome}" for outcome, count in sorted(outcomes.items())) or "none"
        unfinished = not_shown_to_finish(apply)
        blocks: list[Block] = [] if unfinished is None else [Paragraph(sentence(unfinished))]
        blocks.append(
            Paragraph(
                f"The applied plan has {plural(len(apply.changes), 'change', 'changes')}. According to the apply log "
                f"the pipeline supplied: {summary}. Nothing observed the apply independently."
            )
        )
        deposed = deposed_deletes(car)
        if deposed is not None:
            blocks.append(
                Paragraph(f"The apply also deletes old copies that an earlier replacement set aside: {deposed}.")
            )
        if not apply.state_read:
            blocks.append(Paragraph(STATE_NOT_READ_PARAGRAPH))
        if apply.timing is not None:
            blocks.append(
                Paragraph(
                    f"The apply log says the apply ran from {apply.timing.started_at} to {apply.timing.ended_at}. "
                    "Nothing verified these times."
                )
            )
        rows = tuple(
            (plain(change.address), words(PLANNED_ACTIONS, change.action), _outcome(change))
            for change in apply.changes[:MAX_CHANGES]
        )
        blocks.append(Table(("Address", "Action", "Outcome"), rows, (True, False, False)))
        return [*blocks, *more(len(apply.changes)), *drift_blocks(car)]

    def deployed(self, car: CAR) -> bool:
        return iac_change(car).deployment is not None

    def code_lines(self, car: CAR, location: UnitLocation, subjects: Iterable[str]) -> dict[str, CodeLine]:
        return resource_lines(location, record_tool(car), subjects)

    def match_row(self, car: CAR) -> tuple[str, str] | None:
        found = binding_status(car)
        words = PLAN_BINDING_KEPT_VALUES if found == "same" and compared_kept_values_only(car) else PLAN_BINDING[found]
        return ("Applied plan is the checked plan", words)

    def uncertain(self, car: CAR) -> list[str]:
        return []

    def scan_lines(self, car: CAR) -> tuple[str, ...]:
        # An IaC record names no vulnerability scan: its scanner reports have their own lines.
        return ()

    def reason_notes(self, car: CAR) -> Mapping[str, str]:
        return {}

    def vulnerability_notes(self, record: Record, files: KeptFiles, settings: RunSettings | None) -> tuple[str, ...]:
        return ()

    def finding_lines(self, record: Record, files: KeptFiles) -> Mapping[str, tuple[NoteLine, ...]]:
        return {}


def drift_blocks(car: CAR) -> list[Block]:
    """What reading the deployed resources back found, with every resource that differed, and nothing when the record
    has no post-verify stage."""
    check = iac_change(car).drift_check
    if check is None:
        return []
    blocks: list[Block] = [Paragraph(drift_readings(check)), Paragraph(f"{UNSEEN}.")]
    for label, addresses in differing_addresses(check):
        blocks.append(Table((label,), tuple((plain(address),) for address in addresses[:MAX_CHANGES]), (True,)))
        left = len(addresses) - MAX_CHANGES
        if left > 0:
            blocks.append(Paragraph(f"{plural(left, 'more resource is', 'more resources are')} in the record."))
    return blocks
