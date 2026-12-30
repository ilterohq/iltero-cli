"""What a Terraform deployment did, from the applied plan, the apply log and, when it was read, the state.

The applied plan says what was meant to change and which operations each
change needs. The apply log says which operations ran. Each is given
separately, so each is checked against the other before either is believed:

- both name one Terraform version;
- every change the plan calls operations for is in the log as the same
  change, the log shows no operation the plan did not call for, and it names
  no change the plan does not.

The state after the apply says what now exists. When it is given, the CLI
holds the log to it too (``held_to_state.py``). A mismatch means the files
are not of one apply, and is refused.

What passes becomes the contract's ``deployment.apply``: every change of the
applied plan once, with the operations it needed and completed and what
happened to it. The outcomes are the log's word, held to the plan and, when
it was read, to which resources the state holds. The record says which
(``outcomes_from``, and ``outcome_from`` on each change).

When the log lost messages — damaged lines, an operation it saw start and
never saw end, or its end, when it holds neither its counts nor an error, as
when a job is stopped mid-apply — the state settles
what the log did not see end where it can, and what nothing settles is
recorded as unknown. What the log did see end is kept.

The pipeline may say instead that Terraform could not read the state after
the apply. Then every change keeps the log's word. A change only the state
could have settled stays unknown, with a marker that says the state was not
read: a create, delete or replace whose end the log lost, a change that needs
no operation, and every delete of a deposed object (an old copy that a
replacement set aside, ``deposed.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol, TypeAlias

from iltero_schemas.models.iac.deployment import AppliedChange, Apply, ApplySource, Operation, StateSource
from iltero_schemas.models.iac.tools.terraform import DeposedDelete, TerraformApplyData, TerraformLogLines
from pydantic import ValidationError

from iltero.assurance.iac.adapters.terraform.apply import TerraformApplyDetail
from iltero.assurance.iac.adapters.terraform.apply_hooks import LoggedChange
from iltero.assurance.iac.adapters.terraform.deposed import Current, settle_address
from iltero.assurance.iac.adapters.terraform.held_to_state import (
    held_to_the_state,
    kept_deposed,
    state_after,
    terraform_state,
)
from iltero.assurance.iac.adapters.terraform.identity import planned_departures
from iltero.assurance.iac.adapters.terraform.planned_change import imported, moved_from
from iltero.assurance.iac.identity.candidates import departures
from iltero.assurance.iac.readings import ApplyReading, DeploymentReading, DigestedState, PlanReading, StateReading
from iltero.assurance.iac.settled import STATE_NOT_READ, UNSETTLED, Settled, unsettled_without_state
from iltero.assurance.text import is_plain_text
from iltero.core.exceptions import InvalidInputError

# How far an apply's outcomes were checked, in the contract's words.
OutcomesFrom: TypeAlias = Literal["apply_log", "apply_log_and_state", "apply_log_alone"]
# The log's words for a change that runs no operation, and what the plan must say for each.
_NO_OPERATION_WORDS = {"move": "previous_address", "import": "importing"}


class _Settles(Protocol):
    """What settles a change once the log has given its word: the state after the apply, or nothing."""

    def no_operation(self, resource: dict[str, Any]) -> Settled:
        """A change that needs no operation. Only the state shows whether it was done."""
        ...

    def change(
        self, address: str, action: str, required: tuple[Operation, ...], logged: LoggedChange | None, word: Settled
    ) -> Settled:
        """The change as finally recorded, from the log's ``word`` for it."""
        ...


@dataclass(frozen=True)
class _LogAlone:
    """The state after the apply was not read, so the log's word is all there is."""

    # The log lost messages: damaged lines, operations it saw start and never saw end, or its end.
    lost: bool

    def no_operation(self, resource: dict[str, Any]) -> Settled:
        return Settled("none", [], STATE_NOT_READ)

    def change(
        self, address: str, action: str, required: tuple[Operation, ...], logged: LoggedChange | None, word: Settled
    ) -> Settled:
        # A change the log never names, or never saw end, may have run. When the log lost messages, so may an
        # operation of a change it saw no failure of: the operation's own lines may be among the lost ones.
        seen_failing = logged is not None and bool(logged.failed)
        unseen = logged is None or bool(logged.unfinished) or (self.lost and not seen_failing)
        if word.outcome != "applied" and unseen:
            return unsettled_without_state(action)
        return Settled("apply_log_alone", word.completed, word.outcome)


def _same_terraform(plan: PlanReading, log: ApplyReading, state: StateReading | None) -> None:
    """The plan names its version; the state does when it holds anything; all that name one must agree."""
    planned = plan.tool_version
    if not is_plain_text(planned):
        raise InvalidInputError("The applied plan names no Terraform version.")
    if state is not None and state.resources and state.tool_version is None:
        raise InvalidInputError("The state names no Terraform version.")
    versions = {planned, log.tool_version, None if state is None else state.tool_version} - {None}
    if len(versions) > 1:
        files = (
            "The applied plan and the apply log" if state is None else "The applied plan, the apply log and the state"
        )
        raise InvalidInputError(f"{files} were not written by one Terraform version.")


def _listed(resource: dict[str, Any]) -> bool:
    """Whether a planned change belongs in the deployment's list of changes."""
    if resource["action"] == "read":
        return False  # a data source is read, not deployed
    if resource["action"] != "no-op":
        return True
    # An unchanged resource is a change only when this apply renamed or imported it.
    return moved_from(resource) is not None or imported(resource)


def _check_log_word(resource: dict[str, Any], logged: LoggedChange) -> None:
    field = _NO_OPERATION_WORDS.get(logged.log_action)
    if logged.action != resource["action"] or (field is not None and resource["tool_data"][field] is None):
        raise InvalidInputError(f"{resource['address']}: The apply log names a different change from the applied plan.")


def _log_word(
    resource: dict[str, Any], required: tuple[Operation, ...], logged: LoggedChange | None, damaged: bool
) -> Settled | None:
    """The operations the log shows completed and the outcome it gives; ``None`` for a change that needs none.

    ``damaged`` says the log has damaged lines, so a planned change it never names may be on one of them.
    """
    address, action = resource["address"], resource["action"]
    if logged is not None:
        _check_log_word(resource, logged)
        # Refuses an operation the applied plan did not call for, even on a change that needs none.
        outcome = logged.outcome(frozenset(required))
    elif (required or action == "forget") and not damaged:
        raise InvalidInputError(f"{address}: The apply log never planned this change of the applied plan.")
    if not required:
        return None
    if logged is None:
        return Settled("apply_log", [], "not_attempted")  # its messages may be among the lost ones
    return Settled("apply_log", [operation for operation in required if operation in logged.completed], outcome)


def _change(
    resource: dict[str, Any],
    required: tuple[Operation, ...],
    logged: LoggedChange | None,
    after: _Settles,
    damaged: bool,
) -> AppliedChange:
    address, action = resource["address"], resource["action"]
    word = _log_word(resource, required, logged, damaged)
    settled = after.no_operation(resource) if word is None else after.change(address, action, required, logged, word)
    return AppliedChange(
        address=address,
        action=action,
        required=list(required),
        outcome_from=settled.outcome_from,
        completed=settled.completed,
        outcome=settled.outcome,
        moved_from=moved_from(resource),
        imported=imported(resource),
    )


def _settle_deposed(
    plan: PlanReading,
    logged: dict[str, LoggedChange],
    kept_at: dict[str, frozenset[str]] | None,
    damaged: bool,
    lost: bool,
) -> list[DeposedDelete]:
    """Settle every address with deposed objects, and put back the log's part for each current object.

    ``kept_at`` holds the deposed keys the state still holds, by address; ``None`` when the state was not read.
    An address where the log planned several changes goes the same way, so
    that a log naming more objects than the plan is refused.
    """
    current: dict[str, Current] = {}
    deposed: dict[str, list[dict[str, Any]]] = {}
    for resource, operations in zip(plan.observation["resources"], plan.operations, strict=True):
        if resource["deposed"] is not None:
            deposed.setdefault(resource["address"], []).append(resource)
        elif resource["mode"] == "managed":
            current[resource["address"]] = Current(resource, operations)
    shared = {address for address, change in logged.items() if change.shared}
    deletes: list[DeposedDelete] = []
    for address in sorted(set(deposed) | shared):
        kept = None if kept_at is None else kept_at.get(address, frozenset())
        settled = settle_address(
            address, current.get(address), deposed.get(address, []), logged.pop(address, None), kept, damaged, lost
        )
        if settled.current is not None:
            logged[address] = settled.current
        deletes.extend(settled.deposed)
    return deletes


def _terraform_log(log: ApplyReading) -> TerraformApplyDetail:
    """What only Terraform's apply-log reader keeps. Only a Terraform apply log can be held to a Terraform plan."""
    if not isinstance(log.detail, TerraformApplyDetail):
        raise InvalidInputError("The apply log was not read as a Terraform apply log.")
    return log.detail


def _terraform_changes(log: ApplyReading) -> dict[str, LoggedChange]:
    """The log's changes by address. Only a Terraform apply log's changes can be held to a Terraform plan."""
    logged: dict[str, LoggedChange] = {}
    for change in log.changes:
        if not isinstance(change, LoggedChange):
            raise InvalidInputError("The apply log was not read as a Terraform apply log.")
        logged[change.address] = change
    return logged


def _changes(
    plan: PlanReading,
    damaged: bool,
    lost: bool,
    logged: dict[str, LoggedChange],
    after: _Settles,
    kept_at: dict[str, frozenset[str]] | None,
) -> tuple[list[AppliedChange], list[DeposedDelete]]:
    """Every change of the applied plan the deployment made or meant to, each held to the log, and each deposed delete.

    A log with ``damaged`` lines of Terraform's own cannot be held to in
    full: a planned change it never names may be on one of them. A log that ``lost`` messages has damaged lines,
    operations it saw start and never saw end, or no end. Such a log cannot show that a deposed object's delete
    never started.
    """
    deposed = _settle_deposed(plan, logged, kept_at, damaged, lost)
    changes: list[AppliedChange] = []
    for resource, operations in zip(plan.observation["resources"], plan.operations, strict=True):
        if resource["deposed"] is None and _listed(resource):
            changes.append(_change(resource, operations, logged.pop(resource["address"], None), after, damaged))
    if logged:
        raise InvalidInputError("The apply log names changes that the applied plan does not.")
    ordered = sorted(changes, key=lambda change: change.address)
    return ordered, sorted(deposed, key=lambda entry: (entry.address, entry.key))


def _outcomes_from(
    state: StateReading | None, tool_data: TerraformApplyData, changes: list[AppliedChange]
) -> OutcomesFrom:
    """How far the outcomes were checked: against the log alone, the log and the state, or the log held to the state."""
    if state is None:
        return "apply_log_alone"
    if tool_data.outcome_unknown or any(change.outcome_from != "apply_log" for change in changes):
        return "apply_log_and_state"
    return "apply_log"


def read_deployment(plan: PlanReading, log: ApplyReading, digested: DigestedState | None) -> DeploymentReading:
    """What the apply did and what left the state; refused unless the files are of one apply.

    ``digested`` is ``None`` when the pipeline says Terraform could not read the state after the apply. Otherwise it
    holds the state and the digest the record names it by.
    """
    state = None if digested is None else digested.reading
    _same_terraform(plan, log, state)
    logged = _terraform_changes(log)
    lines = _terraform_log(log)
    interrupted = sum(change.unfinished for change in logged.values())
    damaged = lines.damaged_lines > 0
    # Terraform ends a log with its counts or with its errors. A log with neither was cut short, so it lost its end.
    cut = lines.summary is None and lines.errors_reported == 0
    # The log lost messages: damaged lines, operations it saw start and never saw end, or its end.
    lost = damaged or interrupted > 0 or cut
    if state is None:
        changes, deposed = _changes(plan, damaged, lost, logged, _LogAlone(lost), None)
    else:
        detail = terraform_state(state)
        after = state_after(plan, state, detail, damaged=damaged, lost=lost)
        changes, deposed = _changes(plan, damaged, lost, logged, after, kept_deposed(detail))
        held_to_the_state(plan, {change.address: change for change in changes}, state, after)
    tool_data = TerraformApplyData(
        tool=log.tool,
        summary=UNSETTLED if cut else lines.summary,
        errors_reported=lines.errors_reported,
        log_lines=TerraformLogLines(
            other_output_lines=lines.noise_lines,
            damaged_messages=lines.damaged_lines,
            interrupted_operations=interrupted,
        ),
        deposed=deposed,
    )
    try:
        apply = Apply(
            source=ApplySource(digest=log.source_digest, tool=log.tool, tool_version=log.tool_version),
            state=STATE_NOT_READ
            if digested is None
            else StateSource(
                digest=digested.digest.value,
                digest_version=digested.digest.version,
                tool=digested.reading.tool,
                tool_version=digested.reading.tool_version,
            ),
            outcomes_from=_outcomes_from(state, tool_data, changes),
            changes=changes,
            timing=log.timing,
            tool_data=tool_data,
        )
    except ValidationError as exc:
        problem = exc.errors(include_url=False, include_input=False)[0]["msg"]
        raise InvalidInputError(f"The apply log does not agree with the applied plan: {problem.rstrip('.')}.") from None
    # Without the state, nothing shows what left it, so no departure is named.
    left = () if state is None else departures(planned_departures(plan), changes)
    return DeploymentReading(apply, left)
