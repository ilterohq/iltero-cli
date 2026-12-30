"""What the state after a deployment settles about a change whose end the deployment log lost.

The log says which operations ran; the state says what exists afterwards.
When the log lost messages — lines were damaged, or the job stopped with an
operation still running — a change the log did not see end may still be
settled by the state: a created object that is there and not marked as
failed part-way was created, a deleted one that is gone was deleted. An IaC
tool marks an object when an operation on it failed part-way through
(Terraform calls such an object tainted), and its next apply replaces it.
What the state cannot tell — whether an attempt that left nothing failed or
never started, whether an update took effect — stays
unsettled, as the evaluator's unknown marker, never guessed. What left the
state is never unsettled: a change that could have removed an object and
that the state cannot settle is refused.

When the pipeline says the state after the apply could not be read, nothing
settles what the log did not see end. Such a change stays unknown, with a
marker that says the state was not read.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.models.iac.deployment import STATE_SETTLES, ChangeOutcome, Operation, OutcomeSource
from iltero_schemas.models.iac.markers import ApplyLogIncomplete, OutcomeUnknown, StateNotRead

from iltero.core.exceptions import InvalidInputError

UNSETTLED = ApplyLogIncomplete.model_validate({"__unknown": True, "reason": "deployment_log_incomplete"})
# What a deployment records where only the state after the apply could have settled a fact, and it was not read.
STATE_NOT_READ = StateNotRead.model_validate({"__unknown": True, "reason": "state_not_read"})


@dataclass(frozen=True)
class Settled:
    """How a change is known, which of its operations completed, and its outcome."""

    outcome_from: OutcomeSource
    completed: list[Operation] | OutcomeUnknown
    outcome: ChangeOutcome | OutcomeUnknown


@dataclass(frozen=True)
class AddressAfter:
    """What the state, and what is left of the log, say about one change's address after the apply."""

    # The log saw one of the change's operations start: it was attempted.
    attempted: bool
    present: bool
    # The tool marked the object there as failed part-way through an operation.
    failed_part_way: bool
    # The state holds an old copy the applied plan does not name: one a replacement in this apply set aside.
    deposed: bool
    # Whether the object there now is another cloud resource than before; ``None`` when nothing names one.
    replaced: bool | None


def _failed_or_unsettled(after: AddressAfter) -> ChangeOutcome | OutcomeUnknown:
    """Nothing completed: an attempt the log saw failed; one it did not see may never have started."""
    return "errored" if after.attempted else UNSETTLED


def replacement_settled(required: tuple[Operation, ...], after: AddressAfter) -> Settled | None:
    """A replacement as the state settles it, or ``None`` when it cannot.

    With an old copy set aside and still there, the old object was never
    deleted: the new one was made (or failed part-way, and is marked so).
    Without one, a marked object there means the old one was deleted first and
    the new one failed; nothing there means the old one was deleted and no new one came;
    another cloud resource there, not marked, means the replacement is done.
    """
    if after.deposed:
        return Settled("state", [] if after.failed_part_way else ["create"], "errored")
    if "delete" in required and (not after.present or after.failed_part_way):
        return Settled("state", ["delete"], "errored")
    if after.present and not after.failed_part_way and after.replaced is True:
        return Settled("state", sorted(required), "applied")
    return None


def settled_by_state(address: str, action: str, required: tuple[Operation, ...], after: AddressAfter) -> Settled:
    """The change as the state settles it; refused when it could have removed an object and nothing settles it."""
    if action == "create":
        if after.present:
            return Settled("state", [], "errored") if after.failed_part_way else Settled("state", ["create"], "applied")
        return Settled("state", [], _failed_or_unsettled(after))
    if action == "delete":
        if not after.present:
            return Settled("state", ["delete"], "applied")
        return Settled("state", [], _failed_or_unsettled(after))
    if action == "update":
        return Settled("none", UNSETTLED, UNSETTLED)
    settled = replacement_settled(required, after) if action == "replace" else None
    if settled is None:
        raise InvalidInputError(
            f"{address}: The apply log does not show the outcome of a change that may have removed an object, "
            "and the state does not show the outcome either."
        )
    return settled


def unsettled_without_state(action: str) -> Settled:
    """A change whose end the log lost, when the state after the apply was not read.

    The state would have settled a change that makes or removes an object, so
    the marker says it was not read. The state never settles an update, so an
    update stays unknown because of the log.
    """
    if action in STATE_SETTLES:
        return Settled("none", STATE_NOT_READ, STATE_NOT_READ)
    return Settled("none", UNSETTLED, UNSETTLED)
