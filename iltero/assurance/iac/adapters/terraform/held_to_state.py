"""The state after a Terraform apply, held to the applied plan and the apply log.

The state says what exists after the apply. Post-deploy checks it against
the other two files before it believes any of them:

- the state holds exactly the resources the plan and the log together
  predict — what was kept, created, updated or replaced, and not what was
  deleted, forgotten or renamed away — and, where a resource existed before
  the apply, under the same cloud identity it had then;
- what the log saw end, the state does not contradict.

A change that needs no operation — a rename, an import, a resource taken out
of management — is done when the state shows it done. When the log lost
what happened to a change, the state settles it where it can
(``assurance/iac/settled.py``).

A deposed object is an old copy that a replacement set aside. A deposed
object the plan does not name can only be the old object of a replacement in
this apply that did not finish.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, TypeAlias

from iltero_schemas.models.iac.deployment import AppliedChange, ChangeOutcome, Operation
from iltero_schemas.models.iac.markers import ApplyLogIncomplete

from iltero.assurance.adapters._io import mapping
from iltero.assurance.iac.adapters.terraform.apply_hooks import DELETE, LoggedChange
from iltero.assurance.iac.adapters.terraform.identity import candidates_of
from iltero.assurance.iac.adapters.terraform.planned_change import imported, moved_from
from iltero.assurance.iac.adapters.terraform.state import TerraformStateDetail
from iltero.assurance.iac.identity.candidates import Found
from iltero.assurance.iac.readings import PlanReading, StateReading
from iltero.assurance.iac.settled import AddressAfter, Settled, replacement_settled, settled_by_state
from iltero.core.exceptions import InvalidInputError

# Each deposed object as the state names it: its resource's address, and its deposed key.
DeposedKeys: TypeAlias = frozenset[tuple[str, str]]
# Terraform's actions for a replacement that creates the new object first: the only one that sets the old aside.
_CREATE_THEN_DELETE = ["create", "delete"]


def _existed_before(resource: dict[str, Any]) -> bool:
    """Whether the resource was in the state before the apply (at its address, or the one it is renamed from)."""
    return resource["action"] != "create" and not imported(resource)


def _same_object(resource: dict[str, Any], change: AppliedChange | None) -> bool:
    """Whether the object at the address after the apply is the one that was there before it.

    A replacement makes a new object, which may be another cloud resource;
    only one that never ran leaves the old object in place.
    """
    if not _existed_before(resource):
        return False
    if resource["action"] != "replace":
        return True
    return change is not None and change.outcome == "not_attempted"


def _expected_in_state(resource: dict[str, Any], change: AppliedChange | None) -> bool | None:
    """Whether the state must hold the resource's address after the apply; ``None`` when either is possible."""
    if change is None:
        return True  # unchanged, so still there
    if change.outcome == "errored" or isinstance(change.outcome, ApplyLogIncomplete):
        return None
    if change.outcome == "not_attempted":
        # Nothing ran: the resource is where it was before, which a rename may or may not have moved.
        return None if change.moved_from is not None else _existed_before(resource)
    if change.action == "forget":
        return False
    return change.required != ["delete"]


def _done_in_the_state(resource: dict[str, Any], present: frozenset[str]) -> ChangeOutcome:
    """A change with no operation is done when the state shows it: gone for a forget, in place for the rest."""
    address, previous = resource["address"], moved_from(resource)
    if resource["action"] == "forget":
        done = address not in present
    else:
        done = address in present and (previous is None or previous not in present)
    return "no_operation" if done else "not_attempted"


def _identifier_before(resource: dict[str, Any], change: dict[str, Any]) -> str | None:
    """The cloud resource the plan says the address named before the apply, where it names one."""
    address = resource["address"]
    before = mapping(change.get("before") or {}, f"{address}: the applied plan's values before the apply")
    sensitive = change.get("before_sensitive") or {}
    return candidates_of(resource["type"], resource["provider"], before, sensitive, address).identifier


def _check_ends(address: str, action: str, logged: LoggedChange | None, present: bool, tainted: bool) -> None:
    """What the log saw end, the state must not contradict: then the files are not of one apply."""
    if logged is None:
        return
    if action == "create" and "create" in logged.failed and present and not tainted:
        raise InvalidInputError(f"{address}: The apply log says the create failed, but the state holds it untainted.")
    if action == "delete" and "delete" in logged.failed and not present:
        raise InvalidInputError(f"{address}: The apply log says the delete failed, but the state no longer holds it.")


@dataclass(frozen=True)
class StateAfter:
    """What the state holds after the apply. It settles the changes whose end the log lost."""

    present: frozenset[str]
    tainted: frozenset[str]
    # The old copies the state holds and the applied plan does not name: ones a replacement set aside in this apply.
    unplanned: DeposedKeys
    # A state that names no Terraform version was never written to, and may be another workspace's.
    written: bool
    # The cloud resource each planned address named before the apply, and the one it names after.
    identifiers: dict[str, tuple[str | None, str | None]]
    # The log has damaged lines: messages of Terraform's own that were cut or broken.
    damaged: bool
    # The log lost messages: it has damaged lines, operations it saw start and never saw end, or no end.
    lost: bool

    def _at(self, address: str, logged: LoggedChange | None) -> AddressAfter:
        if not self.written:
            raise InvalidInputError(
                f"{address}: The apply log lost what happened to this resource, and the state names no "
                "Terraform version. The state may belong to another workspace, so the CLI cannot use it. "
                "Give the state of this apply."
            )
        before, after = self.identifiers.get(address, (None, None))
        return AddressAfter(
            attempted=logged is not None and bool(logged.started),
            present=address in self.present,
            failed_part_way=address in self.tainted,
            deposed=any(held == address for held, _ in self.unplanned),
            replaced=None if before is None or after is None else before != after,
        )

    def no_operation(self, resource: dict[str, Any]) -> Settled:
        """A change that needs no operation, done when the state shows it done."""
        return Settled("apply_log", [], _done_in_the_state(resource, self.present))

    def change(
        self, address: str, action: str, required: tuple[Operation, ...], logged: LoggedChange | None, word: Settled
    ) -> Settled:
        """The log's ``word`` for a change, held to the state; the state settles what the log did not see end."""
        if word.outcome == "applied" and address in self.tainted:
            raise InvalidInputError(
                f"{address}: The state marks as tainted a change that the apply log says was applied."
            )
        _check_ends(address, action, logged, address in self.present, address in self.tainted)
        if word.outcome == "applied":
            return word
        # Only what the log did not see end is left to the state: a change it never names, one still running, or one
        # it never saw start when it lost messages, since a lost message may have been that start.
        if logged is None or logged.unfinished or (self.lost and word.outcome == "not_attempted"):
            settled = settled_by_state(address, action, required, self._at(address, logged))
        elif self.damaged and action == "replace" and logged.completed and not logged.failed:
            # The log saw one operation of the replacement complete and none fail. The other one's lines may be among
            # the damaged ones. When the state cannot settle it, the log's word stays.
            settled = replacement_settled(required, self._at(address, logged)) or word
        else:
            return word
        _keeps_what_the_log_saw(address, word, settled)
        return settled


def _keeps_what_the_log_saw(address: str, word: Settled, settled: Settled) -> None:
    """The state must not undo an operation the log saw complete: then the files are not of one apply."""
    if isinstance(word.completed, list) and isinstance(settled.completed, list):
        if not set(word.completed) <= set(settled.completed):
            raise InvalidInputError(f"{address}: The state contradicts an operation that the apply log saw complete.")


def terraform_state(state: StateReading) -> TerraformStateDetail:
    """What only Terraform's state reader keeps. Only a Terraform state can be held to a Terraform plan."""
    if not isinstance(state.detail, TerraformStateDetail):
        raise InvalidInputError("The state was not read as a Terraform state.")
    return state.detail


def unplanned_deposed(plan: PlanReading, detail: TerraformStateDetail) -> DeposedKeys:
    """The deposed objects the state holds and the applied plan does not name."""
    planned = frozenset(
        (resource["address"], resource["deposed"])
        for resource in plan.observation["resources"]
        if resource["deposed"] is not None
    )
    return detail.deposed_keys - planned


def kept_deposed(detail: TerraformStateDetail) -> dict[str, frozenset[str]]:
    """The deposed keys the state still holds, by address."""
    kept_at: dict[str, set[str]] = {}
    for address, key in detail.deposed_keys:
        kept_at.setdefault(address, set()).add(key)
    return {address: frozenset(keys) for address, keys in kept_at.items()}


def state_after(
    plan: PlanReading, state: StateReading, detail: TerraformStateDetail, *, damaged: bool, lost: bool
) -> StateAfter:
    """What the state holds after the apply, for each address the applied plan names.

    ``damaged`` says the apply log has damaged lines. ``lost`` says it lost messages: damaged lines, operations
    it saw start and never saw end, or its end.
    """
    found = {entry.address: entry.candidates.identifier for entry in state.resources}
    raw = plan.document.get("resource_changes") or []
    identifiers = {
        resource["address"]: (_identifier_before(resource, entry["change"]), found.get(resource["address"]))
        for entry, resource in zip(raw, plan.observation["resources"], strict=True)
    }
    unplanned = unplanned_deposed(plan, detail)
    written = state.tool_version is not None
    return StateAfter(frozenset(found), detail.tainted, unplanned, written, identifiers, damaged, lost)


def _same_identity(resource: dict[str, Any], change: dict[str, Any], after: Found) -> None:
    """A resource that existed before the apply is the same cloud resource after it, where both name one."""
    address, before = resource["address"], _identifier_before(resource, change)
    if before is not None and after.candidates.identifier is not None and before != after.candidates.identifier:
        raise InvalidInputError(f"{address}: The state names a different cloud resource from the one in the plan.")


def held_to_the_state(
    plan: PlanReading, changes: dict[str, AppliedChange], state: StateReading, after: StateAfter
) -> None:
    """The state holds exactly what the plan and the log predict, under the identity each had before the apply."""
    found = {entry.address: entry for entry in state.resources}
    planned: set[str] = set()
    create_first: set[str] = set()
    raw = plan.document.get("resource_changes") or []
    for entry, resource in zip(raw, plan.observation["resources"], strict=True):
        if resource["mode"] != "managed" or resource["deposed"] is not None:
            continue
        address, change = resource["address"], changes.get(resource["address"])
        planned.add(address)
        if entry["change"].get("actions") == _CREATE_THEN_DELETE:
            create_first.add(address)
        previous = moved_from(resource)
        if previous is not None:
            planned.add(previous)  # a rename not yet made leaves it there
        expected = _expected_in_state(resource, change)
        if expected is not None and (address in found) != expected:
            raise InvalidInputError(f"{address}: The state does not show what the apply log says happened.")
        if previous is not None and previous in found and change is not None and change.outcome == "applied":
            raise InvalidInputError(f"{address}: The state still holds the resource at the address it moved from.")
        if address in found and _same_object(resource, change):
            _same_identity(resource, entry["change"], found[address])
    # A targeted plan names only what it targets, so only a complete plan predicts the whole state.
    if plan.observation["complete"] is not False and set(found) - planned:
        raise InvalidInputError("The state holds resources that the applied plan does not name.")
    _set_aside_in_this_apply(after.unplanned, changes, frozenset(create_first))


def _set_aside_in_this_apply(
    unplanned: DeposedKeys, changes: dict[str, AppliedChange], create_first: frozenset[str]
) -> None:
    """A deposed object the applied plan does not name is the old object of a replacement that did not finish.

    Only a replacement that creates the new object first sets the old one
    aside, as a deposed object, and deletes it last. If the apply stops
    before that delete, the old object stays in the state under a new
    deposed key. One replacement sets aside at most one object.
    """
    addresses = [address for address, _ in unplanned]
    for address in addresses:
        change = changes.get(address)
        if change is not None and change.action == "replace" and isinstance(change.outcome, ApplyLogIncomplete):
            raise InvalidInputError(
                f"{address}: The state holds a deposed object that the applied plan does not name. The apply log lost "
                "the lines that would show whether a replacement in this apply set it aside."
            )
        unfinished = change is not None and change.action == "replace" and change.outcome == "errored"
        deleted = change is not None and isinstance(change.completed, list) and DELETE in change.completed
        if not unfinished or deleted or address not in create_first or addresses.count(address) > 1:
            raise InvalidInputError(f"{address}: The state holds a deposed object that the applied plan does not name.")
