"""The deletes of deposed objects: which object each delete in the apply log was for, and what the state shows.

A deposed object is an old copy of a resource that a replacement set aside
and has not deleted yet. The applied plan deletes each one by its deposed
key. The apply log names those deletes like any other delete at the same
address. A delete start names its object only by the object's id, and a
delete end names no object at all.

So the CLI reads such an address in three steps:

1. It matches each delete start to the one object of the applied plan that
   has that id. A start that matches no object, or more than one, is refused.
2. The state after the apply settles each deposed object. If its key is
   gone, the object was deleted. If the key is still there, the delete
   failed when it started, and was never attempted when it did not. When
   the log lost messages, an object still there whose start is not in the
   log may have failed or never started, so its outcome stays unknown. A log
   loses messages when lines are damaged, or when an operation it saw start
   never ends.
3. When the log is whole at the address, the delete ends that are left over
   belong to the current object. When it is not, the ends cannot be shared
   out, so the state settles the current object's delete too. Either way
   the current object then goes the way of every other change.

When the state after the apply was not read, nothing settles a deposed
object, so each one's delete is unknown. The delete ends cannot be shared
out either, so the current object's delete is left for nothing to settle.

A resource's id is its own value. It is compared here in memory and never
kept.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

from iltero_schemas.models.iac.deployment import Operation
from iltero_schemas.models.iac.markers import OutcomeUnknown
from iltero_schemas.models.iac.tools.terraform import DeposedDelete

from iltero.assurance.iac.adapters.terraform.apply_hooks import (
    DELETE,
    DeleteHooks,
    LoggedChange,
    ObjectId,
)
from iltero.assurance.iac.adapters.terraform.state import DEPOSED_KEY
from iltero.assurance.iac.settled import STATE_NOT_READ, UNSETTLED
from iltero.core.exceptions import InvalidInputError


@dataclass(frozen=True)
class Current:
    """The applied plan's change to the object at an address that is not deposed, and the operations it needs."""

    resource: dict[str, Any]
    operations: tuple[Operation, ...]


@dataclass(frozen=True)
class SettledAddress:
    """An address with deposed objects, once settled: the current object's part of the log, and each deposed delete."""

    current: LoggedChange | None
    deposed: list[DeposedDelete]


def _deposed_key(address: str, resource: dict[str, Any]) -> str:
    key = resource["deposed"]
    if not DEPOSED_KEY.fullmatch(key):
        raise InvalidInputError(f"{address}: The applied plan names a deposed key that Terraform does not write.")
    if resource["action"] != DELETE:
        raise InvalidInputError(
            f"{address}: The applied plan changes a deposed object in a way other than deleting it."
        )
    return str(key)


def _started(address: str, objects: dict[str | None, dict[str, Any]], hooks: DeleteHooks) -> frozenset[str | None]:
    """Which objects the log started to delete: ``None`` for the current object, else a deposed key."""
    if hooks.started != len(hooks.ids):
        raise InvalidInputError(f"{address}: A delete start names no object.")
    by_id: dict[ObjectId, str | None] = {}
    for id_key in {id_key for id_key, _ in hooks.ids}:
        for key, resource in objects.items():
            before = resource["before"]
            value = before.get(id_key) if isinstance(before, dict) else None
            if not isinstance(value, str) or not value:
                raise InvalidInputError(
                    f"{address}: An object of the applied plan has no id to match against the apply log."
                )
            if (id_key, value) in by_id:
                raise InvalidInputError(
                    f"{address}: Two objects share one id, so the CLI cannot match the apply log to them."
                )
            by_id[(id_key, value)] = key
    started: set[str | None] = set()
    for named in hooks.ids:
        if named not in by_id:
            raise InvalidInputError(f"{address}: The apply log deletes an object that the applied plan does not name.")
        started.add(by_id[named])
    return frozenset(started)


def _settle(address: str, key: str, *, started: bool, kept: bool, lost: bool) -> DeposedDelete:
    """A deposed object as the state settles it: deleted when gone, failed or never attempted when still there.

    ``lost`` says the log lost messages: it has damaged lines, operations it saw start and never saw end, or its end.
    A delete
    start that is not in such a log may have been one of the lost messages.
    """
    outcome: Literal["applied", "errored", "not_attempted"] | OutcomeUnknown
    if kept:
        outcome = "errored" if started else (UNSETTLED if lost else "not_attempted")
    elif started or lost:
        outcome = "applied"
    else:
        raise InvalidInputError(
            f"{address}: The deposed object {key} is gone, but the apply log never started deleting it."
        )
    return DeposedDelete(address=address, key=key, outcome=outcome)


def _planned_in_log(address: str, deposed: int, current: Current | None, logged: LoggedChange, damaged: bool) -> bool:
    """Whether the log planned a change for the current object; it must plan one delete per deposed object."""
    current_deletes = int(current is not None and current.resource["action"] == DELETE)
    if logged.deletes.planned > deposed + current_deletes:
        raise InvalidInputError(f"{address}: The apply log names changes that the applied plan does not.")
    if logged.deletes.planned < deposed + current_deletes and not damaged:
        raise InvalidInputError(f"{address}: The apply log never planned this change of the applied plan.")
    if logged.log_action != DELETE:
        return True
    # Every change the log planned here is a delete: one of them is the current object's when it has more.
    return current_deletes > 0 and logged.deletes.planned > deposed


def _current_part(logged: LoggedChange, *, started: bool, completed: bool, failed: bool) -> LoggedChange:
    """The current object's part of the log at an address: its own delete, once it is known how that one went.

    A delete that ``started`` with neither ``completed`` nor ``failed`` is left running, for nothing in the log to
    settle.
    """
    delete = frozenset({DELETE})
    return LoggedChange(
        logged.address,
        logged.log_action,
        (logged.started - delete) | (delete if started else frozenset()),
        (logged.completed - delete) | (delete if completed else frozenset()),
        (logged.failed - delete) | (delete if failed else frozenset()),
        DeleteHooks(
            planned=int(logged.log_action == DELETE),
            started=int(started),
            ids=(),
            completed=int(completed),
            failed=int(failed),
        ),
    )


def _current(
    address: str, logged: LoggedChange, *, started: bool, gone: int, failing: int, whole: bool
) -> LoggedChange:
    """The current object's part of the log: the delete ends the deposed objects do not account for.

    ``gone`` counts the deposed objects whose delete started and that the
    state no longer holds: each took one completed delete. ``failing``
    counts those whose delete started and that the state still holds: each
    took one failed delete. When the log is ``whole`` at the address, what
    is left over is the current object's, and must be exactly one end when
    its delete started. Otherwise the ends cannot be shared out, so the
    current object's delete is left running, for the state to settle.
    """
    hooks = logged.deletes
    completed, failed = (hooks.completed - gone, hooks.failed - failing) if whole else (0, 0)
    if completed < 0 or failed < 0 or (whole and completed + failed != int(started)):
        raise InvalidInputError(f"{address}: The apply log's delete ends do not agree with the state.")
    if hooks.completed > gone + started or hooks.failed > failing + started:
        raise InvalidInputError(f"{address}: The apply log's delete ends do not agree with the state.")
    return _current_part(logged, started=started, completed=completed > 0, failed=failed > 0)


def _current_without_state(logged: LoggedChange, *, started: bool, whole: bool) -> LoggedChange:
    """The current object's part of the log, when no state shows which object each delete end was for.

    The log's reader already holds every delete end to a start, and in a
    ``whole`` log every start has its end. Then, if every delete completed,
    or every one failed, the current object's delete went the same way.
    Otherwise the current object's delete is left running, so nothing
    settles it: when the log is not whole, or when some deletes completed
    and some failed, since only the state could tell which one was the
    current object's.
    """
    hooks = logged.deletes
    if not whole or not started or (hooks.completed and hooks.failed):
        return _current_part(logged, started=started, completed=False, failed=False)
    return _current_part(logged, started=True, completed=hooks.failed == 0, failed=hooks.failed > 0)


def settle_address(
    address: str,
    current: Current | None,
    deposed: Sequence[dict[str, Any]],
    logged: LoggedChange | None,
    kept: frozenset[str] | None,
    damaged: bool,
    lost: bool,
) -> SettledAddress:
    """Settle every deposed object at ``address``, and hand back the current object's part of the log.

    ``kept`` holds the deposed keys the state still holds at the address; ``None`` when the state was not read.
    ``damaged`` says the log lost lines of Terraform's own. ``lost`` says it lost messages: it has damaged lines,
    operations it saw start and never saw end, or its end.
    """
    keys = [_deposed_key(address, resource) for resource in deposed]
    objects: dict[str | None, dict[str, Any]] = dict(zip(keys, deposed, strict=True))
    if current is not None and DELETE in current.operations:
        objects[None] = current.resource
    started = frozenset[str | None]() if logged is None else _started(address, objects, logged.deletes)
    if kept is None:
        changes = [DeposedDelete(address=address, key=key, outcome=STATE_NOT_READ) for key in keys]
    else:
        changes = [_settle(address, key, started=key in started, kept=key in kept, lost=lost) for key in keys]
    if logged is None:
        # Terraform plans every deposed object's delete in the log, so only a lost line explains none.
        if not damaged:
            raise InvalidInputError(f"{address}: The apply log never planned this change of the applied plan.")
        return SettledAddress(None, changes)
    if kept is None:
        own = _current_without_state(logged, started=None in started, whole=not damaged and logged.unfinished == 0)
    else:
        own = _current(
            address,
            logged,
            started=None in started,
            gone=sum(key in started and key not in kept for key in keys),
            failing=sum(key in started and key in kept for key in keys),
            whole=not damaged and logged.unfinished == 0,
        )
    # A delete start matched to the current object shows the log planned its change, even if that line was lost.
    in_log = _planned_in_log(address, len(keys), current, logged, damaged) or None in started
    return SettledAddress(own if in_log else None, changes)
