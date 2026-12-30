"""What the apply log says ran at one address, kept while the log is read.

A planned change calls for a set of operations. The log reports each one as
it starts and as it ends. This module holds the log to the plan: an
operation the plan did not call for, one that ends without having started,
or one that starts twice, is refused.

One address can hold more than one object. Beside its current object it can
hold deposed objects: old copies that a replacement set aside and has not
deleted yet. Terraform plans a delete for each deposed object at the
object's address, with nothing in the log to tell it apart. A delete start
names its object only by the object's id, and a delete end names no object
at all. So at such an address the deletes are counted, and the ids of their
starts are kept in memory for the applied plan to match. An id is a
resource's own value: it is never written out.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final

from iltero_schemas.models.common.fields import Action
from iltero_schemas.models.iac.deployment import ChangeOutcome

from iltero.core.exceptions import InvalidInputError

DELETE: Final = "delete"
# The operations the log's own word for a change may show; the applied plan says which it needed.
LOG_OPERATIONS: dict[str, frozenset[str]] = {
    "create": frozenset({"create"}),
    "update": frozenset({"update"}),
    DELETE: frozenset({DELETE}),
    "replace": frozenset({DELETE, "create"}),
}
# The contract's word for each of the log's (a data source ``read`` never reaches the contract).
CONTRACT_ACTIONS: dict[str, Action] = {
    "create": "create",
    "update": "update",
    DELETE: "delete",
    "replace": "replace",
    "remove": "forget",
    "noop": "no-op",
    "move": "no-op",
    "import": "no-op",
}
# An object's id as a delete start names it: the attribute's name, and its value.
ObjectId = tuple[str, str]


def shared_address(planned_deletes: int, log_action: str) -> bool:
    """Whether the log planned a change for more than one object at one address.

    ``log_action`` is the one change there that is not a delete, or a delete
    when every change there is one; ``planned_deletes`` counts the deletes.
    """
    return planned_deletes + (log_action != DELETE) > 1


@dataclass(frozen=True)
class DeleteHooks:
    """The deletes the log planned at one address, and how many of them started, completed and failed.

    ``ids`` holds the id each delete start named, when it named one. The ids
    stay in memory and are left out of this object's printed form.
    """

    planned: int
    started: int
    ids: tuple[ObjectId, ...] = field(repr=False)
    completed: int
    failed: int


@dataclass(frozen=True)
class LoggedChange:
    """The log's planned change at one address: the log's word for it, and the operations it shows.

    At an address that holds more than one object (``shared``), the sets
    leave deletes out, and only ``deletes`` counts them.
    """

    address: str
    log_action: str
    started: frozenset[str]
    completed: frozenset[str]
    failed: frozenset[str]
    deletes: DeleteHooks

    @property
    def action(self) -> Action:
        """The contract's word for the change."""
        return CONTRACT_ACTIONS[self.log_action]

    @property
    def shared(self) -> bool:
        """Whether the log planned a change for more than one object at this address."""
        return shared_address(self.deletes.planned, self.log_action)

    @property
    def unfinished(self) -> int:
        """How many operations the log saw start and never saw end."""
        running = self.started - self.completed - self.failed
        if not self.shared:
            return len(running)
        ended = self.deletes.completed + self.deletes.failed
        return len(running - {DELETE}) + self.deletes.started - ended

    def as_dict(self) -> dict[str, Any]:
        """The change as the stored reading writes it."""
        return {
            "address": self.address,
            "log_action": self.log_action,
            "started": sorted(self.started),
            "completed": sorted(self.completed),
            "failed": sorted(self.failed),
            # Counts only: the ids the delete starts named are resource values.
            "deletes": {
                "planned": self.deletes.planned,
                "started": self.deletes.started,
                "completed": self.deletes.completed,
                "failed": self.deletes.failed,
            },
        }

    def outcome(self, required: frozenset[str]) -> ChangeOutcome:
        """What happened, given the operations the applied plan says the change needed.

        An operation the plan did not call for is refused, never counted: it
        means the log is not the log of this plan. A change that needs none
        is ``no_operation`` here; only the state after the apply can show
        whether it took effect.
        """
        ran = self.started | self.completed | self.failed
        if not ran <= required:
            raise InvalidInputError(f"{self.address}: The log shows an operation the applied plan did not call for.")
        if not required:
            return "no_operation"
        if not self.started:
            return "not_attempted"
        return "applied" if self.completed == required else "errored"


def object_id(hook: dict[str, Any], what: str) -> ObjectId | None:
    """The id a hook names its object by, or ``None`` when it names none."""
    key, value = hook.get("id_key"), hook.get("id_value")
    if key is None and value is None:
        return None
    if not isinstance(key, str) or not isinstance(value, str):
        raise InvalidInputError(f"{what}: This is an object id Terraform does not write.")
    return key, value


@dataclass
class ResourceHooks:
    """One address while the log is read: what the log planned there, and what it says happened."""

    log_action: str
    planned_deletes: int
    started: set[str] = field(default_factory=set)
    completed: set[str] = field(default_factory=set)
    failed: set[str] = field(default_factory=set)
    # The ids delete starts named, in order, and the same ids as a set for a quick look-up.
    delete_ids: list[ObjectId] = field(default_factory=list, repr=False)
    started_ids: set[ObjectId] = field(default_factory=set, repr=False)
    delete_starts: int = 0
    delete_completes: int = 0
    delete_fails: int = 0

    @classmethod
    def planned(cls, action: str) -> ResourceHooks:
        """The address as its first planned change names it."""
        return cls(action, int(action == DELETE))

    @property
    def shared(self) -> bool:
        """Whether the log planned a change for more than one object at this address."""
        return shared_address(self.planned_deletes, self.log_action)

    def plan(self, action: str, what: str) -> None:
        """Another planned change at this address: only a delete of another object may join one change."""
        if self.started or self.delete_starts or (action != DELETE and self.log_action != DELETE):
            raise InvalidInputError(f"{what}: This is a second planned change for one resource.")
        if action == DELETE:
            self.planned_deletes += 1
        else:
            self.log_action = action

    def calls_for(self, action: str) -> bool:
        """Whether a change planned here runs ``action``."""
        return action in LOG_OPERATIONS.get(self.log_action, frozenset()) or (
            action == DELETE and self.planned_deletes > 0
        )

    def start(self, action: str, named: ObjectId | None, what: str) -> None:
        """An operation starts. At a shared address, each delete start must name a different object."""
        if action == DELETE:
            if self.shared and named is None:
                raise InvalidInputError(f"{what}: This delete start names no object.")
            if named in self.started_ids or (not self.shared and self.delete_starts):
                raise InvalidInputError(f"{what}: This operation started twice.")
            deleting = self.planned_deletes + (self.log_action == "replace")
            if self.delete_starts >= deleting:
                raise InvalidInputError(f"{what}: The plan did not call for this operation.")
            self.delete_starts += 1
            if named is not None:
                self.delete_ids.append(named)
                self.started_ids.add(named)
            if self.shared:
                return
        if action in self.started:
            raise InvalidInputError(f"{what}: This operation started twice.")
        self.started.add(action)

    def end(self, completed: bool, action: str, what: str) -> None:
        """An operation ends: it completed, or it failed."""
        if action == DELETE and self.shared:
            if self.delete_completes + self.delete_fails >= self.delete_starts:
                raise InvalidInputError(f"{what}: An operation ended that was not running.")
        elif action not in self.started or action in self.completed | self.failed:
            raise InvalidInputError(f"{what}: An operation ended that was not running.")
        else:
            (self.completed if completed else self.failed).add(action)
        if action == DELETE:
            self.delete_completes += completed
            self.delete_fails += not completed

    def ended_unseen(self) -> None:
        """Every operation seen to start and not to fail completed: its end was among the lost lines."""
        self.completed |= self.started - self.failed
        self.delete_completes = self.delete_starts - self.delete_fails

    def logged(self, address: str) -> LoggedChange:
        """The address as the reading keeps it."""
        deletes = DeleteHooks(
            planned=self.planned_deletes,
            started=self.delete_starts,
            ids=tuple(self.delete_ids),
            completed=self.delete_completes,
            failed=self.delete_fails,
        )
        return LoggedChange(
            address,
            self.log_action,
            frozenset(self.started),
            frozenset(self.completed),
            frozenset(self.failed),
            deletes,
        )
