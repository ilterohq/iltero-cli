"""One address with deposed objects, settled on its own from a log reading built in the test."""

from __future__ import annotations

from typing import Any

import pytest

from iltero.assurance.iac.adapters.terraform.apply_hooks import DeleteHooks, LoggedChange, ObjectId
from iltero.assurance.iac.adapters.terraform.deposed import Current, settle_address
from iltero.assurance.iac.settled import UNSETTLED
from iltero.core.exceptions import InvalidInputError

ADDRESS = "terraform_data.server"
KEY = "bb9fd791"
DEPOSED_ID = "57c3df4b-830e-540b-da42-b68dc284ca4f"
CURRENT_ID = "a2f1cb23-6ffe-fcc7-f7bb-e3d991c6a655"
NOTHING: frozenset[str] = frozenset()


def _old_copy(key: str = KEY, object_id: str = DEPOSED_ID) -> dict[str, Any]:
    """A deposed object as the applied plan's reading names it."""
    return {"address": ADDRESS, "deposed": key, "action": "delete", "before": {"id": object_id}}


def _replaced() -> Current:
    """The current object, replaced."""
    resource = {"address": ADDRESS, "deposed": None, "action": "replace", "before": {"id": CURRENT_ID}}
    return Current(resource, ("create", "delete"))


def _logged(
    planned: int,
    started: tuple[ObjectId, ...],
    *,
    completed: int = 0,
    extra: int = 0,
    log_action: str = "delete",
    ran: frozenset[str] = NOTHING,
) -> LoggedChange:
    """The log at the address. ``extra`` delete starts name no object; ``ran`` is what else completed."""
    deletes = DeleteHooks(planned=planned, started=len(started) + extra, ids=started, completed=completed, failed=0)
    return LoggedChange(ADDRESS, log_action, ran, ran, NOTHING, deletes)


def test_a_deposed_object_gone_whose_start_was_among_the_lost_lines_was_deleted() -> None:
    settled = settle_address(ADDRESS, None, [_old_copy()], None, NOTHING, True, True)
    assert [(c.key, c.outcome) for c in settled.deposed] == [(KEY, "applied")]


@pytest.mark.parametrize(
    ("logged", "message"),
    [
        (None, "The apply log never planned this change of the applied plan"),
        (_logged(0, ()), "The apply log never planned this change of the applied plan"),
        (_logged(2, ()), "The apply log names changes that the applied plan does not"),
        (_logged(1, (), extra=1), "A delete start names no object"),
    ],
    ids=["no log at the address", "fewer deletes planned", "more deletes planned", "a start with no object"],
)
def test_a_log_that_plans_other_deletes_than_the_plan_is_refused(logged: LoggedChange | None, message: str) -> None:
    with pytest.raises(InvalidInputError, match=message):
        settle_address(ADDRESS, None, [_old_copy()], logged, frozenset({KEY}), False, False)


def test_an_id_less_delete_start_at_an_address_with_one_planned_change_is_refused() -> None:
    """The log reader accepts it, as it would any delete; with a deposed object to match, it names nothing."""
    with pytest.raises(InvalidInputError, match="A delete start names no object"):
        settle_address(ADDRESS, None, [_old_copy()], _logged(1, (), extra=1, completed=1), NOTHING, False, False)


def test_with_lines_lost_an_object_still_there_whose_start_is_not_in_the_log_is_unknown() -> None:
    settled = settle_address(ADDRESS, None, [_old_copy()], None, frozenset({KEY}), True, True)
    assert [(c.key, c.outcome) for c in settled.deposed] == [(KEY, UNSETTLED)]


def test_without_messages_lost_an_object_still_there_whose_delete_never_started_was_not_attempted() -> None:
    settled = settle_address(ADDRESS, None, [_old_copy()], _logged(1, ()), frozenset({KEY}), False, False)
    assert [(c.key, c.outcome) for c in settled.deposed] == [(KEY, "not_attempted")]


def test_with_an_operation_that_never_ended_an_object_still_there_whose_start_is_not_in_the_log_is_unknown() -> None:
    """No line is damaged, but an operation the log saw start never ended, so the log lost messages."""
    settled = settle_address(ADDRESS, None, [_old_copy()], _logged(1, ()), frozenset({KEY}), False, True)
    assert [(c.key, c.outcome) for c in settled.deposed] == [(KEY, UNSETTLED)]


def _both_started(completed: int) -> LoggedChange:
    """A replacement's create done, and both deletes started: the old copy's and the replaced object's."""
    ids = (("id", DEPOSED_ID), ("id", CURRENT_ID))
    return _logged(1, ids, completed=completed, log_action="replace", ran=frozenset({"create"}))


def test_when_the_log_is_whole_the_left_over_delete_end_is_the_current_objects() -> None:
    settled = settle_address(ADDRESS, _replaced(), [_old_copy()], _both_started(2), NOTHING, False, False)
    assert settled.current is not None and settled.current.completed == frozenset({"create", "delete"})


def test_when_the_log_is_not_whole_the_current_objects_delete_is_left_for_the_state() -> None:
    """One delete never ended. Which object's end is missing cannot be told, so none is guessed."""
    settled = settle_address(ADDRESS, _replaced(), [_old_copy()], _both_started(1), NOTHING, False, False)
    assert settled.current is not None
    assert (settled.current.started, settled.current.completed) == (
        frozenset({"create", "delete"}),
        frozenset({"create"}),
    )
    assert settled.current.unfinished == 1


def test_more_delete_ends_than_the_objects_can_have_are_refused_even_when_the_log_is_not_whole() -> None:
    logged = _logged(1, (("id", DEPOSED_ID),), completed=1, extra=0)
    with pytest.raises(InvalidInputError, match="The apply log's delete ends do not agree with the state"):
        settle_address(ADDRESS, None, [_old_copy()], logged, frozenset({KEY}), True, True)


def test_with_an_operation_that_never_ended_an_object_gone_whose_start_is_not_in_the_log_was_deleted() -> None:
    """No line is damaged, but the log lost messages, so the delete's start may have been one of them."""
    settled = settle_address(ADDRESS, None, [_old_copy()], _logged(1, ()), NOTHING, False, True)
    assert [(c.key, c.outcome) for c in settled.deposed] == [(KEY, "applied")]
