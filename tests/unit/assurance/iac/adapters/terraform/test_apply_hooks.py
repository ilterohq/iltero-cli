"""The apply log at one address: several objects there, and the deletes the log counts for them."""

from __future__ import annotations

from collections.abc import Callable

import pytest

from iltero.assurance.iac.adapters.terraform.apply import load_apply_log
from iltero.assurance.iac.adapters.terraform.apply_hooks import ResourceHooks, object_id
from iltero.core.exceptions import InvalidInputError
from tests.conftest import TERRAFORM_FIXTURES
from tests.unit.assurance.iac.adapters.conftest import detail

WHAT = "apply.ndjson: line 9"


def _shared() -> ResourceHooks:
    """A replacement, and the delete of one deposed object, at one address."""
    hooks = ResourceHooks.planned("delete")
    hooks.plan("replace", WHAT)
    return hooks


def test_a_delete_of_another_object_joins_the_change_at_its_address() -> None:
    hooks = _shared()
    assert (hooks.log_action, hooks.planned_deletes, hooks.shared) == ("replace", 1, True)


def test_at_a_shared_address_deletes_are_counted_and_their_ids_kept_in_memory_only() -> None:
    hooks = _shared()
    hooks.start("create", None, WHAT)
    hooks.start("delete", ("id", "old"), WHAT)
    hooks.start("delete", ("id", "older"), WHAT)
    hooks.end(True, "delete", WHAT)
    hooks.end(False, "delete", WHAT)
    logged = hooks.logged("a.x")
    assert logged.started == frozenset({"create"}) and logged.completed == logged.failed == frozenset()
    deletes = logged.deletes
    assert (deletes.planned, deletes.started, deletes.completed, deletes.failed) == (1, 2, 1, 1)
    assert deletes.ids == (("id", "old"), ("id", "older")) and "old" not in repr(logged)
    assert logged.unfinished == 1  # the create started and never ended


def test_the_ends_the_log_lost_complete_what_did_not_fail() -> None:
    hooks = _shared()
    hooks.start("delete", ("id", "old"), WHAT)
    hooks.start("delete", ("id", "older"), WHAT)
    hooks.end(False, "delete", WHAT)
    hooks.ended_unseen()
    assert (hooks.delete_completes, hooks.delete_fails) == (1, 1)


def test_an_id_is_named_by_both_its_name_and_its_value_or_not_at_all() -> None:
    assert object_id({"id_key": "id", "id_value": "x"}, WHAT) == ("id", "x")
    assert object_id({}, WHAT) is None
    with pytest.raises(InvalidInputError, match="an object id Terraform does not write"):
        object_id({"id_value": "x"}, WHAT)


def _second_change_after_the_apply_began(hooks: ResourceHooks) -> None:
    hooks.start("delete", ("id", "old"), WHAT)
    hooks.plan("delete", WHAT)


def _more_deletes_than_objects(hooks: ResourceHooks) -> None:
    for value in ("a", "b", "c"):
        hooks.start("delete", ("id", value), WHAT)


def _one_object_twice(hooks: ResourceHooks) -> None:
    hooks.start("delete", ("id", "old"), WHAT)
    hooks.start("delete", ("id", "old"), WHAT)


def _a_start_with_no_object(hooks: ResourceHooks) -> None:
    hooks.start("delete", None, WHAT)


def _an_end_with_nothing_running(hooks: ResourceHooks) -> None:
    hooks.end(True, "delete", WHAT)


@pytest.mark.parametrize(
    ("step", "message"),
    [
        (_second_change_after_the_apply_began, "This is a second planned change for one resource"),
        (_more_deletes_than_objects, "The plan did not call for this operation"),
        (_one_object_twice, "This operation started twice"),
        (_a_start_with_no_object, "This delete start names no object"),
        (_an_end_with_nothing_running, "An operation ended that was not running"),
    ],
    ids=["planned after it began", "more deletes than objects", "one object twice", "no object", "nothing running"],
)
def test_a_shared_address_the_log_cannot_account_for_is_refused(
    step: Callable[[ResourceHooks], None], message: str
) -> None:
    with pytest.raises(InvalidInputError, match=message):
        step(_shared())


def test_a_second_change_that_is_not_a_delete_is_refused() -> None:
    with pytest.raises(InvalidInputError, match="This is a second planned change for one resource"):
        _shared().plan("update", WHAT)


def test_more_delete_starts_than_planned_deletes_is_an_operation_the_plan_did_not_call_for() -> None:
    """A create and one deposed object's delete at one address: the create deletes nothing, so one delete in all."""
    hooks = ResourceHooks.planned("delete")
    hooks.plan("create", WHAT)
    hooks.start("delete", ("id", "old"), WHAT)
    with pytest.raises(InvalidInputError, match="The plan did not call for this operation"):
        hooks.start("delete", ("id", "older"), WHAT)


def test_an_id_less_delete_start_at_an_address_with_one_planned_change_is_read() -> None:
    """With one object at the address there is nothing to match; the applied plan decides whether one is needed."""
    hooks = ResourceHooks.planned("delete")
    hooks.start("delete", None, WHAT)
    hooks.end(True, "delete", WHAT)
    logged = hooks.logged("a.x")
    assert (logged.completed, logged.deletes.started, logged.deletes.ids) == (frozenset({"delete"}), 1, ())


def test_the_real_lone_deposed_delete_is_one_delete_counted_once() -> None:
    """Terraform counts by address, so its removed count holds the one delete there."""
    log = load_apply_log(TERRAFORM_FIXTURES / "apply" / "deposed-lone.apply.ndjson")
    (change,) = log.changes
    assert (change.log_action, change.shared, change.completed) == ("delete", False, frozenset({"delete"}))
    summary = detail(log).summary
    assert summary is not None and summary.removed == 1
