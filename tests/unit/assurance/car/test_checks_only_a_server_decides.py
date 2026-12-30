"""Which checks a local plan stage leaves open for a server, read from the contract's own sample records."""

from __future__ import annotations

import json

import pytest
from iltero_schemas.assertions import BUILT_FROM_RUN_COMMIT_ID
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.checks_only_a_server_decides import (
    CheckOnlyAServerDecides,
    assertions_named,
    checks_only_a_server_decides,
    gap_only_a_server_fills,
    recorded_checks_only_a_server_decides,
)
from iltero.assurance.car.report import collect
from iltero.assurance.run import findings

IMAGE = VECTORS / "records" / "image"
OPEN = CheckOnlyAServerDecides(BUILT_FROM_RUN_COMMIT_ID, "artifact api")


def _record(name: str) -> CAR:
    return CAR.model_validate(json.loads((IMAGE / f"{name}.json").read_bytes()))


def test_a_local_record_gives_the_check_and_the_subject_it_is_about() -> None:
    assert recorded_checks_only_a_server_decides(_record("local_run_build_with_a_build_commit")) == (OPEN,)


def test_a_run_the_server_opened_leaves_none_open_for_a_server() -> None:
    events = _record("local_run_build_with_a_build_commit").events_if_listed
    assert checks_only_a_server_decides(events, opened_by="server", stage=Stage.PLAN, scanner_requirements=()) == ()


def test_a_record_with_no_plan_stage_gives_none() -> None:
    car = _record("local_run_build_with_a_build_commit").model_copy(update={"stages": {}})
    assert recorded_checks_only_a_server_decides(car) == ()


def test_one_assertion_open_on_two_subjects_is_two_checks_and_is_named_once() -> None:
    events = _record("local_run_build_with_a_build_commit").events_if_listed
    other = [
        event.model_copy(update={"subject": event.subject.model_copy(update={"key": f"{event.subject.key}-other"})})
        for event in events
    ]
    checks = checks_only_a_server_decides(
        [*events, *other], opened_by="local", stage=Stage.PLAN, scanner_requirements=()
    )
    assert [check.assertion for check in checks] == [BUILT_FROM_RUN_COMMIT_ID] * 2
    assert gap_only_a_server_fills(checks) == [{"kind": "value_only_a_server_supplies", "count": 2}]
    assert assertions_named(check.assertion for check in checks) == f"Assertion: {BUILT_FROM_RUN_COMMIT_ID}."


def test_no_open_check_gives_no_gap() -> None:
    assert gap_only_a_server_fills(()) == []


def test_several_assertions_are_named_in_order() -> None:
    assert assertions_named(["ACME.B", "ACME.A", "ACME.B"]) == "Assertions: ACME.A, ACME.B."


def test_a_subject_is_named_without_the_characters_a_reader_cannot_see(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(findings, "recorded_name", lambda subject: "a\x1b[8mpi")
    (event, *_) = _record("local_run_build_with_a_build_commit").events_if_listed
    assert "\x1b" not in findings.subject_named(event.subject)


def _counting(unknown: int) -> CAR:
    """The record with ``unknown`` as its count of undecided checks, whatever its evaluations show."""
    car = _record("local_run_build_with_a_build_commit")
    plan = car.stages[Stage.PLAN]
    counts = {**plan.coverage.status_counts, "unknown": unknown}
    coverage = plan.coverage.model_copy(update={"status_counts": counts})
    return car.model_copy(update={"stages": {Stage.PLAN: plan.model_copy(update={"coverage": coverage})}})


@pytest.mark.parametrize(("unknown", "says_others"), [(0, False), (1, False), (3, True)])
def test_the_report_counts_only_the_checks_that_are_left(unknown: int, says_others: bool) -> None:
    said = collect._only_a_server_sentence(_counting(unknown))
    assert said is not None
    assert said.endswith("It could not decide 2 other checks either.") is says_others
    assert "-" not in said


def test_the_report_says_once_that_only_a_server_decides_a_check() -> None:
    car = _record("local_run_build_with_a_build_commit")
    lines = [line for line in collect._stage_uncertain(car, Stage.PLAN) if "could not be decided" in line]
    assert len(lines) == 1
    assert "only a server supplies" in lines[0]
    status = collect._status(car, True, not_decided=None, confirmed=True)
    assert status.count("The plan stage could not decide 1 check") == 1
    assert "The evidence has gaps" not in status
