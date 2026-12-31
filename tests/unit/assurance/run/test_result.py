"""The result block: the verdict in words, whether the step passes, the counts, the gaps, the run, the record, next."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.display import DISPLAY_WORDS
from iltero_schemas.models.common.evidence_status import value_only_a_server_supplies_detail

from iltero.assurance.assertions.built_in import STAGE_OF
from iltero.assurance.run import result
from iltero.assurance.run.result import (
    ADVISORY_BLOCKED,
    CHECKS_MET,
    CHECKS_MET_WITH_GAPS,
    CHECKS_NOT_MET,
    CHECKS_NOT_MET_EXCEPTED,
    CHECKS_NOT_MET_NOT_ENFORCED,
    CHECKS_NOT_MET_WAIVED,
    CONSEQUENCES,
    INCOMPLETE,
    OUTCOMES,
    UNDECIDED,
    UNDECIDED_NOT_ENFORCED,
    result_lines,
    step_outcome,
)

RECORD = Path("out/units/root/car.json")
NO_STATUS = {"pass": 0, "fail": 0, "unknown": 0, "not_applicable": 0, "not_evaluated": 0, "error": 0}


def _summary(
    verdict: str = "met", reason: str | None = None, outcome: str = CHECKS_MET, **changes: Any
) -> dict[str, Any]:
    summary = {
        "stage": "plan",
        "unit": "root",
        "verdict": {"value": verdict, "reason": reason},
        "evidence_status": {"value": "whole", "reasons": []},
        "outcome": outcome,
        "evaluations": 2,
        "status_counts": NO_STATUS | {"pass": 2},
        "checks_postponed": 0,
        "checks_only_a_server_decides": [],
        "settings_matched_by_inference": 0,
        "served_exceptions_applied": False,
        "run": {"id": "run-1", "opened_by": "local"},
        "environment": "production",
        "production": None,
        "problem": None,
        "waived": None,
        "enforcement_mode": "enforcing",
        "checks_enforced_in_advisory_mode": sorted(IAC_CHANGE.enforced_in_advisory_mode),
        "findings": [],
    }
    return summary | changes


def _text(summary: dict[str, Any], *, symbols: bool = True) -> list[str]:
    return [" " * line.indent + line.text for line in result_lines(summary, RECORD, symbols=symbols)]


@pytest.mark.parametrize(
    ("verdict", "evidence", "step_passes", "waived", "outcome"),
    [
        ("met", "whole", True, False, CHECKS_MET),
        ("met", "has_gaps", True, False, CHECKS_MET_WITH_GAPS),
        ("not_met", "whole", False, False, CHECKS_NOT_MET),
        ("not_met", "whole", True, False, CHECKS_NOT_MET_NOT_ENFORCED),
        ("not_met", "whole", True, True, CHECKS_NOT_MET_WAIVED),
        ("undecided", "whole", False, False, UNDECIDED),
        ("undecided", "whole", True, False, UNDECIDED_NOT_ENFORCED),
        ("incomplete", "has_gaps", False, False, INCOMPLETE),
    ],
)
def test_the_outcome_comes_from_the_verdict_and_what_the_step_did_with_it(
    verdict: str, evidence: str, step_passes: bool, waived: bool, outcome: str
) -> None:
    assert step_outcome(verdict, None, evidence, step_passes=step_passes, waived=waived, problem=False) == outcome


@pytest.mark.parametrize("verdict", ["met", "not_met", "undecided", "incomplete"])
def test_a_problem_found_once_the_stage_was_recorded_is_the_outcome_whatever_the_verdict(verdict: str) -> None:
    outcome = step_outcome(verdict, None, "whole", step_passes=True, waived=False, problem=True)
    assert outcome == result.PROBLEM_AFTER_RECORDING


INCOMPLETE_WORDS = DISPLAY_WORDS.verdicts["incomplete"]


def test_a_met_stage_whose_step_fails_was_required_to_check_nothing() -> None:
    assert (
        step_outcome("met", None, "has_gaps", step_passes=False, waived=False, problem=False) == result.NOTHING_REQUIRED
    )


def test_every_outcome_has_its_consequence() -> None:
    assert set(CONSEQUENCES) == OUTCOMES


def test_checks_met_on_whole_evidence_is_the_one_green_line_and_needs_no_next_step() -> None:
    lines = result_lines(_summary(), RECORD, symbols=True)
    assert [line.text for line in lines[:2]] == [
        "Plan stage of unit root",
        "✓ Checks met. Every required check passed, did not apply, or was allowed to stay open: one postponed until "
        "after the deployment, one that only a scanner can decide and the run did not require a scanner result for, or "
        "a shipped check that needs a value only a server supplies, in a run no server opened. The step passes.",
    ]
    assert lines[1].style == "bold green"
    assert not any(line.text == "Next:" for line in lines)


def test_checks_met_with_gaps_is_not_green_lists_every_reason_and_points_at_the_report() -> None:
    reasons = [
        {
            "reason": "no_resource_in_scope_for_any_check",
            "stage": None,
            "detail": "no required assertion had a subject",
        },
        {"reason": "plan_not_complete", "stage": None, "detail": "the plan does not say it is complete"},
    ]
    summary = _summary(outcome=CHECKS_MET_WITH_GAPS, evidence_status={"value": "has_gaps", "reasons": reasons})
    lines = result_lines(summary, RECORD, symbols=True)
    assert lines[1].style != "bold green" and lines[1].text.endswith("The step passes, but the evidence has gaps.")
    text = _text(summary)
    at = text.index("  The evidence has gaps:")
    assert text[at + 1 : at + 3] == [
        "    No required assertion had a subject.",
        "    The plan does not say it is complete.",
    ]
    assert f"  For the full results, run: iltero record report {RECORD}" in text


def test_a_failed_step_says_so_and_what_to_do() -> None:
    summary = _summary("not_met", outcome=CHECKS_NOT_MET, status_counts=NO_STATUS | {"pass": 1, "fail": 1})
    text = _text(summary)
    assert text[1] == "✗ Checks not met. A required check failed. The step fails."
    assert "  2 checks: 1 passed, 1 failed." in text
    assert "  Fix the failed checks, then check the change again." in text


def test_an_advisory_run_says_why_the_step_passes_and_that_the_record_keeps_the_failure() -> None:
    text = _text(_summary("not_met", outcome=CHECKS_NOT_MET_NOT_ENFORCED))
    assert text[1].endswith("The step passes because the run is advisory. The record keeps every failure.")


def test_an_incomplete_verdict_names_its_reason_and_its_next_step() -> None:
    summary = _summary("incomplete", "evaluator_failed", INCOMPLETE, status_counts=NO_STATUS | {"error": 2})
    text = _text(summary)
    assert text[1] == f"! {INCOMPLETE_WORDS.word}. {INCOMPLETE_WORDS.reasons['evaluator_failed'].text} The step fails."
    assert "  2 checks: 2 ended in an evaluator error." in text
    assert "  Run `iltero doctor` to see whether the policy evaluator works on this machine." in text


def test_a_problem_found_once_the_stage_was_recorded_is_not_marked_as_a_pass() -> None:
    summary = _summary(outcome=result.PROBLEM_AFTER_RECORDING, problem="the record lacks a stage")
    lines = result_lines(summary, RECORD, symbols=True)
    assert lines[1].text.startswith("! ") and lines[1].style == "bold red"
    assert lines[1].text.endswith(CONSEQUENCES[result.PROBLEM_AFTER_RECORDING])


def test_a_postponed_check_is_counted_apart_from_an_undecided_one() -> None:
    summary = _summary(status_counts=NO_STATUS | {"pass": 1, "unknown": 1}, checks_postponed=1)
    assert "  2 checks: 1 passed, 1 postponed until after the deployment." in _text(summary)


OPEN_CHECK = {"assertion": "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT", "subject": "api"}
ONE_NEEDS_A_SERVER = {
    "value": "has_gaps",
    "reasons": [{"reason": "value_only_a_server_supplies", "detail": value_only_a_server_supplies_detail(1)}],
}


def test_a_step_that_passes_names_each_check_only_a_server_decides() -> None:
    text = _text(
        _summary(
            outcome=CHECKS_MET_WITH_GAPS,
            status_counts=NO_STATUS | {"pass": 1, "unknown": 1},
            checks_only_a_server_decides=[OPEN_CHECK],
            evidence_status=ONE_NEEDS_A_SERVER,
        )
    )
    assert text[1].endswith("The step passes, but the evidence has gaps.")
    assert "  2 checks: 1 passed, 1 could not be decided." in text
    said = value_only_a_server_supplies_detail(1)
    assert f"    {said}. Assertion: {OPEN_CHECK['assertion']}." in text


@pytest.mark.parametrize(
    ("unknown", "reasons", "says"),
    [
        (1, [], result.ADD_AN_ASSERTION_DECIDED_WITHOUT_A_SERVER),
        (2, ["not_supplied_by_the_server"] * 2, result.VALUE_A_LOCAL_RUN_LACKS),
        (2, ["not_supplied_by_the_server", "known_after_deploy"], result.NEXT["undecided"]),
    ],
    ids=["only shipped checks are open", "a project's own check lacks the value too", "another input is missing"],
)
def test_the_next_step_of_an_undecided_stage_never_asks_for_an_input_only_a_server_holds(
    unknown: int, reasons: list[str], says: str
) -> None:
    text = _text(
        _summary(
            "undecided",
            outcome=UNDECIDED,
            status_counts=NO_STATUS | {"unknown": unknown},
            checks_only_a_server_decides=[OPEN_CHECK],
            findings=[{"assertion": "ACME.A", "status": "unknown", "reason": reason} for reason in reasons],
            evidence_status=ONE_NEEDS_A_SERVER,
        )
    )
    assert f"  {says}" in text


@pytest.mark.parametrize(
    ("other", "says"),
    [([], result.ONLY_A_RUN_A_SERVER_OPENED_DECIDES), (["ACME.A"], result.VALUE_A_LOCAL_RUN_LACKS)],
    ids=["only built-in checks are undecided", "a project's own check is undecided too"],
)
def test_a_local_run_is_never_told_to_change_a_built_in_check(other: list[str], says: str) -> None:
    undecided = [*sorted(STAGE_OF)[:2], *other]
    text = _text(
        _summary(
            "undecided",
            outcome=UNDECIDED,
            status_counts=NO_STATUS | {"unknown": len(undecided)},
            findings=[
                {"assertion": each, "status": "unknown", "reason": "not_supplied_by_the_server"} for each in undecided
            ],
        )
    )
    assert f"  {says}" in text


def test_a_stage_that_made_no_check_says_so() -> None:
    assert "  The stage ran no checks." in _text(_summary(evaluations=0, status_counts=NO_STATUS))


def test_a_terminal_without_symbols_gets_words() -> None:
    assert _text(_summary("not_met", outcome=CHECKS_NOT_MET), symbols=False)[1].startswith("FAIL Checks not met.")


@pytest.mark.parametrize(
    ("run", "production", "says"),
    [
        ({"id": "run-1", "opened_by": "server"}, None, "The server opened run run-1."),
        ({"id": "run-1", "opened_by": "server"}, True, "The server classified the environment as production."),
        ({"id": "run-1", "opened_by": "server"}, False, "as a non-production environment."),
    ],
)
def test_the_block_says_who_opened_the_run_and_what_the_server_classified(
    run: dict[str, str], production: bool | None, says: str
) -> None:
    assert any(says in line for line in _text(_summary(run=run, production=production)))


def test_a_local_run_says_its_environment_is_not_verified_and_nothing_of_a_server() -> None:
    text = _text(_summary())
    assert "  Environment: production (named by this project, not verified)" in text
    # The verdict's own sentence lists what may stay open, in the contract's words, so it is left out here.
    assert not any("server" in line or "local run" in line for line in [text[0], *text[2:]])


def test_a_local_run_that_names_no_environment_says_nothing_of_one() -> None:
    assert not any("Environment" in line for line in _text(_summary(environment=None)))


def test_a_run_the_server_opened_does_not_say_the_command_named_its_environment() -> None:
    assert not any("Environment:" in line for line in _text(_summary(run={"id": "run-1", "opened_by": "server"})))


def test_a_record_path_with_a_space_is_quoted_in_the_command() -> None:
    lines = result_lines(_summary("not_met", outcome=CHECKS_NOT_MET), Path("my out/car.json"), symbols=True)
    assert lines[-1].text == f"For the full results, run: iltero record report {result.typed(Path('my out/car.json'))}"


@pytest.mark.parametrize(
    ("system", "path", "typed"),
    [
        ("posix", "out/car.json", "out/car.json"),
        ("posix", "my out/car.json", "'my out/car.json'"),
        ("nt", "out\\units\\car.json", "out\\units\\car.json"),
        ("nt", "my out\\car.json", '"my out\\car.json"'),
    ],
)
def test_a_record_path_is_quoted_only_when_it_needs_it_and_as_the_platform_s_shell_reads_it(
    monkeypatch: pytest.MonkeyPatch, system: str, path: str, typed: str
) -> None:
    with monkeypatch.context() as patched:  # undone before pytest itself reads the system's name
        patched.setattr(result.os, "name", system)
        shown = result.typed(PurePosixPath(path) if system == "posix" else path)  # type: ignore[arg-type]
    assert shown == typed


@pytest.mark.parametrize(
    ("opened_by", "advice"),
    [
        ("local", "Check that the project's assertions include one for this stage."),
        ("server", "Check that the run's settings on the server name an assertion for this stage."),
    ],
)
def test_a_stage_with_nothing_to_check_names_the_server_only_in_a_run_it_opened(opened_by: str, advice: str) -> None:
    text = _text(_summary(outcome=result.NOTHING_REQUIRED, run={"id": "run-1", "opened_by": opened_by}))
    assert f"  {advice}" in text
    assert any("server" in line for line in text) is (opened_by == "server")


def test_a_waived_failure_says_why_under_the_outcome() -> None:
    text = _text(_summary("not_met", outcome=CHECKS_NOT_MET_WAIVED, waived="The drift check failed."))
    assert text[1].endswith("The step passes because the failure is waived. The record keeps the failure.")
    assert text[2] == "  The drift check failed."


def test_a_stage_that_checked_nothing_says_the_step_fails_and_what_to_check() -> None:
    text = _text(_summary(outcome=result.NOTHING_REQUIRED, evaluations=0, status_counts=NO_STATUS))
    # Not a pass mark, and not "every required check passed": there were none to pass.
    assert text[1] == "! Checks met. Nothing was checked. No assertion was required at this stage, so the step fails."
    assert "  Check that the project's assertions include one for this stage." in text


def test_a_problem_found_once_the_stage_was_recorded_still_points_at_the_report() -> None:
    text = _text(_summary(outcome=result.PROBLEM_AFTER_RECORDING, problem="the record lacks a stage"))
    assert "Next:" in text and any(line.startswith("  For the full results, run:") for line in text)


def test_a_failed_check_does_not_hide_a_check_that_was_not_run() -> None:
    """Both fail the step. The second does so even in an advisory run, so the reader is told what to do for each."""
    reasons = [
        {
            "reason": "required_checks_not_evaluated",
            "stage": None,
            "detail": "1 of 2 required checks were not evaluated",
        }
    ]
    summary = _summary("not_met", outcome=CHECKS_NOT_MET, evidence_status={"value": "has_gaps", "reasons": reasons})
    text = _text(summary)
    assert "  Fix the failed checks, then check the change again." in text
    assert f"  {result.MISSED_ALSO_FAILS}" in text and f"  {result.NEXT['not_evaluated']}" in text


@pytest.mark.parametrize(("step_passes", "outcome"), [(True, CHECKS_NOT_MET_EXCEPTED), (False, CHECKS_NOT_MET)])
def test_a_stage_whose_every_failure_a_served_exception_covers_has_its_own_outcome(
    step_passes: bool, outcome: str
) -> None:
    """It is not a waiver the project chose, so the summary never calls it one. Its words never say the step passes
    when it did not."""
    assert (
        step_outcome("not_met", "every_failure_excepted", "whole", step_passes=step_passes, waived=False, problem=False)
        == outcome
    )


def test_a_stage_whose_every_failure_a_served_exception_covers_says_so_and_what_to_do() -> None:
    summary = _summary("not_met", "every_failure_excepted", result.CHECKS_NOT_MET_EXCEPTED)
    text = "\n".join(_text(summary))
    assert "an exception the server sent covers every failure" in text and "waived" not in text
    assert "Fix the failed checks before the exceptions that cover them expire." in text


def test_a_failed_stage_that_applied_served_exceptions_says_a_later_exception_does_not_cover_its_failures() -> None:
    summary = _summary("not_met", None, result.CHECKS_NOT_MET, served_exceptions_applied=True)
    text = " ".join("\n".join(_text(summary)).split())
    assert (
        "This stage applied only the exceptions approved when it started. "
        "An exception approved after that does not cover this stage's failures."
    ) in text


def test_a_failed_stage_that_applied_no_served_exceptions_says_nothing_about_them() -> None:
    summary = _summary("not_met", None, result.CHECKS_NOT_MET, run={"id": "run-1", "opened_by": "server"})
    assert result.NEW_RUN_FOR_EXCEPTIONS not in "\n".join(_text(summary))


def test_an_advisory_run_says_which_listed_check_failed_the_step() -> None:
    enforced = sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]
    finding = {"assertion": enforced, "status": "unknown", "reason": "not_reported_by_tool"}
    summary = _summary("undecided", None, "undecided", enforcement_mode="advisory", findings=[finding])
    assert f"  {ADVISORY_BLOCKED.format(checks=enforced)}" in _text(summary)


def test_an_enforcing_run_says_nothing_about_advisory_mode() -> None:
    finding = {
        "assertion": sorted(IAC_CHANGE.enforced_in_advisory_mode)[0],
        "status": "unknown",
        "reason": "not_reported_by_tool",
    }
    summary = _summary("undecided", None, "undecided", findings=[finding])
    assert not [line for line in _text(summary) if "Advisory mode does not waive" in line]


def test_an_advisory_run_names_the_checks_of_the_list_the_stage_recorded() -> None:
    served = "ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"
    finding = {"assertion": served, "status": "unknown", "reason": "not_reported_by_tool"}
    summary = _summary(
        "undecided",
        None,
        "undecided",
        enforcement_mode="advisory",
        checks_enforced_in_advisory_mode=[served],
        findings=[finding],
    )
    assert f"  {ADVISORY_BLOCKED.format(checks=served)}" in _text(summary)


@pytest.mark.parametrize(
    ("verdict", "outcome", "advised"), [("met", CHECKS_MET_WITH_GAPS, False), ("not_met", CHECKS_NOT_MET, True)]
)
def test_an_advisory_stage_with_a_met_verdict_names_no_check_that_advisory_mode_kept_from_passing(
    verdict: str, outcome: str, advised: bool
) -> None:
    """A check no scanner decided, and the run required none, stays in the findings of a met stage."""
    enforced = sorted(IAC_CHANGE.enforced_in_advisory_mode)[0]
    summary = _summary(
        verdict,
        outcome=outcome,
        enforcement_mode="advisory",
        evidence_status={"value": "has_gaps", "reasons": []},
        findings=[{"assertion": enforced, "status": "not_evaluated"}],
    )
    said = f"  {ADVISORY_BLOCKED.format(checks=enforced)}" in _text(summary)
    assert said is advised


def test_a_result_says_that_settings_were_paired_by_index_or_key_even_when_every_check_is_met() -> None:
    said = "  2 settings were paired with a resource by index or key, which can be wrong. The full report says more."
    assert said in _text(_summary(settings_matched_by_inference=2))
    assert not any("paired" in line for line in _text(_summary()))
