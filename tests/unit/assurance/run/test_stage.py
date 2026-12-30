"""What every stage shares: which codes ``--advisory`` may waive, and what the process exits with."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.change_types import IAC_CHANGE, IMAGE_BUILD, IMAGE_DEPLOY
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage import STATUSES, Coverage, stage_outcome

from iltero.assurance.run.enforcement import waivable
from iltero.assurance.run.findings import Finding
from iltero.assurance.run.layout import CAR_FILE, OutLayout
from iltero.assurance.run.result import result_lines
from iltero.assurance.run.stage import StageFiles, StageProblem, finish
from iltero.core.exit_codes import DOWNGRADEABLE, ExitCode


def test_only_the_stages_before_the_deployment_waive_anything() -> None:
    """The plan and pre-deploy stages run before anything is deployed; every later failure fails the run."""
    before = {Stage.PLAN, Stage.PRE_DEPLOY}
    assert all(waivable(stage) == DOWNGRADEABLE for stage in before)
    assert all(waivable(stage) == frozenset() for stage in Stage if stage not in before)


# The one status count that gives each exit code a test uses. Without one, the stage's one check passed.
_STATUS_OF = {
    ExitCode.ASSERTION_FAILED: "fail",
    ExitCode.COVERAGE_GAP: "not_evaluated",
    ExitCode.INDETERMINATE: "unknown",
}


def _outcome(code: int) -> dict[str, Any]:
    """The outcome of a stage with one check, whose status gives ``code``, as the contract's rule computes it."""
    counts = dict.fromkeys(STATUSES, 0) | {_STATUS_OF.get(ExitCode(code), "pass"): 1}
    coverage = Coverage.model_validate(
        {
            "subjects_in_scope": {
                "value": 1,
                "counted_from": "change_unit",
                "source_digest": "sha256:" + "0" * 64,
                "removed_by_plan": 0,
                "excluded": [],
            },
            "subjects_evaluated": 0 if code == ExitCode.COVERAGE_GAP else 1,
            "assertions_required": {
                "value": 1,
                "origin": "project_files",
                "required_assertion_digest": "sha256:" + "1" * 64,
            },
            "assertions_evaluated": 0 if code == ExitCode.COVERAGE_GAP else 1,
            "subjects_per_assertion": {"A@1": 1},
            "status_counts": counts,
            "failed_checks_excepted": 0,
            "evaluator_status_counts": {"opa": counts},
            "evaluations": 1,
            "gaps": [],
            "truncated": {"value": False, "limit": None, "reason": None},
            "sampled": False,
            "substituted_inputs": [],
        }
    )
    return stage_outcome(coverage).model_dump(mode="json")


@pytest.mark.parametrize(
    ("stage", "code", "exits"),
    [
        (Stage.PLAN, ExitCode.ASSERTION_FAILED, ExitCode.OK),
        (Stage.PLAN, ExitCode.COVERAGE_GAP, ExitCode.COVERAGE_GAP),
        (Stage.POST_DEPLOY, ExitCode.ASSERTION_FAILED, ExitCode.ASSERTION_FAILED),
    ],
    ids=["a failure waived at plan", "a gap never waived", "nothing waived after the plan"],
)
def test_advisory_waives_only_what_the_stage_allows(
    tmp_path: Path, stage: Stage, code: ExitCode, exits: ExitCode
) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), stage, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "local"}, "environment": "production"},
        unit="root",
        outcome=_outcome(int(code)),
        events_path="units/root/plan/events.json",
        enforcement_mode="advisory",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=None,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert outcome.exit_code is exits
    assert outcome.summary["enforcement_mode"] == "advisory" and outcome.summary["stage"] == stage.value


def test_a_run_the_cli_opened_says_so(recorded: Path) -> None:
    car = json.loads((recorded / "units" / "root" / CAR_FILE).read_bytes())
    assert car["run"]["opened_by"] == "local" and set(car["run"]) == {"id", "opened_by"}


@pytest.mark.parametrize(
    ("basis", "says"),
    [("local", "Environment: production (named by this project"), ("server", "The server opened run")],
)
def test_the_summary_says_who_opened_the_run(basis: str, says: str, tmp_path: Path) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": basis}, "environment": "production"},
        unit="root",
        outcome=_outcome(0),
        events_path="units/root/plan/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=None,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert any(says in line.text for line in result_lines(outcome.summary, tmp_path, symbols=True))


@pytest.mark.parametrize(
    ("production", "says"),
    [(True, "as production."), (False, "as a non-production environment."), (None, "classified")],
)
def test_the_summary_says_whether_the_environment_is_production(
    production: bool | None, says: str, tmp_path: Path
) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "server"}, "environment": "production"},
        unit="root",
        outcome=_outcome(0),
        events_path="units/root/plan/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=production,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    shown = any(says in line.text for line in result_lines(outcome.summary, tmp_path, symbols=True))
    # Only the server classifies an environment, so a run it did not classify says nothing about it.
    assert shown is (production is not None)


def test_the_summary_file_lists_every_finding(tmp_path: Path) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    finding = Finding(
        "fail", "a.b", "A.ONE", "A title", ("x is 1. It must be 2.",), None, None, "Set x to 2.", "opa", "a.b"
    )
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "local"}, "environment": "production"},
        unit="root",
        outcome=_outcome(1),
        events_path="units/root/plan/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=None,
        files=files,
        findings=[finding],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    written = json.loads(outcome.summary_file.read_bytes())
    assert written["findings"] == [finding.as_dict()] == outcome.summary["findings"]


def test_a_problem_found_after_recording_sets_the_exit_code_and_the_summary_names_it(tmp_path: Path) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.POST_DEPLOY, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    problem = StageProblem(ExitCode.INTEGRITY_FAILED, "The record has no approval stage.")
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "server"}, "environment": "production"},
        unit="root",
        outcome=_outcome(0),
        events_path="units/root/post_deploy/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=True,
        files=files,
        findings=[],
        problem=problem,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert outcome.exit_code is ExitCode.INTEGRITY_FAILED and outcome.problem == problem
    # The summary keeps the stage's own verdict, names the problem beside it, and gives the code the process exits with.
    written = json.loads(outcome.summary_file.read_bytes())
    assert written["verdict"]["value"] == "met" and written["outcome"] == "problem_after_recording"
    assert (written["exit_code"], written["problem"]) == (9, "The record has no approval stage.")


@pytest.mark.parametrize(
    ("code", "exits", "named"),
    [
        (ExitCode.ASSERTION_FAILED, ExitCode.OK, True),
        (ExitCode.COVERAGE_GAP, ExitCode.COVERAGE_GAP, False),
        (ExitCode.INDETERMINATE, ExitCode.INDETERMINATE, False),
    ],
    ids=["a failed check", "a gap", "an undecided check"],
)
def test_a_waiver_turns_only_a_failed_check_into_a_step_that_passes(
    tmp_path: Path, code: ExitCode, exits: ExitCode, named: bool
) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.POST_VERIFY, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "local"}, "environment": "production"},
        unit="root",
        outcome=_outcome(int(code)),
        events_path="units/root/post_verify/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=None,
        files=files,
        findings=[],
        problem=None,
        waiver="the project asked",
        checks_only_a_server_decides=(),
    )
    assert outcome.exit_code is exits
    # The summary gives the code the process exits with, and says what was waived only when something was.
    written = json.loads(outcome.summary_file.read_bytes())
    assert written["exit_code"] == int(exits) and (written["waived"] == "the project asked") is named
    assert (written["outcome"] == "checks_not_met_waived") is named


def test_a_stage_required_to_evaluate_no_assertion_is_met_but_never_passes(tmp_path: Path) -> None:
    """It failed nothing, so its verdict is met, but it checked nothing, so a gate such as the approval never passes
    empty."""
    outcome = _outcome(0)
    coverage = outcome["coverage"]
    coverage["assertions_required"]["value"] = coverage["assertions_evaluated"] = 0
    coverage["subjects_per_assertion"] = {}
    coverage["status_counts"] = dict.fromkeys(STATUSES, 0)
    coverage["evaluator_status_counts"] = {}
    coverage["evaluations"] = coverage["subjects_evaluated"] = 0
    outcome = stage_outcome(Coverage.model_validate(coverage)).model_dump(mode="json")
    assert outcome["verdict"]["value"] == "met"
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PRE_DEPLOY, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    finished = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "server"}, "environment": "production"},
        unit="root",
        outcome=outcome,
        events_path="units/root/pre_deploy/events.json",
        enforcement_mode="advisory",
        checks_enforced_in_advisory_mode=sorted(IAC_CHANGE.enforced_in_advisory_mode),
        production=True,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert finished.exit_code is ExitCode.COVERAGE_GAP
    assert (finished.summary["outcome"], finished.summary["exit_code"]) == ("nothing_required", 6)


@pytest.mark.parametrize(
    ("activity", "stage", "opened_by", "applied"),
    [
        (IAC_CHANGE, Stage.PLAN, "server", True),
        (IAC_CHANGE, Stage.PLAN, "local", False),
        (IAC_CHANGE, Stage.PRE_DEPLOY, "server", False),
        (IMAGE_DEPLOY, Stage.PRE_DEPLOY, "server", True),
        (IMAGE_DEPLOY, Stage.PRE_DEPLOY, "local", False),
        (IMAGE_BUILD, Stage.PLAN, "server", False),
    ],
)
def test_the_summary_says_whether_the_stage_applied_the_served_exceptions(
    tmp_path: Path, activity: Activity, stage: Stage, opened_by: str, applied: bool
) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), stage, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=activity,
        run={"run": {"id": "r", "opened_by": opened_by}, "environment": "production"},
        unit="root",
        outcome=_outcome(0),
        events_path="units/root/plan/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=sorted(activity.enforced_in_advisory_mode),
        production=None,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert outcome.summary["served_exceptions_applied"] is applied


SERVED_CHECK = "ILT.IAC.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"


@pytest.mark.parametrize(
    ("enforced", "exits"),
    [
        ([SERVED_CHECK], ExitCode.ASSERTION_FAILED),
        ([], ExitCode.OK),
    ],
    ids=["a check the served list names", "a check the served list leaves out"],
)
def test_the_waiver_follows_the_list_the_stage_was_given(tmp_path: Path, enforced: list[str], exits: ExitCode) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), Stage.PLAN, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "server"}, "environment": "production"},
        unit="root",
        outcome=_outcome(int(ExitCode.ASSERTION_FAILED)),
        events_path="units/root/plan/events.json",
        enforcement_mode="advisory",
        checks_enforced_in_advisory_mode=enforced,
        production=None,
        files=files,
        findings=[
            Finding(
                "fail",
                "a.b",
                SERVED_CHECK,
                "A title",
                ("x is 1. It must be 2.",),
                None,
                None,
                "Set x to 2.",
                "opa",
                "a.b",
            )
        ],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert outcome.exit_code is exits
    assert outcome.summary["checks_enforced_in_advisory_mode"] == enforced


@pytest.mark.parametrize("stage", [Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_the_summary_after_the_deployment_names_no_list_of_checks_enforced_in_advisory_mode(
    tmp_path: Path, stage: Stage
) -> None:
    files = StageFiles(OutLayout(tmp_path, "root"), stage, "2026-09-23T10:00:00.000Z")
    (tmp_path / "units" / "root").mkdir(parents=True)
    outcome = finish(
        activity=IAC_CHANGE,
        run={"run": {"id": "r", "opened_by": "server"}, "environment": "production"},
        unit="root",
        outcome=_outcome(0),
        events_path="units/root/plan/events.json",
        enforcement_mode="enforcing",
        checks_enforced_in_advisory_mode=None,
        production=None,
        files=files,
        findings=[],
        problem=None,
        waiver=None,
        checks_only_a_server_decides=(),
    )
    assert outcome.summary["checks_enforced_in_advisory_mode"] is None
