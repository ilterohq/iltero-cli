"""Checks only a scanner can decide that none decided, in a run that required no scanner sure to decide them.

They leave the stage met with a gap in its evidence. A run that requires a scanner sure to decide them stays incomplete.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.coverage_gaps import SCANNER_RESULT_NOT_REQUIRED, count_of
from iltero_schemas.models.common.scanners import ScannerRequirements
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.assertions.loader import load_assertions
from iltero.assurance.car.exit_code import stage_exit_code
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.report.collect import _stage_uncertain
from iltero.assurance.car.report.words import gap_sentence
from iltero.assurance.car.verified import verify_record
from iltero.assurance.evaluation.compile import compile_all
from iltero.assurance.iac.run.plan_scanners import results_not_required
from iltero.core.exit_codes import ExitCode
from tests.conftest import PROJECT_FILE_SOURCES, TERRAFORM_FIXTURES, own, own_copy, shipped_file
from tests.signing_keys_helper import signing_keys_source
from tests.unit.conftest import record_plan_stage

# The one shipped plan assertion of an IaC change that has no condition of its own.
FULL_ADMIN = "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"
NOT_PUBLIC = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
# A real Checkov report over IAM policies, from the contract's scanner report vectors. It fails the admin policy.
IAM_REPORT = Path(str(VECTORS / "scanner_reports" / "iac")) / "iam_checkov.json"
CHECKOV_REQUIRED: ScannerRequirements = (frozenset({"checkov"}),)


def _plan_with_policies(tmp_path: Path, *names: str) -> Path:
    """The plan fixture with IAM policies of these names added."""
    plan = json.loads((TERRAFORM_FIXTURES / "plan-create.json").read_bytes())
    bucket = next(change for change in plan["resource_changes"] if change["address"] == "aws_s3_bucket.logs")
    for name in names:
        policy = copy.deepcopy(bucket)
        policy.update({"address": f"aws_iam_policy.{name}", "type": "aws_iam_policy", "name": name})
        plan["resource_changes"].append(policy)
    path = tmp_path / "plan-with-policies.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return path


def _record(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    names: tuple[str, ...] = ("scoped", "admin"),
    assertions: list[Path] | None = None,
    scans: tuple[tuple[str, Path], ...] = (),
    scanner_requirements: ScannerRequirements = (),
) -> Record:
    """The record of a plan stage, which verifies, so its gaps are in the order and of the count a reader expects."""
    out = record_plan_stage(
        tmp_path,
        monkeypatch,
        assertions or [shipped_file(f"{FULL_ADMIN}.yaml")],
        plan=_plan_with_policies(tmp_path, *names),
        scans=scans,
        scanner_requirements=scanner_requirements,
        requirement_sources=PROJECT_FILE_SOURCES,
    )
    record = load_record(out / "units" / "root")
    verified = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    )
    assert verified.problems == ()
    return record


def _counted(record: Record) -> int:
    return count_of(record.car.stages[Stage.PLAN].coverage.gaps, SCANNER_RESULT_NOT_REQUIRED)


def test_checks_no_scanner_decided_leave_a_stage_that_requires_none_met_with_a_gap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, monkeypatch)
    plan = record.car.stages[Stage.PLAN]
    assert _counted(record) == 2
    assert {(e.evaluation.status, e.evaluation.status_reason) for e in record.car.events} == {
        ("not_evaluated", "no_scanner_report")
    }
    assert plan.verdict.value == "met"
    assert plan.evidence_status.value == "has_gaps"
    assert "checks_no_scanner_decided" in [reason.reason for reason in plan.evidence_status.reasons]
    assert stage_exit_code(plan.coverage) is ExitCode.OK
    (gap,) = [gap for gap in plan.coverage.gaps if gap.kind == SCANNER_RESULT_NOT_REQUIRED]
    assert gap_sentence(gap) == (
        "Some checks were not evaluated, because only a scanner can decide them. No scanner did, and the run did not "
        "require a scanner result for them. (2 checks)"
    )


def test_checks_a_required_scanner_would_decide_are_not_counted_and_leave_the_stage_incomplete(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, monkeypatch, scanner_requirements=CHECKOV_REQUIRED)
    plan = record.car.stages[Stage.PLAN]
    assert _counted(record) == 0
    assert count_of(plan.coverage.gaps, "scanner_not_run") == 2
    assert plan.verdict.value == "incomplete"
    assert stage_exit_code(plan.coverage) is ExitCode.COVERAGE_GAP


def test_a_check_a_report_failed_is_not_counted_and_the_stage_is_not_met(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, monkeypatch, names=("admin",), scans=(("checkov", IAM_REPORT),))
    plan = record.car.stages[Stage.PLAN]
    assert {event.evaluation.status for event in record.car.events} == {"fail"}
    assert _counted(record) == 0
    assert plan.verdict.value == "not_met"
    assert stage_exit_code(plan.coverage) is ExitCode.ASSERTION_FAILED


def test_a_project_s_own_assertion_with_no_condition_is_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / f"{own(FULL_ADMIN)}.yaml"
    project.write_bytes(own_copy(FULL_ADMIN))
    record = _record(tmp_path, monkeypatch, assertions=[project])
    assert {event.assertion.id for event in record.car.events} == {own(FULL_ADMIN)}
    assert _counted(record) == 2
    assert record.car.stages[Stage.PLAN].verdict.value == "met"


@pytest.mark.parametrize("shipped", [True, False], ids=["a shipped assertion", "a project's own assertion"])
def test_an_assertion_with_a_condition_of_its_own_is_never_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shipped: bool
) -> None:
    """Even when its check says no scanner report was given. A project's assertion is read from its document."""
    document = shipped_file(f"{NOT_PUBLIC}.yaml")
    if not shipped:
        document = tmp_path / f"{own(NOT_PUBLIC)}.yaml"
        document.write_bytes(own_copy(NOT_PUBLIC))
    (assertion,) = compile_all(load_assertions([document]).assertions, (), ()).assertions
    event = _record(tmp_path, monkeypatch, assertions=[document]).car.events[0].model_dump(mode="json")
    event["evaluation"] |= {"status": "not_evaluated", "status_reason": "no_scanner_report"}
    assert results_not_required([assertion], [event], (), None) == 0
    # With no document to read, only the package's own assertions are known to have a condition.
    assert results_not_required([], [event], (), None) == (0 if shipped else 1)


def test_a_report_never_says_that_no_assertion_applied_to_a_resource_no_scanner_decided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    record = _record(tmp_path, monkeypatch)
    lines = " ".join(_stage_uncertain(record.car, Stage.PLAN))
    assert "no assertion applied to them, or no scanner decided their checks" in lines
    assert "At the plan stage, no assertion applied to" not in lines
