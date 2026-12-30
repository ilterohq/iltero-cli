"""The re-plan check: when a pre-deploy stage takes a re-plan, how it compares it, and what it refuses."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.iac.apply_job_details import ONE_JOB_FLOW, ApplyJobDetails
from iltero_schemas.models.iac.replan_check import ReplanCheck
from iltero_schemas.redaction.common.paths import parse_path
from iltero_schemas.redaction.common.policy import RedactionPolicy
from iltero_schemas.vectors import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.car.build import with_change
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.record_package import CAR_FILE
from iltero.assurance.iac.readings import PlanReading
from iltero.assurance.iac.run import replan
from iltero.assurance.iac.run.replan import (
    REPLAN_REQUIRED,
    check_replan_given,
    compares_a_replan,
    read_replan,
    refuse_replan_outside_pre_deploy,
    replan_before_the_apply,
    replan_check,
)
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import IntegrityError, InvalidInputError, UsageError
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.unit.assurance.car.conftest import write_kept_files

APPLY = TERRAFORM_FIXTURES / "apply"
REFRESH = TERRAFORM_FIXTURES / "refresh"
POLICY = RedactionPolicy((), ())
# Later than every re-plan below, by the runner's clock.
OBSERVED_AT = "2026-11-25T12:00:00.000Z"
VECTOR_RECORDS = Path(str(VECTORS)) / "records"


def _record(name: str, root: Path) -> Any:
    """The sample record ``name`` as a record's folder, with every file it kept; its record and the folder."""
    document = json.loads((VECTOR_RECORDS / name).read_text(encoding="utf-8"))
    folder = write_kept_files(root, kept_files_of(name))
    (folder / CAR_FILE).write_bytes(canonical_bytes(document))
    return load_record(folder / CAR_FILE)


def _plan(path: Path) -> PlanReading:
    return TERRAFORM.read_plan(path)


def _changed(path: Path, tmp_path: Path, **values: Any) -> Path:
    """A copy of the plan at ``path`` with ``values`` set at its top level, or removed where the value is ``None``."""
    plan = json.loads(path.read_bytes())
    for key, value in values.items():
        if value is None:
            plan.pop(key, None)
        else:
            plan[key] = value
    copy = tmp_path / f"changed-{path.name}"
    copy.write_text(json.dumps(plan), encoding="utf-8")
    return copy


def test_a_re_plan_with_the_same_actions_on_the_same_resources_is_recorded_with_no_difference(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    check = replan_check(
        record.car,
        record.root,
        _plan(APPLY / "create-saved.plan.json"),
        _plan(APPLY / "create-saved.replan.json"),
        POLICY,
        OBSERVED_AT,
    )
    assert check == ReplanCheck(
        run_id=record.car.run.id,
        change_digest=record.car.change.digest,
        tool="terraform",
        tool_version="1.14.0",
        replanned_at="2026-11-25T06:41:27Z",
        evaluated_plan_resources=11,
        replan_resources=11,
        differences=[],
        differences_count=0,
    ).model_dump(mode="json")


def test_a_re_plan_that_acts_otherwise_names_each_resource_it_acts_on_differently(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    check = replan_check(
        record.car,
        record.root,
        _plan(APPLY / "create-saved.plan.json"),
        # Another real plan, dated after the checked one as a re-plan is.
        _plan(_changed(APPLY / "change.plan.json", tmp_path, timestamp="2026-11-25T06:41:27Z")),
        POLICY,
        OBSERVED_AT,
    )
    assert (check["differences_count"], check["replan_resources"]) == (13, 8)
    assert {"address": "random_id.new_name", "deposed_key": None, "difference": "added"} in check["differences"]


def test_the_comparison_names_addresses_as_the_record_s_policy_leaves_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The contract's comparison hides each address the policy hides, which its own cases show. The CLI hands it the
    policy it was given, which the stage has already held to the record's."""
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    given: list[RedactionPolicy] = []
    compare = replan.replan_differences

    def recording(tool: Any, evaluated: Any, again: Any, policy: RedactionPolicy) -> Any:
        given.append(policy)
        return compare(tool, evaluated, again, policy)

    monkeypatch.setattr(replan, "replan_differences", recording)
    policy = RedactionPolicy((parse_path("tags"),), ())
    replan_check(
        record.car,
        record.root,
        _plan(APPLY / "create-saved.plan.json"),
        _plan(APPLY / "create-saved.replan.json"),
        policy,
        OBSERVED_AT,
    )
    assert given == [policy]


def test_the_evaluated_plan_s_time_is_read_from_the_copy_the_plan_stage_kept(tmp_path: Path) -> None:
    """A plan's digest leaves its time out, so a rendered plan with an earlier time cannot let an old re-plan pass."""
    record = _record("iac/tracked_run_post_verify.json", tmp_path / "record")
    evaluated = REFRESH / "verified.plan.json"
    earlier = _changed(evaluated, tmp_path, timestamp="2026-01-01T00:00:00Z")
    with pytest.raises(InvalidInputError, match="not newer than the plan the plan stage checked"):
        replan_check(record.car, record.root, _plan(earlier), _plan(evaluated), POLICY, OBSERVED_AT)


def test_a_re_plan_made_after_the_stage_started_is_refused(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    with pytest.raises(InvalidInputError, match="after this stage started"):
        replan_check(
            record.car,
            record.root,
            _plan(APPLY / "create-saved.plan.json"),
            _plan(APPLY / "create-saved.replan.json"),
            POLICY,
            "2026-11-25T06:41:26.999Z",
        )


def test_a_re_plan_made_in_the_second_the_stage_started_is_not_later_than_it(tmp_path: Path) -> None:
    """The re-plan names whole seconds, so it is compared with the second the stage started in."""
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    check = replan_check(
        record.car,
        record.root,
        _plan(APPLY / "create-saved.plan.json"),
        _plan(APPLY / "create-saved.replan.json"),
        POLICY,
        "2026-11-25T06:41:27.500Z",
    )
    assert check["replanned_at"] == "2026-11-25T06:41:27Z"


def test_a_record_that_keeps_no_evaluated_plan_cannot_date_the_re_plan(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    car = record.car.model_copy(update={"evidence_refs": []})
    with pytest.raises(IntegrityError, match="keeps no plan that the plan stage checked"):
        replan_check(
            car,
            record.root,
            _plan(APPLY / "create-saved.plan.json"),
            _plan(APPLY / "create-saved.replan.json"),
            POLICY,
            OBSERVED_AT,
        )


@pytest.mark.parametrize("stage", [Stage.PLAN, Stage.POST_DEPLOY, Stage.POST_VERIFY])
def test_only_the_pre_deploy_stage_takes_a_re_plan(stage: Stage) -> None:
    with pytest.raises(UsageError, match="Only the pre-deploy stage takes a re-plan"):
        refuse_replan_outside_pre_deploy(stage, APPLY / "create-saved.replan.json")
    refuse_replan_outside_pre_deploy(stage, None)
    refuse_replan_outside_pre_deploy(Stage.PRE_DEPLOY, APPLY / "create-saved.replan.json")


def test_no_re_plan_is_read_when_none_is_given() -> None:
    assert read_replan(TERRAFORM, None) is None


@pytest.mark.parametrize(
    ("values", "refusal"),
    [
        ({"timestamp": None}, "names the time the tool wrote it"),
        ({"terraform_version": None}, "names no version of the IaC tool"),
    ],
)
def test_a_re_plan_the_comparison_cannot_date_or_name_is_refused(
    values: dict[str, Any], refusal: str, tmp_path: Path
) -> None:
    replan = _changed(APPLY / "create-saved.replan.json", tmp_path, **values)
    with pytest.raises(InvalidInputError, match=refusal):
        read_replan(TERRAFORM, replan)


def _details(flow: str) -> ApplyJobDetails:
    vector = json.loads((VECTOR_RECORDS / "iac" / "tracked_run_deployed.json").read_bytes())
    details = vector["stages"]["pre_deploy"]["apply_job_details"] | {"flow": flow}
    if flow == ONE_JOB_FLOW:
        details |= {"received_plan_file_digest": None, "rendered_plan": None}
    return ApplyJobDetails.model_validate(details)


@pytest.mark.parametrize("flow", ["apply_in_a_later_job", "job_not_identified"])
def test_a_run_that_does_not_plan_and_apply_in_one_job_needs_the_re_plan(flow: str) -> None:
    with pytest.raises(UsageError) as refused:
        check_replan_given(_details(flow), None)
    assert str(refused.value) == REPLAN_REQUIRED
    check_replan_given(_details(flow), _plan(APPLY / "create-saved.replan.json"))


def test_a_run_that_plans_and_applies_in_one_job_takes_a_re_plan_or_none_and_compares_none() -> None:
    """A pipeline cannot know before the stage asks whether the server counts its job as a later one, so it may always
    give a re-plan. In a run that plans and applies in one job, the stage sets it aside."""
    check_replan_given(_details(ONE_JOB_FLOW), _plan(APPLY / "create-saved.replan.json"))
    check_replan_given(_details(ONE_JOB_FLOW), None)
    assert not compares_a_replan(_details(ONE_JOB_FLOW))
    assert compares_a_replan(_details("apply_in_a_later_job")) and compares_a_replan(NOT_SUPPLIED)


def test_an_apply_that_started_before_the_re_plan_is_refused(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    replanned_at = record.car.change.replan_check.replanned_at
    with pytest.raises(InvalidInputError, match="before the re-plan that the pre-deploy stage recorded"):
        replan_before_the_apply(record.car, "2026-09-22T00:03:59Z")
    replan_before_the_apply(record.car, replanned_at)
    replan_before_the_apply(record.car, None)


def test_an_apply_is_not_held_to_a_re_plan_the_record_does_not_name(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_post_verify.json", tmp_path)
    replan_before_the_apply(record.car, "2000-01-01T00:00:00Z")


def test_the_record_keeps_the_re_plan_check_a_later_stage_finds(tmp_path: Path) -> None:
    """A later stage adds itself to the record as the pre-deploy stage left it, so the re-plan check stays."""
    document = json.loads((VECTOR_RECORDS / "iac" / "tracked_run_deployed.json").read_bytes())
    later = with_change(document, deployment=document["change"]["deployment"])
    assert later["change"]["replan_check"] == document["change"]["replan_check"]


def test_a_kept_plan_that_is_not_the_file_its_record_names_is_an_integrity_failure(tmp_path: Path) -> None:
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    (kept,) = [ref for ref in record.car.evidence_refs if ref.collector.tool == "terraform_plan"]
    path = record.root / kept.path
    path.write_bytes(path.read_bytes().replace(b'"timestamp"', b'"timestamp" ', 1))
    with pytest.raises(IntegrityError, match="is not the file its record names"):
        replan_check(
            record.car,
            record.root,
            _plan(APPLY / "create-saved.plan.json"),
            _plan(APPLY / "create-saved.replan.json"),
            POLICY,
            OBSERVED_AT,
        )


def test_a_comparison_the_record_cannot_hold_is_refused_without_naming_a_value(tmp_path: Path) -> None:
    """A tool version too long for the record makes the re-plan check invalid. The refusal names no value."""
    record = _record("iac/tracked_run_deployed.json", tmp_path)
    replan = _changed(APPLY / "create-saved.replan.json", tmp_path, terraform_version="1" * 300)
    with pytest.raises(InvalidInputError) as refused:
        replan_check(
            record.car, record.root, _plan(APPLY / "create-saved.plan.json"), _plan(replan), POLICY, OBSERVED_AT
        )
    assert str(refused.value) == "--replan: The comparison with the checked plan cannot be recorded."
