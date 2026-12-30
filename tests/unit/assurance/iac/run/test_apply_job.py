"""The pre-deploy stage's checks of the job that applies an infrastructure change, one rule at a time.

The record is the contract's sample of a run that applies its plan in a later job, with the server's reply about
that job. Each test changes one thing about the details, the files the job gave or the job the server verified.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.iac.apply_job_details import ApplyJobDetails, RenderedPlan

from iltero.assurance.car.change import iac_change
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.iac.context.plan import SavedPlanFile
from iltero.assurance.iac.run.apply_job import (
    SAVED_PLAN_REQUIRED,
    ApplyJobFiles,
    ApplyJobPaths,
    ServedApplyJob,
    VerifiedJob,
    check_served_apply_job,
    keyed_rendered_plan,
    pre_deploy_reference_time,
    read_apply_job_files,
)
from iltero.assurance.run.digest_rule import TOOL_RUN_DIGESTS
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import EvaluatorError, IntegrityError, InvalidInputError, UsageError
from iltero.core.fs import sha256_of
from tests.conftest import TERRAFORM, TERRAFORM_FIXTURES
from tests.plan_digests import served_digests, served_plan_digest
from tests.written_vectors import sample_record

_RECORD: Any = sample_record("iac/tracked_run_deployed.json")
CAR_OF_A_LATER_APPLY_JOB = CAR.model_validate(_RECORD)
DETAILS = ApplyJobDetails.model_validate(_RECORD["stages"]["pre_deploy"]["apply_job_details"])
SAVED_PLAN_DIGEST = DETAILS.accepted_plan_stage_record.artifact_digest
# The files the later apply job gave: its saved plan file, and the plan it rendered from it.
# A plan the later apply job rendered from its saved plan file.
RENDERED = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-create.json")
# The plan the later apply job made again before it applies.
REPLANNED = TERRAFORM.read_plan(TERRAFORM_FIXTURES / "apply" / "create.replan.json")
GIVEN = ApplyJobFiles(SavedPlanFile(str(SAVED_PLAN_DIGEST), "plan.bin"), rendered_plan=RENDERED, replan=REPLANNED)
# The same files in a job that plans and applies, which makes no re-plan.
ONE_JOB_GIVEN = dataclasses.replace(GIVEN, replan=None)
# The rendered plan the job reported, which the sample's details echo.
REPORTED = RenderedPlan.model_validate(_RECORD["stages"]["pre_deploy"]["apply_job_details"]["rendered_plan"])
JOB = VerifiedJob(DETAILS.apply_job.ci_run_id, DETAILS.apply_job.ci_run_attempt, DETAILS.apply_job.ci_job_id)
SERVED = ServedApplyJob(
    run_id=CAR_OF_A_LATER_APPLY_JOB.run.id,
    change_digest=DETAILS.accepted_plan_stage_record.change_digest,
    approvals=CAR_OF_A_LATER_APPLY_JOB.stages[Stage.PRE_DEPLOY].approvals,  # type: ignore[arg-type]
    production=True,
    job=JOB,
    rendered_plan_sent=REPORTED,
)


def _details(**changes: Any) -> ApplyJobDetails:
    return DETAILS.model_copy(update=changes)


def _without_saved_plan(car: CAR) -> CAR:
    """The record as if its plan stage had been given no saved plan file."""
    change = iac_change(car)
    plan = change.plan.model_copy(update={"artifact_digest": None, "artifact_digest_source": "not_provided"})
    change = change.model_copy(update={"plan": plan})
    return car.model_copy(update={"change": change})


def test_details_about_this_run_this_job_and_its_files_are_accepted() -> None:
    check_served_apply_job(DETAILS, GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)


def test_details_the_server_could_not_supply_need_no_check() -> None:
    check_served_apply_job(
        NOT_SUPPLIED, ApplyJobFiles(None, rendered_plan=RENDERED, replan=None), CAR_OF_A_LATER_APPLY_JOB, SERVED
    )


def test_a_later_apply_job_whose_plan_stage_had_no_saved_plan_file_is_refused_as_input() -> None:
    with pytest.raises(InvalidInputError, match="Run the plan stage again with --saved-plan"):
        check_served_apply_job(DETAILS, GIVEN, _without_saved_plan(CAR_OF_A_LATER_APPLY_JOB), SERVED)
    assert "--saved-plan" in SAVED_PLAN_REQUIRED


@pytest.mark.parametrize(
    "served",
    [
        ServedApplyJob(**{**SERVED.__dict__, "run_id": "00000000-0000-4000-8000-0000000000ff"}),
        ServedApplyJob(**{**SERVED.__dict__, "change_digest": "sha256:" + "a" * 64}),
    ],
    ids=["another run", "another change"],
)
def test_details_that_name_another_plan_stage_record_are_an_integrity_failure(served: ServedApplyJob) -> None:
    with pytest.raises(IntegrityError, match="name the accepted plan-stage record"):
        check_served_apply_job(DETAILS, GIVEN, CAR_OF_A_LATER_APPLY_JOB, served)


def test_an_approval_timed_after_the_details_were_issued_is_an_integrity_failure() -> None:
    approvals = [item.model_copy(update={"timestamp": "2026-11-25T06:43:00Z"}) for item in SERVED.approvals]  # type: ignore[union-attr]
    served = ServedApplyJob(**{**SERVED.__dict__, "approvals": approvals})
    with pytest.raises(IntegrityError, match="no approval is timed after"):
        check_served_apply_job(DETAILS, GIVEN, CAR_OF_A_LATER_APPLY_JOB, served)


def test_a_production_environment_that_requires_no_approval_is_an_integrity_failure() -> None:
    requirement = DETAILS.approval_requirement.model_copy(update={"required": False})
    with pytest.raises(IntegrityError, match="requires an approval of the apply job"):
        check_served_apply_job(_details(approval_requirement=requirement), GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)


def test_a_plan_stage_timed_after_the_server_accepted_its_record_is_an_integrity_failure() -> None:
    with pytest.raises(IntegrityError, match="The plan stage has a later time"):
        check_served_apply_job(
            _details(plan_stage_record_accepted_at="2026-09-16T18:29:00Z"), GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED
        )


@pytest.mark.parametrize(
    "job",
    [
        VerifiedJob("1111", JOB.attempt, JOB.job_id),
        VerifiedJob(JOB.run_id, 2, JOB.job_id),
        VerifiedJob(JOB.run_id, JOB.attempt, "1"),
    ],
    ids=["another CI run", "another attempt", "another job"],
)
def test_details_about_another_ci_job_are_an_integrity_failure(job: VerifiedJob) -> None:
    served = ServedApplyJob(**{**SERVED.__dict__, "job": job})
    with pytest.raises(IntegrityError, match="not about this job"):
        check_served_apply_job(DETAILS, GIVEN, CAR_OF_A_LATER_APPLY_JOB, served)


def test_a_verified_job_that_names_no_job_is_compared_by_its_run_and_attempt() -> None:
    served = ServedApplyJob(**{**SERVED.__dict__, "job": VerifiedJob(JOB.run_id, JOB.attempt, None)})
    check_served_apply_job(DETAILS, GIVEN, CAR_OF_A_LATER_APPLY_JOB, served)


@pytest.mark.parametrize(
    ("received", "sent"),
    [
        ("sha256:" + "b" * 64, GIVEN.saved_plan),
        ({"outcome": "not_sent"}, GIVEN.saved_plan),
        (str(SAVED_PLAN_DIGEST), None),
    ],
    ids=["another digest", "not sent though one was", "a digest though none was sent"],
)
def test_a_later_apply_job_s_echo_of_another_saved_plan_file_is_an_integrity_failure(
    received: Any, sent: SavedPlanFile | None
) -> None:
    details = ApplyJobDetails.model_validate(DETAILS.model_dump(mode="json") | {"received_plan_file_digest": received})
    with pytest.raises(IntegrityError, match="saved plan file this job sent"):
        check_served_apply_job(
            details, ApplyJobFiles(sent, rendered_plan=RENDERED, replan=REPLANNED), CAR_OF_A_LATER_APPLY_JOB, SERVED
        )


def test_a_later_apply_job_that_sent_no_saved_plan_file_gets_the_marker_back() -> None:
    details = ApplyJobDetails.model_validate(
        DETAILS.model_dump(mode="json") | {"received_plan_file_digest": {"outcome": "not_sent"}}
    )
    check_served_apply_job(
        details, ApplyJobFiles(None, rendered_plan=RENDERED, replan=REPLANNED), CAR_OF_A_LATER_APPLY_JOB, SERVED
    )


def test_a_job_that_plans_and_applies_gets_no_saved_plan_file_back_whatever_it_sent() -> None:
    one_job = _details(flow="plan_and_apply_in_one_job", received_plan_file_digest=None, rendered_plan=None)
    check_served_apply_job(one_job, ONE_JOB_GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)
    with pytest.raises(IntegrityError, match="saved plan file this job sent"):
        check_served_apply_job(
            _details(flow="plan_and_apply_in_one_job", rendered_plan=None),
            ONE_JOB_GIVEN,
            CAR_OF_A_LATER_APPLY_JOB,
            SERVED,
        )


def _echoing(rendered: Any, **changes: Any) -> ApplyJobDetails:
    return ApplyJobDetails.model_validate(DETAILS.model_dump(mode="json") | {"rendered_plan": rendered} | changes)


ANOTHER_RENDERED_PLAN = {**REPORTED.model_dump(mode="json"), "digest": "hmac-sha256:" + "b" * 64}


@pytest.mark.parametrize(
    ("echoed", "sent"),
    [
        (ANOTHER_RENDERED_PLAN, REPORTED),
        ({"outcome": "not_sent"}, REPORTED),
    ],
    ids=["another digest", "not sent though one was"],
)
@pytest.mark.parametrize("flow", ["apply_in_a_later_job", "job_not_identified"])
def test_a_later_apply_job_s_echo_of_another_rendered_plan_is_an_integrity_failure(
    echoed: Any, sent: RenderedPlan, flow: str
) -> None:
    served = dataclasses.replace(SERVED, rendered_plan_sent=sent)
    with pytest.raises(IntegrityError, match="rendered plan this job reported"):
        check_served_apply_job(_echoing(echoed, flow=flow), GIVEN, CAR_OF_A_LATER_APPLY_JOB, served)


def test_a_job_that_plans_and_applies_may_report_a_rendered_plan_and_gets_none_back() -> None:
    one_job = _details(flow="plan_and_apply_in_one_job", received_plan_file_digest=None, rendered_plan=None)
    check_served_apply_job(one_job, ONE_JOB_GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)


def test_the_pre_deploy_stage_takes_the_server_s_time_when_the_server_issued_the_apply_job_s_details() -> None:
    # The runner's clock is far ahead. The stage's reference time is still the server's.
    assert pre_deploy_reference_time(DETAILS, "2030-01-01T00:00:00.000Z") == ReferenceTime(
        value=DETAILS.reply_issued_at, source="server"
    )


def test_the_pre_deploy_stage_keeps_the_runner_s_clock_when_the_server_supplied_no_details_about_the_job() -> None:
    assert pre_deploy_reference_time(NOT_SUPPLIED, "2026-09-22T00:05:00.000Z") == ReferenceTime(
        value="2026-09-22T00:05:00.000Z", source="runner_clock"
    )


def test_the_saved_plan_file_is_hashed_and_a_matching_rendered_plan_is_accepted(recorded: Path, tmp_path: Path) -> None:
    car = load_record(recorded / "units" / "root").car
    saved = tmp_path / "plan.bin"
    saved.write_bytes(b"a saved plan file")
    files = read_apply_job_files(ApplyJobPaths(TERRAFORM, TERRAFORM_FIXTURES / "plan-create.json", saved, None), car)
    assert files == ApplyJobFiles(
        SavedPlanFile("sha256:" + sha256_of(saved), "plan.bin"), rendered_plan=RENDERED, replan=None
    )
    assert files.saved_plan_digest == "sha256:" + sha256_of(saved)


def test_only_the_rendered_plan_given_reads_no_saved_plan_file_and_no_re_plan(recorded: Path) -> None:
    car = load_record(recorded / "units" / "root").car
    files = read_apply_job_files(ApplyJobPaths(TERRAFORM, TERRAFORM_FIXTURES / "plan-create.json", None, None), car)
    assert files == ApplyJobFiles(None, rendered_plan=RENDERED, replan=None) and files.saved_plan_digest is None


def test_a_job_that_gave_no_rendered_plan_is_refused_with_the_tool_s_command(recorded: Path) -> None:
    car = load_record(recorded / "units" / "root").car
    with pytest.raises(UsageError) as refused:
        read_apply_job_files(ApplyJobPaths(TERRAFORM, None, None, None), car)
    assert str(refused.value) == (
        "The pre-deploy stage requires --plan. Give the plan the IaC tool renders from the saved plan file the job "
        "will apply. For example, run `terraform show -json PLANFILE`."
    )


def _with_plan(car: CAR, **changes: Any) -> CAR:
    """The record with its plan changed as ``changes`` say."""
    change = iac_change(car)
    change = change.model_copy(update={"plan": change.plan.model_copy(update=changes)})
    return car.model_copy(update={"change": change})


def _keyed(car: CAR, **changes: Any) -> CAR:
    """The record as a run the test server opened writes it: its plan named by the keyed digest of plan-create.json."""
    keyed = served_plan_digest(RENDERED.document)
    return _with_plan(car, digest=keyed.value, digest_version=keyed.version, **changes)


def _rendered(name: str) -> ApplyJobFiles:
    return ApplyJobFiles(None, rendered_plan=TERRAFORM.read_plan(TERRAFORM_FIXTURES / name), replan=None)


def test_a_rendered_plan_that_is_the_evaluated_plan_under_the_run_s_key_is_reported_by_its_keyed_digest(
    recorded: Path,
) -> None:
    car = _keyed(load_record(recorded / "units" / "root").car)
    plan = iac_change(car).plan
    reported = keyed_rendered_plan(_rendered("plan-create.json"), car, served_digests())
    assert reported == RenderedPlan(digest=plan.digest, digest_version=plan.digest_version, tool=plan.tool)


def test_a_rendered_plan_that_is_not_the_evaluated_plan_is_an_integrity_failure(recorded: Path) -> None:
    car = _keyed(load_record(recorded / "units" / "root").car)
    with pytest.raises(IntegrityError, match="This plan's content differs from the plan the plan stage checked"):
        keyed_rendered_plan(_rendered("plan-move.json"), car, served_digests())


def test_a_rendered_plan_that_adds_a_managed_resource_drift_entry_the_evaluated_plan_lacks_is_an_integrity_failure(
    recorded: Path,
) -> None:
    car = _keyed(load_record(recorded / "units" / "root").car)
    drift = {"mode": "managed", "address": "aws_s3_bucket.moved_outside", "change": {"actions": ["update"]}}
    document = {**RENDERED.document, "resource_drift": [drift]}
    files = ApplyJobFiles(None, rendered_plan=dataclasses.replace(RENDERED, document=document), replan=None)
    with pytest.raises(IntegrityError, match="This plan's content differs from the plan the plan stage checked"):
        keyed_rendered_plan(files, car, served_digests())


def test_the_same_rendered_plan_under_another_run_s_key_is_another_plan(recorded: Path) -> None:
    car = _keyed(load_record(recorded / "units" / "root").car)
    with pytest.raises(IntegrityError, match="This plan's content differs"):
        keyed_rendered_plan(_rendered("plan-create.json"), car, served_digests("irk" + "_" + "Q" * 42 + "A"))


@pytest.mark.parametrize(
    "changes",
    [{"digest_version": "2"}, {"tool": "opentofu"}],
    ids=["another digest rule", "another IaC tool"],
)
def test_a_rendered_plan_read_by_another_tool_or_digest_rule_is_an_integrity_failure(
    recorded: Path, changes: dict[str, str]
) -> None:
    car = _with_plan(_keyed(load_record(recorded / "units" / "root").car), **changes)
    with pytest.raises(IntegrityError, match="but the plan stage read its plan as") as raised:
        keyed_rendered_plan(_rendered("plan-create.json"), car, served_digests())
    assert next(iter(changes.values())) in str(raised.value)


def test_a_rendered_plan_is_never_compared_in_a_run_of_the_cli_s_own(recorded: Path) -> None:
    """Only a run the server opened has a pre-deploy stage, and its rule never asks for a kept copy."""
    car = load_record(recorded / "units" / "root").car
    with pytest.raises(EvaluatorError, match="only in a run the server opened"):
        keyed_rendered_plan(_rendered("plan-create.json"), car, TOOL_RUN_DIGESTS)


def test_reading_the_files_does_not_compare_the_rendered_plan(recorded: Path) -> None:
    """The rendered plan is read before the token, but compared only once the run's key is known."""
    car = load_record(recorded / "units" / "root").car
    files = read_apply_job_files(ApplyJobPaths(TERRAFORM, TERRAFORM_FIXTURES / "plan-move.json", None, None), car)
    assert files.rendered_plan == TERRAFORM.read_plan(TERRAFORM_FIXTURES / "plan-move.json")


def test_a_saved_plan_file_that_is_not_the_one_the_plan_stage_checked_is_an_integrity_failure(
    tmp_path: Path,
) -> None:
    saved = tmp_path / "plan.bin"
    saved.write_bytes(b"another saved plan file")
    with pytest.raises(IntegrityError, match="is not the saved plan file the plan stage checked"):
        read_apply_job_files(
            ApplyJobPaths(TERRAFORM, TERRAFORM_FIXTURES / "plan-create.json", saved, None), CAR_OF_A_LATER_APPLY_JOB
        )


def test_the_saved_plan_file_the_plan_stage_checked_is_accepted(recorded: Path, tmp_path: Path) -> None:
    saved = tmp_path / "plan.bin"
    saved.write_bytes(b"the saved plan file")
    digest = "sha256:" + sha256_of(saved)
    car = _with_plan(
        load_record(recorded / "units" / "root").car, artifact_digest=digest, artifact_digest_source="saved_plan"
    )
    assert (
        read_apply_job_files(
            ApplyJobPaths(TERRAFORM, TERRAFORM_FIXTURES / "plan-create.json", saved, None), car
        ).saved_plan_digest
        == digest
    )


def test_details_held_to_a_record_with_no_plan_stage_are_an_integrity_failure() -> None:
    stages = {stage: value for stage, value in CAR_OF_A_LATER_APPLY_JOB.stages.items() if stage is not Stage.PLAN}
    car = CAR_OF_A_LATER_APPLY_JOB.model_copy(update={"stages": stages})
    with pytest.raises(IntegrityError, match="has no plan stage"):
        check_served_apply_job(DETAILS, GIVEN, car, SERVED)


def test_a_later_apply_job_that_gave_no_re_plan_is_a_usage_error() -> None:
    with pytest.raises(UsageError, match="Add --replan"):
        check_served_apply_job(DETAILS, ONE_JOB_GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)


def test_a_job_that_plans_and_applies_may_give_a_re_plan() -> None:
    one_job = _details(flow="plan_and_apply_in_one_job", received_plan_file_digest=None, rendered_plan=None)
    check_served_apply_job(one_job, GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)


def test_a_re_plan_is_taken_whatever_the_details_when_the_server_could_not_supply_them() -> None:
    check_served_apply_job(NOT_SUPPLIED, GIVEN, CAR_OF_A_LATER_APPLY_JOB, SERVED)
