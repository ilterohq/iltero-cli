"""``iltero iac check --stage pre_deploy`` end to end in a tracked run, with the real pinned evaluator.

By default the server here supplies every approval and exception as
unknown. A check that needs one comes out ``unknown``, never ``fail``, and
the stage exits 3. The server sends no details of the job that applies the
change either, so its built-in checks come out ``unknown`` too. Run
settings in advisory mode never waive those, so an advisory stage exits 3 as
well. The record still verifies, and a post-deploy stage can follow.

Other tests have the server send real details of the apply job, for a run
that plans and applies in one job and for a run that applies in a later job.
"""

from __future__ import annotations

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.change_types import IAC_CHANGE
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.evidence_status import NO_RESOURCE_REASON

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.iac.run import plan_stage, pre_deploy_stage
from iltero.core.exit_codes import ExitCode
from iltero.core.fs import sha256_of
from tests.conftest import TERRAFORM_FIXTURES
from tests.signing_keys_helper import signing_keys_source
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.tracked_vectors import approval_of, commit_review, deployment_review_of
from tests.unit.cloud.conftest import DEPLOY_WORKFLOW, JOB_ID, STACK_REPOSITORY, allowed_on_main, json_response
from tests.unit.commands.iac.test_iac_check_tracked import Tracked

pytestmark = requires_opa
APPLY = TERRAFORM_FIXTURES / "apply"
# The plan a later apply job made again before it applies: the same actions on the same resources as the checked one.
REPLANNED = APPLY / "create.replan.json"
# The environment allows the deploy workflow, so the pipeline definition check turns on the job's verified source.
ALLOWS_THE_DEPLOY_WORKFLOW = {"allowed_pipeline_definitions": [allowed_on_main(STACK_REPOSITORY, DEPLOY_WORKFLOW)]}
Run = Callable[..., int]
# The rendered plan a pre-deploy stage is always given: the plan the plan stage checked.
PLAN_OF_THE_PLAN_STAGE = ("--plan", str(APPLY / "create.plan.json"))


@pytest.fixture
def job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    """A CI job of a linked project, whose server serves every fact as unknown."""
    if OVERRIDE:  # the root fixtures clear it; the command reads it as a setting
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    tracked = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    tracked.follow_requests(**ALLOWS_THE_DEPLOY_WORKFLOW)
    # The plan stage of a run the server opens sends its record, and the server keeps it.
    tracked.accept_uploads()
    return tracked


@pytest.fixture
def run(job: Tracked, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Run:
    def _run(*argv: str) -> int:
        environment = ("--environment", "production") if argv[:2] == ("iac", "check") else ()
        monkeypatch.setattr(sys, "argv", ["iltero", "--scratch-dir", str(job.tmp_path / "state"), *argv, *environment])
        code = cli._run()
        capsys.readouterr()
        return code

    return _run


# The built-in checks of the apply job, which the contract enforces in advisory mode too.
APPLY_JOB_CHECKS = sorted(IAC_CHANGE.enforced_in_advisory_mode)
REPLAN_CHECK = "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES"


def _planned(run: Run, out: Path) -> None:
    code = run(
        "iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), "--out", str(out), "--upload"
    )
    assert code != ExitCode.USAGE_ERROR and (out / "units" / "root" / "car.json").is_file()


def _pre_deploy_events(out: Path) -> dict[str, tuple[str, str | None]]:
    car: dict[str, Any] = json.loads((out / "units" / "root" / "car.json").read_bytes())
    return {
        e["assertion"]["id"]: (e["evaluation"]["status"], e["evaluation"]["status_reason"])
        for e in car["events"]
        if e["evaluation"]["stage"] == "pre_deploy"
    }


def test_without_a_server_an_approval_is_unknown_and_the_stage_is_indeterminate(run: Run, tmp_path: Path) -> None:
    out = tmp_path / "out"
    _planned(run, out)
    assert (
        run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out))
        == ExitCode.INDETERMINATE
    )
    assert _pre_deploy_events(out) == {
        "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED": ("unknown", "not_supplied_by_the_server"),
        # The server served the commit review as unknown, so who wrote the change is unknown too.
        "ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED": ("unknown", "not_supplied_by_the_server"),
        # The server served the commit review as unknown.
        "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED": ("unknown", "not_supplied_by_the_server"),
        # The server served the job's verified source as unknown.
        "ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE": (
            "unknown",
            "not_supplied_by_the_server",
        ),
        # The applied plan touches none of the resource types that make a change sensitive.
        "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED": ("not_applicable", "when_guard_excluded"),
        # The server sends no details of the apply job, so its built-in checks cannot be decided.
        **dict.fromkeys(APPLY_JOB_CHECKS, ("unknown", "not_supplied_by_the_server")),
    }
    assert not verify_record(
        load_record(out / "units" / "root"),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).problems
    assert run("record", "verify", str(out / "units" / "root")) == ExitCode.OK


def test_inputs_that_name_another_change_than_the_run_fixed_stop_the_stage(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The run fixes another change than the inputs name, and the server's reply agree with the run."""
    out = tmp_path / "out"
    _planned(run, out)
    other = "sha256:" + "d" * 64
    fixed = pre_deploy_stage.fix_change

    def other_change(*args: Any) -> dict[str, Any]:
        record = fixed(*args)
        units = {name: {**entry, "change_digest": other} for name, entry in record["units"].items()}
        return {**record, "units": units}

    served = job.server.routes[("POST", "/v1/assurance/replies")]

    def reply_for_the_other_change(request: httpx.Request) -> httpx.Response:
        reply = json.loads(served(request).read())
        return json_response(200, reply | {"scope": reply["scope"] | {"change_digest": other}})

    job.server.routes[("POST", "/v1/assurance/replies")] = reply_for_the_other_change
    monkeypatch.setattr(pre_deploy_stage, "fix_change", other_change)
    assert (
        run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out))
        == ExitCode.EVALUATOR_ERROR
    )


def test_advisory_run_settings_never_waive_an_apply_job_check_that_is_undecided(
    job: Tracked, run: Run, tmp_path: Path
) -> None:
    """The contract enforces the apply job's checks in advisory mode too. When they are undecided, the step fails."""
    job.follow_requests(
        **ALLOWS_THE_DEPLOY_WORKFLOW,
        policy={"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True},
    )
    out = tmp_path / "out"
    _planned(run, out)
    assert (
        run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out))
        == ExitCode.INDETERMINATE
    )
    summary = json.loads((out / "units" / "root" / "pre_deploy" / "summary.json").read_bytes())
    # The record keeps the undecided verdict, and the advisory run does not waive it.
    assert (summary["enforcement_mode"], summary["verdict"]["value"]) == ("advisory", "undecided")
    assert (summary["outcome"], summary["exit_code"]) == ("undecided", ExitCode.INDETERMINATE)


def test_a_record_with_all_three_stages_is_complete_and_verifies(job: Tracked, run: Run, tmp_path: Path) -> None:
    """The run settings leave post-verify out, so the plan, pre-deploy and post-deploy stages complete the record."""
    job.follow_requests(**ALLOWS_THE_DEPLOY_WORKFLOW, expected_stages=["plan", "pre_deploy", "post_deploy"])
    out = tmp_path / "out"
    _planned(run, out)
    run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out))
    files = ("--apply-log", str(APPLY / "create.apply.ndjson"), "--state", str(APPLY / "create.state.json"))
    code = run(
        "iac", "check", "--stage", "post_deploy", "--plan", str(APPLY / "create.plan.json"), *files, "--out", str(out)
    )
    assert code == ExitCode.OK
    record = load_record(out / "units" / "root")
    assert (
        record.car.all_expected_stages_reported
        and not verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    )
    # The plan stage's assertion has no subject in this plan. It counts as made, so the record's evidence has that
    # gap, and the undecided approval decides the verdict.
    assert NO_RESOURCE_REASON in {gap.reason for gap in record.car.evidence_status.reasons}
    assert (record.car.verdict.value, record.car.verdict.stage) == ("undecided", Stage.PRE_DEPLOY)


# The times of a run whose server sends real details of the apply job. The plan stage is timed before the server
# accepts its record, and the approvals fall between that and the time the server issues its reply.
PLANNED_AT = "2026-09-16T18:30:00.000Z"
RECORD_ACCEPTED_AT = "2026-09-16T18:31:00Z"
REPLY_ISSUED_AT = "2026-09-22T00:04:59Z"
# By the runner's clock, after the apply job's re-plan (``apply/create.replan.json``) was made.
PRE_DEPLOY_AT = "2026-11-24T18:00:00.000Z"
ONE_JOB = "plan_and_apply_in_one_job"
LATER_JOB = "apply_in_a_later_job"
REPLY_ROUTE = ("POST", "/v1/assurance/replies")
# The apply job's checks that have nothing to decide in a run that plans and applies in one job.
ONE_JOB_NOT_APPLICABLE = (
    "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK",
    "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES",
    "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES",
    REPLAN_CHECK,
)


def _serve_apply_job_details(
    job: Tracked,
    monkeypatch: pytest.MonkeyPatch,
    flow: str,
    echo: Any = "as sent",
    *,
    reviewed: bool = True,
    rendered_echo: Any = "as sent",
) -> list[dict[str, Any]]:
    """Have the server send the apply job's details of ``flow`` for this run, its record and this job, with
    approvals that hold for them. ``echo`` replaces the saved plan file digest the server says it received, and
    ``rendered_echo`` the rendered plan the server says the job reported. With ``reviewed``, the server also sends a
    commit review that found every commit reviewed. Otherwise it keeps the commit review as unknown. Return the list
    that collects the details of each apply job the server sends."""
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: PLANNED_AT)
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: PRE_DEPLOY_AT)
    served = job.server.routes[REPLY_ROUTE]
    sent_reply: list[dict[str, Any]] = []

    def with_apply_job(request: httpx.Request) -> httpx.Response:
        reply = json.loads(served(request).read())
        if reply["stage"] != "pre_deploy":
            return json_response(200, reply)
        plan = job.record().change.plan
        identity = job.terms["ci_identity"]
        asked = json.loads(request.content)
        sent, reported = asked["saved_plan_file_digest"], asked["rendered_plan"]
        received = None if flow == ONE_JOB else sent if sent is not None else {"outcome": "not_sent"}
        rendered = None if flow == ONE_JOB else reported if reported is not None else {"outcome": "not_sent"}
        apply_job = {
            "accepted_plan_stage_record": {
                "run_id": job.terms["run_id"],
                "change_digest": reply["scope"]["change_digest"],
                "plan_digest": plan.digest,
                "artifact_digest": plan.artifact_digest,
            },
            "apply_job": {
                "ci_run_id": identity["ci_run_id"],
                "ci_run_attempt": int(identity["ci_run_attempt"]),
                "ci_job_id": JOB_ID,
            },
            "approval_requirement": {"policy_version": "4", "required": True, "source": "environment_policy"},
            "reply_issued_at": REPLY_ISSUED_AT,
            "flow": flow,
            "pinned_plan_digest": plan.digest,
            "plan_age_limit": {"policy_version": "4", "seconds": 604800, "source": "environment_policy"},
            "plan_stage_record_accepted_at": RECORD_ACCEPTED_AT,
            "received_plan_file_digest": received if echo == "as sent" else echo,
            "rendered_plan": rendered if rendered_echo == "as sent" else rendered_echo,
        }
        review = deployment_review_of(job.terms["run_id"])
        review["bound_to"] = apply_job["apply_job"]
        approvals = [approval_of(reply["scope"]["change_digest"]), review]
        if not reviewed:
            # With no commit review, the server cannot say that an approver is not an author of the change.
            approvals = [approval | {"authorship": "could_not_tell"} for approval in approvals]
        sent_reply.append(apply_job)
        served_reply = {
            "issued_at": REPLY_ISSUED_AT,
            "approvals": approvals,
            "apply_job_details": apply_job,
            "verified_source": job.verified_source(),
        }
        if reviewed:
            served_reply["commit_review"] = commit_review(identity["commit"], identity["repository_id"])
        return json_response(200, reply | served_reply)

    job.server.routes[REPLY_ROUTE] = with_apply_job
    return sent_reply


def _saved_plan(tmp_path: Path) -> Path:
    saved = tmp_path / "tfplan"
    saved.write_bytes(b"the saved plan file the later job applies")
    return saved


def _later_job_files(saved: Path) -> tuple[str, ...]:
    """The rendered plan and the saved plan file a later apply job gives its pre-deploy stage."""
    return ("--plan", str(APPLY / "create.plan.json"), "--saved-plan", str(saved))


def _planned_with(run: Run, out: Path, *extra: str) -> None:
    code = run("iac", "check", "--stage", "plan", "--plan", str(APPLY / "create.plan.json"), *extra, "--out", str(out))
    assert code == ExitCode.OK and (out / "units" / "root" / "car.json").is_file()


def _snapshot(out: Path) -> dict[str, bytes]:
    return {str(path.relative_to(out)): path.read_bytes() for path in sorted(out.rglob("*")) if path.is_file()}


@pytest.mark.parametrize("flow", [ONE_JOB, LATER_JOB])
def test_the_record_keeps_the_server_s_reply_about_the_apply_job_and_takes_the_server_s_time(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flow: str
) -> None:
    """With reply that hold for the run, the apply job's built-in checks pass, or have nothing to decide in a run that
    plans and applies in one job. The server also found every commit reviewed, so the stage passes."""
    sent = _serve_apply_job_details(job, monkeypatch, flow)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    later = (*_later_job_files(saved), "--replan", str(REPLANNED)) if flow == LATER_JOB else PLAN_OF_THE_PLAN_STAGE
    _planned_with(run, out, "--upload", *(("--saved-plan", str(saved)) if flow == LATER_JOB else ()))
    assert run("iac", "check", "--stage", "pre_deploy", *later, "--out", str(out)) == ExitCode.OK
    record = load_record(out / "units" / "root")
    assert not verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    pre_deploy = record.car.stages[Stage.PRE_DEPLOY]
    assert pre_deploy.apply_job_details is not None and not isinstance(pre_deploy.apply_job_details, dict)
    assert pre_deploy.apply_job_details.model_dump(mode="json") == sent[-1]  # type: ignore[union-attr]
    assert (pre_deploy.reference_time.value, pre_deploy.reference_time.source) == (REPLY_ISSUED_AT, "server")
    # The stage keeps the runner's own clock beside the server's time.
    assert pre_deploy.observed_at == PRE_DEPLOY_AT
    if flow == LATER_JOB:
        assert sent[-1]["received_plan_file_digest"] == "sha256:" + sha256_of(saved)
        # The job reports the plan it rendered by the same keyed digest as the plan the plan stage checked.
        plan = record.car.change.plan
        reported = {"digest": plan.digest, "digest_version": plan.digest_version, "tool": plan.tool}
        assert sent[-1]["rendered_plan"] == reported
    events = _pre_deploy_events(out)
    expected = dict.fromkeys(APPLY_JOB_CHECKS, "pass")
    if flow == ONE_JOB:
        # A job that plans and applies receives no saved plan file and needs no approval after the plan stage.
        expected |= dict.fromkeys(ONE_JOB_NOT_APPLICABLE, "not_applicable")
    assert {check: events[check][0] for check in APPLY_JOB_CHECKS} == expected
    assert events["ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED"][0] == "pass"


def test_advisory_run_settings_still_waive_a_failed_approval_check_and_an_undecided_check_that_are_not_the_apply_job_s(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Advisory mode enforces only the apply job's checks. When they pass, the commit review is undecided and the
    approval check fails for want of it, the advisory stage records the failed verdict and exits 0."""
    job.follow_requests(
        **ALLOWS_THE_DEPLOY_WORKFLOW,
        policy={"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True},
    )
    _serve_apply_job_details(job, monkeypatch, ONE_JOB, reviewed=False)
    out = tmp_path / "out"
    _planned_with(run, out, "--upload")
    assert run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out)) == ExitCode.OK
    events = _pre_deploy_events(out)
    undecided = {check for check, (status, _) in events.items() if status == "unknown"}
    assert undecided == {
        "ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED",
        "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED",
    }
    # Without the commit review, the server cannot say that the approvers are not authors of the change.
    assert {check for check, (status, _) in events.items() if status == "fail"} == {
        "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
    }
    assert events["ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED"] == ("unknown", "not_supplied_by_the_server")
    summary = json.loads((out / "units" / "root" / "pre_deploy" / "summary.json").read_bytes())
    assert (summary["outcome"], summary["exit_code"]) == ("checks_not_met_not_enforced", ExitCode.OK)


def test_advisory_run_settings_still_waive_an_undecided_check_that_is_not_one_of_the_apply_job_s(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Advisory mode enforces only the apply job's checks. In an environment that is not production, no approval is
    required. When the apply job's checks pass and only the commit review is undecided, the advisory stage records the
    undecided verdict and exits 0."""
    job.follow_requests(
        **ALLOWS_THE_DEPLOY_WORKFLOW,
        policy={"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": False},
    )
    _serve_apply_job_details(job, monkeypatch, ONE_JOB, reviewed=False)
    out = tmp_path / "out"
    _planned_with(run, out, "--upload")
    assert run("iac", "check", "--stage", "pre_deploy", *PLAN_OF_THE_PLAN_STAGE, "--out", str(out)) == ExitCode.OK
    events = _pre_deploy_events(out)
    assert {status for check, (status, _) in events.items() if status not in ("pass", "not_applicable")} == {"unknown"}
    assert events["ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED"] == ("unknown", "not_supplied_by_the_server")
    summary = json.loads((out / "units" / "root" / "pre_deploy" / "summary.json").read_bytes())
    assert (summary["outcome"], summary["exit_code"]) == ("undecided_not_enforced", ExitCode.OK)


def test_a_later_apply_job_that_gives_no_rendered_plan_is_a_usage_error_and_changes_nothing(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_apply_job_details(job, monkeypatch, LATER_JOB)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    before = _snapshot(out)
    assert run("iac", "check", "--stage", "pre_deploy", "--saved-plan", str(saved), "--out", str(out)) == (
        ExitCode.USAGE_ERROR
    )
    assert _snapshot(out) == before


def test_a_server_echo_of_another_saved_plan_file_is_an_integrity_failure_and_changes_nothing(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_apply_job_details(job, monkeypatch, LATER_JOB, echo="sha256:" + "b" * 64)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    before = _snapshot(out)
    rendered = (*_later_job_files(saved), "--replan", str(REPLANNED))
    assert run("iac", "check", "--stage", "pre_deploy", *rendered, "--out", str(out)) == ExitCode.INTEGRITY_FAILED
    assert _snapshot(out) == before


def test_a_server_echo_of_another_rendered_plan_is_an_integrity_failure_and_changes_nothing(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_apply_job_details(job, monkeypatch, LATER_JOB, rendered_echo={"outcome": "not_sent"})
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    before = _snapshot(out)
    rendered = (*_later_job_files(saved), "--replan", str(REPLANNED))
    assert run("iac", "check", "--stage", "pre_deploy", *rendered, "--out", str(out)) == ExitCode.INTEGRITY_FAILED
    assert _snapshot(out) == before


def _pre_deploy_with_replan(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replan: Path, *, flow: str = LATER_JOB
) -> tuple[Path, int]:
    """Plan, then run the pre-deploy stage of a later apply job that gives ``replan``. Return the out folder and the
    stage's exit code."""
    _serve_apply_job_details(job, monkeypatch, flow)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    code = run(
        "iac", "check", "--stage", "pre_deploy", *_later_job_files(saved), "--replan", str(replan), "--out", str(out)
    )
    return out, code


def test_a_re_plan_with_the_same_actions_passes_and_every_input_carries_the_record_s_re_plan_check(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, code = _pre_deploy_with_replan(job, run, tmp_path, monkeypatch, REPLANNED)
    assert code == ExitCode.OK
    record = load_record(out / "units" / "root")
    assert not verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    recorded = record.document["change"]["replan_check"]
    assert (recorded["differences_count"], recorded["replanned_at"]) == (0, "2026-11-24T17:27:27Z")
    assert _pre_deploy_events(out)[REPLAN_CHECK] == ("pass", None)
    inputs = [json.loads(path.read_bytes()) for path in (out / "units" / "root" / "pre_deploy" / "contexts").iterdir()]
    assert inputs and all(document["replan_check"] == recorded for document in inputs)
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).verification.properties.replan_resource_actions
    assert (report.state, report.reason) == ("claimed_by_record", "same_resource_actions")


def test_the_cli_never_keeps_the_re_plan(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, code = _pre_deploy_with_replan(job, run, tmp_path, monkeypatch, REPLANNED)
    assert code == ExitCode.OK
    replan = REPLANNED.read_bytes()
    kept = [path for path in (tmp_path / "out").rglob("*") if path.is_file() and path.read_bytes() == replan]
    # The pre-deploy stage keeps no plan of its own, redacted or not: every plan the record keeps is the plan stage's.
    record = load_record(out / "units" / "root")
    plans = [ref.path for ref in record.car.evidence_refs if ref.collector.tool == "terraform_plan"]
    assert plans and all("/pre_deploy/" not in path for path in plans) and len(plans) == 1
    assert not kept and not [request for request in job.server.requests if replan in request.content]


def test_a_re_plan_that_acts_otherwise_fails_the_stage(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out, code = _pre_deploy_with_replan(job, run, tmp_path, monkeypatch, APPLY / "change.plan.json")
    assert code == ExitCode.ASSERTION_FAILED
    assert _pre_deploy_events(out)[REPLAN_CHECK][0] == "fail"
    record = load_record(out / "units" / "root")
    assert not verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    report = verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).verification.properties.replan_resource_actions
    assert (report.state, report.reason) == ("failed", "resource_actions_differ")


def test_advisory_run_settings_never_waive_a_failed_re_plan_check(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    job.follow_requests(
        **ALLOWS_THE_DEPLOY_WORKFLOW,
        policy={"digest": "sha256:" + "5" * 64, "enforcement_mode": "advisory", "is_production": True},
    )
    out, code = _pre_deploy_with_replan(job, run, tmp_path, monkeypatch, APPLY / "change.plan.json")
    assert code == ExitCode.ASSERTION_FAILED
    assert _pre_deploy_events(out)[REPLAN_CHECK][0] == "fail"


def test_the_evaluated_plan_given_again_as_the_re_plan_is_refused_and_changes_nothing(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_apply_job_details(job, monkeypatch, LATER_JOB)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    before = _snapshot(out)
    again = ("--replan", str(APPLY / "create.plan.json"))
    assert run("iac", "check", "--stage", "pre_deploy", *_later_job_files(saved), *again, "--out", str(out)) == (
        ExitCode.INVALID_INPUT
    )
    assert _snapshot(out) == before


def test_a_later_apply_job_that_gives_no_re_plan_is_a_usage_error_and_changes_nothing(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _serve_apply_job_details(job, monkeypatch, LATER_JOB)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    before = _snapshot(out)
    assert run("iac", "check", "--stage", "pre_deploy", *_later_job_files(saved), "--out", str(out)) == (
        ExitCode.USAGE_ERROR
    )
    assert _snapshot(out) == before


def test_a_job_that_plans_and_applies_sets_a_re_plan_aside_and_records_none(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pipeline may always give a re-plan. A run that plans and applies in one job has none to compare."""
    _serve_apply_job_details(job, monkeypatch, ONE_JOB)
    out = tmp_path / "out"
    _planned_with(run, out, "--upload")
    replan = ("--plan", str(APPLY / "create.plan.json"), "--replan", str(REPLANNED))
    assert run("iac", "check", "--stage", "pre_deploy", *replan, "--out", str(out)) == ExitCode.OK
    record = load_record(out / "units" / "root")
    assert (
        record.document["change"]["replan_check"] is None
        and not verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
    )
    assert _pre_deploy_events(out)[REPLAN_CHECK][0] == "not_applicable"


def test_a_re_plan_is_recorded_when_the_server_could_not_supply_its_reply_and_the_check_stays_unknown(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: PRE_DEPLOY_AT)
    out = tmp_path / "out"
    saved = _saved_plan(tmp_path)
    _planned_with(run, out, "--upload", "--saved-plan", str(saved))
    given = (*_later_job_files(saved), "--replan", str(REPLANNED))
    assert run("iac", "check", "--stage", "pre_deploy", *given, "--out", str(out)) == ExitCode.INDETERMINATE
    record = load_record(out / "units" / "root")
    assert record.document["change"]["replan_check"]["differences_count"] == 0
    assert _pre_deploy_events(out)[REPLAN_CHECK] == ("unknown", "not_supplied_by_the_server")
    assert not verify_record(
        record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems


def test_an_apply_that_started_before_the_re_plan_is_refused_at_post_deploy(
    job: Tracked, run: Run, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The sample apply ran in 2026-09, before the re-plan of 2026-11-24 the pre-deploy stage recorded."""
    out, code = _pre_deploy_with_replan(job, run, tmp_path, monkeypatch, REPLANNED)
    assert code == ExitCode.OK
    applied = ("--plan", str(APPLY / "create.plan.json"), "--apply-log", str(APPLY / "create.apply.ndjson"))
    applied += ("--state", str(APPLY / "create.state.json"), "--saved-plan", str(_saved_plan(tmp_path)))
    car = (out / "units" / "root" / "car.json").read_bytes()
    assert run("iac", "check", "--stage", "post_deploy", *applied, "--out", str(out)) == ExitCode.INVALID_INPUT
    assert (out / "units" / "root" / "car.json").read_bytes() == car
    refused = sorted((out / "units" / "root" / "refused-attempts").glob("post-deploy-refused-*.json"))
    assert [json.loads(path.read_bytes())["check"]["id"] for path in refused] == ["replan_after_apply"]
