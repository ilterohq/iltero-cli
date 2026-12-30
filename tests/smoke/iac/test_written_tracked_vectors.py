"""The CLI's writer reproduces, byte for byte, the contract's sample records of the plan stage of a tracked run.

Each run is one the server opened, against the CLI's own stand-in for the server. The stand-in serves run settings
pinned to a bundle of the five starter assertions the sample local run evaluates, signed by a development key the
same way every time, and the exceptions a sample needs. The commit, the project tree and the clocks are fixed at what
the record names, so the writer writes the same record every time.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.vectors.paths import VECTORS

from iltero.assurance.iac.run import plan_stage, post_deploy_stage, post_verify_stage, pre_deploy_stage
from iltero.assurance.run import attribution
from tests.conftest import CONDITION_STORAGE_ENCRYPTED, SHIPPED_STORAGE_ENCRYPTED, TERRAFORM_FIXTURES
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.tracked_vectors import (
    COMMIT,
    TREE,
    approval_of,
    commit_review,
    deployment_review_of,
    starter_sources,
    tracked_terms,
    trust_the_vector_keys,
    vector_bundle,
)
from tests.unit.cloud.conftest import JOB_ID, json_response
from tests.unit.commands.iac.test_iac_check_post_verify import (
    AFTER_THE_READINGS,
    BEFORE_THE_APPLY,
    RIGHT_AFTER_THE_APPLY,
)
from tests.unit.commands.iac.test_iac_check_tracked import POST_DEPLOY, Tracked
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
# The starter assertions the sample local run evaluates, which the served bundle holds.
STARTERS = tuple(
    f"ILT.IAC.RESOURCE.AWS.{each}"
    for each in (
        "RDS.BACKUPS_KEPT_7_DAYS",
        "RDS.NOT_PUBLIC",
        "RDS.PRODUCTION_INSTANCE_CLASS",
        "S3.PUBLIC_ACCESS_BLOCKED",
    )
)
# The storage encryption check the sample's bundle holds is a project's copy that reads the plan itself.
BUNDLED_STORAGE_ENCRYPTED = CONDITION_STORAGE_ENCRYPTED.read_text(encoding="utf-8")
# The order in which the sample lists the starters. Its exceptions are numbered in this order. The project's copy of
# the storage encryption check takes the place of the shipped one.
_SAMPLE_ORDER = [
    f"IAC.RESOURCE.AWS.{each}"
    for each in (
        "RDS.BACKUPS_KEPT_7_DAYS",
        "RDS.NOT_PUBLIC",
        "RDS.PRODUCTION_INSTANCE_CLASS",
        "RDS.STORAGE_ENCRYPTED",
        "S3.PUBLIC_ACCESS_BLOCKED",
    )
]
# The resource each starter checks in each plan.
PLAN_CREATE_RESOURCES = {"RDS": ("aws_db_instance.payments",), "S3": ("aws_s3_bucket.logs",)}
PLAN_SHAPES_RESOURCES = {"RDS": ("aws_db_instance.w", "aws_db_instance.w2"), "S3": ("aws_s3_bucket.b",)}


def served_exception(index: int, assertion: Any, address: str, environment: str) -> dict[str, Any]:
    """An approved exception for ``assertion`` on the resource at ``address``, in force when the plan stage runs.

    The first exception keeps the sample's tracking reference, so a record shows one; the others carry none.
    """
    template: dict[str, Any] = json.loads(
        (Path(str(VECTORS)) / "served_exceptions" / "plan.json").read_text(encoding="utf-8")
    )["spec"]["exceptions"][0]
    return template | {
        "id": f"exc_{index:04d}",
        "scope": {
            "kind": "resources",
            "assertion": {"id": assertion.id, "version": assertion.version, "digest": assertion.digest},
            "environment": environment,
            "resources": [{"scheme": "terraform_address", "scope": {"unit": "root"}, "value": address}],
        },
        "valid_from": "2026-09-01T00:00:00Z",
        "expires_at": "2026-12-01T00:00:00Z",
        "approved_at": "2026-09-10T00:00:00Z",
        "tracking_reference": template["tracking_reference"] if index == 0 else None,
    }


def write_tracked_plan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    plan: Path,
    production: bool,
    excepted: dict[str, tuple[str, ...]] | None,
    scanners: dict[str, Any] | None = None,
) -> Path:
    """Run the plan stage of a tracked run on ``plan`` and return the unit's record folder.

    ``excepted`` names, by the starter's family, the resources the served exceptions cover: one exception for each
    starter and resource. ``None`` serves no exception. ``scanners`` holds the mapping descriptor the server serves
    (``descriptor``) and the run settings that pin it and require scanners (``settings``).
    """
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    # The record names the fixed commit, which this repository does not hold, so its tree is fixed too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    trust_the_vector_keys(monkeypatch)
    # A run given scanner results holds the shipped storage encryption check, which only a scanner decides. Any other
    # run holds the project's copy that reads the plan itself.
    storage = starter_sources(SHIPPED_STORAGE_ENCRYPTED) if scanners is not None else [BUNDLED_STORAGE_ENCRYPTED]
    served = vector_bundle([*starter_sources(*STARTERS), *storage])
    job.serve(served.model_dump(mode="json", by_alias=True))
    terms = tracked_terms(served, COMMIT, stage="plan", production=production)
    if scanners is not None:
        job.mapping_descriptor = scanners["descriptor"]
        terms["run_settings"] |= scanners["settings"]
    job.serve_terms(terms)
    environment = job.terms["run_settings"]["environment_key"]
    if excepted is not None:
        job.exceptions = tuple(
            served_exception(index, assertion, address, environment)
            for index, (assertion, address) in enumerate(
                (assertion, address)
                for assertion in sorted(
                    served.assertions, key=lambda each: _SAMPLE_ORDER.index(each.id.split(".", 1)[1])
                )
                # The fifth part of a starter's id names the kind of resource it checks: RDS or S3.
                for address in excepted[assertion.id.split(".")[4]]
            )
        )
    _, output = job.tracked(stage=("--stage", "plan", "--plan", str(plan)))
    unit = tmp_path / "out" / "units" / "root"
    assert (unit / "car.json").is_file(), output
    return unit


def _reproduced(
    name: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    **run: Any,
) -> None:
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_plan(tmp_path, monkeypatch, capsys, **run), name, vector)


def test_the_writer_reproduces_the_record_of_a_tracked_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _reproduced(
        "iac/tracked_run.json",
        tmp_path,
        monkeypatch,
        capsys,
        plan=TERRAFORM_FIXTURES / "plan-create.json",
        production=True,
        excepted=None,
    )


def test_the_writer_reproduces_the_record_of_a_tracked_run_whose_every_failure_is_excepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _reproduced(
        "iac/tracked_run_every_failure_excepted.json",
        tmp_path,
        monkeypatch,
        capsys,
        plan=TERRAFORM_FIXTURES / "plan-create.json",
        production=False,
        excepted=PLAN_CREATE_RESOURCES,
    )


def test_the_writer_reproduces_the_record_of_a_tracked_run_with_every_failure_excepted_and_one_check_undecided(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _reproduced(
        "iac/tracked_run_every_failure_excepted_one_check_undecided.json",
        tmp_path,
        monkeypatch,
        capsys,
        plan=TERRAFORM_FIXTURES / "plan-shapes.json",
        production=True,
        excepted=PLAN_SHAPES_RESOURCES,
    )


# The assertions a tracked run of a deployment evaluates: one at the plan stage, the approval and commit review
# checks at pre-deploy, and the built-in checks after the deployment.
DEPLOYED_ASSERTIONS = (
    "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED",
    "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED",
    "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED",
    "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED",
    "ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT",
    "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK",
    "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES",
    "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES",
    "ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN",
    "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES",
    "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES",
    "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT",
)
# When each later stage of the deployed run observes the change.
PRE_DEPLOY_AT = "2026-09-22T00:05:00.000Z"
POST_DEPLOY_AT = "2026-09-22T00:30:00.000Z"


def write_tracked_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], *, server_reply: bool
) -> Path:
    """Run the plan, pre-deploy and post-deploy stages of a tracked run of a deployment, and return the unit's record
    folder. With ``server_reply``, the server serves an approval of the change and a reviewed commit review. Without
    them, it serves every fact as the unknown marker."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: PRE_DEPLOY_AT)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: POST_DEPLOY_AT)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(starter_sources(*DEPLOYED_ASSERTIONS))
    job.serve(served.model_dump(mode="json", by_alias=True))
    unknown_reply = job.served_reply

    def reply() -> dict[str, Any]:
        answer = unknown_reply()
        if not server_reply:
            return answer
        repository_id = job.terms["ci_identity"]["repository_id"]
        return answer | {
            "approvals": [approval_of(answer["scope"]["change_digest"]), deployment_review_of(answer["run_id"])],
            "commit_review": commit_review(COMMIT, repository_id),
            "verified_source": job.verified_source(),
        }

    monkeypatch.setattr(job, "served_reply", reply)
    outputs: dict[str, str] = {}
    for stage, argv in (
        ("plan", ("--stage", "plan", "--plan", str(POST_DEPLOY[POST_DEPLOY.index("--plan") + 1]))),
        ("pre_deploy", ("--stage", "pre_deploy", "--plan", str(POST_DEPLOY[POST_DEPLOY.index("--plan") + 1]))),
        ("post_deploy", POST_DEPLOY),
    ):
        job.serve_terms(tracked_terms(served, COMMIT, stage=stage, production=True))
        outputs[stage] = job.tracked(stage=argv)[1]
    unit = tmp_path / "out" / "units" / "root"
    recorded = set(json.loads((unit / "car.json").read_bytes())["stages"]) if (unit / "car.json").is_file() else set()
    assert recorded == set(outputs), {stage: output for stage, output in outputs.items() if stage not in recorded}
    return unit


# The one-run capture of the deployment: its saved plan file, the plan rendered from it, the re-plan made three
# minutes later, and the apply two minutes after that, with the state it left.
_SAVED = TERRAFORM_FIXTURES / "apply" / "create-saved"
_SAVED_PLAN = _SAVED / "tfplan"
_RENDERED = _SAVED.with_suffix(".plan.json")
_REPLAN = _SAVED.with_suffix(".replan.json")
_APPLY_LOG = _SAVED.with_suffix(".apply.ndjson")
_STATE = _SAVED.with_suffix(".state.json")
# The times of that run, between the capture's own: the plan stage after the saved plan (06:38:26), the server
# accepting its record, the approvals, the reply and the pre-deploy stage after the re-plan (06:41:27) and before the
# apply (06:43:27), and the post-deploy stage after it.
_LATER_PLANNED_AT = "2026-11-25T06:38:40.000Z"
_LATER_PLAN_SERVER_TIME = "2026-11-25T06:38:45Z"
_LATER_RECORD_ACCEPTED_AT = "2026-11-25T06:39:00Z"
_LATER_COMMIT_REVIEW_AT = "2026-11-25T06:38:30Z"
_LATER_APPROVED_AT = "2026-11-25T06:40:00Z"
_LATER_DEPLOYMENT_REVIEWED_AT = "2026-11-25T06:42:00Z"
_LATER_REPLY_ISSUED_AT = "2026-11-25T06:42:30Z"
_LATER_PRE_DEPLOY_AT = "2026-11-25T06:42:40.000Z"
_LATER_POST_DEPLOY_SERVER_TIME = "2026-11-25T06:44:50Z"
_LATER_POST_DEPLOY_AT = "2026-11-25T06:45:00.000Z"
_SERVER_TIMES = {
    "plan": _LATER_PLAN_SERVER_TIME,
    "pre_deploy": _LATER_REPLY_ISSUED_AT,
    "post_deploy": _LATER_POST_DEPLOY_SERVER_TIME,
}
# Each stage's run token expires an hour after the server issued it.
_TOKEN_EXPIRES_AT = {
    "plan": "2026-11-25T07:38:45Z",
    "pre_deploy": "2026-11-25T07:42:30Z",
    "post_deploy": "2026-11-25T07:44:50Z",
}


def write_tracked_deployment_applied_in_a_later_job(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Path:
    """Run a tracked run of a deployment whose saved plan file a later job applies: the plan stage with the saved plan
    file, the pre-deploy stage of the apply job with the plan it rendered and its re-plan, then the post-deploy stage.
    The server serves real details of the apply job, an approval of the change, a deployment review of the job and a
    commit review, at the times above. Return the unit's record folder."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    # After the stand-in job, which sets the plan stage's clock of its own.
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: _LATER_PLANNED_AT)
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: _LATER_PRE_DEPLOY_AT)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: _LATER_POST_DEPLOY_AT)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(starter_sources(*DEPLOYED_ASSERTIONS))
    job.serve(served.model_dump(mode="json", by_alias=True))
    unknown_reply = job.served_reply
    reply_route = ("POST", "/v1/assurance/replies")

    def reply(request: Any) -> Any:
        answer = unknown_reply()
        if answer["stage"] != "pre_deploy":
            return json_response(200, answer)
        asked = json.loads(request.content)
        plan = job.record().change.plan
        identity = job.terms["ci_identity"]
        apply_job = {
            "accepted_plan_stage_record": {
                "run_id": job.terms["run_id"],
                "change_digest": answer["scope"]["change_digest"],
                "plan_digest": plan.digest,
                "artifact_digest": plan.artifact_digest,
            },
            "apply_job": {
                "ci_run_id": identity["ci_run_id"],
                "ci_run_attempt": int(identity["ci_run_attempt"]),
                "ci_job_id": JOB_ID,
            },
            "approval_requirement": {"policy_version": "4", "required": True, "source": "environment_policy"},
            "reply_issued_at": _LATER_REPLY_ISSUED_AT,
            "flow": "apply_in_a_later_job",
            "pinned_plan_digest": plan.digest,
            "plan_age_limit": {"policy_version": "4", "seconds": 604800, "source": "environment_policy"},
            "plan_stage_record_accepted_at": _LATER_RECORD_ACCEPTED_AT,
            "received_plan_file_digest": asked["saved_plan_file_digest"],
            "rendered_plan": asked["rendered_plan"],
        }
        approval = approval_of(answer["scope"]["change_digest"], timestamp=_LATER_APPROVED_AT)
        review = deployment_review_of(job.terms["run_id"], timestamp=_LATER_DEPLOYMENT_REVIEWED_AT)
        review["bound_to"] = apply_job["apply_job"]
        reviewed = commit_review(COMMIT, identity["repository_id"]) | {"decided_at": _LATER_COMMIT_REVIEW_AT}
        return json_response(
            200,
            answer
            | {
                "issued_at": _LATER_REPLY_ISSUED_AT,
                "approvals": [approval, review],
                "apply_job_details": apply_job,
                "commit_review": reviewed,
                "verified_source": job.verified_source(),
            },
        )

    outputs: dict[str, str] = {}
    for stage, argv in (
        ("plan", ("--stage", "plan", "--plan", str(_RENDERED), "--saved-plan", str(_SAVED_PLAN))),
        (
            "pre_deploy",
            (
                "--stage",
                "pre_deploy",
                "--plan",
                str(_RENDERED),
                "--saved-plan",
                str(_SAVED_PLAN),
                "--replan",
                str(_REPLAN),
            ),
        ),
        (
            "post_deploy",
            (
                "--stage",
                "post_deploy",
                "--plan",
                str(_RENDERED),
                "--saved-plan",
                str(_SAVED_PLAN),
                "--apply-log",
                str(_APPLY_LOG),
                "--state",
                str(_STATE),
            ),
        ),
    ):
        terms = tracked_terms(served, COMMIT, stage=stage, production=True)
        terms["server_time"] = _SERVER_TIMES[stage]
        terms["expires_at"] = _TOKEN_EXPIRES_AT[stage]
        job.serve_terms(terms)
        job.server.routes[reply_route] = reply
        outputs[stage] = job.tracked(stage=argv)[1]
    unit = tmp_path / "out" / "units" / "root"
    recorded = set(json.loads((unit / "car.json").read_bytes())["stages"]) if (unit / "car.json").is_file() else set()
    assert recorded == set(outputs), {stage: output for stage, output in outputs.items() if stage not in recorded}
    return unit


def test_the_writer_reproduces_the_record_of_a_tracked_run_of_a_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A deployment whose saved plan file a later job applies, with every fact about the apply job the server serves."""
    name = "iac/tracked_run_deployed.json"
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_deployment_applied_in_a_later_job(tmp_path, monkeypatch, capsys), name, vector)


def test_the_writer_reproduces_the_record_of_a_tracked_run_of_a_deployment_without_server_reply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "iac/tracked_run_deployed_without_server_reply.json"
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_deployment(tmp_path, monkeypatch, capsys, server_reply=False), name, vector)


# The readings after the apply, read for a deployment of refresh/verified.plan.json: nothing changed between them.
_REFRESH = TERRAFORM_FIXTURES / "refresh"


def write_tracked_post_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Path:
    """Run a tracked run through post-verify, with every server fact the unknown marker, and return the unit's record
    folder. Each reading and the post-verify identities are named by digests keyed for the run."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    # The stages run at the times the readings' apply allows: the plan and pre-deploy stages before it, the later
    # stages after it.
    monkeypatch.setattr(plan_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(pre_deploy_stage, "now_rfc3339_milliseconds", lambda: BEFORE_THE_APPLY)
    monkeypatch.setattr(post_deploy_stage, "now_rfc3339_milliseconds", lambda: RIGHT_AFTER_THE_APPLY)
    monkeypatch.setattr(post_verify_stage, "now_rfc3339_milliseconds", lambda: AFTER_THE_READINGS)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    job = Tracked(tmp_path, monkeypatch, capsys, evaluator=True)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(starter_sources(*DEPLOYED_ASSERTIONS))
    job.serve(served.model_dump(mode="json", by_alias=True))
    applied = (
        "--stage",
        "post_deploy",
        "--plan",
        str(_REFRESH / "verified.plan.json"),
        "--apply-log",
        str(_REFRESH / "verified.apply.ndjson"),
        "--state",
        str(_REFRESH / "verified.state.json"),
    )
    readings = ("--refresh-plan", str(_REFRESH / "verified.refresh-1.json"))
    readings += ("--refresh-plan", str(_REFRESH / "verified.refresh-2.json"))
    outputs: dict[str, str] = {}
    for stage, argv in (
        ("plan", ("--stage", "plan", "--plan", str(_REFRESH / "verified.plan.json"))),
        ("pre_deploy", ("--stage", "pre_deploy", "--plan", str(_REFRESH / "verified.plan.json"))),
        ("post_deploy", applied),
        ("post_verify", ("--stage", "post_verify", *readings)),
    ):
        job.serve_terms(tracked_terms(served, COMMIT, stage=stage, production=True))
        outputs[stage] = job.tracked(stage=argv)[1]
    unit = tmp_path / "out" / "units" / "root"
    recorded = set(json.loads((unit / "car.json").read_bytes())["stages"]) if (unit / "car.json").is_file() else set()
    assert recorded == set(outputs), {stage: output for stage, output in outputs.items() if stage not in recorded}
    return unit


def test_the_writer_reproduces_the_record_of_a_tracked_run_read_back_after_the_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    name = "iac/tracked_run_post_verify.json"
    vector = sample_record(name)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_post_verify(tmp_path, monkeypatch, capsys), name, vector)
