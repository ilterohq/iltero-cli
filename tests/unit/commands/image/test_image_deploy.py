"""``iltero image check`` at the pre_deploy, post_deploy and post-verify stages, without an evaluator.

These tests check a deployment in a project that is not linked to a server, as a local check. The image
deploy run the server opens is tested in ``test_image_deploy_tracked``. The record starts at the pre-deploy stage,
takes the image the pipeline reports it deployed, then the reading of the workload from the files the pipeline gave,
and verifies at each step. The files are real captures from a cluster.
"""

from __future__ import annotations

import dataclasses
import json
import sys
from collections.abc import Callable
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.commit_review import CommitReview
from iltero_schemas.models.common.server_held_parts import Approval
from iltero_schemas.models.image.deploy import AcceptedBuild
from pydantic import TypeAdapter

from iltero import cli
from iltero.assurance.car import stage_inputs as stage_inputs_module
from iltero.assurance.car.loaded_record import Record, load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.stage_inputs import stage_inputs
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image.deploy.context import image_change
from iltero.assurance.image.deploy.report import NO_GIVEN
from iltero.assurance.image.deploy.run import common, pre_deploy
from iltero.assurance.run.layout import OutLayout
from iltero.assurance.run.record import fix_image_change
from iltero.assurance.server_reply import NOT_SUPPLIED
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.conftest import KUBERNETES_FIXTURES, git_project
from tests.signing_keys_helper import signing_keys_source
from tests.unit.assurance.image.deploy.adapters.kubernetes.test_reader import CLUSTER_ID, ROLLED_OUT_DIGEST

IMAGE = f"docker.io/library/nginx@{ROLLED_OUT_DIGEST}"
# The repository, change and run an input names, for the tests that build one change part alone.
REPOSITORY = "docker.io/library/nginx"
CHANGE_DIGEST = "sha256:" + "c" * 64
RUN_ID = "5bf57ba1-8f41-579c-b2db-9143ae2d60dc"
Check = Callable[..., tuple[int, str]]


def reading(capture: str) -> tuple[str, ...]:
    """The post-verify options that give the files of one capture."""
    folder = KUBERNETES_FIXTURES / capture
    options = [
        "--cluster-id",
        CLUSTER_ID,
        "--workload-before-pods-listing",
        str(folder / "workload-before-pods-listing.json"),
        "--workload-after-pods-listing",
        str(folder / "workload-after-pods-listing.json"),
        "--pods",
        str(folder / "pods.json"),
    ]
    if (folder / "pod-owners.json").exists():
        options += ["--pod-owners", str(folder / "pod-owners.json")]
    return tuple(options)


@pytest.fixture
def check(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Check:
    """Run the real entry point, ``image check --stage STAGE``, in an unlinked project, into ``tmp_path/out``."""
    project = git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(common, "resolve_opa", lambda override: None)

    def _check(stage: str, *extra: str) -> tuple[int, str]:
        argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", stage]
        monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), *extra])
        code = cli._run()
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    return _check


def unit_dir(tmp_path: Path) -> Path:
    return tmp_path / "out" / "units" / "root"


def record_of(tmp_path: Path) -> CAR:
    return CAR.model_validate_json((unit_dir(tmp_path) / "car.json").read_bytes())


def deployed(check: Check, capture: str = "deployment-rolled-out") -> list[int]:
    """Run the three stages over one capture; return each stage's exit code."""
    return [
        check("pre_deploy", "--image", IMAGE)[0],
        check("post_deploy", "--image", IMAGE)[0],
        check("post_verify", *reading(capture))[0],
    ]


def test_the_three_stages_write_one_record_that_verifies(tmp_path: Path, check: Check) -> None:
    codes = deployed(check)
    assert ExitCode.OK not in codes[:1], codes
    car = record_of(tmp_path)
    deploy = car.change
    assert isinstance(deploy, ImageDeploy)
    assert (deploy.image.digest, deploy.build) == (ROLLED_OUT_DIGEST, None)
    assert deploy.deployment is not None and deploy.deployment.digest == ROLLED_OUT_DIGEST
    assert deploy.drift_check is not None and deploy.drift_check.workload.cluster_id == CLUSTER_ID
    assert list(car.stages) == ["post_deploy", "post_verify", "pre_deploy"]
    assert car.run.opened_by == "local"
    assert (
        verify_record(
            load_record(unit_dir(tmp_path)),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )
    kinds = (car.stages[Stage.POST_DEPLOY].redaction.input.kind, car.stages[Stage.POST_VERIFY].redaction.input.kind)
    assert kinds == ("deployment", "drift_check")


def test_a_local_pre_deploy_stage_keeps_no_exceptions_states_no_scan_settings_and_uses_the_runner_s_clock(
    tmp_path: Path, check: Check
) -> None:
    check("pre_deploy", "--image", IMAGE)
    car = record_of(tmp_path)
    stage = car.stages[Stage.PRE_DEPLOY]
    assert isinstance(car.change, ImageDeploy) and car.change.vulnerability_scan_settings is None
    assert (stage.served_exceptions, stage.reference_time.source) == (None, "runner_clock")
    assert stage.reference_time.value == stage.observed_at


@pytest.mark.parametrize("capture", ["stateful-set-rolled-out", "daemon-set-rolled-out", "deployment-rolling"])
def test_every_workload_kind_s_reading_is_recorded(tmp_path: Path, check: Check, capture: str) -> None:
    deployed(check, capture)
    deploy = record_of(tmp_path).change
    assert isinstance(deploy, ImageDeploy) and deploy.drift_check is not None
    assert (
        verify_record(
            load_record(unit_dir(tmp_path)),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_the_record_keeps_the_files_as_redacted_and_names_the_files_as_given(tmp_path: Path, check: Check) -> None:
    deployed(check)
    car = record_of(tmp_path)
    kept = {ref.ref_id: ref for ref in car.evidence_refs if ref.ref_id.startswith("post_verify/") and ref.source}
    assert set(kept) == {
        "post_verify/workload-before-pods-listing.json",
        "post_verify/workload-after-pods-listing.json",
        "post_verify/pods.json",
        "post_verify/pod-owners.json",
    }
    pods = kept["post_verify/pods.json"]
    assert pods.redaction_policy is not None and pods.source is not None
    assert pods.source is not None and pods.source.digest != pods.digest
    stored = json.loads((tmp_path / "out" / pods.path).read_bytes())
    assert stored["items"][0]["spec"]["containers"][0]["env"]["__redacted"] is True


def test_verify_finds_a_reading_the_kept_files_do_not_show(tmp_path: Path, check: Check) -> None:
    deployed(check)
    car_file = unit_dir(tmp_path) / "car.json"
    document: dict[str, Any] = json.loads(car_file.read_bytes())
    before = digest_of(document["change"]["drift_check"])
    document["change"]["drift_check"]["pods_resource_version"] = "1"
    # Whoever edits the record also repairs the digest the post-verify stage counts the reading by.
    text = json.dumps(document).replace(before, digest_of(document["change"]["drift_check"]))
    car_file.write_text(text)
    problems = verify_record(
        load_record(unit_dir(tmp_path)),
        signing_keys_source(),
        None,
        cited_files_hold=True,
        compare_with=NO_RECORDS_TO_COMPARE,
    ).problems
    assert ("change.drift_check", "is not the reading the kept files show") in {
        (problem.where, problem.message) for problem in problems
    }


def test_record_report_describes_the_deployment(tmp_path: Path, check: Check, monkeypatch: pytest.MonkeyPatch) -> None:
    deployed(check)
    report_dir = tmp_path / "report"
    argv = ["iltero", "record", "report", str(unit_dir(tmp_path)), "--format", "markdown", "--out", str(report_dir)]
    monkeypatch.setattr(sys, "argv", argv)
    cli._run()
    text = (report_dir / "record-report.md").read_text(encoding="utf-8")
    assert "checked at pre-deploy for environment production" in text and "The rollout was finished" in text
    assert "Deployed image is the checked image" in text and "Applied plan" not in text
    assert "does not show when the pipeline read the cluster" in text
    # A local run names no digest of a workload file as the pipeline gave it, and says so.
    assert "| `Not recorded` |" in text and NO_GIVEN in " ".join(text.split()) and "`None`" not in text


def test_a_later_stage_without_the_record_says_to_run_the_pre_deploy_stage(check: Check) -> None:
    code, output = check("post_deploy", "--image", IMAGE)
    assert code == ExitCode.INVALID_INPUT and "Run the pre-deploy stage first" in output


def test_a_second_pre_deploy_stage_for_the_unit_is_refused(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    code, output = check("pre_deploy", "--image", IMAGE)
    assert code == ExitCode.INVALID_INPUT and "already has a record" in output


def test_a_deployment_names_its_image_without_a_tag(check: Check) -> None:
    code, output = check("pre_deploy", "--image", f"docker.io/library/nginx:1.27@{ROLLED_OUT_DIGEST}")
    assert code == ExitCode.USAGE_ERROR and "without a tag" in output


@pytest.mark.parametrize(
    ("stage", "option"),
    [
        ("pre_deploy", ("--attestation", "a.json")),
        ("post_deploy", ("--upload",)),
        ("pre_deploy", ("--cluster-id", CLUSTER_ID)),
        ("post_verify", ("--image", IMAGE)),
        ("post_deploy", ("--advisory",)),
    ],
)
def test_an_option_the_stage_does_not_take_is_refused(check: Check, stage: str, option: tuple[str, ...]) -> None:
    code, output = check(stage, *option, *(("--image", IMAGE) if stage == "pre_deploy" else ()))
    assert code == ExitCode.USAGE_ERROR, output


def test_the_plan_stage_refuses_a_deployment_s_options(check: Check) -> None:
    code, output = check("plan", "--image", IMAGE, "--environment", "production")
    assert code == ExitCode.USAGE_ERROR and "--environment" in output


def test_a_deployment_s_pods_are_read_with_its_replica_sets(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    check("post_deploy", "--image", IMAGE)
    without = reading("deployment-rolled-out")[:-2]
    code, output = check("post_verify", *without)
    assert code == ExitCode.USAGE_ERROR and "requires --pod-owners" in output


def test_a_stateful_set_s_pods_name_it_so_pod_owners_are_refused(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    check("post_deploy", "--image", IMAGE)
    owners = ("--pod-owners", str(KUBERNETES_FIXTURES / "deployment-rolled-out" / "pod-owners.json"))
    code, output = check("post_verify", *reading("stateful-set-rolled-out"), *owners)
    assert code == ExitCode.USAGE_ERROR and "no pod owners" in output


def test_post_verify_needs_the_cluster_and_every_file(check: Check) -> None:
    code, output = check("post_verify")
    assert code == ExitCode.USAGE_ERROR and "--cluster-id, --workload-before-pods-listing" in output


@pytest.mark.parametrize(
    "option", ["--workload-before-pods-listing", "--workload-after-pods-listing", "--pods", "--pod-owners"]
)
def test_a_workload_file_whose_name_a_record_cannot_hold_is_refused_before_any_work(
    tmp_path: Path, check: Check, option: str
) -> None:
    check("pre_deploy", "--image", IMAGE)
    check("post_deploy", "--image", IMAGE)
    before = (unit_dir(tmp_path) / "car.json").read_bytes()
    options = list(reading("deployment-rolled-out"))
    given = Path(options[options.index(option) + 1])
    renamed = tmp_path / f"{given.stem}\u2215copy.json"
    renamed.write_bytes(given.read_bytes())
    options[options.index(option) + 1] = str(renamed)
    code, output = check("post_verify", *options)
    assert code == ExitCode.USAGE_ERROR and option in output and "A record cannot name this file" in output
    assert (unit_dir(tmp_path) / "car.json").read_bytes() == before


def test_the_cluster_is_named_by_a_uid(check: Check) -> None:
    code, output = check("post_verify", "--cluster-id", "production")
    assert code == ExitCode.USAGE_ERROR and "must be a uid" in output


@pytest.mark.parametrize(
    ("stage", "options"),
    [
        ("pre_deploy", ("--image", IMAGE)),
        ("post_deploy", ("--image", IMAGE)),
        ("post_verify", reading("deployment-rolled-out")),
    ],
)
def test_outside_ci_a_linked_project_does_not_check_a_deployment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stage: str,
    options: tuple[str, ...],
) -> None:
    project = git_project(tmp_path / "linked", linked=True)
    monkeypatch.chdir(project)
    argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", stage]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), *options])
    assert cli._run() == ExitCode.USAGE_ERROR
    assert "No CI job was found here" in " ".join(capsys.readouterr().err.split())


def test_a_later_stage_for_another_environment_is_refused(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    code, output = check("post_deploy", "--image", IMAGE, "--environment", "staging")
    assert code == ExitCode.INVALID_INPUT and "This record is for environment 'production'" in output


def test_a_later_stage_under_another_redaction_policy_is_refused(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    config = Path(".iltero/config.yml")
    allowed = "  exempt_paths: [{path: spec.replicas, reason: a count of pods}]\n"
    config.write_text(config.read_text(encoding="utf-8").replace("  exempt_paths: []\n", allowed), encoding="utf-8")
    code, output = check("post_deploy", "--image", IMAGE)
    assert code == ExitCode.INVALID_INPUT and "The redaction policy changed since the pre-deploy stage" in output


def test_post_verify_needs_the_post_deploy_stage_first(check: Check) -> None:
    check("pre_deploy", "--image", IMAGE)
    code, output = check("post_verify", *reading("deployment-rolled-out"))
    assert code == ExitCode.INVALID_INPUT and "has no deployment, so there is no workload to read" in output


def test_a_second_change_for_one_unit_is_refused(tmp_path: Path) -> None:
    layout = OutLayout(tmp_path, "root")
    run = {
        "units": {"root": {"content_digest": ROLLED_OUT_DIGEST, "change_digest": "sha256:" + "d" * 64, "stages": {}}}
    }
    with pytest.raises(InvalidInputError, match="already holds a change for unit"):
        fix_image_change(run, layout, image_digest=ROLLED_OUT_DIGEST, change_digest="sha256:" + "e" * 64)


def _with_change(record: Record, **update: Any) -> Record:
    """The record with its change altered, as if each input it keeps were about another change than it says."""
    change = record.car.change.model_copy(update=update)
    return dataclasses.replace(record, car=record.car.model_copy(update={"change": change}))


def _fields(record: Record) -> list[tuple[str, str]]:
    return [(difference.stage, difference.field) for difference in stage_inputs(record)]


@pytest.fixture
def three_stages(tmp_path: Path, check: Check) -> Record:
    deployed(check)
    return load_record(unit_dir(tmp_path))


def test_each_input_carries_the_change_the_deployment_and_the_reading_the_record_says(three_stages: Record) -> None:
    assert stage_inputs(three_stages) == []


def test_an_input_about_another_image_is_a_difference_at_every_stage(three_stages: Record) -> None:
    deploy = three_stages.car.change
    assert isinstance(deploy, ImageDeploy)
    other = deploy.image.model_copy(update={"digest": "sha256:" + "d" * 64})
    # The pre-deploy stage has three inputs: one for the project's approval check, and one for each of the two checks
    # that the environment accepted the image, by its build or as an external image.
    assert _fields(_with_change(three_stages, image=other)) == [
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("post_deploy", "change"),
        ("post_verify", "change"),
    ]


def test_an_input_about_another_deployment_is_a_difference(three_stages: Record) -> None:
    deploy = three_stages.car.change
    assert isinstance(deploy, ImageDeploy) and deploy.deployment is not None
    other = deploy.deployment.model_copy(update={"digest": "sha256:" + "0" * 64})
    assert _fields(_with_change(three_stages, deployment=other)) == [
        ("post_deploy", "deployment"),
        ("post_verify", "deployment"),
    ]


def test_an_input_about_another_reading_of_the_workload_is_a_difference(three_stages: Record) -> None:
    deploy = three_stages.car.change
    assert isinstance(deploy, ImageDeploy) and deploy.drift_check is not None
    other = deploy.drift_check.model_copy(update={"live_pods_read": deploy.drift_check.live_pods_read + 1})
    assert _fields(_with_change(three_stages, drift_check=other)) == [("post_verify", "drift_check")]


def _with_pre_deploy(record: Record, **update: Any) -> Record:
    """The record with its pre-deploy stage altered, as if its inputs had read other reply than it keeps."""
    stages = dict(record.car.stages)
    stages[Stage.PRE_DEPLOY] = stages[Stage.PRE_DEPLOY].model_copy(update=update)
    return dataclasses.replace(record, car=record.car.model_copy(update={"stages": stages}))


def test_a_commit_review_the_inputs_did_not_read_is_a_difference(three_stages: Record) -> None:
    reading = TypeAdapter(CommitReview).validate_python(
        {
            "outcome": "no_review_starting_point",
            "repository": {"host": "github", "instance": "github.com", "repository_id": "7001"},
            "host_reading_id": RUN_ID,
            "host_reading_digest": "sha256:" + "9" * 64,
            "decided_at": "2026-09-16T18:29:00Z",
            "head_commit": "c" * 40,
            "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
        }
    )
    # The inputs held the unknown marker, so their checks read no review.
    assert _fields(_with_pre_deploy(three_stages, commit_review=reading)) == [("pre_deploy", "commit_review")] * 3


def test_an_approval_the_inputs_did_not_read_is_a_difference(three_stages: Record) -> None:
    approval = Approval.model_validate(
        {
            "id": "approval-1",
            "actor": {"provider": "github", "id": "4242", "account_kind": "user"},
            "roles": [],
            "status": "approved",
            "subject": {"kind": "run", "id": three_stages.car.run.id},
            "method": "ci_deployment_review",
            "bound_to": {"ci_run_id": "9001", "ci_run_attempt": 1, "ci_job_id": "deploy"},
            "independence": "independent",
            "authorship": "could_not_tell",
            "policy_version": None,
            "timestamp": "2026-09-16T18:40:00Z",
            "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-16T18:40:00Z"},
        }
    )
    assert _fields(_with_pre_deploy(three_stages, approvals=[approval])) == [("pre_deploy", "approvals")] * 3


def _as_served(record: Record) -> Record:
    """The record read as if the server had opened its run."""
    run = record.car.run.model_copy(update={"opened_by": "server"})
    return dataclasses.replace(record, car=record.car.model_copy(update={"run": run}))


def test_an_input_of_a_run_the_cli_opened_marks_the_build_as_unknown() -> None:
    change = image_change(CHANGE_DIGEST, REPOSITORY, ROLLED_OUT_DIGEST, None, opened_by_server=False)
    assert change["build"] == NOT_SUPPLIED.model_dump(mode="json", by_alias=True)


def accepted_build(run_id: str) -> AcceptedBuild:
    """A build the server could accept for ``run_id``, built from the commit it verified."""
    commit = "c84e7a1" + "0" * 33
    return AcceptedBuild.model_validate(
        {
            "run_id": run_id,
            "record_digest": "sha256:" + "a" * 64,
            "platform_digests": [],
            "platforms": [],
            "verified_commit": commit,
            "build_commit": commit,
            "repository": {"host": "github", "instance": "github.com", "repository_id": "7001"},
            "scanner_pin_digest": None,
            "vulnerability_scans": None,
        }
    )


def test_an_input_of_a_run_the_server_opened_copies_its_build_or_none() -> None:
    build = accepted_build(RUN_ID)
    served = image_change(CHANGE_DIGEST, REPOSITORY, ROLLED_OUT_DIGEST, build, opened_by_server=True)
    assert served["build"] == build.model_dump(mode="json")
    assert image_change(CHANGE_DIGEST, REPOSITORY, ROLLED_OUT_DIGEST, None, opened_by_server=True)["build"] is None


def test_inputs_that_mark_the_build_unknown_differ_from_a_record_of_a_run_the_server_opened(
    three_stages: Record,
) -> None:
    # Read as a server's record that names no build, every input should say none, not unknown.
    assert _fields(_as_served(three_stages)) == [
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("post_deploy", "change"),
        ("post_verify", "change"),
    ]


def test_inputs_about_another_build_than_a_server_s_record_names_are_a_difference(three_stages: Record) -> None:
    build = accepted_build(three_stages.car.run.id)
    assert _fields(_with_change(_as_served(three_stages), build=build)) == [
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("pre_deploy", "change"),
        ("post_deploy", "change"),
        ("post_verify", "change"),
    ]


def test_a_record_of_an_activity_this_build_does_not_know_is_a_difference(
    tmp_path: Path, check: Check, monkeypatch: pytest.MonkeyPatch
) -> None:
    deployed(check)
    monkeypatch.setattr(stage_inputs_module, "_PARTS_OF", MappingProxyType({}))
    (difference,) = stage_inputs(load_record(unit_dir(tmp_path)))
    assert (difference.field, difference.recorded, difference.replayed) == (
        "activity",
        "image_deploy",
        "not known to this version of the CLI",
    )


def test_a_pre_deploy_stage_with_no_assertion_of_its_own_still_checks_the_accepted_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = git_project(tmp_path / "project")
    monkeypatch.chdir(project)
    monkeypatch.setattr(common, "resolve_opa", lambda override: None)
    argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "pre_deploy", "--image", IMAGE]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out")])
    assert cli._run() == ExitCode.COVERAGE_GAP, capsys.readouterr().out
    car = record_of(tmp_path)
    assert car.stages[Stage.PRE_DEPLOY].coverage.assertions_required.value == 2
    assert sorted(event.assertion.id for event in car.events) == [
        "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN",
        "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED",
    ]


def test_with_format_json_stdout_carries_one_object_with_the_deployment_s_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    monkeypatch.chdir(project)
    monkeypatch.setattr(common, "resolve_opa", lambda override: None)
    argv = ["--scratch-dir", str(tmp_path / "state"), "image", "check", "--stage", "pre_deploy", "--image", IMAGE]
    monkeypatch.setattr(sys, "argv", ["iltero", *argv, "--out", str(tmp_path / "out"), "--format", "json"])
    code = cli._run()
    document = json.loads(capsys.readouterr().out)
    assert code == document["exit_code"] and document["stage"] == "pre_deploy"
    assert document["verdict"]["value"] == "incomplete" and document["outcome"] == "incomplete"


def test_the_pre_deploy_input_of_a_run_no_server_opened_holds_the_unknown_marker_for_the_findings(
    check: Check, monkeypatch: pytest.MonkeyPatch
) -> None:
    built: list[Any] = []
    real = pre_deploy.evaluate_stage

    def evaluate_stage(inputs: Any, rules: Any, envelope: Any, **named: Any) -> Any:
        built.append(envelope)
        return real(inputs, rules, envelope, **named)

    monkeypatch.setattr(pre_deploy, "evaluate_stage", evaluate_stage)
    check("pre_deploy", "--image", IMAGE)
    (envelope,) = built
    assert envelope.parts["vulnerability_findings"] == NOT_SUPPLIED.model_dump(mode="json", by_alias=True)


def test_a_deployment_check_in_a_project_without_a_link_warns_when_the_job_names_a_server(
    monkeypatch: pytest.MonkeyPatch, check: Check
) -> None:
    monkeypatch.setenv("ILTERO_API_URL", "https://iltero.example.com/v1")
    _, output = check("pre_deploy", "--image", IMAGE)
    assert "ILTERO_API_URL names a server, but this check does not use it" in " ".join(output.split())
