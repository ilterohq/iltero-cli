"""``iltero image check`` at the deployment's stages in a linked project: the image deploy run the server opens.

The server is a transport that serves a bundle of the deployment's assertions signed with a throwaway key, and the
pre-deploy reply, which name the build the server accepted. No evaluator runs here, so every check is recorded as not
evaluated.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.ast import parse
from iltero_schemas.canonical import change_digest
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.change_types import IMAGE_DEPLOY, ImageDeploy, evaluates_assertion
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.checked_content import checked_image
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer

from iltero import cli
from iltero.assurance.bundle import signing_keys
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image.deploy.context import DeployEnvelope
from iltero.assurance.image.deploy.report import KEYED_GIVEN
from iltero.assurance.image.deploy.run import common, pre_deploy
from iltero.assurance.run.after_the_change import RUN_THE_STAGE_AGAIN
from iltero.cloud import submit
from iltero.cloud.artifacts.aws import AWS_S3
from iltero.cloud.artifacts.protocol import ArtifactFile, Stored
from iltero.cloud.image import deploy_session
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.transport import Transport
from iltero.core.exit_codes import ExitCode
from tests.conftest import STARTER_FILES, git_project, github_event
from tests.plan_digests import key_forms
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.signing_keys_server import KeysServer
from tests.unit.assurance.image.deploy.adapters.kubernetes.test_reader import CLUSTER_ID, ROLLED_OUT_DIGEST
from tests.unit.cloud.conftest import (
    DEPLOY_AGE_LIMIT,
    DEPLOY_WORKFLOW,
    IMAGE_REPOSITORY_ID,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    Server,
    artifact_store,
    json_response,
    not_expected_answer,
    outcome_for,
    run_terms,
    runner_issues,
    served_exceptions_for,
    served_verified_source,
)
from tests.unit.cloud.signing import OTHER_KEY, key_entry, pinned_settings, read_entries, signed, trusted_keys
from tests.unit.commands.image.test_image_deploy import IMAGE, reading

# The assertions a deployment evaluates, as a server's bundle for an image deploy run holds them.
DEPLOY_DESCRIPTOR = signed(
    [
        text
        for text in (path.read_text(encoding="utf-8") for path in STARTER_FILES)
        if evaluates_assertion(IMAGE_DEPLOY.name, parse(text))
    ]
)
_REAL_READER = signing_keys.read_given_file
_OTHER_ID = "iltero-bundle-other"
APPLICATION = "api"
ENVIRONMENT = "production"
REPOSITORY = "docker.io/library/nginx"
JOB_RUN_ID = run_terms()["ci_identity"]["ci_run_id"]
# The build the server accepted for the environment: its run, its record and the images of its two platforms.
ACCEPTED_BUILD = {
    "run_id": "0b6f3c2e-8d4a-4e1f-9a7b-2c5d8e1f4a3b",
    "record_digest": "sha256:" + "a" * 64,
    "platform_digests": ["sha256:" + "1" * 64, "sha256:" + "2" * 64],
    "platforms": [
        {"digest": "sha256:" + "1" * 64, "platform": "linux/amd64"},
        {"digest": "sha256:" + "2" * 64, "platform": "linux/arm64"},
    ],
    "verified_commit": "c84e7a1" + "0" * 33,
    "build_commit": "c84e7a1" + "0" * 33,
    "repository": {"host": "github", "instance": "github.com", "repository_id": "7001"},
    "scanner_pin_digest": None,
    "vulnerability_scans": None,
}
_TOKENS = "/v1/runs/tokens"
_REPLY = "/v1/assurance/replies"
_EVENTS = "/v1/assurance/events"
_RECORDS = "/v1/assurance/records"
ALL_STAGES = ["pre_deploy", "post_deploy", "post_verify"]


def _head(project: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=project, capture_output=True, text=True, check=True
    ).stdout.strip()


def deployment_terms(
    commit: str, expected_stages: list[str], served: BundleDescriptor = DEPLOY_DESCRIPTOR
) -> dict[str, Any]:
    """The image deploy run's terms for a job on ``commit``: pinned to ``served``, owing all of it."""
    answer = run_terms()
    answer["ci_identity"] |= {
        "commit": commit,
        "job_workflow_ref": f"acme/app/{DEPLOY_WORKFLOW}@refs/heads/main",
        "job_workflow_commit": commit,
        "repository_id": IMAGE_REPOSITORY_ID,
    }
    answer["run_settings"] |= pinned_settings(served, served.assertions) | {
        "type": "change",
        "stack_id": None,
        "scanner_pin_digest": None,
        "environment_key": ENVIRONMENT,
        "application_key": APPLICATION,
        "expected_stages": expected_stages,
        "scanner_check_mapping": None,
        "checks_enforced_in_advisory_mode": sorted(IMAGE_DEPLOY.enforced_in_advisory_mode),
        "vulnerability_database_age_limit": dict(DEPLOY_AGE_LIMIT),
    }
    answer["run_settings"]["policy"]["is_production"] = True
    return answer


class Deployment:
    """A CI job in a linked project that deploys an image: its project, its identity token, and its server."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.project = git_project(tmp_path / "project", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED", linked=True)
        monkeypatch.chdir(self.project)
        monkeypatch.setattr(common, "resolve_opa", lambda override: None)
        monkeypatch.delenv("ILTERO_ID_TOKEN", raising=False)
        runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
        monkeypatch.setenv("ILTERO_API_URL", "https://api.example.test/v1")
        trust_keys(monkeypatch, trusted_keys())
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        github_event(tmp_path, monkeypatch, {"ref": "refs/heads/main"})
        monkeypatch.setenv("GITHUB_RUN_ID", JOB_RUN_ID)
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
        self.commit = _head(self.project)
        self.expected_stages = list(ALL_STAGES)
        self.reply_changes: dict[str, Any] = {}
        self.terms_changes: dict[str, Any] = {}
        # What the server changes in its answer to the token request, beside the terms.
        self.token_changes: dict[str, Any] = {}
        self.server = Server(
            {
                ("POST", _TOKENS): self.token,
                ("GET", "/v1/assurance/bundle"): lambda request: json_response(
                    200, DEPLOY_DESCRIPTOR.model_dump(mode="json", by_alias=True)
                ),
                ("POST", _REPLY): lambda request: json_response(200, self.reply()),
                ("POST", _EVENTS): lambda request: outcome_for(request, lambda index: ("accepted", None)),
                ("POST", _RECORDS): lambda request: outcome_for(request, lambda index: ("accepted", None)),
            }
        )

        def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
            return self.server.transport()

        monkeypatch.setattr(deploy_session, "Transport", transport)
        monkeypatch.setattr(submit, "Transport", transport)

    def token(self, request: httpx.Request) -> httpx.Response:
        """The run's terms for the stage the request names, with a run token."""
        terms = deployment_terms(self.commit, self.expected_stages) | self.terms_changes
        terms["stage"] = json.loads(request.content)["stage"]
        return json_response(
            200,
            terms
            | {
                "opened": True,
                "run_token": RUN_TOKEN_VALUE,
                "run_digest_key": RUN_DIGEST_KEY_VALUE,
                "units_without_applied_identities": [],
                "current_units_known_from": None,
                "served_exceptions": served_exceptions_for(terms),
            }
            | self.token_changes,
        )

    def reply(self) -> dict[str, Any]:
        """The pre-deploy reply, issued for the unit's image, with ``self.reply_changes`` applied."""
        checked = checked_image(REPOSITORY, ROLLED_OUT_DIGEST).model_dump(mode="json")
        reply = {
            "apiVersion": "iltero.com/v1",
            "kind": "AssuranceReply",
            "run_id": RUN_ID,
            "stage": "pre_deploy",
            "scope": {
                "stack_id": None,
                "environment_key": ENVIRONMENT,
                "application_key": APPLICATION,
                "change_digest": change_digest(IMAGE_DEPLOY.change_type, "root", ENVIRONMENT, checked),
            },
            "issued_at": "2026-11-10T09:00:00Z",
            "approvals": [],
            "evaluations": [],
            "verified_source": served_verified_source(
                self.commit, JOB_RUN_ID, repository="acme/app", repository_id=IMAGE_REPOSITORY_ID, path=DEPLOY_WORKFLOW
            ),
            "attestation_outcome": None,
            "accepted_build": ACCEPTED_BUILD,
            "commit_review": {"__unknown": True, "reason": "not_supplied_by_the_server"},
            "apply_job_details": None,
        }
        return reply | self.reply_changes

    def check(
        self, stage: str, *extra: str, application: tuple[str, ...] = ("--application", APPLICATION)
    ) -> tuple[int, str]:
        argv = ["--scratch-dir", str(self.tmp_path / "state"), "image", "check", "--stage", stage]
        out = ["--out", str(self.tmp_path / "out"), "--environment", ENVIRONMENT, *application]
        self.monkeypatch.setattr(sys, "argv", ["iltero", *argv, *out, *extra])
        code = cli._run()
        captured = self.capsys.readouterr()
        return code, captured.out + captured.err

    def pre_deploy(self, *extra: str, application: tuple[str, ...] = ("--application", APPLICATION)) -> tuple[int, str]:
        return self.check("pre_deploy", "--image", IMAGE, *extra, application=application)

    def all_stages(self, *extra: str) -> list[int]:
        """Run the three stages; return each stage's exit code."""
        return [
            self.pre_deploy(*extra)[0],
            self.check("post_deploy", "--image", IMAGE, *extra)[0],
            self.check("post_verify", *reading("deployment-rolled-out"), *extra)[0],
        ]

    def record(self) -> CAR:
        return CAR.model_validate_json((self.tmp_path / "out" / "units" / "root" / "car.json").read_bytes())

    def sent(self, path: str) -> list[dict[str, Any]]:
        return [json.loads(request.content) for request in self.server.requests if request.url.path == path]


def test_the_three_stages_write_one_record_in_the_server_s_run_that_verifies(deployment: Deployment) -> None:
    # No evaluator runs, so each stage has assertions it could not evaluate.
    assert deployment.all_stages() == [ExitCode.COVERAGE_GAP] * 3
    car = deployment.record()
    assert (car.run.id, car.run.opened_by) == (RUN_ID, "server")
    assert list(car.stages) == ["post_deploy", "post_verify", "pre_deploy"]
    assert (
        verify_record(
            load_record(deployment.tmp_path / "out" / "units" / "root"),
            signing_keys_source(),
            None,
            cited_files_hold=True,
            compare_with=NO_RECORDS_TO_COMPARE,
        ).problems
        == ()
    )


def test_each_stage_asks_a_token_for_itself_naming_the_application_and_the_environment(
    deployment: Deployment,
) -> None:
    deployment.all_stages()
    assert deployment.sent(_TOKENS) == [
        {"application_key": APPLICATION, "environment_key": ENVIRONMENT, "stage": stage} for stage in ALL_STAGES
    ]


def test_only_the_pre_deploy_stage_asks_for_reply_and_names_the_unit_s_image(deployment: Deployment) -> None:
    deployment.all_stages()
    (asked,) = deployment.sent(_REPLY)
    assert asked == {
        "unit": "root",
        "checked_content": {"kind": "container_image", "repository": REPOSITORY, "digest": ROLLED_OUT_DIGEST},
        # An image's stages have no saved plan file or rendered plan to name.
        "saved_plan_file_digest": None,
        "rendered_plan": None,
        "addresses_named_in_the_plan": None,
    }


def test_the_record_names_the_build_the_server_accepted(deployment: Deployment) -> None:
    code, output = deployment.pre_deploy()
    assert code != ExitCode.OK, output
    change = deployment.record().change
    assert isinstance(change, ImageDeploy) and change.build is not None
    assert change.build.model_dump(mode="json") == ACCEPTED_BUILD


def test_the_record_says_the_environment_is_production_as_the_run_settings_do(deployment: Deployment) -> None:
    code, output = deployment.pre_deploy()
    assert code != ExitCode.OK, output
    environment = deployment.record().subject.environment
    assert environment is not None and environment.production is True


def test_every_stage_s_input_names_the_build_the_server_accepted(deployment: Deployment) -> None:
    built: list[DeployEnvelope] = []
    real = common.evaluate_stage

    def evaluate_stage(inputs: Any, rules: Any, envelope: DeployEnvelope, **named: Any) -> Any:
        built.append(envelope)
        return real(inputs, rules, envelope, **named)

    # The pre-deploy stage imports the function by name; the later stages call it through the module.
    deployment.monkeypatch.setattr(pre_deploy, "evaluate_stage", evaluate_stage)
    deployment.monkeypatch.setattr(common, "evaluate_stage", evaluate_stage)
    deployment.all_stages()
    assert [envelope.parts.keys() >= {"run"} for envelope in built] == [True, False, False]
    assert [envelope.common["change"]["build"] for envelope in built] == [ACCEPTED_BUILD] * 3


def test_the_pre_deploy_input_holds_the_verified_source_the_server_served(deployment: Deployment) -> None:
    built: list[DeployEnvelope] = []
    real = pre_deploy.evaluate_stage

    def evaluate_stage(inputs: Any, rules: Any, envelope: DeployEnvelope, **named: Any) -> Any:
        built.append(envelope)
        return real(inputs, rules, envelope, **named)

    deployment.monkeypatch.setattr(pre_deploy, "evaluate_stage", evaluate_stage)
    deployment.pre_deploy()
    (envelope,) = built
    assert envelope.parts["verified_source"] == served_verified_source(
        deployment.commit, JOB_RUN_ID, repository="acme/app", repository_id=IMAGE_REPOSITORY_ID, path=DEPLOY_WORKFLOW
    )


_ANOTHER_PIPELINE_DEFINITION = "a pipeline definition for this stage's job that differs from this job's"


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"commit": "d" * 40}, "a different CI job for this stage from this job"),
        ({"repository_id": "1"}, "a different CI job for this stage from this job"),
        ({"ci_run_id": "1"}, "a different CI job for this stage from this job"),
        ({"ci_run_attempt": 2}, "a different CI job for this stage from this job"),
        ({"job_definition": {"commit": "d" * 40}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"path": ".github/workflows/other.yml"}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"ref": "refs/heads/other"}}, _ANOTHER_PIPELINE_DEFINITION),
        ({"job_definition": {"repository": "acme/other"}}, _ANOTHER_PIPELINE_DEFINITION),
    ],
    ids=[
        "commit",
        "repository",
        "ci_run",
        "ci_run_attempt",
        "job_workflow_commit",
        "job_workflow_path",
        "job_workflow_ref",
        "job_workflow_repository",
    ],
)
def test_a_verified_source_that_is_not_this_deploy_job_s_is_refused(
    deployment: Deployment, changes: dict[str, Any], message: str
) -> None:
    served = deployment.reply()["verified_source"]
    if "job_definition" in changes:
        served["job_definition"] = served["job_definition"] | changes["job_definition"]
    else:
        served |= changes
    deployment.reply_changes = {"verified_source": served}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INTEGRITY_FAILED and message in output


def test_a_verified_source_that_is_this_deploy_job_s_is_accepted(deployment: Deployment) -> None:
    code, output = deployment.pre_deploy()
    assert code != ExitCode.INTEGRITY_FAILED, output


def test_the_record_keeps_the_marker_when_the_server_served_the_marker(deployment: Deployment) -> None:
    code, output = deployment.pre_deploy()
    assert code != ExitCode.OK, output
    kept = deployment.record().stages[Stage.PRE_DEPLOY]
    assert isinstance(kept.commit_review, NotSuppliedByTheServer)


def test_the_record_keeps_the_commit_review_the_server_served_for_the_accepted_build(deployment: Deployment) -> None:
    review = {
        "outcome": "no_review_starting_point",
        "host_reading_id": "6a1d2c3b-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
        "host_reading_digest": "sha256:" + "9" * 64,
        "decided_at": "2026-11-10T08:59:00Z",
        "repository": ACCEPTED_BUILD["repository"],
        "head_commit": ACCEPTED_BUILD["verified_commit"],
        "written_by": {"__unknown": True, "reason": "not_supplied_by_the_server"},
    }
    deployment.reply_changes = {"commit_review": review}
    code, output = deployment.pre_deploy()
    assert code != ExitCode.OK, output
    kept = deployment.record().stages[Stage.PRE_DEPLOY].commit_review
    # The stage keeps the whole review, its head commit and when it was decided included.
    assert kept is not None and kept.model_dump(mode="json", by_alias=True) == review


def test_when_the_server_accepted_no_build_the_record_names_none(deployment: Deployment) -> None:
    deployment.reply_changes = {"accepted_build": None}
    deployment.pre_deploy()
    change = deployment.record().change
    assert isinstance(change, ImageDeploy) and change.build is None


def test_the_pre_deploy_stage_keeps_an_exact_copy_of_the_exceptions_the_server_served_it(
    deployment: Deployment,
) -> None:
    deployment.pre_deploy()
    used = deployment.record().stages[Stage.PRE_DEPLOY].served_exceptions
    assert used is not None
    kept = (deployment.tmp_path / "out" / used.copy_path).read_bytes()
    served = served_exceptions_for(deployment_terms(deployment.commit, ALL_STAGES) | {"stage": "pre_deploy"})
    assert (digest_of_bytes(kept), json.loads(kept)) == (used.digest, served)
    # The copy is the last file the stage cites, as at the plan stage of an IaC change.
    stage_files = [ref.ref_id for ref in deployment.record().evidence_refs if ref.ref_id.startswith("pre_deploy/")]
    assert stage_files[-1] == "pre_deploy/served-exceptions.json"
    # The build cites no scan, so no exception can cover a failure.
    assert used.excepted_failures == []


def test_the_pre_deploy_stage_is_judged_at_the_time_the_server_issued_the_reply(deployment: Deployment) -> None:
    deployment.pre_deploy()
    reference_time = deployment.record().stages[Stage.PRE_DEPLOY].reference_time
    assert (reference_time.value, reference_time.source) == ("2026-11-10T09:00:00Z", "server")


def test_the_record_states_the_scan_settings_the_server_holds_the_accepted_build_to(deployment: Deployment) -> None:
    deployment.terms_changes = {
        "run_settings": deployment_terms(deployment.commit, ALL_STAGES)["run_settings"]
        | {"vulnerability_database_age_limit": DEPLOY_AGE_LIMIT | {"days": 12}}
    }
    deployment.pre_deploy()
    change = deployment.record().change
    assert isinstance(change, ImageDeploy) and change.vulnerability_scan_settings is not None
    assert change.vulnerability_scan_settings.model_dump(mode="json") == {
        "scanner_requirements": [],
        "vulnerability_database_age_limit_days": 12,
    }


def test_when_the_server_accepted_no_build_the_record_states_no_scan_settings_and_keeps_the_exceptions(
    deployment: Deployment,
) -> None:
    deployment.reply_changes = {"accepted_build": None}
    deployment.pre_deploy()
    car = deployment.record()
    assert isinstance(car.change, ImageDeploy) and car.change.vulnerability_scan_settings is None
    assert car.stages[Stage.PRE_DEPLOY].served_exceptions is not None


def test_an_accepted_build_listing_the_deployed_image_itself_stops_the_stage_with_9(deployment: Deployment) -> None:
    listed = sorted([ROLLED_OUT_DIGEST, "sha256:" + "1" * 64])
    platforms = [{"digest": digest, "platform": None} for digest in listed]
    deployment.reply_changes = {"accepted_build": ACCEPTED_BUILD | {"platform_digests": listed, "platforms": platforms}}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "include the deployed image itself" in " ".join(output.split())
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_a_reply_issued_for_another_change_stops_the_stage_with_9(deployment: Deployment) -> None:
    reply = deployment.reply()
    deployment.reply_changes = {"scope": reply["scope"] | {"change_digest": "sha256:" + "b" * 64}}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "The server sent its reply for change sha256:" + "b" * 64 in output
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_the_record_expects_the_stages_the_server_expects(deployment: Deployment) -> None:
    deployment.expected_stages = ["pre_deploy", "post_deploy"]
    deployment.pre_deploy()
    car = deployment.record()
    assert [stage.value for stage in car.expected_stages] == ["pre_deploy", "post_deploy"]
    assert [(item.stage.value, item.reason) for item in car.out_of_scope] == [("post_verify", "environment_policy")]


def test_an_answer_that_the_run_does_not_expect_the_stage_stops_the_stage_with_9(deployment: Deployment) -> None:
    body = not_expected_answer(stage="post_verify", expected_stages=["pre_deploy", "post_deploy"])
    deployment.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, body)
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INTEGRITY_FAILED and "issued no run token" in output, output
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_upload_sends_the_pre_deploy_results_with_the_reply_they_read(deployment: Deployment) -> None:
    assert deployment.all_stages("--upload") == [ExitCode.COVERAGE_GAP] * 3
    batches = deployment.sent(_EVENTS)
    assert [batch["stage"] for batch in batches] == ALL_STAGES
    assert [batch["reply_digest"] is not None for batch in batches] == [True, False, False]
    assert len(deployment.sent(_RECORDS)) == 3


def test_a_record_the_server_finds_names_another_build_stops_the_upload_with_9(deployment: Deployment) -> None:
    deployment.server.routes[("POST", _RECORDS)] = lambda request: outcome_for(
        request, lambda index: ("rejected", "build_differs_from_accepted_build")
    )
    code, output = deployment.pre_deploy("--upload")
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "a different build from the one the server accepted" in " ".join(output.split())


@pytest.mark.parametrize(
    ("missing", "application"),
    [("--application", ()), ("--environment", ("--application", APPLICATION))],
)
def test_a_linked_project_needs_the_application_and_the_environment(
    deployment: Deployment, missing: str, application: tuple[str, ...]
) -> None:
    argv = ["--scratch-dir", str(deployment.tmp_path / "state"), "image", "check", "--stage", "pre_deploy"]
    options = ["--image", IMAGE, "--out", str(deployment.tmp_path / "out"), *application]
    if missing == "--application":
        options += ["--environment", ENVIRONMENT]
    deployment.monkeypatch.setattr(sys, "argv", ["iltero", *argv, *options])
    assert cli._run() == ExitCode.USAGE_ERROR
    assert "requires --application and --environment" in " ".join(deployment.capsys.readouterr().err.split())
    assert deployment.server.requests == []


@pytest.mark.parametrize("option", [("--advisory",), ("--assertions", "assertions"), ("--custom-policy", "policy")])
def test_a_run_the_server_opened_refuses_the_options_of_a_check_of_the_cli_s_own(
    deployment: Deployment, option: tuple[str, ...]
) -> None:
    code, output = deployment.pre_deploy(*option)
    assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output, output
    assert deployment.server.requests == []


def test_a_later_stage_of_a_record_of_the_cli_s_own_is_refused_before_any_token(deployment: Deployment) -> None:
    unlinked = git_project(deployment.tmp_path / "unlinked", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    deployment.monkeypatch.chdir(unlinked)
    code, output = deployment.pre_deploy(application=())
    assert deployment.record().run.opened_by == "local", output
    deployment.monkeypatch.chdir(deployment.project)
    code, output = deployment.check("post_deploy", "--image", IMAGE)
    assert code == ExitCode.INTEGRITY_FAILED and "not by a run the server opened" in output, output
    assert deployment.server.requests == []


def test_a_second_pre_deploy_stage_is_refused_before_any_token(deployment: Deployment) -> None:
    deployment.pre_deploy()
    asked = len(deployment.server.requests)
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INVALID_INPUT and "already has a record" in output, output
    assert len(deployment.server.requests) == asked


def test_a_later_stage_given_another_run_by_the_server_is_refused(deployment: Deployment) -> None:
    deployment.pre_deploy()
    other = "9d8c7b6a-5f4e-4d3c-8b2a-1f0e9d8c7b6a"
    real = deployment.token

    def token(request: httpx.Request) -> httpx.Response:
        answer = json.loads(real(request).read())
        answer["run_id"] = other
        return json_response(200, answer)

    deployment.server.routes[("POST", _TOKENS)] = token
    code, output = deployment.check("post_deploy", "--image", IMAGE)
    assert code == ExitCode.INTEGRITY_FAILED and f"the server gave this job run {other}" in output, output


@pytest.mark.parametrize(
    ("stage", "option"),
    [
        ("pre_deploy", ("--image", IMAGE, "--cluster-id", CLUSTER_ID)),
        ("post_deploy", ("--image", IMAGE, "--pods", "pods.json")),
        ("post_verify", ("--image", IMAGE)),
    ],
)
def test_an_option_a_stage_does_not_take_is_refused_before_any_request(
    deployment: Deployment, stage: str, option: tuple[str, ...]
) -> None:
    # The first reply request fixes the unit's image, so a command the CLI refuses must not reach the server.
    code, output = deployment.check(stage, *option)
    assert code == ExitCode.USAGE_ERROR and f"The {stage.replace('_', '-')} stage does not accept" in output, output
    assert deployment.server.requests == []


@pytest.mark.parametrize("stage", ALL_STAGES)
def test_local_is_refused_at_every_deployment_stage(deployment: Deployment, stage: str) -> None:
    code, output = deployment.check(stage, "--local")
    assert code == ExitCode.USAGE_ERROR and "--local" in output, output
    assert deployment.server.requests == []


def test_application_in_a_project_that_is_not_linked_is_refused(deployment: Deployment) -> None:
    unlinked = git_project(deployment.tmp_path / "unlinked", "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED")
    deployment.monkeypatch.chdir(unlinked)
    code, output = deployment.pre_deploy()
    assert code == ExitCode.USAGE_ERROR and "A local check has none" in output, output


def test_store_keeps_each_stage_s_record_and_the_files_it_cites(
    deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    stored: list[ArtifactFile] = []

    def store(store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        stored.extend(files)
        return [Stored.STORED for _ in files]

    monkeypatch.setattr(AWS_S3, "store", store)
    deployment.terms_changes = {"artifact_store": artifact_store()}
    assert deployment.all_stages("--store") == [ExitCode.COVERAGE_GAP] * 3
    car = deployment.record()
    # The store keeps each content once, such as the bundle every stage cites. It also keeps each stage's record.
    record = (deployment.tmp_path / "out" / "units" / "root" / "car.json").read_bytes()
    kept = {digest_of_bytes(file.content) for file in stored}
    assert kept >= {ref.digest for ref in car.evidence_refs} | {digest_of_bytes(record)}


def test_a_server_expecting_a_stage_a_deployment_does_not_have_is_refused(deployment: Deployment) -> None:
    deployment.expected_stages = ["plan", "pre_deploy", "post_deploy"]
    code, output = deployment.pre_deploy()
    assert code != ExitCode.OK, output
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


@pytest.mark.parametrize("key", [None, "irk" + "_" + "K" * 42 + "B"], ids=["no key", "a malformed key"])
def test_a_token_answer_without_a_valid_run_digest_key_stops_the_stage_with_4(
    deployment: Deployment, key: str | None
) -> None:
    deployment.token_changes = {"run_digest_key": key}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert key is None or all(form.decode() not in output for form in key_forms(key))
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_a_pre_deploy_answer_that_serves_no_exceptions_document_stops_the_stage_with_4(deployment: Deployment) -> None:
    deployment.token_changes = {"served_exceptions": None}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert not (deployment.tmp_path / "out" / "units" / "root" / "car.json").exists()


def test_the_record_report_names_each_workload_file_by_its_digest_keyed_for_the_run(deployment: Deployment) -> None:
    assert deployment.all_stages() == [ExitCode.COVERAGE_GAP] * 3
    report_dir = deployment.tmp_path / "report"
    unit = deployment.tmp_path / "out" / "units" / "root"
    argv = ["iltero", "record", "report", str(unit), "--format", "markdown", "--out", str(report_dir)]
    deployment.monkeypatch.setattr(sys, "argv", argv)
    cli._run()
    text = (report_dir / "record-report.md").read_text(encoding="utf-8")
    assert "Digest as given, keyed for this run" in text and "| `hmac-sha256:" in text
    assert KEYED_GIVEN in " ".join(text.split()) and "`Not recorded`" not in text
    # Only someone who holds the run's key can check a keyed digest, so the report does not name a server.
    holder = "Only someone who holds the run's key can check it against a file. The record does not hold the key."
    assert holder in " ".join(text.split())


def _pre_deploy_findings(deployment: Deployment) -> Any:
    """The vulnerability findings the pre-deploy stage's inputs carry."""
    built: list[DeployEnvelope] = []
    real = pre_deploy.evaluate_stage

    def evaluate_stage(inputs: Any, rules: Any, envelope: DeployEnvelope, **named: Any) -> Any:
        built.append(envelope)
        return real(inputs, rules, envelope, **named)

    deployment.monkeypatch.setattr(pre_deploy, "evaluate_stage", evaluate_stage)
    deployment.pre_deploy()
    (envelope,) = built
    return envelope.parts["vulnerability_findings"]


def test_the_pre_deploy_input_names_each_platform_image_of_the_accepted_build_as_not_scanned(
    deployment: Deployment,
) -> None:
    findings = _pre_deploy_findings(deployment)
    assert [entry["platform_digest"] for entry in findings] == ACCEPTED_BUILD["platform_digests"]
    assert [entry["scan_read"] for entry in findings] == [False, False]
    assert {marker["reason"] for entry in findings for marker in entry["findings"]} == {"platform_image_not_scanned"}


def test_the_pre_deploy_input_says_no_build_was_accepted_when_the_server_accepted_none(deployment: Deployment) -> None:
    deployment.reply_changes = {"accepted_build": None}
    assert _pre_deploy_findings(deployment) == {"__unknown": True, "reason": "no_build_accepted"}


# A check the server added to the list that stops the stage in advisory mode, which no activity fixes.
ADDED_CHECK = "ILT.IMAGE.CHANGE.CUSTOM.A_CHECK_THE_SERVER_ADDED"


def test_the_record_and_the_summary_of_a_deployment_keep_the_list_of_checks_the_server_served(
    deployment: Deployment,
) -> None:
    served = sorted([ADDED_CHECK, *IMAGE_DEPLOY.enforced_in_advisory_mode])
    settings = deployment_terms(deployment.commit, deployment.expected_stages)["run_settings"]
    deployment.terms_changes = {"run_settings": settings | {"checks_enforced_in_advisory_mode": served}}
    code, output = deployment.pre_deploy()
    assert code == ExitCode.COVERAGE_GAP, output
    assert deployment.record().stages[Stage.PRE_DEPLOY].checks_enforced_in_advisory_mode == served
    summary = json.loads((deployment.tmp_path / "out" / "units" / "root" / "pre_deploy" / "summary.json").read_bytes())
    assert summary["checks_enforced_in_advisory_mode"] == served


def test_a_file_with_no_key_that_verifies_bundles_stops_before_anything_is_sent(deployment: Deployment) -> None:
    """A file with no such key is an input the CLI cannot use, so it exits 5."""
    asked = runner_issues(deployment.monkeypatch, {"check_run_id": int(JOB_ID)})
    trust_keys(deployment.monkeypatch, {})
    code, output = deployment.pre_deploy()
    assert code == ExitCode.INVALID_INPUT, output
    assert "lists no key that can verify assertion bundles" in output, output
    assert (asked, deployment.server.requests) == ([], [])


@pytest.mark.parametrize("status", ["not listed", "revoked"])
def test_after_the_change_a_new_bundle_signed_with_another_key_stops_the_stage(
    status: str, deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The earlier record's key still verifies. Only the bundle the server serves now is signed with another one."""
    assert deployment.pre_deploy()[0] in (ExitCode.OK, ExitCode.COVERAGE_GAP)
    listed = dict(trusted_keys())
    if status == "revoked":
        listed |= read_entries([key_entry(OTHER_KEY, key_id=_OTHER_ID, status="revoked")], development=False).keys
    trust_keys(monkeypatch, listed)
    served = signed([a.source for a in DEPLOY_DESCRIPTOR.assertions], key=OTHER_KEY, key_id=_OTHER_ID)
    deployment.server.routes[("GET", "/v1/assurance/bundle")] = lambda request: json_response(
        200, served.model_dump(mode="json", by_alias=True)
    )
    terms = deployment_terms(deployment.commit, deployment.expected_stages, served=served)
    deployment.terms_changes = {"run_settings": terms["run_settings"]}
    code, output = deployment.check("post_deploy", "--image", IMAGE)
    said = "lists as revoked" if status == "revoked" else "does not list"
    flat = " ".join(output.split())
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert f"signed by key {_OTHER_ID}, which the signing keys file given for" in flat and said in flat, output
    assert RUN_THE_STAGE_AGAIN in flat


@pytest.mark.parametrize("problem", ["the earlier key is no longer listed", "the download fails"])
def test_after_the_change_a_problem_with_the_signing_keys_says_to_run_the_stage_again(
    problem: str, deployment: Deployment, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert deployment.pre_deploy()[0] in (ExitCode.OK, ExitCode.COVERAGE_GAP)
    if problem == "the download fails":
        monkeypatch.setattr(signing_keys, "read_given_file", _REAL_READER)
        monkeypatch.delenv("ILTERO_SIGNING_KEYS_FILE")
        KeysServer(monkeypatch, httpx.ConnectError("refused"))
        expected = ExitCode.RECORD_NOT_SAVED
    else:
        trust_keys(monkeypatch, read_entries([key_entry(OTHER_KEY, key_id=_OTHER_ID)], development=False).keys)
        expected = ExitCode.INTEGRITY_FAILED
    code, output = deployment.check("post_deploy", "--image", IMAGE)
    assert code == expected, output
    assert RUN_THE_STAGE_AGAIN in " ".join(output.split())
