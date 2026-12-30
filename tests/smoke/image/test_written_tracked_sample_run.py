"""The CLI's writer reproduces, byte for byte, the contract's sample run of an image deployment approved in its CI job.

The run is one the server opened, against the CLI's own stand-in for the server, written with every file its record
cites. The deployment is approved in the CI provider and runs where the server accepted a build of the same image.
The server advises and does not enforce. The commit, the project tree and the clocks are fixed.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.assertions import BOT_COMMITS_REVIEWED_ID
from iltero_schemas.ast import parse
from iltero_schemas.change_types import IMAGE_DEPLOY, evaluates_assertion

from iltero.assurance.image.deploy.run import common, post_deploy, post_verify, pre_deploy
from iltero.assurance.run import attribution
from tests.conftest import KUBERNETES_FIXTURES, STARTER_FILES
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.tracked_vectors import (
    COMMIT,
    IMAGE_REPOSITORY,
    TREE,
    commit_review,
    name_the_image_repository,
    reviewers_naming_the_approver,
    trust_the_vector_keys,
    vector_bundle,
)
from tests.unit.assurance.image.deploy.adapters.kubernetes.test_reader import CLUSTER_ID
from tests.unit.cloud.conftest import (
    DEPLOY_WORKFLOW,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_TOKEN_VALUE,
    allowed_on_main,
    json_response,
    served_exceptions_for,
)
from tests.unit.commands.image import test_image_deploy_tracked as tracked_module
from tests.unit.commands.image.test_image_deploy_tracked import ALL_STAGES, Deployment, deployment_terms
from tests.written_vectors import (
    assert_reproduced_with_its_files,
    assert_stage_records_agree,
    named_contract,
    on_its_platform,
    sample_record,
)

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "image/tracked_run_deploy_approved_and_closed.json"
RUN_ID = "e41b7a09-5d3c-4c86-b2f1-8a6d0c93e514"
REPOSITORY = "127.0.0.1:5000/acme/hello"
DEPLOYED_DIGEST = "sha256:ce6e14d85925a3af1a69a1ad71b2add0e89c28c79aacc70e7d4a966e31e0bd6e"
IMAGE = f"{REPOSITORY}@{DEPLOYED_DIGEST}"
# The cluster's readings are the real capture of a rolled-out deployment, copied at test time with two
# substitutions (the image a pod reports, then every other mention) so that they name this run's image.
# The captured fixtures themselves stay as they were captured.
CAPTURE = "deployment-rolled-out"
CAPTURED_IMAGE = "docker.io/library/nginx@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10"
# ``IMAGE`` is what a pod runs and what the workload's last-applied annotation names.
# The digest of the image a pod reports it pulled (the platform image the build produced).
PULLED_IMAGE_REFERENCE = f"{REPOSITORY}@sha256:906da7c3e2fbdcc770aa397df52d3735d20505ae40e39f95b127845c9bbefcdc"
READINGS = ("pods.json", "pod-owners.json", "workload-after-pods-listing.json", "workload-before-pods-listing.json")
OBSERVED_AT = {
    pre_deploy: "2026-12-08T15:10:00.000Z",
    post_deploy: "2026-12-08T15:13:00.000Z",
    post_verify: "2026-12-08T15:15:30.000Z",
}
SERVER_TIME = "2026-12-08T15:06:30Z"
TOKEN_EXPIRES_AT = "2026-12-08T16:06:30Z"
APPROVED_AT = "2026-12-08T15:08:10Z"
COMMIT_REVIEWED_AT = "2026-12-08T15:04:10Z"
REVIEW_STARTING_POINT_SET_AT = "2026-11-02T08:00:00Z"
REPOSITORY_ID = "7001"
# The build the server accepted for this image: the digests the run's own build record names.
ACCEPTED_BUILD = {
    "run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
    "record_digest": "sha256:ec40a7b7f7422bca5b2c400e9687fbb98fc34d93bd685d56704ee0d044efe0ec",
    "platform_digests": ["sha256:906da7c3e2fbdcc770aa397df52d3735d20505ae40e39f95b127845c9bbefcdc"],
    "platforms": [
        {"digest": "sha256:906da7c3e2fbdcc770aa397df52d3735d20505ae40e39f95b127845c9bbefcdc", "platform": "linux/amd64"}
    ],
    "verified_commit": "522bcd2faf422c60b9d20e64d7cd6d56600aec97",
    "build_commit": "522bcd2faf422c60b9d20e64d7cd6d56600aec97",
    "repository": {"host": "github", "instance": "github.com", "repository_id": REPOSITORY_ID},
    "scanner_pin_digest": None,
    "vulnerability_scans": None,
}


def substituted_capture(folder: Path) -> Path:
    """Copy the captured readings into ``folder``, naming this run's image in place of the captured one."""
    folder.mkdir(parents=True)
    for name in READINGS:
        text = (KUBERNETES_FIXTURES / CAPTURE / name).read_text(encoding="utf-8")
        text = text.replace(f'"imageID":"{CAPTURED_IMAGE}"', f'"imageID":"{PULLED_IMAGE_REFERENCE}"')
        (folder / name).write_text(text.replace(CAPTURED_IMAGE, IMAGE), encoding="utf-8")
    return folder


def readings(folder: Path) -> tuple[str, ...]:
    """The post-verify options that give the readings in ``folder``."""
    return (
        "--cluster-id",
        CLUSTER_ID,
        "--workload-before-pods-listing",
        str(folder / "workload-before-pods-listing.json"),
        "--workload-after-pods-listing",
        str(folder / "workload-after-pods-listing.json"),
        "--pods",
        str(folder / "pods.json"),
        "--pod-owners",
        str(folder / "pod-owners.json"),
    )


def deployment_approval(run_id: str, ci_run_id: str) -> dict[str, Any]:
    """The approval a person gave in the CI provider's review of the deployment job, as the server reads it."""
    actor = {"provider": "github", "id": "4420001", "account_kind": "user"}
    return {
        "id": "approval-1",
        "actor": actor,
        "roles": [],
        "status": "approved",
        "subject": {"kind": "run", "id": run_id},
        "method": "ci_deployment_review",
        "bound_to": {"ci_run_id": ci_run_id, "ci_run_attempt": 1, "ci_job_id": JOB_ID},
        "independence": "independent",
        "authorship": "not_an_author",
        "policy_version": None,
        "timestamp": APPROVED_AT,
        "reviewer_configuration": reviewers_naming_the_approver(actor, APPROVED_AT),
    }


def write_approved_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> tuple[Path, list[bytes]]:
    """Run the three stages of the deployment. Return the unit's record folder and the record as it stood after each
    stage."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    name_the_image_repository(monkeypatch)
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    for module, at in OBSERVED_AT.items():
        monkeypatch.setattr(module, "now_rfc3339_milliseconds", lambda at=at: at)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    evaluator = common.resolve_opa
    monkeypatch.setattr(tracked_module, "REPOSITORY", REPOSITORY)
    monkeypatch.setattr(tracked_module, "ROLLED_OUT_DIGEST", DEPLOYED_DIGEST)
    monkeypatch.setattr(tracked_module, "IMAGE", IMAGE)
    deployment = Deployment(tmp_path, monkeypatch, capsys)
    deployment.commit = COMMIT
    # The stand-in turns the evaluator off; this run uses the real one.
    monkeypatch.setattr(common, "resolve_opa", evaluator)
    trust_the_vector_keys(monkeypatch)
    served = vector_bundle(
        [
            text
            for text in (path.read_text(encoding="utf-8") for path in STARTER_FILES)
            # The sample's run does not opt in to the starter that asks for a person's approval of an app's change.
            if evaluates_assertion(IMAGE_DEPLOY.name, (assertion := parse(text)))
            and assertion.id != BOT_COMMITS_REVIEWED_ID
        ]
    )

    def token(request: httpx.Request) -> httpx.Response:
        terms = deployment_terms(COMMIT, ALL_STAGES, served)
        terms["stage"] = json.loads(request.content)["stage"]
        terms["run_id"] = RUN_ID
        terms["run_settings"]["policy"]["enforcement_mode"] = "advisory"
        terms["server_time"] = SERVER_TIME
        terms["expires_at"] = TOKEN_EXPIRES_AT
        terms["run_settings"]["allowed_pipeline_definitions"] = [allowed_on_main(IMAGE_REPOSITORY, DEPLOY_WORKFLOW)]
        answer = terms | {
            "opened": True,
            "run_token": RUN_TOKEN_VALUE,
            "run_digest_key": RUN_DIGEST_KEY_VALUE,
            "units_without_applied_identities": [],
            "current_units_known_from": None,
            "served_exceptions": served_exceptions_for(terms),
        }
        return json_response(200, answer)

    deployment.server.routes[("POST", "/v1/runs/tokens")] = token
    deployment.server.routes[("GET", "/v1/assurance/bundle")] = lambda request: json_response(
        200, served.model_dump(mode="json", by_alias=True)
    )
    ci_run_id = deployment_terms(COMMIT, ALL_STAGES, served)["ci_identity"]["ci_run_id"]
    reviewed = commit_review(ACCEPTED_BUILD["verified_commit"], REPOSITORY_ID)
    reviewed["decided_at"] = COMMIT_REVIEWED_AT
    reviewed["review_starting_point"]["set_at"] = REVIEW_STARTING_POINT_SET_AT
    deployment.reply_changes = {
        "run_id": RUN_ID,
        "issued_at": OBSERVED_AT[pre_deploy].removesuffix(".000Z") + "Z",
        "accepted_build": ACCEPTED_BUILD,
        "approvals": [deployment_approval(RUN_ID, ci_run_id)],
        "commit_review": reviewed,
    }
    unit = tmp_path / "out" / "units" / "root"
    stage_records: list[bytes] = []
    outputs: dict[str, str] = {}

    def record_stage(stage: str, outcome: tuple[int, str]) -> None:
        outputs[stage] = outcome[1]
        assert (unit / "car.json").is_file(), outcome[1]
        stage_records.append((unit / "car.json").read_bytes())
        assert set(json.loads(stage_records[-1])["stages"]) == set(outputs), outcome[1]

    record_stage("pre_deploy", deployment.pre_deploy())
    record_stage("post_deploy", deployment.check("post_deploy", "--image", IMAGE))
    record_stage("post_verify", deployment.check("post_verify", *readings(substituted_capture(tmp_path / "readings"))))
    return unit, stage_records


def test_the_writer_reproduces_the_run_of_an_image_deployment_approved_in_its_ci_job_and_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The platform and the contract this record names are the ones of the older sample of the same kind of run.
    vector = sample_record("image/tracked_run_deploy_rolled_out.json")
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    unit, _ = write_approved_deployment(tmp_path, monkeypatch, capsys)
    assert_reproduced_with_its_files(unit, NAME)


def test_the_records_written_after_each_stage_of_the_deployment_agree_with_one_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record("image/tracked_run_deploy_rolled_out.json")
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    _, stage_records = write_approved_deployment(tmp_path, monkeypatch, capsys)
    assert len(stage_records) == 3
    assert_stage_records_agree(stage_records)
