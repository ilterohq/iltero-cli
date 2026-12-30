"""The CLI's writer reproduces, byte for byte, the contract's sample record of a tracked run of an image deployment.

The run is one the server opened, against the CLI's own stand-in for the server. The stand-in serves run settings
pinned to a bundle of the deployment's assertions, signed by a development key the same way every time, and at
pre-deploy an accepted build, an approval of the change and a reviewed commit review. The deployment reads the real
captures of a cluster whose rollout finished. The commit, the project tree and the clocks are fixed.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from iltero_schemas.assertions import BOT_COMMITS_REVIEWED_ID
from iltero_schemas.ast import parse
from iltero_schemas.canonical import change_digest
from iltero_schemas.change_types import IMAGE_DEPLOY, evaluates_assertion
from iltero_schemas.models.common.checked_content import checked_image

from iltero.assurance.image.deploy.run import common, post_deploy, post_verify, pre_deploy
from iltero.assurance.run import attribution
from tests.conftest import STARTER_FILES
from tests.smoke.conftest import OVERRIDE, requires_opa
from tests.smoke.tracked_vectors import (
    COMMIT,
    IMAGE_REPOSITORY,
    TREE,
    approval_of,
    commit_review,
    name_the_image_repository,
    trust_the_vector_keys,
    vector_bundle,
)
from tests.unit.assurance.image.deploy.adapters.kubernetes.test_reader import ROLLED_OUT_DIGEST
from tests.unit.cloud.conftest import (
    DEPLOY_WORKFLOW,
    RUN_DIGEST_KEY_VALUE,
    RUN_TOKEN_VALUE,
    allowed_on_main,
    json_response,
    served_exceptions_for,
)
from tests.unit.commands.image.test_image_deploy import IMAGE, reading
from tests.unit.commands.image.test_image_deploy_tracked import (
    ALL_STAGES,
    ENVIRONMENT,
    REPOSITORY,
    Deployment,
    deployment_terms,
)
from tests.written_vectors import assert_reproduced, named_contract, on_its_platform, sample_record

pytestmark = [requires_opa, pytest.mark.usefixtures("written_as_the_samples")]
NAME = "image/tracked_run_deploy_rolled_out.json"
# When each stage of the deployment observes it.
OBSERVED_AT = {
    pre_deploy: "2026-11-10T09:00:00.000Z",
    post_deploy: "2026-11-10T09:03:00.000Z",
    post_verify: "2026-11-10T09:05:30.000Z",
}
# The repository the CI job's identity names, which the commit review is about.
REPOSITORY_ID = "7001"


def write_tracked_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> Path:
    """Run the three stages of a tracked image deployment and return the unit's record folder."""
    monkeypatch.setattr(attribution, "head_commit", lambda repo, *, scratch: COMMIT)
    name_the_image_repository(monkeypatch)
    # The record names the fixed commit, which this repository does not hold, so its tree is fixed too.
    monkeypatch.setattr(attribution, "folder_tree", lambda repo, commit, directory, *, scratch: TREE)
    for module, at in OBSERVED_AT.items():
        monkeypatch.setattr(module, "now_rfc3339_milliseconds", lambda at=at: at)
    if OVERRIDE:
        monkeypatch.setenv("ILTERO_OPA_PATH", OVERRIDE)
    evaluator = common.resolve_opa
    deployment = Deployment(tmp_path, monkeypatch, capsys)
    # The server verified the fixed commit for this job, as the job's identity names it.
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
    checked = checked_image(REPOSITORY, ROLLED_OUT_DIGEST).model_dump(mode="json")
    change = change_digest(IMAGE_DEPLOY.change_type, "root", ENVIRONMENT, checked)
    deployment.reply_changes = {
        # The server issues the reply when the pre-deploy stage starts, which is the stage's reference time.
        "issued_at": OBSERVED_AT[pre_deploy],
        "approvals": [approval_of(change)],
        "commit_review": commit_review(COMMIT, REPOSITORY_ID),
    }
    outputs = {
        "pre_deploy": deployment.pre_deploy()[1],
        "post_deploy": deployment.check("post_deploy", "--image", IMAGE)[1],
        "post_verify": deployment.check("post_verify", *reading("deployment-rolled-out"))[1],
    }
    unit = tmp_path / "out" / "units" / "root"
    recorded = set(json.loads((unit / "car.json").read_bytes())["stages"]) if (unit / "car.json").is_file() else set()
    assert recorded == set(outputs), {stage: output for stage, output in outputs.items() if stage not in recorded}
    return unit


def test_the_writer_reproduces_the_record_of_a_tracked_run_of_an_image_deployment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    vector = sample_record(NAME)
    on_its_platform(vector)
    named_contract(monkeypatch, vector)
    assert_reproduced(write_tracked_deployment(tmp_path, monkeypatch, capsys), NAME, vector)
