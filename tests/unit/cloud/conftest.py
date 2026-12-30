"""A server answer to build on, credentials built from parts, and a transport that records what it sends."""

from __future__ import annotations

import base64
import json
import re
import uuid
from collections.abc import Callable, Mapping
from typing import Any, Final

import httpx
import pytest
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.canonical.common.encoding import digest, digest_of
from iltero_schemas.change_types import IMAGE_DEPLOY
from iltero_schemas.change_types.common.activity import Activity
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.image.naming import IMAGE_INDEX
from iltero_schemas.profiles import reads_part
from iltero_schemas.scanners import SCANNER_PIN_DIGEST

from iltero.cloud.credentials import IdentityToken, RunToken
from iltero.cloud.identity.github import GITHUB_ACTIONS
from iltero.cloud.models.run_settings import activity_of_a_run
from iltero.cloud.sent_files import sent_files
from iltero.cloud.transport import Transport
from tests.conftest import LINKED_STACK_ID

API_URL = "https://api.example.test/v1"
RUN_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
STACK_ID = LINKED_STACK_ID
COMMIT = "c84e7a1" + "0" * 33
# Built from parts, so no file holds a whole credential.
RUN_TOKEN_VALUE = "irt" + "_" + "R" * 43
# The run's digest key every answer below gives, built from parts like the token. It is not the published vector key.
RUN_DIGEST_KEY_VALUE = "irk" + "_" + "K" * 42 + "A"
IDENTITY_TOKEN_VALUE = ".".join(("eyJ" + "h" * 20, "eyJ" + "p" * 40, "s" * 43))
# The job the answers below name, as its identity token's check_run_id claim gives it.
JOB_ID = "51234567890"
_ASSERTION = ("ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "1.0.0", "sha256:" + "8" * 64)

Handler = Callable[[httpx.Request], httpx.Response]
# The scanner check mapping a run of a stack pins, as its run settings name it.
PINNED_MAPPING: dict[str, str] = {
    "id": "ILT.SCANNER_CHECKS.CATALOG",
    "version": "1.0.0",
    "digest": "sha256:" + "6" * 64,
    "descriptor_digest": "sha256:" + "7" * 64,
    "key_id": "iltero-bundle-test",
}


# The age limit the server serves an image deploy run when no policy sets one.
DEPLOY_AGE_LIMIT: Final = {"days": 7, "source": "server_default", "policy_version": None}


def run_answer(**changes: Any) -> dict[str, Any]:
    """A valid answer to a token request, with ``changes`` applied at the top level."""
    answer: dict[str, Any] = {
        "apiVersion": "iltero.com/v1",
        "kind": "RunToken",
        "run_id": RUN_ID,
        "opened": True,
        "stage": "plan",
        "run_token": RUN_TOKEN_VALUE,
        "run_digest_key": RUN_DIGEST_KEY_VALUE,
        "expires_at": "2026-09-16T19:30:00Z",
        "server_time": "2026-09-16T18:30:00Z",
        "run_settings": {
            "type": "change",
            "stack_id": STACK_ID,
            "environment_key": "production",
            "application_key": None,
            "bundle": {"content_digest": "sha256:" + "3" * 64, "tarball_digest": "sha256:" + "4" * 64},
            "required_assertions": [dict(zip(("id", "version", "digest"), _ASSERTION, strict=True))],
            "required_assertion_digest": required_assertion_digest([_ASSERTION]),
            "policy": {"digest": "sha256:" + "5" * 64, "enforcement_mode": "enforcing", "is_production": True},
            "expected_stages": ["plan", "pre_deploy", "post_deploy", "post_verify"],
            "minimum_cli_version": "0.1.0",
            "scanner_requirements": [],
            "allowed_pipeline_definitions": [],
            "expected_cloud_accounts": [],
            "applied_identities": [],
            "current_units_record_digest": None,
            "units_no_longer_current": [],
        },
        "ci_identity": {
            "provider": "github_actions",
            "issuer": "https://token.actions.githubusercontent.com",
            "subject": "repo:acme/app:environment:production",
            "repository": "acme/app",
            "repository_id": "7001",
            "repository_owner_id": "4242",
            "workflow_ref": "acme/app/.github/workflows/deploy.yml@refs/heads/main",
            # A deploy workflow shared from the stack's repository. The tests of a stack's stages serve it as the
            # verified job definition, so the job finds it is its own.
            "job_workflow_ref": f"{STACK_REPOSITORY}/{DEPLOY_WORKFLOW}@refs/heads/main",
            "job_workflow_commit": COMMIT,
            "ref": "refs/heads/main",
            "commit": COMMIT,
            "event": "push",
            "actor": "octocat",
            "actor_id": "583231",
            "environment": "production",
            "ci_run_id": "9876543",
            "ci_run_attempt": "1",
            "ci_job_id": JOB_ID,
            "runner_environment": "github-hosted",
        },
        "artifact_store": None,
        "units_without_applied_identities": [],
        "current_units_known_from": None,
    }
    answer.update(changes)
    settings = answer["run_settings"]
    if "scanner_check_mapping" not in settings:
        settings["scanner_check_mapping"] = None if settings["stack_id"] is None else dict(PINNED_MAPPING)
    if "vulnerability_database_age_limit" not in settings:
        settings["vulnerability_database_age_limit"] = (
            dict(DEPLOY_AGE_LIMIT) if _activity(settings) is IMAGE_DEPLOY else None
        )
    settings.setdefault("vulnerability_databases", [])
    settings.setdefault("vulnerability_databases_not_served", [])
    if "scanner_pin_digest" not in settings:
        settings["scanner_pin_digest"] = None if settings["stack_id"] is None else SCANNER_PIN_DIGEST
    if "checks_enforced_in_advisory_mode" not in settings:
        settings["checks_enforced_in_advisory_mode"] = sorted(_activity(settings).enforced_in_advisory_mode)
    if "exceptions_approved_by_the_run_starter" not in settings:
        applies = _activity(settings).stage_that_applies_served_exceptions is not None
        settings["exceptions_approved_by_the_run_starter"] = "recorded" if applies else None
    if "change_author_approvals" not in settings:
        reads_approvals = reads_part(_activity(settings).name, Stage.PRE_DEPLOY, "approvals")
        settings["change_author_approvals"] = "not_counted" if reads_approvals else None
    if "served_exceptions" not in changes:
        answer["served_exceptions"] = served_exceptions_for(answer)
    return answer


def _activity(settings: dict[str, Any]) -> Activity:
    return activity_of_a_run(settings["stack_id"], settings["environment_key"], settings["application_key"])


def served_exceptions_for(answer: dict[str, Any], *exceptions: dict[str, Any]) -> dict[str, Any] | None:
    """The exceptions the server serves the stage ``answer`` is for: ``exceptions`` at the stage the run's activity
    applies them at, and none at any other stage."""
    applying = _activity(answer["run_settings"]).stage_that_applies_served_exceptions
    if applying is None or answer["stage"] != applying.value:
        return None
    return {
        "apiVersion": "iltero.com/v1",
        "kind": "ServedExceptions",
        "metadata": {"run_id": answer["run_id"], "stage": answer["stage"]},
        "spec": {"exceptions": list(exceptions)},
    }


# The pipeline definition a deploy job runs, and the repository of the stack the sample runs change.
DEPLOY_WORKFLOW = ".github/workflows/deploy.yml"
STACK_REPOSITORY = "example/payments"
# The id the CI system gives the repository of the jobs of the sample runs of an image.
IMAGE_REPOSITORY_ID = "7003"


def allowed_on_main(repository: str, path: str) -> dict[str, Any]:
    """An environment's allowed pipeline definition: the one at ``path`` in ``repository``, on its main branch."""
    return {"repository": repository, "path": path, "ref": "refs/heads/main", "commit": None}


def served_verified_source(
    commit: str, ci_run_id: str, *, repository: str, repository_id: str, path: str
) -> dict[str, Any]:
    """What the server says it verified from the identity of the stage's own job on ``commit``: a job of
    ``repository`` (``repository_id`` at the CI system) that ran the pipeline definition at ``path`` on its main
    branch."""
    definition = {
        "repository": repository,
        "path": path,
        "ref": "refs/heads/main",
        "commit": commit,
    }
    return {
        "commit": commit,
        "ci_provider": "github_actions",
        "ci_instance": "github.com",
        "repository_id": repository_id,
        "repository": repository,
        "ci_run_id": ci_run_id,
        "ci_run_attempt": 1,
        "pipeline_definition": definition,
        "job_definition": dict(definition),
        "job_definition_admitted_by_protected_tag": None,
    }


def not_expected_answer(**changes: Any) -> dict[str, Any]:
    """A valid answer that the run does not expect the pre-deploy stage, with ``changes`` applied at the top level."""
    answer: dict[str, Any] = {
        "apiVersion": "iltero.com/v1",
        "kind": "StageNotExpected",
        "run_id": RUN_ID,
        "stage": "pre_deploy",
        "stage_expected": False,
        "expected_stages": ["plan", "post_deploy", "post_verify"],
        "left_out_by": "environment_policy",
        "server_time": "2026-09-16T18:30:00Z",
        "ci_identity": run_answer()["ci_identity"],
    }
    answer.update(changes)
    return answer


def run_terms(**changes: Any) -> dict[str, Any]:
    """The terms of a valid token answer: the answer without whether it opened the run, and without its run token."""
    answer = run_answer(**changes)
    del answer["opened"]
    del answer["run_token"]
    del answer["run_digest_key"]
    del answer["served_exceptions"]
    del answer["units_without_applied_identities"]
    del answer["current_units_known_from"]
    return answer


def identity_token_with(claims: dict[str, Any]) -> str:
    """An identity token whose payload holds ``claims``, built from parts. Its signature is never checked here."""
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    return ".".join(("eyJ" + "h" * 20, payload, "s" * 43))


def runner_issues(monkeypatch: pytest.MonkeyPatch, claims: dict[str, Any]) -> list[str]:
    """Make the GitHub Actions runner issue the job an identity token naming ``claims``, without the network.

    Sets the two variables a job with ``id-token: write`` has. Returns the audiences the CLI asked for.
    """
    asked: list[str] = []

    def request(environ: Mapping[str, str], audience: str, *, sleep: Callable[[float], None]) -> IdentityToken:
        asked.append(audience)
        return IdentityToken(identity_token_with(claims))

    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.example.test/_apis/token")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "r" * 12 + "." + "q" * 30)
    monkeypatch.setattr(GITHUB_ACTIONS, "request", request)
    return asked


def raw_response(status: int, content: bytes, headers: dict[str, str]) -> httpx.Response:
    """An answer whose body is still to be read, as one from the network is."""
    return httpx.Response(status, stream=httpx.ByteStream(content), headers=headers)


def json_response(status: int, body: Any, headers: dict[str, str] | None = None) -> httpx.Response:
    """An answer with ``body`` as JSON."""
    return raw_response(status, json.dumps(body).encode(), {"Content-Type": "application/json", **(headers or {})})


class Recorder:
    """A transport whose handler answers each request in turn and keeps every request it got."""

    def __init__(self, *responses: httpx.Response | Exception) -> None:
        self.requests: list[httpx.Request] = []
        self.waits: list[float] = []
        self._responses = list(responses)

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        response = self._responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def transport(self, environ: dict[str, str] | None = None) -> Transport:
        return Transport(API_URL, environ or {}, sleep=self.waits.append, mock=httpx.MockTransport(self.handle))


@pytest.fixture
def identity_token() -> IdentityToken:
    return IdentityToken(IDENTITY_TOKEN_VALUE)


@pytest.fixture
def run_token() -> RunToken:
    return RunToken(RUN_TOKEN_VALUE)


Answer = Callable[[httpx.Request], httpx.Response]


class Server:
    """A transport that answers each request by its method and path, and keeps every request it got."""

    def __init__(self, routes: dict[tuple[str, str], Answer]) -> None:
        self.routes = routes
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.routes[(request.method, request.url.path)](request)

    def transport(self) -> Transport:
        return Transport(API_URL, {}, sleep=lambda _: None, mock=httpx.MockTransport(self.handle))


def multipart_parts(request: httpx.Request) -> list[tuple[str, bytes]]:
    """The parts of a multipart request, each as its name and its bytes."""
    boundary = re.fullmatch(r"multipart/form-data; boundary=([0-9a-f]+)", request.headers["Content-Type"])
    assert boundary is not None
    chunks = request.content.split(f"--{boundary.group(1)}".encode())
    assert chunks[0] == b"" and chunks[-1] == b"--\r\n"
    parts = []
    for chunk in chunks[1:-1]:
        head, _, content = chunk[2:].partition(b"\r\n\r\n")
        named = re.search(rb'name="([^"]+)"', head)
        assert named is not None
        parts.append((named.group(1).decode(), content[:-2]))
    return parts


def record_files_answer(parts: list[tuple[str, bytes]]) -> dict[str, Any]:
    """What the server adds to its answer for a record sent with files: the digest of the record part, and one entry
    for each file the record lists, kept when its part came and over its limit when it did not.
    An image index that came matches the record."""
    record = parts[0][1]
    car = CAR.model_validate(json.loads(record), context={SKIP_INTEGRITY_CHECKS: True})
    stage = max(car.stages, key=list(Stage).index)
    carried = dict(parts[1:])
    entries = []
    for document, ref in sent_files(car.change.activity).listed(car, stage):
        content = carried.get(ref.ref_id)
        entries.append(
            {
                "ref_id": ref.ref_id,
                "document": document,
                "part_digest": None if content is None else digest(content),
                "size_bytes": 0 if content is None else len(content),
                "outcome": "over_limit" if content is None else "accepted",
            }
        )
    index = next((entry for entry in entries if entry["document"] == IMAGE_INDEX and entry["part_digest"]), None)
    return {
        "record_part_digest": digest(record),
        "files": entries,
        "image_index_outcome": None if index is None else "accepted",
    }


def refused_result(reason: str) -> dict[str, Any]:
    """The server's one result for a record it refused for ``reason``."""
    return {
        "index": 0,
        "outcome": "rejected",
        "reason": reason,
        "event_id": None,
        "event_digest": None,
        "conflicts_with": None,
        "different_content_kept_in_this_attempt": None,
    }


def outcome_for(
    request: httpx.Request, outcome: Callable[[int], tuple[str, str | None]], *, different_in_attempt: bool = False
) -> httpx.Response:
    """The server's answer to an upload: one result per document sent, as ``outcome`` decides for each index.

    A batch of results is answered per result; any other upload is one document. Each is named by the
    digest of its canonical form. ``different_in_attempt`` says the server keeps other
    content for each document it takes, from the same attempt.
    """
    body = request.content
    files: dict[str, Any] = {}
    if request.headers["Content-Type"].startswith("multipart/form-data"):
        # A record sent with its files: the record is the first part, and the answer also says what became of each file.
        parts = multipart_parts(request)
        digests = [digest(parts[0][1])]
        files = record_files_answer(parts)
    else:
        sent = json.loads(body)
        digests = [
            digest_of(item) for item in (sent["events"] if request.url.path.endswith("/assurance/events") else [sent])
        ]
    results = []
    for index, named in enumerate(digests):
        kind, reason = outcome(index)
        taken = kind in ("accepted", "duplicate", "conflict")
        results.append(
            {
                "index": index,
                "outcome": kind,
                "reason": reason,
                "event_id": str(uuid.UUID(int=index + 1)) if taken else None,
                "event_digest": named if taken else None,
                "conflicts_with": str(uuid.UUID(int=index + 100)) if kind == "conflict" else None,
                "different_content_kept_in_this_attempt": different_in_attempt if taken else None,
            }
        )
    outcome = {
        "apiVersion": "iltero.com/v1",
        "kind": "SubmissionOutcome",
        "submission_id": str(uuid.uuid4()),
        "received_at": "2026-09-16T18:31:00Z",
        "body_digest": digest(body),
        "results": results,
        **files,
    }
    return json_response(200, outcome)


def artifact_store(**changes: Any) -> dict[str, Any]:
    """The storage of ``RUN_ID`` as a run answer names it, with ``changes``."""
    store = {
        "provider": "aws",
        "uri_prefix": f"s3://acme-evidence/runs/{RUN_ID}/",
        "retention_until": "2033-09-14T18:40:00Z",
        "retention_mode": "COMPLIANCE",
        "encryption_key_id": None,
    }
    return {**store, **changes}


def served_approval(subject: dict[str, Any], **changes: Any) -> dict[str, Any]:
    """One approval a CI deployment review gave, as the server serves it, of ``subject``, with ``changes`` applied.

    The server could not tell whether the approver is an author of the change, unless ``changes`` say otherwise.
    """
    return {
        "id": "approval-1",
        "actor": {"provider": "github", "id": "4242", "account_kind": "user"},
        "roles": [],
        "status": "approved",
        "subject": subject,
        "method": "ci_deployment_review",
        "bound_to": {"ci_run_id": "9001", "ci_run_attempt": 1, "ci_job_id": "deploy"},
        "independence": "independent",
        "authorship": "could_not_tell",
        "policy_version": None,
        "timestamp": "2026-09-16T18:40:00Z",
        "reviewer_configuration": {"outcome": "no_reviewers_required", "read_at": "2026-09-16T18:40:00Z"},
    } | changes
