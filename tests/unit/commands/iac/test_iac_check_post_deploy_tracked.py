"""``iltero iac check --stage post_deploy`` in a tracked run, and the uploads that send a stage's results.

The server is the fake in ``test_iac_check_tracked.py``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.assertions import APPLIED_PLAN_MATCHES_ID
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.assertion import Stage

from iltero.cloud import submit
from iltero.cloud.transport import Transport
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import RUN_DIGEST_KEY_VALUE, Server, outcome_for
from tests.unit.commands.iac.test_iac_check_tracked import (
    APPLY,
    APPROVAL_LEFT_OUT_BY_POLICY,
    POST_DEPLOY,
    Tracked,
    _head,
    _planned,
    _terms,
)


@pytest.fixture
def tracked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Tracked:
    return Tracked(tmp_path, monkeypatch, capsys)


def test_post_deploy_extends_the_tracked_record(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    car = tracked.record()
    assert set(car.stages) == {Stage.PLAN, Stage.POST_DEPLOY}
    assert car.stages[Stage.POST_DEPLOY].coverage.assertions_required.origin == "server_pinned"
    assert APPLIED_PLAN_MATCHES_ID in {event.assertion.id for event in car.events}


def test_the_record_and_the_summary_of_a_stage_after_the_deployment_list_no_checks_enforced_in_advisory_mode(
    tracked: Tracked,
) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    assert tracked.record().stages[Stage.POST_DEPLOY].checks_enforced_in_advisory_mode is None
    summary = json.loads((tracked.tmp_path / "out" / "units" / "root" / "post_deploy" / "summary.json").read_bytes())
    assert summary["checks_enforced_in_advisory_mode"] is None


def test_post_deploy_refuses_a_record_of_a_run_opened_locally(tracked: Tracked) -> None:
    code, output = tracked.local(stage=("--stage", "plan", "--plan", str(APPLY / "create.plan.json")))
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    tracked.serve_terms(_terms(_head(tracked.project), stage="post_deploy"))
    sent = len(tracked.server.requests)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "written by a local run" in output
    assert len(tracked.server.requests) == sent


def test_post_deploy_refuses_terms_of_the_plan_stage(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    tracked.serve_terms(_terms(_head(tracked.project)))
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "a different run or stage from the one the CLI asked for" in output


def test_post_deploy_refuses_a_job_of_another_commit(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    tracked.serve_terms(_terms("d" * 40, stage="post_deploy"))
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "on another commit" in output


def test_post_deploy_in_a_project_no_longer_linked_refuses_a_tracked_record(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    tracked.unlink()
    code, output = tracked.run(stage=POST_DEPLOY)
    assert code == ExitCode.INTEGRITY_FAILED and "a different run" in output


def test_upload_sends_the_stage_s_results_and_the_record(tracked: Tracked) -> None:
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload")
    assert code == ExitCode.COVERAGE_GAP, output
    assert [request.url.path for request in server.requests] == ["/v1/assurance/records", "/v1/assurance/events"]
    assert "Sent the unit's record." in output
    # The plan stage reads nothing from the server's reply, so its upload names no reply.
    assert json.loads(server.requests[1].content)["reply_digest"] is None


def test_upload_at_post_deploy_also_sends_the_resource_identities(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    server = tracked.accept_uploads()
    code, output = tracked.tracked("--upload", stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    paths = [request.url.path for request in server.requests]
    assert paths == ["/v1/assurance/resource/identities", "/v1/assurance/records", "/v1/assurance/events"]


def test_a_post_deploy_that_could_not_read_the_state_sends_no_resource_identities(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    server = tracked.accept_uploads()
    unreadable = (*POST_DEPLOY[:-2], "--state-unreadable")
    code, output = tracked.tracked("--upload", stage=unreadable)
    assert code == ExitCode.COVERAGE_GAP, output
    assert [request.url.path for request in server.requests] == ["/v1/assurance/records", "/v1/assurance/events"]
    assert "Sent no resource identities document: the record names no identities." in output


def test_a_refused_upload_raises_the_exit_code_above_the_stage_s(tracked: Tracked) -> None:
    server = Server(
        {
            ("POST", "/v1/assurance/events"): lambda request: outcome_for(
                request, lambda i: ("rejected", "run_mismatch")
            ),
            ("POST", "/v1/assurance/records"): lambda request: outcome_for(request, lambda i: ("accepted", None)),
        }
    )

    def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
        return server.transport()

    tracked.monkeypatch.setattr(submit, "Transport", transport)
    code, output = tracked.tracked("--upload")
    assert code == ExitCode.RECORD_NOT_SAVED and "run_mismatch" in output


def test_different_post_deploy_resource_identities_already_kept_are_still_a_warning(tracked: Tracked) -> None:
    """Only the post-verify resource identities document is expected to differ from one the server keeps."""
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    tracked.accept_uploads(identity=("conflict", None))
    code, output = tracked.tracked("--upload", stage=POST_DEPLOY)
    assert code in (ExitCode.OK, ExitCode.COVERAGE_GAP), output
    assert "already keeps a different result for the resource identities document" in output


def test_different_post_deploy_resource_identities_of_the_same_attempt_exit_7(tracked: Tracked) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    server = tracked.accept_uploads("identity", identity=("conflict", None))
    code, output = tracked.tracked("--upload", stage=POST_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED, output
    assert "This attempt also sent the server a different version of the resource identities document." in output
    assert [request.url.path for request in server.requests][-1] == "/v1/assurance/events"


@pytest.mark.parametrize("output_format", ["text", "json"])
def test_a_different_record_of_the_same_attempt_exits_7(tracked: Tracked, output_format: str) -> None:
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    tracked.accept_uploads("record")
    code, output = tracked.tracked("--upload", "--format", output_format, stage=POST_DEPLOY)
    assert code == ExitCode.RECORD_NOT_SAVED, output
    assert "This attempt also sent the server a different version of the record." in output


def _plan_digests(car: Any) -> dict[str, tuple[str, str]]:
    """Every digest the record names a plan by, with the version of its rule, by where the record names it."""
    change = car.change
    found = {
        "change.plan": (change.plan.digest, change.plan.digest_version),
        "change.deployment.plan": (change.deployment.plan.digest, change.deployment.plan.digest_version),
        "change.identity.sources.plan": (
            change.identity.sources.plan.digest,
            change.identity.sources.plan.digest_version,
        ),
    }
    for number, event in enumerate(car.events):
        content = event.provenance.checked_content
        found[f"events[{number}]"] = (content.digest, content.digest_version)
    return found


def test_a_server_run_names_every_plan_by_its_keyed_digest_and_never_writes_the_key(tracked: Tracked) -> None:
    """The record, its events and the identities read from --state all name the plans by the digest keyed with the
    run's key. No file under --out and no output holds the key."""
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    car = tracked.record()
    digests = _plan_digests(car)
    assert len(digests) > 3
    assert all(value.startswith("hmac-sha256:") and version == "1" for value, version in digests.values()), digests
    out = tracked.tmp_path / "out"
    written = b"".join(path.read_bytes() for path in out.rglob("*") if path.is_file())
    assert RUN_DIGEST_KEY_VALUE.encode() not in written and RUN_DIGEST_KEY_VALUE not in output
    sent = b"".join(request.content for request in tracked.server.requests)
    assert RUN_DIGEST_KEY_VALUE.encode() not in sent


def test_a_refused_attempt_s_note_names_the_applied_plan_by_its_keyed_digest(tracked: Tracked) -> None:
    """A note of a refused attempt follows the record's rules: in a run the server opened, it names the applied plan
    by its keyed plan digest, and each given file (``inputs``) by its digest keyed for the run."""
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    other_log = [
        str(APPLY / "change.apply.ndjson") if arg.endswith("create.apply.ndjson") else arg for arg in POST_DEPLOY
    ]
    code, output = tracked.tracked(stage=tuple(other_log))
    assert code != ExitCode.OK, output
    folder = tracked.tmp_path / "out" / "units" / "root" / "refused-attempts"
    notes = [json.loads(path.read_bytes()) for path in sorted(folder.glob("post-deploy-refused-*.json"))]
    assert notes, output
    assert all(note["applied_plan"]["digest"].startswith("hmac-sha256:") for note in notes)
    assert all(note["applied_plan"]["digest_version"] == "1" for note in notes)
    given = [noted["digest"] for note in notes for noted in note["inputs"].values()]
    assert given and all(value.startswith("hmac-sha256:") for value in given), given


def _plain_digests_of_given_files(tracked: Tracked) -> set[bytes]:
    """The plain digests of every file the post-deploy test gave: the plan, the apply log and the state."""
    files = [APPLY / "create.plan.json", APPLY / "create.apply.ndjson", APPLY / "create.state.json"]
    return {digest(path.read_bytes()).encode() for path in files}


def test_a_server_run_names_every_given_file_by_its_keyed_digest_and_writes_no_plain_one(tracked: Tracked) -> None:
    """The apply log, the state and every file the record keeps redacted are named by digests keyed for the run. No
    file under --out names one of them by the plain digest of its bytes."""
    _planned(tracked, **APPROVAL_LEFT_OUT_BY_POLICY)
    code, output = tracked.tracked(stage=POST_DEPLOY)
    assert code in (ExitCode.COVERAGE_GAP, ExitCode.OK), output
    car = tracked.record()
    apply = car.change.deployment.apply
    named = [apply.source.digest, apply.state.digest, car.change.identity.sources.state.digest]
    named += [ref.source.digest for ref in car.evidence_refs if ref.redaction_policy is not None and ref.source]
    assert named and all(value is not None and value.startswith("hmac-sha256:") for value in named), named
    # The state's digest is made under the keyed rule's version.
    assert apply.state.digest_version == car.change.identity.sources.state.digest_version == "1"
    out = tracked.tmp_path / "out"
    # Each kept post-deploy context names the deployment as the record does.
    contexts = [json.loads(path.read_bytes()) for path in out.rglob("contexts/*")]
    recorded = car.change.deployment.model_dump(mode="json", by_alias=True)
    with_deployment = [context for context in contexts if "deployment" in context]
    assert with_deployment and all(context["deployment"] == recorded for context in with_deployment)
    written = b"".join(path.read_bytes() for path in out.rglob("*") if path.is_file())
    assert not [plain for plain in _plain_digests_of_given_files(tracked) if plain in written]
