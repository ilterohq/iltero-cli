"""``iltero image check`` in a linked project: the build run the server opens or joins for the application.

The server is a transport that serves a bundle of the image assertions signed with a throwaway key, and the
build's reply. No evaluator runs here, so every check is recorded as not evaluated.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.ast import parse
from iltero_schemas.canonical import change_digest, digest_of
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.change_types import IMAGE_BUILD, evaluates_assertion
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.checked_content import checked_image

from iltero import cli
from iltero.assurance.car.loaded_record import load_record
from iltero.assurance.car.record_package import read_member_up_to
from iltero.assurance.car.records_to_compare import NO_RECORDS_TO_COMPARE
from iltero.assurance.car.verified import verify_record
from iltero.assurance.image import artifact_stage
from iltero.assurance.image.artifact_context import ArtifactEnvelope
from iltero.assurance.image.build import stage as image_build_stage
from iltero.assurance.image.build.context import artifact_envelope
from iltero.assurance.image.build.record_checks import build_line
from iltero.assurance.image.build.stage import ATTESTATION_NOT_SENT
from iltero.assurance.run.origin import RunTerms
from iltero.assurance.server_reply import NO_REPLY
from iltero.cloud import record_files, submit
from iltero.cloud.artifacts.aws import AWS_S3
from iltero.cloud.artifacts.protocol import ArtifactFile, Stored
from iltero.cloud.image import build_session
from iltero.cloud.image.build_session import check_verified_source, served_build
from iltero.cloud.models.artifact_store import ArtifactStore
from iltero.cloud.models.runs import RunTermsResponse, RunTokenResponse
from iltero.cloud.sent_files import sent_files
from iltero.cloud.transport import Transport
from iltero.core.exceptions import IntegrityError
from iltero.core.exit_codes import ExitCode
from tests.conftest import IMAGE_FIXTURES, STARTER_FILES, git_project, github_event
from tests.plan_digests import key_forms
from tests.signing_keys_helper import signing_keys_source, trust_keys
from tests.unit.assurance.image.build.test_build_files import INDEX_IMAGE
from tests.unit.cloud.conftest import (
    IMAGE_REPOSITORY_ID,
    JOB_ID,
    RUN_DIGEST_KEY_VALUE,
    RUN_ID,
    RUN_TOKEN_VALUE,
    Server,
    artifact_store,
    json_response,
    multipart_parts,
    not_expected_answer,
    outcome_for,
    refused_result,
    run_answer,
    run_terms,
    runner_issues,
    served_exceptions_for,
    served_verified_source,
)
from tests.unit.cloud.signing import signed, trusted_keys
from tests.unit.commands.image.test_image_check import BUILD, STARTERS

# The image assertions a build evaluates, as a server's bundle for a build run holds them.
IMAGE_DESCRIPTOR = signed(
    [
        text
        for text in (path.read_text(encoding="utf-8") for path in STARTER_FILES)
        if evaluates_assertion(IMAGE_BUILD.name, parse(text))
    ]
)
APPLICATION = "api"
REPOSITORY = "127.0.0.1:5000/acme/api"
JOB_RUN_ID = run_terms()["ci_identity"]["ci_run_id"]
_TOKENS = "/v1/runs/tokens"
_REPLY = "/v1/assurance/replies"
_EVENTS = "/v1/assurance/events"
_RECORDS = "/v1/assurance/records"
# The attestation the build gave, as the pipeline gave it.
ATTESTATION = IMAGE_FIXTURES / "attestation-image.sigstore.json"


def _head(project: Path) -> str:
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=project, capture_output=True, text=True, check=True
    ).stdout.strip()


def _terms(commit: str) -> dict[str, Any]:
    """The build run's terms for a job on ``commit``: pinned to the image bundle, owing all of it."""
    owed = [(a.id, a.version, a.digest) for a in IMAGE_DESCRIPTOR.assertions]
    answer = run_terms()
    answer["ci_identity"] |= {"commit": commit, "job_workflow_commit": commit, "repository_id": IMAGE_REPOSITORY_ID}
    answer["run_settings"] |= {
        "type": "build",
        "stack_id": None,
        "scanner_pin_digest": None,
        "environment_key": None,
        "application_key": APPLICATION,
        "scanner_check_mapping": None,
        "checks_enforced_in_advisory_mode": [],
        "exceptions_approved_by_the_run_starter": None,
        "change_author_approvals": None,
        "bundle": {
            "content_digest": IMAGE_DESCRIPTOR.content_digest,
            "tarball_digest": IMAGE_DESCRIPTOR.tarball_digest,
        },
        "required_assertions": [dict(zip(("id", "version", "digest"), item, strict=True)) for item in owed],
        "required_assertion_digest": required_assertion_digest(owed),
        "minimum_cli_version": IMAGE_DESCRIPTOR.minimum_cli_version,
        "expected_stages": ["plan"],
    }
    answer["run_settings"]["policy"]["is_production"] = None
    return answer


def _verified_attestation(attestation_digest: str, commit: str) -> dict[str, Any]:
    """What the server says when it verified an attestation: the contract's sample, about this build."""
    return {
        "outcome": "verified",
        "commit": commit,
        "ci_provider": "github_actions",
        "ci_instance": "github.com",
        "repository_id": "7001",
        "ci_run_id": JOB_RUN_ID,
        "ci_run_attempt": 1,
        "attestation_digest": attestation_digest,
        "image_digest": INDEX_IMAGE,
        "predicate_type": "https://slsa.dev/provenance/v0.2",
        "issuer": "https://token.actions.githubusercontent.com",
        "source_ref": "refs/heads/main",
        "signer_identity": "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main",
        "signer_commit": commit,
        "build_config": "https://github.com/acme/app/.github/workflows/build.yml@refs/heads/main",
        "signed_by_same_job": True,
        "runner_environment": "ci_hosted",
        "signed_at": "2026-11-01T10:02:41Z",
        "timestamp_source": "transparency_log",
        "log_entry": {"log_id": "c" * 64, "log_index": 151234567},
        "trust_root": {"name": "sigstore_public_good", "digest": "sha256:" + "4" * 64},
        "verifier": {"name": "iltero", "version": "0.1.0"},
        "verified_at": "2026-11-01T10:04:58Z",
    }


class Build:
    """A CI job in a linked project that builds an image: its project, its identity token, and its server."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        self.tmp_path, self.monkeypatch, self.capsys = tmp_path, monkeypatch, capsys
        self.project = git_project(tmp_path / "project", *STARTERS, linked=True)
        monkeypatch.chdir(self.project)
        monkeypatch.setattr(artifact_stage, "resolve_opa", lambda override: None)
        monkeypatch.delenv("ILTERO_ID_TOKEN", raising=False)
        runner_issues(monkeypatch, {"check_run_id": int(JOB_ID)})
        monkeypatch.setenv("ILTERO_API_URL", "https://api.example.test/v1")
        trust_keys(monkeypatch, trusted_keys())
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        github_event(tmp_path, monkeypatch, {"ref": "refs/heads/main"})
        monkeypatch.setenv("GITHUB_RUN_ID", JOB_RUN_ID)
        monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
        self.commit = _head(self.project)
        self.terms = _terms(self.commit)
        self.reply_changes: dict[str, Any] = {}
        # The image the server issues its reply for.
        self.image = INDEX_IMAGE
        # What the server changes in its answer to the token request.
        self.token_changes: dict[str, Any] = {}
        # What the server changes in its answer to the record sent with its files.
        self.record_answer_changes: dict[str, Any] = {}
        self.server = Server(
            {
                ("POST", _TOKENS): lambda request: json_response(
                    200,
                    self.terms
                    | {
                        "opened": True,
                        "run_token": RUN_TOKEN_VALUE,
                        "run_digest_key": RUN_DIGEST_KEY_VALUE,
                        "units_without_applied_identities": [],
                        "current_units_known_from": None,
                        "served_exceptions": served_exceptions_for(self.terms),
                    }
                    | self.token_changes,
                ),
                ("GET", "/v1/assurance/bundle"): lambda request: json_response(
                    200, IMAGE_DESCRIPTOR.model_dump(mode="json", by_alias=True)
                ),
                ("POST", _REPLY): lambda request: json_response(200, self.reply()),
                ("POST", _EVENTS): lambda request: outcome_for(request, lambda index: ("accepted", None)),
                ("POST", _RECORDS): self.record_answer,
            }
        )

        def transport(api_url: str, environ: object, *, sleep: object) -> Transport:
            return self.server.transport()

        monkeypatch.setattr(build_session, "Transport", transport)
        monkeypatch.setattr(submit, "Transport", transport)

    def record_answer(self, request: httpx.Request) -> httpx.Response:
        """The server keeps the record, with ``self.record_answer_changes`` applied to its answer."""
        answer = json.loads(outcome_for(request, lambda index: ("accepted", None)).read())
        return json_response(200, answer | self.record_answer_changes)

    def sent_parts(self) -> list[tuple[str, bytes]]:
        """The parts of the one request that carried the record."""
        (request,) = (request for request in self.server.requests if request.url.path == _RECORDS)
        return multipart_parts(request)

    def reply(self) -> dict[str, Any]:
        """The build's reply, issued for the unit's image, with ``self.reply_changes`` applied."""
        checked = checked_image(REPOSITORY, self.image).model_dump(mode="json")
        verified_source = served_verified_source(
            self.commit,
            JOB_RUN_ID,
            repository="acme/app",
            repository_id=IMAGE_REPOSITORY_ID,
            path=".github/workflows/build.yml",
        )
        reply = {
            "apiVersion": "iltero.com/v1",
            "kind": "AssuranceReply",
            "run_id": RUN_ID,
            "stage": "plan",
            "scope": {
                "stack_id": None,
                "environment_key": None,
                "application_key": APPLICATION,
                "change_digest": change_digest(IMAGE_BUILD.change_type, "root", None, checked),
            },
            "issued_at": "2026-11-03T18:30:00Z",
            "approvals": None,
            "evaluations": None,
            "verified_source": verified_source,
            "attestation_outcome": {"outcome": "not_sent"},
            "accepted_build": None,
            "commit_review": None,
            "apply_job_details": None,
        }
        return reply | self.reply_changes

    def check(self, *extra: str, build: tuple[str, ...] = BUILD, upload: bool = True) -> tuple[int, str]:
        argv = ["--scratch-dir", str(self.tmp_path / "state"), "image", "check", "--stage", "plan"]
        out = ["--out", str(self.tmp_path / "out")]
        self.monkeypatch.setattr(
            sys,
            "argv",
            ["iltero", *argv, *build, *out, "--application", APPLICATION, *extra, *(["--upload"] if upload else [])],
        )
        code = cli._run()
        captured = self.capsys.readouterr()
        return code, captured.out + captured.err

    def record(self) -> CAR:
        return CAR.model_validate_json((self.tmp_path / "out" / "units" / "root" / "car.json").read_bytes())

    def sent(self, path: str) -> list[dict[str, Any]]:
        return [json.loads(request.content) for request in self.server.requests if request.url.path == path]


@pytest.fixture
def build(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> Build:
    return Build(tmp_path, monkeypatch, capsys)


def test_a_tracked_build_without_an_upload_exits_2_and_asks_the_server_nothing(build: Build) -> None:
    code, output = build.check(upload=False)
    assert code == ExitCode.USAGE_ERROR and "Add --upload" in output
    assert build.server.requests == []
    assert not (build.tmp_path / "out").exists()


def test_the_build_is_checked_in_the_server_s_build_run(build: Build) -> None:
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert f"This stage opened run {RUN_ID} on the server." in output
    car = build.record()
    assert (car.run.id, car.run.opened_by) == (RUN_ID, "server")
    assert {event.provenance.served_by for event in car.events} == {"server"}
    (token_request,) = build.sent(_TOKENS)
    assert token_request == {"application_key": APPLICATION, "stage": "plan"}


def test_a_build_in_the_server_s_run_is_judged_at_the_time_the_server_issued_its_token(build: Build) -> None:
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    reference_time = build.record().stages[Stage.PLAN].reference_time
    assert (reference_time.value, reference_time.source) == (build.terms["server_time"], "server")


def test_the_reply_is_asked_for_the_unit_s_image(build: Build) -> None:
    build.check()
    (asked,) = build.sent(_REPLY)
    assert asked == {
        "unit": "root",
        "checked_content": {"kind": "container_image", "repository": REPOSITORY, "digest": INDEX_IMAGE},
        # An image's stages have no saved plan file or rendered plan to name.
        "saved_plan_file_digest": None,
        "rendered_plan": None,
        "addresses_named_in_the_plan": None,
    }


def test_each_input_reads_the_commit_the_server_verified(build: Build) -> None:
    built: list[ArtifactEnvelope] = []

    def envelope(**parts: Any) -> ArtifactEnvelope:
        built.append(artifact_envelope(**parts))
        return built[-1]

    build.monkeypatch.setattr(image_build_stage, "artifact_envelope", envelope)
    build.check()
    (shared,) = (made.common for made in built)
    assert shared["verified_source"]["commit"] == build.commit
    assert shared["attestation_outcome"] == {"outcome": "not_sent"}


def test_while_the_server_was_sent_no_attestation_the_record_says_it_was_not_sent(build: Build) -> None:
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    attestation = build.record().change.attestation
    assert attestation is not None and attestation.sent_to_server is False
    record = load_record(build.tmp_path / "out" / "units" / "root")
    assert (
        verify_record(
            record, signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
        ).problems
        == ()
    )
    assert "not sent to the server; the CLI did not check its signature" in build_line(record)
    assert " ".join(ATTESTATION_NOT_SENT.split()) in " ".join(output.split())


def test_upload_sends_the_record_with_its_index_then_the_results_with_the_reply_they_read(build: Build) -> None:
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    (batch,) = build.sent(_EVENTS)
    assert batch["reply_digest"] is not None and batch["run_id"] == RUN_ID
    assert [request.url.path for request in build.server.requests][-2:] == [_RECORDS, _EVENTS]
    said = " ".join(output.split())
    assert "Sent the unit's record with 1 file. The server found that the image index matches the record." in said


def test_the_index_is_sent_as_its_exact_bytes_named_by_the_record(build: Build) -> None:
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    change = build.record().change
    assert isinstance(change, ImageBuild)
    (_, record), (name, index) = build.sent_parts()
    assert record == (build.tmp_path / "out" / "units" / "root" / "car.json").read_bytes()
    assert name == change.index_evidence_ref
    assert index == (IMAGE_FIXTURES / "image-index.json").read_bytes() and digest_of_bytes(index) == INDEX_IMAGE


@pytest.mark.parametrize(
    "outcome",
    [
        "index_differs_from_record",
        "not_an_image_index",
        "platform_digests_differ_from_record",
        "holds_redacted_value",
    ],
)
def test_an_index_the_server_finds_unlike_the_record_exits_9_and_no_result_is_sent(build: Build, outcome: str) -> None:
    build.record_answer_changes = {"image_index_outcome": outcome}
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert f"({outcome})" in output and "the image index matches the record" not in " ".join(output.split())
    assert build.sent(_EVENTS) == []


def test_an_answer_that_does_not_say_whether_the_index_matches_exits_9(build: Build) -> None:
    build.record_answer_changes = {"image_index_outcome": None}
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "did not say whether the image index matches the record" in " ".join(output.split())


def test_a_record_refused_before_its_index_is_compared_names_only_the_refusal(build: Build) -> None:
    build.record_answer_changes = {
        "results": [refused_result("image_differs_from_pinned_image")],
        "image_index_outcome": None,
    }
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "image_differs_from_pinned_image" in output and "did not say whether" not in " ".join(output.split())


def test_a_record_and_index_the_server_already_has_are_reported_the_same_way(build: Build) -> None:
    build.server.routes[("POST", _RECORDS)] = lambda request: outcome_for(request, lambda index: ("duplicate", None))
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    said = " ".join(output.split())
    assert "with 1 file. The server found that the image index matches the record." in said
    assert "different version" not in said


@pytest.mark.parametrize(("outcome", "different"), [("conflict", False), ("duplicate", True)])
def test_a_matching_index_is_not_reported_when_the_server_keeps_another_record_of_the_build(
    build: Build, outcome: str, different: bool
) -> None:
    build.server.routes[("POST", _RECORDS)] = lambda request: outcome_for(
        request, lambda index: (outcome, None), different_in_attempt=different
    )
    _, output = build.check()
    said = " ".join(output.split())
    assert (
        "also sent the server a different version of the record" in said
        and "the image index matches the record" not in said
    )


def test_an_index_left_out_for_its_size_ends_the_upload_with_7(build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    def every_file_is_over(car: CAR, stage: Stage) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (), tuple(ref.ref_id for _, ref in image_files.listed(car, stage))

    image_files = sent_files("image_build")
    changed = dataclasses.replace(image_files, within_limits=every_file_is_over)
    monkeypatch.setattr(record_files, "sent_files", lambda activity: changed)
    code, output = build.check()
    assert code == ExitCode.RECORD_NOT_SAVED, output
    said = " ".join(output.split())
    assert "The server did not receive the image index units/root/plan/image-index.json" in said
    assert "did not say whether" not in said and "matches the record" not in said
    assert [name for name, _ in build.sent_parts()] == ["record"]


@pytest.mark.parametrize(
    ("change", "words"),
    [
        (lambda index: index | {"annotations": {"db_password": "hunter2-hunter2"}}, "cannot be sent"),
        (lambda index: {"a": 1}, "cannot be sent"),
    ],
    ids=["hidden_value", "not_an_index"],
)
def test_an_index_that_must_not_be_sent_is_refused_before_anything_is_sent(
    build: Build, change: Callable[[dict[str, Any]], dict[str, Any]], words: str
) -> None:
    """The bytes are the ones the record names, so only reading the file as an index finds what is wrong."""
    build.check()
    car, out = build.record(), build.tmp_path / "out"
    (ref,) = [ref for ref in car.evidence_refs if ref.path.endswith("image-index.json")]
    content = json.dumps(change(json.loads((out / ref.path).read_bytes()))).encode()
    (out / ref.path).write_bytes(content)
    named = ref.model_copy(update={"digest": digest_of_bytes(content), "size_bytes": len(content)})
    car = car.model_copy(update={"evidence_refs": [named if each == ref else each for each in car.evidence_refs]})
    files = record_files.listed_files(car, Stage.PLAN)
    assert [file.ref for file in files] == [named]
    with pytest.raises(IntegrityError, match=words):
        record_files.record_with_files(car, Stage.PLAN, b"{}", files, out)


@pytest.mark.parametrize(
    ("of_the_file", "of_the_index", "said_twice"),
    [
        ("holds_redacted_value", "holds_redacted_value", False),
        ("not_a_document_of_its_kind", "not_an_image_index", False),
        ("not_the_named_file", "index_differs_from_record", False),
        ("over_limit", "platform_digests_differ_from_record", True),
    ],
)
def test_a_fault_of_the_index_is_said_once_unless_the_index_answer_adds_to_it(
    build: Build, of_the_file: str, of_the_index: str, said_twice: bool
) -> None:
    def refuse(request: httpx.Request) -> httpx.Response:
        answer = json.loads(build.record_answer(request).read())
        answer["files"][0]["outcome"], answer["image_index_outcome"] = of_the_file, of_the_index
        return json_response(200, answer)

    build.server.routes[("POST", _RECORDS)] = refuse
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert " ".join(output.split()).count("While sending the record with its files") == (2 if said_twice else 1)


def test_an_index_whose_bytes_are_not_the_record_s_is_never_sent(build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    def edited(root: Path, name: str, max_bytes: int) -> bytes:
        content = read_member_up_to(root, name, max_bytes)
        return content + b" " if name.endswith("image-index.json") else content

    monkeypatch.setattr(record_files, "read_member_up_to", edited)
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert "is not the one the record names" in " ".join(output.split())
    assert not any(request.url.path == _RECORDS for request in build.server.requests)


def test_store_keeps_the_build_s_record_and_the_files_it_cites(build: Build, monkeypatch: pytest.MonkeyPatch) -> None:
    stored: list[ArtifactFile] = []

    def store(store: ArtifactStore, files: Sequence[ArtifactFile]) -> list[Stored]:
        stored.extend(files)
        return [Stored.STORED for _ in files]

    monkeypatch.setattr(AWS_S3, "store", store)
    build.terms = build.terms | {"artifact_store": artifact_store()}
    code, output = build.check("--store")
    assert code == ExitCode.COVERAGE_GAP, output
    car = build.record()
    assert {file.path for file in stored} == {ref.path for ref in car.evidence_refs} | {"units/root/car.json"}


def test_a_reply_issued_for_another_image_is_refused(build: Build) -> None:
    other = checked_image(REPOSITORY, "sha256:" + "9" * 64).model_dump(mode="json")
    build.reply_changes = {
        "scope": build.reply()["scope"] | {"change_digest": change_digest(IMAGE_BUILD.change_type, "root", None, other)}
    }
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED, output
    assert not (build.tmp_path / "out" / "units" / "root" / "car.json").exists()
    assert not (build.tmp_path / "out" / "units" / "root").exists()


def test_a_verified_commit_that_is_not_this_job_s_is_refused(build: Build) -> None:
    build.reply_changes = {"verified_source": build.reply()["verified_source"] | {"commit": "d" * 40}}
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED and "a different commit or CI run" in output


def test_an_answer_for_a_change_run_is_refused(build: Build) -> None:
    build.terms = run_terms()
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED and "a different run or stage from the one the CLI asked for" in output


def test_an_attestation_the_server_checked_is_kept_when_it_is_the_one_given(build: Build) -> None:
    given = digest_of_bytes(ATTESTATION.read_bytes())
    build.reply_changes = {"attestation_outcome": _verified_attestation(given, build.commit)}
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    attestation = build.record().change.attestation
    assert attestation is not None and attestation.sent_to_server is True
    line = build_line(load_record(build.tmp_path / "out" / "units" / "root"))
    assert "sent to the server; the server's answer is in the evaluation inputs the record keeps" in line


def test_verify_finds_a_record_that_no_longer_says_its_attestation_was_sent(build: Build) -> None:
    given = digest_of_bytes(ATTESTATION.read_bytes())
    build.reply_changes = {"attestation_outcome": _verified_attestation(given, build.commit)}
    build.check()
    unit = build.tmp_path / "out" / "units" / "root"
    document = json.loads((unit / "car.json").read_bytes())
    document["change"]["attestation"]["sent_to_server"] = False
    # Whoever edits the record also repairs the digest the plan stage counts the build by.
    counted = digest_of(document["change"])
    for coverage in (document["coverage"], document["stages"]["plan"]["coverage"]):
        coverage["subjects_in_scope"]["source_digest"] = counted
    (unit / "car.json").write_text(json.dumps(document))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(problem.where == "change.attestation" and "server's answer" in problem.message for problem in problems)


def test_verify_finds_a_kept_attestation_the_server_s_answer_is_not_about(build: Build) -> None:
    given = digest_of_bytes(ATTESTATION.read_bytes())
    build.reply_changes = {"attestation_outcome": _verified_attestation(given, build.commit)}
    build.check()
    unit = build.tmp_path / "out" / "units" / "root"
    document = json.loads((unit / "car.json").read_bytes())
    ref_id = document["change"]["attestation"]["evidence_ref"]
    (ref,) = [ref for ref in document["evidence_refs"] if ref["ref_id"] == ref_id]
    # Whoever swaps the kept attestation for another file also repairs its entry in the register.
    other = (IMAGE_FIXTURES / "attestation.sigstore.json").read_bytes()
    (build.tmp_path / "out" / ref["path"]).write_bytes(other)
    ref.update(
        digest=digest_of_bytes(other), size_bytes=len(other), source={**ref["source"], "digest": digest_of_bytes(other)}
    )
    (unit / "car.json").write_text(json.dumps(document))
    problems = verify_record(
        load_record(unit), signing_keys_source(), None, cited_files_hold=True, compare_with=NO_RECORDS_TO_COMPARE
    ).problems
    assert any(problem.where == "change.attestation" and "server's answer" in problem.message for problem in problems)


def test_an_attestation_the_server_checked_that_is_not_the_one_given_is_refused(build: Build) -> None:
    build.reply_changes = {"attestation_outcome": _verified_attestation("sha256:" + "8" * 64, build.commit)}
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED and "another attestation" in output
    assert not (build.tmp_path / "out" / "units" / "root").exists()


def test_an_attestation_the_server_checked_when_none_was_given_is_refused(build: Build) -> None:
    build.reply_changes = {"attestation_outcome": _verified_attestation("sha256:" + "8" * 64, build.commit)}
    without = tuple(part for part in BUILD if part not in ("--attestation", str(ATTESTATION)))
    code, output = build.check(build=without)
    assert code == ExitCode.INTEGRITY_FAILED and "the pipeline gave this build none" in output
    assert not (build.tmp_path / "out" / "units" / "root").exists()


@pytest.mark.parametrize("option", [("--advisory",), ("--assertions", "assertions")])
def test_options_a_run_the_server_opened_does_not_take_are_refused(build: Build, option: tuple[str, ...]) -> None:
    code, output = build.check(*option)
    assert code == ExitCode.USAGE_ERROR and "A run the server opened does not accept" in output
    assert build.server.requests == []


def test_a_build_run_needs_its_application(build: Build) -> None:
    argv = ["--scratch-dir", str(build.tmp_path / "state"), "image", "check", "--stage", "plan"]
    build.monkeypatch.setattr(sys, "argv", ["iltero", *argv, *BUILD, "--out", str(build.tmp_path / "out")])
    code = cli._run()
    output = build.capsys.readouterr()
    assert code == ExitCode.USAGE_ERROR and "--application" in output.out + output.err
    assert build.server.requests == []


def test_a_metadata_file_about_another_image_stops_the_check_before_the_server_is_asked(build: Build) -> None:
    other = f"{REPOSITORY}:1.4.2@sha256:{'9' * 64}"
    mistyped = tuple(other if part.startswith(f"{REPOSITORY}:") else part for part in BUILD)
    code, _ = build.check(build=mistyped)
    assert code in (ExitCode.INVALID_INPUT, ExitCode.USAGE_ERROR)
    assert build.server.requests == []


def test_a_verified_ci_run_that_is_not_this_job_s_is_refused(build: Build) -> None:
    build.reply_changes = {"verified_source": build.reply()["verified_source"] | {"ci_run_id": "1"}}
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED and "a different commit or CI run" in output


def test_a_build_reply_without_the_verified_commit_is_refused() -> None:
    answer = RunTermsResponse.model_validate(_terms("c" * 40))
    with pytest.raises(IntegrityError, match="without the commit it verified"):
        check_verified_source(NO_REPLY, answer)


def test_served_build_refuses_the_settings_of_a_change_run() -> None:
    with pytest.raises(IntegrityError, match="settings of a change run"):
        served_build(RunTokenResponse.model_validate(run_answer()), None)


def test_a_build_run_has_no_environment_for_a_change_stage() -> None:
    answer = _terms("c" * 40) | {
        "opened": True,
        "run_token": RUN_TOKEN_VALUE,
        "run_digest_key": RUN_DIGEST_KEY_VALUE,
        "units_without_applied_identities": [],
        "current_units_known_from": None,
        "served_exceptions": None,
    }
    terms = RunTerms(served_build(RunTokenResponse.model_validate(answer), None), advisory=False)
    assert terms.production is None
    with pytest.raises(IntegrityError, match="build run, which has no environment"):
        terms.environment(None, None, None)  # type: ignore[arg-type]


def test_application_is_refused_in_a_local_check(build: Build) -> None:
    code, output = build.check("--local", upload=False)
    assert code == ExitCode.USAGE_ERROR and "A local check has none" in " ".join(output.split())
    assert build.server.requests == []


def test_an_attestation_the_server_refused_was_sent_to_it(build: Build) -> None:
    given = digest_of_bytes(ATTESTATION.read_bytes())
    refused = {key: _verified_attestation(given, build.commit)[key] for key in ("attestation_digest", "trust_root")}
    refused |= {
        "outcome": "refused",
        "reason": "signature_invalid",
        "verifier": {"name": "iltero", "version": "0.1.0"},
        "verified_at": "2026-11-01T10:04:58Z",
    }
    build.reply_changes = {"attestation_outcome": refused}
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    attestation = build.record().change.attestation
    assert attestation is not None and attestation.sent_to_server is True
    record = load_record(build.tmp_path / "out" / "units" / "root")
    assert "the server's answer is in the evaluation inputs the record keeps" in build_line(record)
    # Every kept input holds the refusal, which the line points to.
    assert record.car.events
    for event in record.car.events:
        (ref,) = [each for each in record.car.evidence_refs if each.digest == event.provenance.input_digest]
        kept = json.loads((build.tmp_path / "out" / ref.path).read_bytes())
        assert kept["attestation_outcome"]["outcome"] == "refused"


def test_no_notice_when_the_pipeline_gave_no_attestation(build: Build) -> None:
    without = tuple(part for part in BUILD if part not in ("--attestation", str(ATTESTATION)))
    code, output = build.check(build=without)
    assert code == ExitCode.COVERAGE_GAP, output
    assert " ".join(ATTESTATION_NOT_SENT.split()) not in " ".join(output.split())
    assert build.record().change.attestation is None


def test_an_answer_that_the_run_does_not_expect_the_stage_stops_the_build_with_9(build: Build) -> None:
    body = not_expected_answer(stage="post_verify", expected_stages=["pre_deploy", "post_deploy"])
    build.server.routes[("POST", _TOKENS)] = lambda request: json_response(200, body)
    code, output = build.check()
    assert code == ExitCode.INTEGRITY_FAILED and "This check asked for the plan stage" in output, output
    assert not (build.tmp_path / "out").exists()


@pytest.mark.parametrize("key", [None, "irk" + "_" + "K" * 42 + "B"], ids=["no key", "a malformed key"])
def test_a_token_answer_without_a_valid_run_digest_key_stops_the_build_with_4(build: Build, key: str | None) -> None:
    build.token_changes = {"run_digest_key": key}
    code, output = build.check()
    assert code == ExitCode.EVALUATOR_ERROR, output
    assert key is None or all(form.decode() not in output for form in key_forms(key))
    assert not (build.tmp_path / "out").exists()


# A check the server added to the list that stops the stage in advisory mode, which no activity fixes.
ADDED_CHECK = "ILT.IMAGE.ARTIFACT.CUSTOM.A_CHECK_THE_SERVER_ADDED"


def test_the_record_and_the_summary_of_a_build_keep_the_list_of_checks_the_server_served(build: Build) -> None:
    build.terms["run_settings"]["checks_enforced_in_advisory_mode"] = [ADDED_CHECK]
    code, output = build.check()
    assert code == ExitCode.COVERAGE_GAP, output
    assert build.record().stages[Stage.PLAN].checks_enforced_in_advisory_mode == [ADDED_CHECK]
    summary = json.loads((build.tmp_path / "out" / "units" / "root" / "plan" / "summary.json").read_bytes())
    assert summary["checks_enforced_in_advisory_mode"] == [ADDED_CHECK]


def test_a_file_with_no_key_that_verifies_bundles_stops_before_anything_is_sent(build: Build) -> None:
    """A file with no such key is an input the CLI cannot use, so it exits 5."""
    asked = runner_issues(build.monkeypatch, {"check_run_id": int(JOB_ID)})
    trust_keys(build.monkeypatch, {})
    code, output = build.check()
    assert code == ExitCode.INVALID_INPUT, output
    assert "lists no key that can verify assertion bundles" in output, output
    assert (asked, build.server.requests) == ([], [])
