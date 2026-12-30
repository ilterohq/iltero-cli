"""The CLI's copy of a run answer: its own rules, and the store it names."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest
from iltero_schemas.models.common.assertion import TargetKind
from iltero_schemas.models.common.fields import (
    MAX_PATH_COMPONENTS,
    MAX_PATH_LENGTH,
    RUN_ID_LENGTH,
    STORE_KEY_DIGEST_HEX_LENGTH,
    STORE_KEY_MAX_BYTES,
    STORE_PREFIX_MAX_BYTES,
    MemberPath,
)
from iltero_schemas.vectors.paths import VECTORS
from pydantic import TypeAdapter, ValidationError

from iltero.assurance.context.subjects import subject_block, subject_ref, unit_subject_identity
from iltero.cloud.models.ingest import AssuranceEventBatch, EventResult
from iltero.cloud.models.runs import ChangeRunCloseRequest, RunCloseRequest, RunTermsResponse, RunTokenResponse
from tests.unit.cloud.conftest import RUN_ID, STACK_ID, artifact_store, run_answer
from tests.unit.commands.iac.test_iac_check_tracked import Tracked


def test_an_artifact_store_for_this_run_is_accepted() -> None:
    answer = RunTokenResponse.model_validate(run_answer(artifact_store=artifact_store()))
    assert answer.artifact_store is not None
    assert answer.artifact_store.uri_prefix.endswith(f"/{RUN_ID}/")


def test_an_artifact_store_for_another_run_is_refused() -> None:
    with pytest.raises(ValidationError, match="run's id"):
        RunTokenResponse.model_validate(
            run_answer(artifact_store=artifact_store(uri_prefix="s3://acme-evidence/runs/other/"))
        )


def test_an_artifact_store_whose_prefix_holds_the_run_token_is_refused() -> None:
    answer = run_answer(artifact_store=artifact_store())
    answer["artifact_store"]["uri_prefix"] = f"s3://acme-evidence/{answer['run_token']}/{RUN_ID}/"
    with pytest.raises(ValidationError, match="holds the run token"):
        RunTokenResponse.model_validate(answer)


def test_an_artifact_store_whose_lock_has_passed_is_refused() -> None:
    with pytest.raises(ValidationError, match="lock date"):
        RunTokenResponse.model_validate(
            run_answer(artifact_store=artifact_store(retention_until="2026-09-16T18:00:00Z"))
        )


def test_a_token_that_expires_when_it_is_issued_is_refused() -> None:
    with pytest.raises(ValidationError, match="expire"):
        RunTokenResponse.model_validate(run_answer(expires_at="2026-09-16T18:30:00Z"))


def test_the_run_terms_have_no_secret_fields() -> None:
    with pytest.raises(ValidationError, match="extra"):
        RunTermsResponse.model_validate(run_answer())


def test_a_token_answer_says_whether_it_opened_the_run() -> None:
    assert RunTokenResponse.model_validate(run_answer(opened=False)).opened is False
    answer = run_answer()
    del answer["opened"]
    with pytest.raises(ValidationError, match="opened"):
        RunTokenResponse.model_validate(answer)


def test_a_close_request_names_the_stack_and_the_environment_only() -> None:
    request = RunCloseRequest(ChangeRunCloseRequest(stack_id=STACK_ID, environment_key="production"))
    assert request.model_dump(mode="json") == {"stack_id": STACK_ID, "environment_key": "production"}
    with pytest.raises(ValidationError, match="extra"):
        RunCloseRequest.model_validate({"stack_id": STACK_ID, "environment_key": "production", "run_id": RUN_ID})


class TestUploadMessages:
    def test_a_result_named_without_its_digest_is_refused(self) -> None:
        result = {"index": 0, "outcome": "accepted", "reason": None, "event_id": RUN_ID}
        with pytest.raises(ValidationError, match="together"):
            EventResult.model_validate(
                {
                    **result,
                    "event_digest": None,
                    "conflicts_with": None,
                    "different_content_kept_in_this_attempt": False,
                }
            )

    def test_a_refusal_without_a_reason_is_refused(self) -> None:
        result = {"index": 0, "outcome": "rejected", "reason": None, "event_id": None, "event_digest": None}
        with pytest.raises(ValidationError, match="reason"):
            EventResult.model_validate(
                {**result, "conflicts_with": None, "different_content_kept_in_this_attempt": None}
            )

    @pytest.mark.parametrize(
        ("outcome", "reason", "different"),
        [("accepted", None, None), ("duplicate", None, None), ("rejected", "run_mismatch", False)],
    )
    def test_different_content_in_the_attempt_is_told_exactly_for_a_document_taken(
        self, outcome: str, reason: str | None, different: bool | None
    ) -> None:
        result = {"index": 0, "outcome": outcome, "reason": reason, "event_id": RUN_ID, "conflicts_with": None}
        with pytest.raises(ValidationError, match="exactly for a document the server took"):
            EventResult.model_validate(
                {**result, "event_digest": "sha256:" + "1" * 64, "different_content_kept_in_this_attempt": different}
            )

    def test_an_answer_that_does_not_tell_about_different_content_is_refused(self) -> None:
        result = {"index": 0, "outcome": "accepted", "reason": None, "event_id": RUN_ID, "conflicts_with": None}
        with pytest.raises(ValidationError, match="different_content_kept_in_this_attempt"):
            EventResult.model_validate({**result, "event_digest": "sha256:" + "1" * 64})

    def test_a_batch_naming_another_unit_than_its_results_is_refused(self, tracked_event: dict[str, Any]) -> None:
        batch = {"apiVersion": "iltero.com/v1", "kind": "AssuranceEventBatch", "run_id": RUN_ID, "stage": "plan"}
        with pytest.raises(ValidationError, match="unit"):
            AssuranceEventBatch.model_validate(
                {**batch, "unit": "other", "reply_digest": None, "events": [tracked_event]}
            )

    def test_a_batch_of_a_stage_that_reads_nothing_from_the_server_s_reply_names_no_reply_document(
        self, tracked_event: dict[str, Any]
    ) -> None:
        batch = {
            "apiVersion": "iltero.com/v1",
            "kind": "AssuranceEventBatch",
            "run_id": RUN_ID,
            "stage": "plan",
            "unit": "root",
        }
        assert AssuranceEventBatch.model_validate({**batch, "reply_digest": None, "events": [tracked_event]})
        with pytest.raises(ValidationError, match="reply_digest is present exactly when"):
            AssuranceEventBatch.model_validate(
                {**batch, "reply_digest": "sha256:" + "a" * 64, "events": [tracked_event]}
            )

    def test_a_batch_whose_events_name_two_activities_is_refused(self, tracked_event: dict[str, Any]) -> None:
        """The contract's sample image build event, moved into the batch's run, unit and stage."""
        sample = json.loads((VECTORS / "records" / "image" / "local_run_build.json").read_text(encoding="utf-8"))
        image_event = copy.deepcopy(sample["events"][0])
        image_event["provenance"]["run"] = tracked_event["provenance"]["run"]
        identities = [unit_subject_identity("root")]
        image_event["subject"] = subject_block(subject_ref(TargetKind.ARTIFACT, identities), identities)
        batch = {
            "apiVersion": "iltero.com/v1",
            "kind": "AssuranceEventBatch",
            "run_id": RUN_ID,
            "stage": "plan",
            "unit": "root",
        }
        with pytest.raises(ValidationError, match="not of the activity the batch's other events name"):
            AssuranceEventBatch.model_validate({**batch, "reply_digest": None, "events": [tracked_event, image_event]})

    def test_a_pre_deploy_batch_names_the_reply_document_its_checks_read(self, tracked_event: dict[str, Any]) -> None:
        """The digest is checked before the events: a batch of a stage that reads the server's reply must name it."""
        batch = {"apiVersion": "iltero.com/v1", "kind": "AssuranceEventBatch", "run_id": RUN_ID, "unit": "root"}
        with pytest.raises(ValidationError, match="reply_digest is present exactly when"):
            AssuranceEventBatch.model_validate(
                {**batch, "stage": "pre_deploy", "reply_digest": None, "events": [tracked_event]}
            )


@pytest.fixture
def tracked_event(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> dict[str, Any]:
    """One check result of a tracked plan stage, as its record holds it."""
    job = Tracked(tmp_path, monkeypatch, capsys)
    job.tracked()
    event: dict[str, Any] = json.loads((tmp_path / "out" / "units" / "root" / "car.json").read_bytes())["events"][0]
    return event


def test_a_run_of_any_type_but_a_change_run_is_refused() -> None:
    answer = run_answer()
    assert RunTokenResponse.model_validate(answer).run_settings.type == "change"
    answer["run_settings"]["type"] = "build"
    with pytest.raises(ValidationError):
        RunTokenResponse.model_validate(answer)


def test_run_settings_that_do_not_name_the_run_type_are_refused() -> None:
    answer = run_answer()
    del answer["run_settings"]["type"]
    with pytest.raises(ValidationError):
        RunTokenResponse.model_validate(answer)


@pytest.mark.parametrize(
    ("ref", "accepted"),
    [
        ("acme/app/.github/workflows/deploy.yml@refs/tags/v1.2.0", True),
        ("acme/shared/.github/workflows/terraform.yml@" + "0" * 40, True),
        ("acme/shared/.github/workflows/terraform.yml@" + "0" * 7, False),
        ("acme/shared/.github/workflows/terraform.yml@main", False),
        ("acme/shared/.github/workflows/terraform.yml@" + "0" * 39, False),
        ("acme/shared/.github/workflows/terraform.yml@" + "0" * 41, False),
        ("acme/shared/.github/workflows/terraform.yml@" + "A" * 40, False),
    ],
    ids=["tag", "full commit", "short commit", "bare branch", "39 digits", "41 digits", "upper case"],
)
@pytest.mark.parametrize("field", ["workflow_ref", "job_workflow_ref"])
def test_a_workflow_is_named_by_a_ref_or_a_full_commit(field: str, ref: str, accepted: bool) -> None:
    answer = run_answer()
    answer["ci_identity"][field] = ref
    if accepted:
        assert getattr(RunTokenResponse.model_validate(answer).ci_identity, field) == ref
    else:
        with pytest.raises(ValidationError):
            RunTokenResponse.model_validate(answer)


def test_the_longest_store_key_fits_the_key_limit_of_s3() -> None:
    longest_path = _longest_member_path()
    key = (
        "p" * STORE_PREFIX_MAX_BYTES
        + "0" * RUN_ID_LENGTH
        + "/"
        + "0" * STORE_KEY_DIGEST_HEX_LENGTH
        + "/"
        + longest_path
    )
    assert len(key.encode()) <= STORE_KEY_MAX_BYTES


def test_a_store_prefix_longer_than_the_contract_allows_is_refused() -> None:
    long_prefix = "s3://acme-evidence/" + "a" * STORE_PREFIX_MAX_BYTES + f"/{RUN_ID}/"
    with pytest.raises(ValidationError):
        RunTokenResponse.model_validate(run_answer(artifact_store=artifact_store(uri_prefix=long_prefix)))


def _longest_member_path() -> str:
    """The longest path a record may cite, found by trying every length and depth against the contract's rules."""
    adapter = TypeAdapter(MemberPath)
    for length in range(MAX_PATH_LENGTH, 0, -1):
        for depth in range(1, MAX_PATH_COMPONENTS + 1):
            size = (length - (depth - 1)) // depth
            if size < 1:
                continue
            path = "/".join(["a" * size] * depth)
            try:
                adapter.validate_python(path)
            except ValidationError:
                continue
            return path
    raise AssertionError("the contract accepts no path")
