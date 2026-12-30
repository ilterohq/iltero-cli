"""The answer to a record sent with files: its model, how problems fold into one exit code, and the 503 resend."""

from __future__ import annotations

import dataclasses
import uuid
from typing import Any

import pytest
from pydantic import ValidationError

from iltero.cloud.credentials import RunToken
from iltero.cloud.models.ingest import MAX_RECORD_FILES, RecordFileResult, RecordSubmissionOutcome, SubmissionOutcome
from iltero.cloud.multipart import build_multipart
from iltero.cloud.record_files import strongest
from iltero.cloud.sent_files import LARGEST_REQUEST
from iltero.cloud.upload_routes import UPLOAD_EVENTS, UPLOAD_RECORD
from iltero.core.exceptions import IntegrityError, InvalidInputError, RecordNotSavedError
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import Recorder, json_response

DIGEST = "sha256:" + "1" * 64
WORDS = (
    "accepted",
    "over_limit",
    "not_carried",
    "not_the_named_file",
    "not_a_document_of_its_kind",
    "holds_redacted_value",
)


def _file(**changes: Any) -> dict[str, Any]:
    return {
        "ref_id": "plan.json",
        "document": "redacted_plan",
        "part_digest": DIGEST,
        "size_bytes": 4,
        "outcome": "accepted",
        **changes,
    }


def _answer(**changes: Any) -> dict[str, Any]:
    answer: dict[str, Any] = {
        "apiVersion": "iltero.com/v1",
        "kind": "SubmissionOutcome",
        "submission_id": str(uuid.uuid4()),
        "received_at": "2026-09-16T18:31:00Z",
        "body_digest": DIGEST,
        "results": [
            {
                "index": 0,
                "outcome": "accepted",
                "reason": None,
                "event_id": str(uuid.UUID(int=1)),
                "event_digest": DIGEST,
                "conflicts_with": None,
                "different_content_kept_in_this_attempt": False,
            }
        ],
        "record_part_digest": DIGEST,
        "files": [_file()],
        "image_index_outcome": None,
    }
    answer.update(changes)
    return answer


@pytest.mark.parametrize("word", WORDS)
def test_each_outcome_word_of_a_file_is_read(word: str) -> None:
    assert RecordSubmissionOutcome.model_validate(_answer(files=[_file(outcome=word)])).files[0].outcome == word


@pytest.mark.parametrize("word", ["not_checked", "ok", "", "Accepted"])
def test_any_other_outcome_word_is_refused(word: str) -> None:
    with pytest.raises(ValidationError):
        RecordSubmissionOutcome.model_validate(_answer(files=[_file(outcome=word)]))


def test_the_answer_refuses_a_missing_field_and_an_unknown_one() -> None:
    for name in ("record_part_digest", "files", "image_index_outcome"):
        with pytest.raises(ValidationError):
            RecordSubmissionOutcome.model_validate({k: v for k, v in _answer().items() if k != name})
    with pytest.raises(ValidationError):
        RecordSubmissionOutcome.model_validate(_answer(more=1))
    with pytest.raises(ValidationError):
        RecordSubmissionOutcome.model_validate(_answer(files=[_file(more=1)]))
    with pytest.raises(ValidationError):
        RecordSubmissionOutcome.model_validate(_answer(files=[_file(document="other")]))


def test_a_file_with_no_part_kept_has_no_size_and_the_entries_are_at_most_257() -> None:
    RecordFileResult.model_validate(_file(part_digest=None, size_bytes=0, outcome="not_carried"))
    with pytest.raises(ValidationError):
        RecordFileResult.model_validate(_file(part_digest=None, size_bytes=5, outcome="not_carried"))
    assert MAX_RECORD_FILES == 257
    RecordSubmissionOutcome.model_validate(_answer(files=[_file()] * MAX_RECORD_FILES))
    with pytest.raises(ValidationError):
        RecordSubmissionOutcome.model_validate(_answer(files=[_file()] * (MAX_RECORD_FILES + 1)))


def test_an_answer_to_a_plain_upload_stays_the_old_one_and_refuses_the_new_fields() -> None:
    plain = {k: v for k, v in _answer().items() if k not in ("record_part_digest", "files", "image_index_outcome")}
    SubmissionOutcome.model_validate(plain)
    with pytest.raises(ValidationError):
        SubmissionOutcome.model_validate(_answer())


def test_problems_fold_by_the_exit_codes_precedence_and_never_the_numeric_maximum() -> None:
    assert strongest([RecordNotSavedError("a"), IntegrityError("b")]).code == ExitCode.INTEGRITY_FAILED
    assert strongest([IntegrityError("b"), InvalidInputError("c")]).code == ExitCode.INVALID_INPUT
    assert strongest([RecordNotSavedError("a")]).code == ExitCode.RECORD_NOT_SAVED


def test_the_messages_of_problems_with_the_winning_code_are_all_said() -> None:
    error = strongest([IntegrityError("one."), RecordNotSavedError("two."), IntegrityError("three.")])
    assert error.code == ExitCode.INTEGRITY_FAILED and error.message == "one. three."


def test_a_busy_server_gets_the_identical_body_with_the_same_boundary_once_it_has_waited(run_token: RunToken) -> None:
    form = build_multipart([("record", b'{"a":1}'), ("plan.json", b"[]")], LARGEST_REQUEST)
    busy = json_response(503, {"detail": "busy"}, {"Retry-After": "2"})
    answered = json_response(200, _answer(body_digest=DIGEST))
    recorder = Recorder(busy, answered)
    with recorder.transport() as transport:
        transport.exchange(UPLOAD_RECORD, run_token, form=form)
    first, second = recorder.requests
    assert first.content == second.content == form.content
    assert first.headers["Content-Type"] == second.headers["Content-Type"] == form.content_type
    assert len(recorder.waits) == 1 and 2 <= recorder.waits[0] <= 3


def test_a_server_that_stays_busy_gets_the_same_bytes_four_times_then_the_upload_ends_with_7(
    run_token: RunToken,
) -> None:
    form = build_multipart([("record", b"{}")], LARGEST_REQUEST)
    busy = [json_response(503, {}, {"Retry-After": "1"}) for _ in range(4)]
    recorder = Recorder(*busy)
    with recorder.transport() as transport, pytest.raises(RecordNotSavedError, match="was busy"):
        transport.exchange(UPLOAD_RECORD, run_token, form=form)
    assert len({request.content for request in recorder.requests}) == 1 and len(recorder.requests) == 4


def test_a_multipart_body_is_refused_by_a_route_that_takes_none_and_never_beside_a_json_body(
    run_token: RunToken,
) -> None:
    recorder = Recorder()
    form = build_multipart([("record", b"{}")], LARGEST_REQUEST)
    with recorder.transport() as transport:
        with pytest.raises(TypeError, match="takes no multipart body"):
            transport.exchange(UPLOAD_RECORD, run_token, body=None, file=b"x", form=form)
        with pytest.raises(TypeError, match="takes no multipart body"):
            transport.exchange(UPLOAD_EVENTS, run_token, form=form)
    assert recorder.requests == []


def test_a_body_over_the_limit_is_never_sent(run_token: RunToken) -> None:
    assert UPLOAD_RECORD.with_files is not None
    small = dataclasses.replace(
        UPLOAD_RECORD, with_files=dataclasses.replace(UPLOAD_RECORD.with_files, max_body_bytes=10)
    )
    recorder = Recorder()
    with recorder.transport() as transport, pytest.raises(InvalidInputError, match="the request is"):
        transport.exchange(small, run_token, form=build_multipart([("record", b"{}")], LARGEST_REQUEST))
    assert recorder.requests == []
