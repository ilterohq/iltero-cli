"""A record sent with the files its stage reads scanner reports with: the request, the order, and each answer."""

from __future__ import annotations

import dataclasses
import json
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.record_files import EvidenceRef
from iltero_schemas.models.common.sent_documents import SentDocumentLimits
from iltero_schemas.models.iac import stage_files

from iltero.assurance.car.record_package import read_record
from iltero.cloud import record_files, sent_files, submit
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.ingest import FileOutcome
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import Server, json_response, multipart_parts, outcome_for
from tests.unit.cloud.test_submit import EVENTS, RECORD, _accepted, _upload, out_dir

__all__ = ["out_dir"]

# Three files of the stage's folder, listed in an order that is not the register's (the register lists them by path).
SENT_ORDER = ("plan/served-exceptions.json", "plan/events.json", "plan/redaction-policy.json")
DOCUMENTS = ("redacted_plan", "scanner_report", "scanner_observations")


def _refs(out_dir: Path) -> list[EvidenceRef]:
    car, _ = read_record(out_dir / "units" / "root" / "car.json")
    by_id = {ref.ref_id: ref for ref in car.evidence_refs}
    return [by_id[name] for name in SENT_ORDER]


def _use(monkeypatch: pytest.MonkeyPatch, **changes: Any) -> None:
    """Change how the stages of an infrastructure change send files."""
    now = dataclasses.replace(sent_files.sent_files("iac_change"), **changes)
    monkeypatch.setattr(record_files, "sent_files", lambda activity: now)


def _list(monkeypatch: pytest.MonkeyPatch, refs: list[EvidenceRef]) -> None:
    """The plan stage lists ``refs`` as the files it sends with its record. The contract decides which are over the
    limits, from the sizes the register names."""

    def listing(car: object, stage: object) -> list[tuple[str, EvidenceRef]]:
        return list(zip(DOCUMENTS, refs, strict=True))

    monkeypatch.setattr(stage_files, "sent_documents", listing)
    _use(monkeypatch, listed=listing)


@pytest.fixture
def listed(out_dir: Path, monkeypatch: pytest.MonkeyPatch) -> list[EvidenceRef]:
    """The plan stage lists three files to send with its record, and all three are within the server's limits."""
    refs = _refs(out_dir)
    _list(monkeypatch, refs)
    return refs


@pytest.fixture
def oversized(out_dir: Path, monkeypatch: pytest.MonkeyPatch) -> list[EvidenceRef]:
    """Three files, of which the register names the middle one larger than the server accepts."""
    refs = _refs(out_dir)
    refs[1] = refs[1].model_copy(update={"size_bytes": 7 * 1024 * 1024})
    _list(monkeypatch, refs)
    return refs


def entry(ref: EvidenceRef, document: str, outcome: str = "accepted", *, sent: bool = True) -> dict[str, Any]:
    """The server's entry for one file."""
    return {
        "ref_id": ref.ref_id,
        "document": document,
        "part_digest": ref.digest if sent else None,
        "size_bytes": ref.size_bytes if sent else 0,
        "outcome": outcome,
    }


def with_files(
    refs: list[EvidenceRef], change: Callable[[list[dict[str, Any]], dict[str, Any]], None] | None = None
) -> Any:
    """A handler that answers a multipart record upload as the server does, and lets ``change`` alter the files'
    entries and the answer's other fields."""

    def handle(request: httpx.Request) -> httpx.Response:
        record = multipart_parts(request)[0][1]
        files = [entry(ref, document) for document, ref in zip(DOCUMENTS, refs, strict=True)]
        answer: dict[str, Any] = {
            "apiVersion": "iltero.com/v1",
            "kind": "SubmissionOutcome",
            "submission_id": str(uuid.uuid4()),
            "received_at": "2026-09-16T18:31:00Z",
            "body_digest": digest(request.content),
            "results": [
                {
                    "index": 0,
                    "outcome": "accepted",
                    "reason": None,
                    "event_id": str(uuid.UUID(int=1)),
                    "event_digest": digest(record),
                    "conflicts_with": None,
                    "different_content_kept_in_this_attempt": False,
                }
            ],
            "record_part_digest": digest(record),
            "files": files,
            "image_index_outcome": None,
        }
        if change is not None:
            change(files, answer)
        return json_response(200, answer)

    return handle


def serve(refs: list[EvidenceRef], change: Any = None) -> Server:
    return Server({EVENTS: lambda request: outcome_for(request, _accepted), RECORD: with_files(refs, change)})


def run(server: Server, out_dir: Path, token: RunToken) -> tuple[ExitCode, list[str]]:
    return _upload(server, out_dir, token)


def test_the_record_goes_first_in_one_multipart_body_with_the_files_in_the_order_the_record_lists_them(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    server = serve(listed)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.OK, said
    request = server.requests[0]
    parts = multipart_parts(request)
    assert [name for name, _ in parts] == ["record", *(ref.ref_id for ref in listed)]
    assert parts[0][1] == (out_dir / "units" / "root" / "car.json").read_bytes()
    for (_, content), ref in zip(parts[1:], listed, strict=True):
        assert content == (out_dir / ref.path).read_bytes()
    assert request.headers["Content-Length"] == str(len(request.content))


def test_the_results_follow_the_record_and_its_files(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    server = serve(listed)
    run(server, out_dir, run_token)
    assert [(r.method, r.url.path) for r in server.requests] == [RECORD, EVENTS]


def test_a_record_with_files_is_kept_as_a_receipt_with_the_files_answer(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    run(serve(listed), out_dir, run_token)
    receipts = [json.loads(p.read_bytes()) for p in (out_dir / "units" / "root" / "plan" / "uploads").glob("*.json")]
    kept = next(r for r in receipts if r["route"] == "upload_record")
    assert [f["outcome"] for f in kept["files"]] == ["accepted"] * 3


def test_a_file_that_is_not_the_one_the_record_names_is_never_sent(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    (out_dir / listed[1].path).write_bytes(b"[]")
    server = serve(listed)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any("is not the one the record names. Its bytes changed" in line for line in said)


@pytest.mark.parametrize("append", [b" ", b"x"])
def test_a_byte_appended_to_a_listed_file_is_exit_9_and_nothing_is_sent(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef], append: bytes
) -> None:
    path = out_dir / listed[0].path
    path.write_bytes(path.read_bytes() + append)
    server = serve(listed)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any(f"The file {listed[0].path} is not the one the record names" in line for line in said)


@pytest.mark.parametrize(
    "limits", [SentDocumentLimits(max_bytes=10, max_values=300_000), SentDocumentLimits(5 * 1024 * 1024, 5)]
)
def test_a_record_over_the_servers_limits_is_refused_before_anything_is_sent_on_both_forms(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch, limits: SentDocumentLimits, request: Any
) -> None:
    monkeypatch.setattr(record_files, "RECORD_LIMITS", limits)
    for with_listed in (False, True):
        if with_listed:
            request.getfixturevalue("listed")
        server = serve(_refs(out_dir))
        code, said = run(server, out_dir, run_token)
        assert code == ExitCode.INVALID_INPUT and server.requests == []
        assert any("The record is too large to send" in line and "Nothing was sent" in line for line in said)


def _over(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
    files[1] = {**files[1], "part_digest": None, "size_bytes": 0, "outcome": "over_limit"}


def test_a_file_the_cli_left_out_still_lets_the_record_and_the_rest_go_and_stops_with_7_naming_it(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    server = serve(oversized, _over)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert [name for name, _ in multipart_parts(server.requests[0])] == [
        "record",
        oversized[0].ref_id,
        oversized[2].ref_id,
    ]
    assert [r.url.path for r in server.requests] == [RECORD[1], EVENTS[1]]
    assert any(
        f"The server did not receive the scanner report {oversized[1].path}, because it is larger than the server "
        "accepts. The CLI sent the record and everything else. The file stays under --out." in " ".join(line.split())
        for line in said
    )


def _not_taken(answer: dict[str, Any], outcome: str, reason: str) -> None:
    unnamed = dict.fromkeys(("event_id", "event_digest", "different_content_kept_in_this_attempt"))
    answer["results"][0].update(outcome=outcome, reason=reason, **unnamed)


def _invalid(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
    _not_taken(answer, "invalid", "schema_invalid")
    files.clear()


def test_a_left_out_file_is_named_and_the_exit_is_7_when_the_record_is_answered_with_a_defect(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    code, said = run(serve(oversized, _invalid), out_dir, run_token)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert any("The CLI left out the scanner report" in line for line in said)


def test_a_left_out_file_is_named_when_the_record_is_answered_with_files_it_could_not_have_read(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    def invalid_with_files(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        _over(files, answer)
        _not_taken(answer, "invalid", "schema_invalid")

    code, said = run(serve(oversized, invalid_with_files), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("answered for files of a record it could not read" in line for line in said)
    assert any("The CLI left out the scanner report" in line for line in said)


def test_a_record_the_server_could_not_read_is_answered_with_no_files_and_its_own_exit(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    assert run(serve(listed, _invalid), out_dir, run_token)[0] == ExitCode.EVALUATOR_ERROR


@pytest.mark.parametrize(
    ("status", "code"), [(413, ExitCode.INVALID_INPUT), (None, ExitCode.INTEGRITY_FAILED)], ids=["exit_5", "exit_9"]
)
def test_a_left_out_file_is_named_when_a_later_upload_stops_with_a_higher_code(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef], status: int | None, code: ExitCode
) -> None:
    def results(request: httpx.Request) -> httpx.Response:
        if status is not None:
            return json_response(status, {"detail": "x"})
        return outcome_for(request, lambda index: ("rejected", "run_mismatch"))

    def refuse_with_plan_differs(request: httpx.Request) -> httpx.Response:
        return outcome_for(request, lambda index: ("rejected", "plan_differs_from_pinned_plan"))

    server = Server({EVENTS: results if status else refuse_with_plan_differs, RECORD: with_files(oversized, _over)})
    got, said = run(server, out_dir, run_token)
    assert got == code
    assert any("The CLI left out the scanner report" in line for line in said)


def _outcome_with(index: int, outcome: str, sent: bool = True) -> Any:
    def change(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        files[index]["outcome"] = outcome
        if not sent:
            files[index].update(part_digest=None, size_bytes=0)

    return change


@pytest.mark.parametrize(
    ("outcome", "code"),
    [
        ("accepted", ExitCode.OK),
        ("over_limit", ExitCode.INTEGRITY_FAILED),
        ("not_carried", ExitCode.INTEGRITY_FAILED),
        ("not_the_named_file", ExitCode.INTEGRITY_FAILED),
        ("not_a_document_of_its_kind", ExitCode.INTEGRITY_FAILED),
        ("holds_redacted_value", ExitCode.INTEGRITY_FAILED),
    ],
)
def test_each_outcome_of_a_file_the_cli_sent_has_its_exit_code(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef], outcome: str, code: ExitCode
) -> None:
    assert run(serve(listed, _outcome_with(1, outcome)), out_dir, run_token)[0] == code


def test_a_file_the_cli_left_out_is_only_ever_answered_over_limit(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    for outcome in ("accepted", "not_carried", "holds_redacted_value"):

        def change(files: list[dict[str, Any]], answer: dict[str, Any], outcome: str = outcome) -> None:
            _over(files, answer)
            files[1]["outcome"] = outcome

        code, said = run(serve(oversized, change), out_dir, run_token)
        assert code == ExitCode.INTEGRITY_FAILED, outcome
        assert any("as if it was sent. The CLI left it out because it is too large." in line for line in said)


def _answer_of(files: Callable[[list[dict[str, Any]]], list[dict[str, Any]]]) -> Any:
    def change(entries: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        answer["files"] = files(entries)

    return change


@pytest.mark.parametrize(
    "reshape",
    [
        lambda f: f[:-1],
        lambda f: [*f, f[0]],
        lambda f: [f[0], f[0], f[2]],
        lambda f: [f[1], f[0], f[2]],
        lambda f: [{**f[0], "ref_id": "another"}, *f[1:]],
        lambda f: [{**f[0], "document": "scanner_report"}, *f[1:]],
        lambda f: [],
    ],
    ids=["missing", "added", "repeated", "out_of_order", "other_ref_id", "other_document", "none"],
)
def test_entries_that_are_not_the_files_listed_one_each_in_order_stop_the_upload_with_9(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef], reshape: Any
) -> None:
    code, said = run(serve(listed, _answer_of(reshape)), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("answer did not name each file the record lists once, in the record's order" in line for line in said)


def test_a_part_digest_that_differs_from_the_registers_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    def other(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        files[2]["part_digest"] = "sha256:" + "a" * 64

    code, said = run(serve(listed, other), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and any(
        "received bytes of the scanner observations" in line and "differ from the bytes the CLI sent" in line
        for line in said
    )


def test_a_record_part_digest_that_is_not_the_digest_of_the_bytes_sent_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    def other(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        answer["record_part_digest"] = "sha256:" + "a" * 64

    code, said = run(serve(listed, other), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and any("a different digest for the record" in line for line in said)


def test_the_problem_that_wins_by_precedence_decides_the_exit_code(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    def both(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        files[1]["outcome"] = "not_a_document_of_its_kind"
        answer["results"][0].update(
            outcome="conflict", event_id=str(uuid.UUID(int=1)), conflicts_with=str(uuid.UUID(int=2))
        )

    code, said = run(serve(listed, both), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("cannot read the scanner report" in line for line in said)
    assert any("a different version of the record" in line for line in said)


def test_an_outcome_word_the_cli_does_not_know_is_a_defect_in_the_answer(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    code, said = run(serve(listed, _outcome_with(0, "not_checked")), out_dir, run_token)
    assert code == ExitCode.EVALUATOR_ERROR and any("does not have the expected format" in line for line in said)


def test_the_reason_a_stage_that_lists_files_gives_for_a_request_with_none_stops_with_9(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    def refuse(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        _not_taken(answer, "rejected", "files_not_sent_with_record")

    code, said = run(serve(listed, refuse), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and any("files_not_sent_with_record" in line for line in said)


@pytest.mark.parametrize(
    ("status", "code", "words"),
    [
        (400, ExitCode.EVALUATOR_ERROR, "could not read the request (status 400)"),
        (413, ExitCode.INVALID_INPUT, "larger than it accepts"),
        (411, ExitCode.EVALUATOR_ERROR, "could not read the request (status 411)"),
    ],
)
def test_the_refusals_of_a_multipart_body_are_the_ones_of_any_upload(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef], status: int, code: ExitCode, words: str
) -> None:
    server = Server(
        {EVENTS: serve(listed).routes[EVENTS], RECORD: lambda request: json_response(status, {"detail": "x"})}
    )
    got, said = run(server, out_dir, run_token)
    assert got == code and any(words in line for line in said) and [r.url.path for r in server.requests] == [RECORD[1]]


def test_every_outcome_word_has_a_sentence_for_the_ones_the_cli_reports() -> None:
    reported = set(record_files._PROBLEM)
    assert reported == set(FileOutcome.__args__) - {"accepted"}  # type: ignore[attr-defined]


def test_the_record_is_reported_sent_even_when_the_check_of_its_files_then_stops_the_upload(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    code, said = run(serve(listed, _outcome_with(1, "not_the_named_file")), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and "Sent the unit's record with 3 files." in said


def test_a_stop_in_the_second_batch_says_how_many_results_the_server_has(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef], monkeypatch: pytest.MonkeyPatch
) -> None:
    def halves(events: list[dict[str, Any]]) -> Any:
        middle = len(events) // 2
        yield events[:middle]
        yield events[middle:]

    monkeypatch.setattr(submit, "batches", halves)
    answers = iter([("accepted", None), ("rejected", "run_mismatch")])

    def results(request: httpx.Request) -> httpx.Response:
        answer = next(answers)
        return outcome_for(request, lambda index: answer)

    server = Server({EVENTS: results, RECORD: with_files(listed)})
    code, said = run(server, out_dir, run_token)
    total = len(json.loads((out_dir / "units" / "root" / "car.json").read_bytes())["events"])
    assert code == ExitCode.RECORD_NOT_SAVED and total > 1
    assert f"Sent {total // 2} of {total} evaluation results before the upload stopped." in said


def test_a_file_the_register_names_that_is_not_canonical_json_is_refused_before_anything_is_sent(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    refs = _refs(out_dir)
    content = b'{"a": 1}'
    (out_dir / refs[0].path).write_bytes(content)
    refs[0] = refs[0].model_copy(update={"digest": digest(content), "size_bytes": len(content)})
    _list(monkeypatch, refs)
    server = serve(refs)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    assert any(f"The file {refs[0].path} cannot be sent" in line and "canonical" in line for line in said)


def test_a_stop_names_only_the_file_left_out_and_does_not_say_the_record_was_sent(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    (out_dir / oversized[0].path).write_bytes((out_dir / oversized[0].path).read_bytes() + b" ")
    server = serve(oversized, _over)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED and server.requests == []
    joined = " ".join(" ".join(said).split())
    assert (
        f"The CLI left out the scanner report {oversized[1].path}, because it is larger than the server accepts."
        in joined
    )
    assert "sent the record" not in joined


def test_a_file_over_its_value_count_is_exit_5_and_nothing_is_sent(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    refs = _refs(out_dir)
    content = json.dumps(list(range(50)), separators=(",", ":")).encode()
    (out_dir / refs[0].path).write_bytes(content)
    refs[0] = refs[0].model_copy(update={"digest": digest(content), "size_bytes": len(content)})
    _list(monkeypatch, refs)
    few = SentDocumentLimits(max_bytes=6 * 1024 * 1024, max_values=10)
    limits = {"redacted_plan": few, "scanner_report": few, "scanner_observations": few}
    monkeypatch.setattr(
        stage_files,
        "sent_document_limits",
        lambda activity, stage: type("L", (), {"documents": limits, "max_stage_bytes": 10**9})(),
    )
    monkeypatch.setattr(sent_files.iac_limits, "sent_document_limits", stage_files.sent_document_limits)
    server = serve(refs)
    code, said = run(server, out_dir, run_token)
    assert code == ExitCode.INVALID_INPUT and server.requests == []
    assert any(f"The file {refs[0].path} is too large for the server to accept" in line for line in said)


def test_an_answer_about_an_image_index_the_cli_did_not_send_stops_the_upload_with_9(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    def other(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        answer["image_index_outcome"] = "accepted"

    code, said = run(serve(listed, other), out_dir, run_token)
    assert code == ExitCode.INTEGRITY_FAILED
    assert any("answered for an image index the CLI did not send" in line for line in said)
    assert not any("matches the record" in line for line in said)
