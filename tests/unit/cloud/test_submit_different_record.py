"""What an upload does when the same pipeline attempt also sent the server other content for the same document."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from iltero_schemas.models.common.record_files import EvidenceRef

from iltero.cloud.credentials import RunToken
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import Server, outcome_for
from tests.unit.cloud.test_record_upload import listed, oversized, with_files
from tests.unit.cloud.test_submit import EVENTS, RECORD, _upload, out_dir

__all__ = ["listed", "out_dir", "oversized"]

DIFFERENT = "This attempt also sent the server a different version of the record."


def _answering(outcome: str, reason: str | None = None, *, different: bool = False) -> Callable[..., httpx.Response]:
    return lambda request: outcome_for(request, lambda index: (outcome, reason), different_in_attempt=different)


@pytest.mark.parametrize("attempt", [1, 2, None])
@pytest.mark.parametrize("outcome", ["conflict", "duplicate", "accepted"])
def test_a_different_record_ends_with_7_after_the_results_are_sent(
    out_dir: Path, run_token: RunToken, attempt: int | None, outcome: str
) -> None:
    server = Server({EVENTS: _answering("accepted"), RECORD: _answering(outcome, different=True)})
    code, said = _upload(server, out_dir, run_token, attempt=attempt)
    assert code == ExitCode.RECORD_NOT_SAVED and DIFFERENT in said[-1]
    assert [(r.method, r.url.path) for r in server.requests] == [RECORD, EVENTS]


def test_a_different_record_is_still_named_when_the_results_stop_the_upload(out_dir: Path, run_token: RunToken) -> None:
    server = Server({EVENTS: _answering("invalid", "schema_invalid"), RECORD: _answering("conflict", different=True)})
    code, said = _upload(server, out_dir, run_token, attempt=2)
    # The malformed result is a 4, which the different record's 7 outranks.
    assert code == ExitCode.RECORD_NOT_SAVED
    assert DIFFERENT in said[-1] and "The upload stopped." in said[-1]


def _different(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
    answer["results"][0]["different_content_kept_in_this_attempt"] = True


def test_a_different_record_sent_with_files_ends_with_7(
    out_dir: Path, run_token: RunToken, listed: list[EvidenceRef]
) -> None:
    server = Server({EVENTS: _answering("accepted"), RECORD: with_files(listed, _different)})
    code, said = _upload(server, out_dir, run_token, attempt=2)
    assert code == ExitCode.RECORD_NOT_SAVED and DIFFERENT in said[-1]
    assert [(r.method, r.url.path) for r in server.requests] == [RECORD, EVENTS]


def test_a_different_record_and_a_file_left_out_are_both_named(
    out_dir: Path, run_token: RunToken, oversized: list[EvidenceRef]
) -> None:
    def change(files: list[dict[str, Any]], answer: dict[str, Any]) -> None:
        files[1].update(part_digest=None, size_bytes=0, outcome="over_limit")
        _different(files, answer)

    server = Server({EVENTS: _answering("accepted"), RECORD: with_files(oversized, change)})
    code, said = _upload(server, out_dir, run_token, attempt=2)
    assert code == ExitCode.RECORD_NOT_SAVED
    assert DIFFERENT in said[-1] and "The server did not receive the scanner report" in said[-1]


def test_a_different_result_is_a_warning_in_a_re_run_and_is_not_counted_as_sent_again(
    out_dir: Path, run_token: RunToken
) -> None:
    server = Server({EVENTS: _answering("conflict", different=True), RECORD: _answering("accepted")})
    code, said = _upload(server, out_dir, run_token, attempt=2)
    assert code == ExitCode.OK
    assert any("already keeps a different result for the assertion" in line for line in said)
    assert not any("sent again" in line for line in said)
