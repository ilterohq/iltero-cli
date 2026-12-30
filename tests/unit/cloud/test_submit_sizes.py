"""The size of what an upload sends: the CLI refuses a body the server would refuse, and reads the server's refusal."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest

from iltero.cloud import submit
from iltero.cloud.credentials import RunToken
from iltero.cloud.models.ingest import MAX_UPLOAD_BYTES
from iltero.cloud.request_size import check_request_size
from iltero.core.exceptions import InvalidInputError
from iltero.core.exit_codes import ExitCode
from tests.unit.cloud.conftest import Server, json_response
from tests.unit.cloud.test_submit import EVENTS, RECORD, _server, _upload, out_dir

__all__ = ["out_dir"]


def test_every_upload_of_a_json_document_is_capped_at_the_servers_body_limit() -> None:
    caps = {route.name: route.request_cap for route in (submit.UPLOAD_EVENTS, submit.UPLOAD_RECORD)}
    assert caps == {"upload_events": MAX_UPLOAD_BYTES, "upload_record": MAX_UPLOAD_BYTES}
    assert submit.UPLOAD_RESOURCE_IDENTITIES.request_cap == MAX_UPLOAD_BYTES


def test_a_record_the_server_says_is_too_large_stops_the_upload_with_5(out_dir: Path, run_token: RunToken) -> None:
    server = Server(
        {
            EVENTS: _server().routes[EVENTS],
            RECORD: lambda request: json_response(413, {"detail": "too large"}),
        }
    )
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.INVALID_INPUT
    assert any("larger than it accepts" in line for line in said)
    assert [request.url.path for request in server.requests] == [RECORD[1]]


def test_a_record_over_the_servers_body_limit_is_refused_before_it_is_sent(
    out_dir: Path, run_token: RunToken, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(submit, "UPLOAD_RECORD", dataclasses.replace(submit.UPLOAD_RECORD, request_cap=100))
    server = _server()
    code, said = _upload(server, out_dir, run_token)
    assert code == ExitCode.INVALID_INPUT
    assert any("sending the record, the request is" in line for line in said)
    assert server.requests == []


@pytest.mark.parametrize(
    ("route", "limit"),
    [
        (submit.UPLOAD_EVENTS, 5_242_880),
        (submit.UPLOAD_RESOURCE_IDENTITIES, 5_242_880),
        (submit.UPLOAD_RECORD, 5_242_880),
    ],
    ids=lambda value: getattr(value, "name", value),
)
def test_a_body_at_an_upload_s_limit_passes_and_one_byte_more_is_refused(route: object, limit: int) -> None:
    cap = route.request_cap  # type: ignore[attr-defined]
    assert cap == limit
    check_request_size("sending", b"x" * limit, cap)
    with pytest.raises(InvalidInputError, match=f"the request is {limit + 1} bytes"):
        check_request_size("sending", b"x" * (limit + 1), cap)
