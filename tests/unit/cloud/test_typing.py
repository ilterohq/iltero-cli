"""mypy refuses a credential of the wrong kind for a route, before the code ever runs."""

from __future__ import annotations

import pytest
from mypy import api

_SEND = """
from iltero.cloud.credentials import {kind}
from iltero.cloud.models.runs import RunTokenRequest
from iltero.cloud.runs.token import RUN_TOKEN
from iltero.cloud.transport import Transport

def send(transport: Transport, token: {kind}, body: RunTokenRequest) -> None:
    transport.answered(RUN_TOKEN, token, body=body)
"""


def _check(kind: str) -> tuple[str, int]:
    stdout, _, status = api.run(["--strict", "--no-incremental", "-c", _SEND.format(kind=kind)])
    return stdout, status


@pytest.mark.timeout(300)
def test_a_run_token_on_a_route_that_takes_an_identity_token_fails_the_type_check() -> None:
    stdout, status = _check("RunToken")
    assert status == 1, stdout
    assert "CredentialT" in stdout


@pytest.mark.timeout(300)
def test_the_kind_the_route_takes_passes_the_type_check() -> None:
    stdout, status = _check("IdentityToken")
    assert status == 0, stdout
